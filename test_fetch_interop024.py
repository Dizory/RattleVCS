"""Secondary 0.24 fetch negotiation on real Git over ephemeral Nginx HTTPS.

  python3 -B test_fetch_interop024.py --work-root /path/to/disk
  python3 -B test_fetch_interop024.py --work-root /path/to/disk --qemu /path/to/qemu-x86_64

Small synthetic files, independently staged history, actual branch/tag names,
no upload/curl traces or credentials in results. Not the 0.24 large byte test.
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, Redactor, StockGit, _filesystem_type,
                               _qemu_checkout, _sha, certpair, serve)
from test_large_git015 import _login, _post
from test_large_git016 import _repo, _text
from test_large_git017 import MAIN, _objects, _ref
from test_large_git019 import _inventory
from test_large_git020 import _commit, _header
from test_large_git022 import _parse


ACTIVE = "fetch-interop"
HIDDEN = "unrelated-private-fetch"
NESTED = "refs/heads/topic/qa"
SAME = "v-interop"
SAME_HEAD = "refs/heads/" + SAME
SAME_TAG = "refs/tags/" + SAME
REMOTE_BASE = "refs/remotes/origin/"
FETCH_REFS = {
    MAIN: REMOTE_BASE + "main",
    NESTED: REMOTE_BASE + "topic/qa",
    SAME_HEAD: REMOTE_BASE + SAME,
    SAME_TAG: SAME_TAG,
}
PHASE_FLAGS = dict(delta_enabled=True, branch_enabled=True, history_enabled=True, large_tags_enabled=True)
PACKET = re.compile(rb"packet:\s+([^<> ]+)\s*([<>])\s*(.*)$")


@contextmanager
def _trace(client, work, name):
    """Observe ordinary packet metadata, never HTTP headers."""
    trace = work / (name + ".packets")
    fd = os.open(trace, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    old = client.env.copy()
    client.env["GIT_TRACE_PACKET"] = str(trace)
    try:
        yield trace
    finally:
        client.env.clear()
        client.env.update(old)
        client.redact.check(trace.read_bytes())
        trace.unlink()


def _outbound_control(raw):
    """Decode only ordinary outbound upload-pack records printed by stock Git."""
    pointer = 0
    wants, haves, done = [], [], False
    while pointer < len(raw):
        header = raw[pointer:pointer + 4]
        if not re.fullmatch(rb"[0-9a-f]{4}", header):
            return None
        size = int(header, 16)
        if size == 0:
            pointer += 4
            continue
        # Git's line tracer omits LF even inside this nested pkt-line
        # transport dump, but its original hex lengths still include the LF.
        # Only the standard stock want/have/done packets are valid here.
        rendered = size - 1
        if not 4 < rendered <= len(raw) - pointer:
            return None
        field = raw[pointer + 4:pointer + rendered].split()
        pointer += rendered
        if field == [b"done"]:
            done = True
        elif len(field) >= 2 and re.fullmatch(rb"[0-9a-f]{40}", field[1]):
            if field[0] == b"want":
                wants.append(field[1])
            elif field[0] == b"have":
                haves.append(field[1])
            else:
                return None
        else:
            return None
    return {"wants": wants, "haves": haves, "done": done} if wants else None


def _packet_facts(raw):
    facts, outbound = {}, []
    sent, received, wants = [], [], []
    for line in raw.splitlines():
        found = PACKET.search(line)
        if found is None:
            continue
        actor, direction, payload = found.groups()
        if actor == b"git" and direction == b"<" and re.match(rb"^[0-9a-f]{4}want ", payload):
            control = _outbound_control(payload)
            if control is not None:
                outbound.append(control)
        # Git may also print mirror copies between fetch-pack and remote-curl.
        # Record one stock actor's view, never conflate actors or HTTP with it.
        if actor in (b"fetch-pack", b"fetch", b"clone"):
            messages = facts.setdefault(actor, ([], [], []))
            target = messages[0] if direction == b">" else messages[1]
            if payload.startswith(b"have ") and direction == b">":
                value = payload.split()[1]
                if re.fullmatch(rb"[0-9a-f]{40}", value):
                    messages[0].append(("have", value))
            elif payload.startswith(b"want ") and direction == b">":
                value = payload.split()[1]
                if re.fullmatch(rb"[0-9a-f]{40}", value):
                    messages[2].append(value)
            elif payload.startswith(b"ACK ") and direction == b"<":
                parts = payload.split()
                if len(parts) in (2, 3) and re.fullmatch(rb"[0-9a-f]{40}", parts[1]):
                    target.append(("ack", parts[1], b"final" if len(parts) == 2 else parts[2]))
            elif payload.strip() == b"NAK" and direction == b"<":
                target.append(("nak",))
            elif payload.strip() == b"done" and direction == b">":
                target.append(("done",))
    if facts:
        sent, received, wants = max(facts.values(), key=lambda row: sum(map(len, row)))
    return {"haves": [token[1] for token in sent if token[0] == "have"],
            "wants": wants, "done": sum(token[0] == "done" for token in sent),
            "acks": [(token[1], token[2]) for token in received if token[0] == "ack"],
            "naks": sum(token[0] == "nak" for token in received), "outbound": outbound}


def _push(client, edge, src, owner, tip, destination):
    client.cmd(src, "push", edge.url(ACTIVE), tip + ":" + destination, account=owner)


def _git_refs(client, src, edge, who, repo=ACTIVE):
    out = client.cmd(src, "ls-remote", "--refs", edge.url(repo), account=who).stdout
    return _parse(out)


def _command_fetch(client, work, edge, dst, who, key, specs, *, allowed=True):
    offset = len(edge.access_rows())
    pack_dir = dst / ".git" / "objects" / "pack"
    existing = set(pack_dir.glob("*.pack"))
    with _trace(client, work, key) as trace:
        # Keep the received stock PACK even for very small graphs. This
        # changes local object storage only, not negotiation or wire format.
        call = client.cmd(dst, "-c", "fetch.unpackLimit=1", "fetch", "--no-tags",
                          edge.url(ACTIVE), *specs, account=who, allowed=None)
        raw = trace.read_bytes()
    standalone = set(pack_dir.glob("*.pack")) - existing
    pack = work / (key + ".pack")
    require(len(standalone) <= 1, "An unexpected extra local PACK appeared")
    if standalone:
        shutil.copyfile(standalone.pop(), pack)
    rows = [r.decode("ascii").split() for r in edge.access_rows()[offset:]
            if r.startswith((f"POST /git/{ACTIVE}.git/git-upload-pack ".encode(),
                             f"GET /git/{ACTIVE}.git/info/refs ".encode()))]
    posts = [row for row in rows if row[0] == "POST"]
    gets = [int(row[2]) for row in rows if row[0] == "GET"]
    if allowed:
        hints = [s for s in ("400", "401", "403", "404", "413", "500", "503", "not advertised",
                             "unpack", "rejected", "RPC failed", "bad pack header", "expected ACK") if s.encode() in call.stderr]
        require(call.returncode == 0, f"Real stock fetch {key} failed; fixed hints={hints}; local edge={rows}")
        require(posts and all(row[2] == "200" for row in posts), "Real Git fetch used no successful stateless POST")
    else:
        require(call.returncode != 0, f"Stock Git {key} should not have fetched unavailable data")
    facts = _packet_facts(raw)
    pack_size = pack.stat().st_size if pack.exists() else 0
    observed_haves = [entry for row in facts["outbound"] for entry in row["haves"]]
    stats = {"discovery_http_statuses": gets, "http_post_rounds": len(posts),
             "post_status": [int(row[2]) for row in posts],
             "post_request_bytes": [int(row[3]) for row in posts],
             "post_response_body_bytes": [int(row[4]) for row in posts],
             "sent_have_lines": len(facts["haves"]), "distinct_have_ids": len(set(facts["haves"])),
             "repeat_have_lines": len(facts["haves"]) - len(set(facts["haves"])),
             "sent_want_lines": len(facts["wants"]), "distinct_want_ids": len(set(facts["wants"])),
             "received_ack_variants": sorted({token.decode("ascii") for _, token in facts["acks"]}),
             "received_ack_lines": len(facts["acks"]), "received_nak_lines": facts["naks"],
             "sent_done_lines": facts["done"],
             "transport_metadata_rounds": [{"wants": len(row["wants"]), "haves": len(row["haves"]),
                                             "done": row["done"]} for row in facts["outbound"]],
             "transport_repeat_have_lines": len(observed_haves) - len(set(observed_haves))}
    if pack_size:
        stats["stock_pack"] = _header(pack)
        final_ack = any(state == b"final" for _, state in facts["acks"])
        require(posts and int(posts[-1][4]) == pack_size + (49 if final_ack else 8),
                "Stock retained PACK size did not exactly account for real HTTP final ACK/NAK and PACK")
    else:
        stats["stock_pack"] = None
    return stats, facts


def _independent_pack(client, work, source, key, stock_facts):
    """Stock index-pack and a Git reachability oracle, independent of Forge."""
    archive = work / (key + ".pack")
    require(archive.is_file() and archive.stat().st_size >= 32,
            f"Stock Git did not trace its actual received PACK: {key}")
    want = tuple(dict.fromkeys(oid.decode("ascii") for oid in stock_facts["wants"]))
    final = [oid.decode("ascii") for oid, state in stock_facts["acks"] if state == b"final"]
    require(want and len(set(final)) <= 1, "Stock Git did not observe a bounded terminal ACK negotiation")
    base = final[-1] if final else None
    expect = _objects(client, source, *want)
    oracle = _repo(client, work / (key + "-pack-oracle"))
    if base:
        client.cmd(oracle, "fetch", "--no-tags", str(source), base)
        have_graph = _objects(client, source, base)
        expect = {oid: meta for oid, meta in expect.items() if oid not in have_graph}
    directory = oracle / ".git" / "objects" / "pack"
    before = set(directory.glob("*.idx"))
    with archive.open("rb") as stream:
        call = sp.run(["git", "index-pack", "--stdin", "--strict"], cwd=oracle, env=client.env,
                      stdin=stream, stdout=sp.PIPE, stderr=sp.PIPE, check=False, timeout=100)
    client.redact.check(call.stdout)
    client.redact.check(call.stderr)
    require(call.returncode == 0, "Stock index-pack rejected independent fetch PACK")
    after = set(directory.glob("*.idx")) - before
    require(len(after) == 1, "Stock index-pack did not create exactly one standalone fetch PACK index")
    raw = client.cmd(oracle, "verify-pack", "-v", str(after.pop())).stdout
    observed = {row.split()[0] for row in raw.splitlines() if row and
                re.fullmatch(rb"[0-9a-f]{40}", row.split()[0])}
    require(observed == expect.keys(),
            "Independent Git verified different object IDs than the exact wants-minus-terminal-base closure")
    return {"actual_pack_object_ids_verified": len(observed), "has_verified_terminal_base": base is not None}


def _setup(edge, store, redaction, owner, viewer, outsider):
    admin = _login(edge, redaction, owner)
    for slug in (ACTIVE, HIDDEN):
        _post(edge, "/repos", *admin, slug=slug)
        _post(edge, "/stream/enable", *admin, slug=slug)
    _post(edge, "/large/history/enable", *admin, slug=ACTIVE, confirm="extended")
    _post(edge, "/large/tags/enable", *admin, slug=ACTIVE, confirm="tags")
    for citizen in (viewer, outsider):
        _post(edge, "/users", *admin, username=citizen[0], password=citizen[1], role="reader")
    _post(edge, "/access", *admin, slug=ACTIVE, username=viewer[0], level="viewer")
    _post(edge, "/access", *admin, slug=HIDDEN, username=outsider[0], level="viewer")
    key, raw = store.issue_pat(viewer[0], ACTIVE, "read", 1, "Independent interop read")
    _, other_raw = store.issue_pat(outsider[0], HIDDEN, "read", 1, "Independent unrelated read")
    read, foreign = (viewer[0], raw), (outsider[0], other_raw)
    for credential in (read, foreign):
        redaction.account(credential)
    return key, read, foreign


def _first_history(client, work, edge, owner):
    src = _repo(client, work / "history-source")
    commits = []
    for index in range(1, 41):
        _text(src, "history.txt", f"Small owned synthetic source history; checkpoint {index:02d}.\n")
        commits.append(_commit(client, src, f"Sequential owned revision {index:02d}", 25000 + index))
        if index in (12, 26, 40):
            _push(client, edge, src, owner, commits[-1], MAIN)
    require(client.cmd(src, "rev-list", "--count", MAIN).stdout == b"40\n" and
            len(_objects(client, src, MAIN)) == 120,
            "The remote baseline must be 40 actual commits and fit despite its file count")
    return src, commits


def _make_local_haves(client, work, key, *, base=None):
    dst = _repo(client, work / key)
    if base:
        other, tip = base
        client.cmd(dst, "fetch", "--no-tags", str(other), tip)
        client.cmd(dst, "reset", "--hard", "FETCH_HEAD")
    for index in range(48):
        _text(dst, "private-local.txt", f"Ordinary local example history {key} revision {index:02d}.\n")
        _commit(client, dst, f"Owned local revision {index:02d}", 29000 + index)
    return dst


def _new_topology(client, edge, src, owner, old):
    client.cmd(src, "checkout", "-q", "-b", "topic/qa", old[31])
    _text(src, "topic.txt", "Unique nested branch contribution, second real merge parent.\n")
    topic = _commit(client, src, "Independent topic parent", 25101)
    _push(client, edge, src, owner, topic, NESTED)
    _push(client, edge, src, owner, topic, SAME_HEAD)

    client.cmd(src, "tag", SAME, old[8])
    _push(client, edge, src, owner, SAME_TAG, SAME_TAG)
    client.cmd(src, "checkout", "-q", "main")
    _text(src, "main.txt", "Independent main contribution, first real merge parent.\n")
    parent = _commit(client, src, "Independent main parent", 25102)
    client.env.update(GIT_AUTHOR_DATE="1735714800 +0000", GIT_COMMITTER_DATE="1735714800 +0000")
    try:
        client.cmd(src, "-c", "user.name=Forge Bulk Fixture", "-c", "user.email=fixture@example.invalid",
                   "merge", "--no-ff", "-qm", "Merge two independent synthetic parents", "topic/qa")
    finally:
        client.env.pop("GIT_AUTHOR_DATE", None)
        client.env.pop("GIT_COMMITTER_DATE", None)
    merged = _ref(client, src, MAIN)
    _push(client, edge, src, owner, merged, MAIN)
    expected = {MAIN: merged, NESTED: topic, SAME_HEAD: topic, SAME_TAG: old[8]}
    require(client.cmd(src, "rev-list", "--parents", "-1", merged).stdout.decode("ascii").split() ==
            [merged, parent, topic], "Fixture did not create an authentic two-parent Git merge")
    return expected, parent, topic


def _assert_fetched(client, src, dst, expected, parent, topic):
    for remote, local in FETCH_REFS.items():
        require(_ref(client, dst, local) == expected[remote],
                "Stock fetch did not restore exact intended refs and namespace")
    target = expected[MAIN]
    actual = client.cmd(dst, "rev-list", "--parents", "-1", target).stdout.decode("ascii").split()
    require(actual == [target, parent, topic], "Actual fetch lost or reordered real parents")
    require(_objects(client, dst, *expected.values()) == _objects(client, src, *expected.values()),
            "Actual stock fetch changed or truncated the required graph")
    for file in ("history.txt", "main.txt", "topic.txt"):
        expected_blob = client.cmd(src, "show", target + ":" + file).stdout
        actual_blob = client.cmd(dst, "show", target + ":" + file).stdout
        require(actual_blob == expected_blob and len(expected_blob) > 0, "Stock Git did not retain the exact small content")
    client.cmd(dst, "fsck", "--strict")


def run(work, app, nginx):
    root = work / "forge"
    root.mkdir(mode=0o700)
    repo = root / "repos" / (ACTIVE + ".git")
    owner, viewer, outsider = ((name, secrets.token_urlsafe(27)) for name in
                              ("fixture-owner", "fixture-viewer", "fixture-outsider"))
    redaction = Redactor()
    for actor in (owner, viewer, outsider):
        redaction.account(actor)
    store = Store(root / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redaction)
    report = {"filesystem": _filesystem_type(work),
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "note": "nonsecret stock Git packet counts, actual loopback HTTP; not CPU, WAN or phone hardware",
              "stages": {}}
    stages = report["stages"]
    with serve(work / "enabled", root, app, nginx, cert, key, "branch",
               fetch_enabled=True, **PHASE_FLAGS) as edge:
        token_id, reader, foreign = _setup(edge, store, redaction, owner, viewer, outsider)
        sibling = _repo(client, work / "private-source")
        _text(sibling, "README.md", "Independent private synthetic project.\n")
        sibling_tip = _commit(client, sibling, "Private but unrelated fixture", 28001)
        client.push(sibling, edge, owner, slug=HIDDEN)
        require(_git_refs(client, work, edge, foreign, HIDDEN) == {MAIN: sibling_tip},
                "Unrelated PAT does not have the intended positive scope control")

        src, old = _first_history(client, work, edge, owner)
        client.cmd(work, "clone", edge.url(ACTIVE), "known-before", account=reader)
        recent = work / "known-before"
        require(_ref(client, recent, MAIN) == old[-1], "Real stock baseline clone did not hydrate all 40 commits")
        shutil.copytree(recent, work / "known-off-reset")
        deep = _make_local_haves(client, work, "late-common", base=(src, old[19]))
        unrelated = _make_local_haves(client, work, "no-common")
        expected, parent, topic = _new_topology(client, edge, src, owner, old)
        require(_git_refs(client, work, edge, reader) == expected and expected[SAME_HEAD] != expected[SAME_TAG],
                "Advertised branch/tag with same name are not distinct exact references")
        specs = [remote + ":" + local for remote, local in FETCH_REFS.items()]

        stable = _inventory(repo)
        for label, dst in (("current_common", recent), ("late_common", deep), ("no_common", unrelated)):
            stages[label], facts = _command_fetch(client, work, edge, dst, reader, label, specs)
            _assert_fetched(client, src, dst, expected, parent, topic)
            require(facts["haves"] and facts["wants"], f"No genuine stock have/want proof in {label}")
            stages[label]["independent_stock_pack"] = _independent_pack(client, work, src, label, facts)
            if label == "current_common":
                req = facts["outbound"]
                early = {oid for oid, state in facts["acks"] if state == b"common"}
                final = {oid for oid, state in facts["acks"] if state == b"final"}
                require(old[-1].encode() in facts["haves"] and early and final and
                        stages[label]["http_post_rounds"] > 1,
                        "Known tip did not exercise the genuine multi-round common/terminal ACK path")
                require(req and req[-1]["done"] and early.intersection(req[-1]["haves"]) and
                        final.intersection(req[-1]["haves"]) and
                        stages[label]["transport_repeat_have_lines"] > 0,
                        "Stock Git did not replay a verified early have in the final stateless invocation")
                stages[label]["early_common_have_replayed_with_done"] = True
            elif label == "late_common":
                require(len(set(facts["haves"])) > 32 and stages[label]["http_post_rounds"] > 1 and
                        stages[label]["independent_stock_pack"]["has_verified_terminal_base"],
                        "Late common fixture did not negotiate beyond the first 32 candidate haves")
            else:
                # The requested tag is different from the same-name branch.
                # All local objects are unrelated to the repository.
                universe = _objects(client, src, *expected.values())
                require(set(facts["haves"]).isdisjoint(universe.keys()) and not facts["acks"] and
                        stages[label]["http_post_rounds"] > 1 and len(set(facts["haves"])) > 32,
                        "Unrelated local Git history did not exercise multi-round NAK-only fallback")
                require({expected[SAME_HEAD].encode(), expected[SAME_TAG].encode()} <= set(facts["wants"]),
                        "Unrelated client did not request both distinct branch/tag Git OIDs")
                require(stages[label]["stock_pack"]["objects"] == len(universe),
                        "No-common stock fetch did not return the full required union")
        require(_inventory(repo) == stable, "Read-only negotiation mutated the stored repository")

        negative = _repo(client, work / "negative-fetch")
        stages["prior_tip_not_advertised"], _ = _command_fetch(
            client, work, edge, negative, reader, "prior-tip-oid", [old[-1]], allowed=False)
        require(stages["prior_tip_not_advertised"]["stock_pack"] is None,
                "Old branch tip not present in the current advertisement unexpectedly received a PACK")

        stages["unrelated_scope"], _ = _command_fetch(
            client, work, edge, negative, foreign, "unrelated-scope", [MAIN], allowed=False)
        require(stages["unrelated_scope"]["discovery_http_statuses"] and
                stages["unrelated_scope"]["discovery_http_statuses"][-1] in (401, 403, 404) and
                not stages["unrelated_scope"]["http_post_rounds"],
                "Unrelated PAT did not fail before negotiation")
        require(store.revoke_pat(viewer[0], token_id), "Expected actual scoped read PAT revocation")
        stages["revoked_scope"], _ = _command_fetch(
            client, work, edge, negative, reader, "revoked-scope", [MAIN], allowed=False)
        require(stages["revoked_scope"]["discovery_http_statuses"] and
                stages["revoked_scope"]["discovery_http_statuses"][-1] in (401, 403, 404) and
                not stages["revoked_scope"]["http_post_rounds"],
                "Revoked PAT did not fail before negotiation")
        require(_inventory(repo) == stable, "Denied read attempts modified durable repository contents")
        edge.assert_clean(redaction)

    with serve(work / "disabled", root, app, nginx, cert, key, "branch", **PHASE_FLAGS) as edge:
        off = work / "known-off-reset"
        require(_ref(client, off, MAIN) == old[-1] and _git_refs(client, work, edge, owner) == expected,
                "Feature-off restart failed to preserve exact already populated refs")
        stages["disabled_same_known"], disabled = _command_fetch(
            client, work, edge, off, owner, "disabled", specs)
        _assert_fetched(client, src, off, expected, parent, topic)
        stages["disabled_same_known"]["independent_stock_pack"] = _independent_pack(
            client, work, src, "disabled", disabled)
        require(disabled["haves"] and not disabled["acks"], "Flag-off did not use the former full-transfer behavior")
        require(_inventory(repo) == stable, "Feature-off read changed durable repository contents")
        edge.assert_clean(redaction)

    report["reachable_objects"] = len(_objects(client, src, *expected.values()))
    report["original_history_commits"] = 40
    report["new_merge_actual_parent_count"] = 2
    report["branch_tag_same_name_distinct_oids"] = True
    client.cmd(work, "--git-dir", str(repo), "fsck", "--strict")
    print("PASS genuine stateless Git fetch on 40-commit history, separate branch/tag OIDs, two parents, exact objects/fsck")
    print("PASS unrelated local history full path, stale non-advertised tip, scoped/revoked PAT, off and stored state")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    measured = {p.name: _sha(p) for p in HERE.glob("forge_large_fetch*.py")}
    measured.update({n: _sha(HERE / n) for n in (
        "forge_server.py", "forge_large_http.py", "forge_large_graph.py", "forge_large_multi.py",
        "forge_large_negotiate.py", "forge_auth.py", "forge_large_tag_profile.py",
        "smart_http.py", "pilot.py", "nginx-forge.conf", "nginx-stream014.conf",
    )})
    with tempfile.TemporaryDirectory(prefix="rv-fetch-interop024-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        target = _qemu_checkout(HERE, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else HERE
        sys.path.insert(0, str(target))
        report = run(work, target, args.nginx.resolve(strict=True))
    require(all((HERE / n).is_file() and _sha(HERE / n) == digest
                for n, digest in measured.items()), "Selected production source changed during this test")
    report["execution"] = "x86-64 native guests via QEMU" if args.qemu else "native"
    report["selected_source_sha256"] = measured
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
