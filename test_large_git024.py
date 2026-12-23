"""End-to-end 0.24 fetch: stock Git, real Nginx HTTPS, synthetic loopback only.

    python3 -B test_large_git024.py
    python3 -B test_large_git024.py --mode off
    python3 -B test_large_git024.py --qemu /path/to/qemu-x86_64 --json /tmp/fetch024.json

Uses disposable scoped principals, independent seeded binary history, and
ordinary Git clone/fetch. Only Nginx body counters and raw Git pack indexes
are recorded (not credentials, headers, or Git packet traces).
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import secrets
import struct
import subprocess as sp
import tempfile
import time

from forge_auth import Store
import forge_catalogue
import forge_large_mode
import forge_large_tag_profile
from test_forge_roundtrip import require
from test_large_git014 import HERE, MIB, Redactor, StockGit, _qemu_checkout, _sha, certpair, serve


SLUG = "synthetic-fetch"
SIBLING = "unrelated-private-fetch"
MAIN = "refs/heads/main"
NESTED = "refs/heads/release/work/cam"
TAG = "refs/tags/v1.0"
RT_MAIN = "refs/remotes/origin/main"
RT_NESTED = "refs/remotes/origin/release/work/cam"
BINARY = "specimen.bin"
NOTE = b"// This one short text file is the only edit.\n"
NESTED_NOTE = b"// Isolated nested branch update.\n"
OID = re.compile(rb"[0-9a-f]{40}")


def _ref(client, repo, ref):
    return client.tip(repo, ref).decode("ascii")


def _closure(client, repo, rev):
    return {entry.split()[0].decode("ascii") for entry in
            client.cmd(repo, "rev-list", "--objects", rev).stdout.splitlines()}


def _remote(client, work, edge, account):
    rows = {}
    raw = client.cmd(work, "ls-remote", "--refs", edge.url(SLUG), account=account).stdout
    for line in raw.splitlines():
        oid, ref = line.split(b"\t", 1)
        key = ref.decode("ascii")
        require(OID.fullmatch(oid) and key not in rows, "Invalid advertised ref")
        rows[key] = oid.decode("ascii")
    return rows


def _wire(edge, offset):
    values = []
    for line in edge.access_rows()[offset:]:
        method, path, status, _, value, _, _ = line.decode("ascii").split()
        prefix = f"/git/{SLUG}.git/"
        require(path.startswith(prefix), "Unexpected endpoint during isolated fetch")
        endpoint = path[len(prefix):]
        require((method, endpoint) in {("GET", "info/refs"), ("POST", "git-upload-pack")},
                "Unexpected transport action during clone/fetch")
        values.append(dict(method=method, endpoint=endpoint, status=int(status),
                           response_body_bytes=int(value)))
    require(values and all(row["status"] == 200 for row in values) and
            values[0]["method"] == "GET" and values[0]["endpoint"] == "info/refs",
            "Actual stock-client transport was not observed on Nginx")
    return values


def _pack(client, repo, file, installed):
    with file.open("rb") as stream:
        magic, version, count = struct.unpack("!4sII", stream.read(12))
    size = file.stat().st_size
    require(magic == b"PACK" and version in (2, 3) and size >= 32, "Invalid stock pack header")
    index = file.with_suffix(".idx")
    if not installed:
        client.cmd(repo, "index-pack", "-o", str(index), str(file))
    with index.open("rb") as stream:
        decoded = sp.run(["git", "show-index"], stdin=stream, cwd=repo, env=client.env,
                         check=True, capture_output=True, timeout=30)
    client.redact.check(decoded.stdout)
    client.redact.check(decoded.stderr)
    oids = sorted(row.split()[1] for row in decoded.stdout.splitlines())
    require(len(oids) == count and len(set(oids)) == count and all(OID.fullmatch(oid) for oid in oids),
            "PACK header differs from the Git-verified object index")
    return dict(pack_bytes=size, pack_objects=count, pack_oids=[oid.decode("ascii") for oid in oids])


def _measure(client, repo, work, name, args, edge, account):
    trace = work / (name + ".pack")
    require(not trace.exists(), "Trace path already exists")
    dest = Path(args[-1]) if args[0] == "clone" else repo
    pack_dir = dest / ".git" / "objects" / "pack"
    old = set(pack_dir.glob("*.pack"))
    offset = len(edge.access_rows())
    # Some Git transport variants lack raw trace. Keep the exact new installed
    # PACK there; disable automatic repacks so they cannot impersonate wire data.
    client.env["GIT_TRACE_PACKFILE"] = str(trace)
    try:
        start = time.perf_counter()
        client.cmd(repo, "-c", "transfer.unpackLimit=1", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                   *args, account=account)
        ms = round((time.perf_counter() - start) * 1000, 3)
    finally:
        del client.env["GIT_TRACE_PACKFILE"]
    rows = _wire(edge, offset)
    new = set(pack_dir.glob("*.pack")) - old
    if trace.exists() and trace.stat().st_size:
        result = _pack(client, repo, trace, False)
        result["pack_evidence"] = "stock Git raw trace"
        trace.unlink()
        trace.with_suffix(".idx").unlink()
    elif new:
        require(len(new) == 1, "Could not identify the received stock Git pack")
        result = _pack(client, repo, new.pop(), True)
        result["pack_evidence"] = "stock Git installed pack"
    else:
        result = dict(pack_bytes=0, pack_objects=0, pack_oids=[], pack_evidence="no PACK")
    result.update(elapsed_ms=ms, nginx=rows, http_body_bytes=sum(row["response_body_bytes"] for row in rows))
    posts = [row["response_body_bytes"] for row in rows if row["method"] == "POST"]
    if result["pack_bytes"]:
        extra = (posts[-1] - result["pack_bytes"]) if posts else -1
        require(0 < extra <= 8192 and all(count < 8192 for count in posts[:-1]),
                f"{name}: actual Nginx pack response does not match the stock capture "
                f"(PACK {result['pack_bytes']}, POST bodies {posts})")
    else:
        require(name == "same-tip" and not posts and len(rows) == 1,
                f"{name}: expected GET-only no-op, or actual clone/fetch PACK")
    return result


def _seed(client, author):
    author.mkdir(mode=0o700)
    client.cmd(author, "init", "--object-format=sha1", "-b", "main", "-q")
    revisions = []
    for i in range(3):
        data = random.Random(17023 + i).randbytes(8 * MIB)
        (author / BINARY).write_bytes(data)
        tip = client.commit(author, f"Synthetic binary revision {i + 1}").decode("ascii")
        revisions.append(dict(tip=tip, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                              blob_oid=_ref(client, author, tip + ":" + BINARY)))
    return revisions


def _check_pack(sample, enabled, known, reachable, old_blobs):
    expected = reachable - known if enabled else reachable
    sent = set(sample["pack_oids"])
    require(sent == expected, f"Sent PACK differs from expected closure: {sample['pack_objects']} objects, "
            f"{sample['pack_bytes']} bytes, additional={sorted(sent - expected)}, "
            f"missing={sorted(expected - sent)}, known_binaries={sorted(old_blobs.intersection(sent))}, "
            f"Nginx={sample['nginx']}")
    if enabled:
        require(sample["pack_objects"] == 3 and sample["pack_bytes"] < 4096
                and not old_blobs.intersection(sample["pack_oids"]),
                "A one-file fetch sent old binaries or more than 3 new objects")
    else:
        require(sample["pack_bytes"] >= 24 * MIB and old_blobs <= set(sample["pack_oids"]),
                "Disabled control did not resend all 3 binary revisions")


def _denied(client, work, edge, account, slug):
    response = client.cmd(work, "ls-remote", edge.url(slug), account=account, allowed=None)
    require(response.returncode != 0 and not response.stdout, "Unauthorized repository advertised refs")


def run(work, app, nginx, enabled):
    work.mkdir(mode=0o700)
    root, author, clone = (work / name for name in ("forge", "author", "reader-clone"))
    root.mkdir(mode=0o700)
    (root / "repos").mkdir(mode=0o700)
    cert, key = certpair(work)
    redaction = Redactor()
    accounts = {role: (f"fixture-{role}", secrets.token_urlsafe(27))
                for role in ("owner", "writer", "reader", "outsider")}
    for account in accounts.values():
        redaction.account(account)
    store = Store(root / "auth")
    store.bootstrap(*accounts["owner"])
    for principal, role in (("writer", "writer"), ("reader", "reader"), ("outsider", "reader")):
        store.add_user(*accounts[principal], role)
    for slug in (SLUG, SIBLING):
        forge_catalogue.create(root, store, slug)
        repo = root / "repos" / (slug + ".git")
        require(forge_large_mode.activate(repo), "Synthetic Large Git activation failed")
    require(forge_large_tag_profile.enable(root / "repos" / (SLUG + ".git")), "Synthetic tag activation failed")
    store.grant(SLUG, accounts["writer"][0], "contributor")
    store.grant(SLUG, accounts["reader"][0], "viewer")
    store.grant(SIBLING, accounts["reader"][0], "viewer")
    # Use distinct scoped stock Git passwords rather than an owner credential.
    tokens = {}
    for principal, scope in (("writer", "write"), ("reader", "read")):
        name = accounts[principal][0]
        _, token = store.issue_pat(name, SLUG, scope, 1, "Disposable fetch fixture")
        tokens[principal] = (name, token)
        redaction.account(tokens[principal])
    client = StockGit(work, cert, redaction)
    client.env.update(GIT_AUTHOR_DATE="2025-01-15T12:00:00Z", GIT_COMMITTER_DATE="2025-01-15T12:00:00Z")
    revisions = _seed(client, author)
    before = revisions[-1]["tip"]
    before_ids = _closure(client, author, before)
    old_blobs = {row["blob_oid"] for row in revisions}
    require(len(before_ids) == 9 and len(old_blobs) == 3, "Synthetic history is not the fixed corpus")
    flags = {"fetch_enabled": True} if enabled else {}
    with serve(work / "edge", root, app, nginx, cert, key, "branch", branch_enabled=True,
               large_tags_enabled=True, **flags) as edge:
        # Seed the sibling using an owner only to verify denied ACL tests are
        # performed against a real populated repository, not an empty stub.
        client.push(author, edge, accounts["owner"], slug=SIBLING, full=True)
        require(client.remote(work, edge, accounts["reader"], slug=SIBLING).decode("ascii") == before,
                "Reader account lacks the sibling permission needed to isolate token scope")
        client.push(author, edge, tokens["writer"], slug=SLUG, full=True)
        client.cmd(author, "push", edge.url(SLUG), before + ":" + NESTED, account=tokens["writer"])
        client.cmd(author, "tag", "v1.0", revisions[0]["tip"])
        client.cmd(author, "push", edge.url(SLUG), TAG, account=tokens["writer"])
        tag_oid = revisions[0]["tip"]
        require(_remote(client, work, edge, tokens["reader"]) == {MAIN: before, NESTED: before, TAG: tag_oid},
                "Baseline main, nested branch and lightweight tag not advertised")
        for principal, slug in ((None, SLUG), (accounts["outsider"], SLUG), (tokens["reader"], SIBLING)):
            _denied(client, work, edge, principal, slug)

        first = _measure(client, work, work, "initial", ("clone", edge.url(SLUG), str(clone)),
                         edge, tokens["reader"])
        require(set(first["pack_oids"]) == before_ids and first["pack_objects"] == 9 and
                first["pack_bytes"] >= 24 * MIB, "Initial clone did not send the full baseline")
        require(_ref(client, clone, "HEAD") == _ref(client, clone, RT_MAIN) ==
                _ref(client, clone, RT_NESTED) == before and _ref(client, clone, TAG) == tag_oid,
                "Baseline clone refs differ from publication")

        (author / "Note.cs").write_bytes(NOTE)
        after = client.commit(author, "Add small synthetic note").decode("ascii")
        after_ids = _closure(client, author, after)
        require(before_ids < after_ids and len(after_ids - before_ids) == 3, "Wrong main update closure")
        client.push(author, edge, tokens["writer"], slug=SLUG, full=True)
        # A revoked-data check is covered by the specialized negotiation tests;
        # this stock role-valued client checks ordinary authenticated isolation.
        _denied(client, work, edge, accounts["outsider"], SLUG)
        changed = _measure(client, clone, work, "next-main", ("fetch", "origin"), edge, tokens["reader"])
        _check_pack(changed, enabled, before_ids, after_ids, old_blobs)
        require(_ref(client, clone, RT_MAIN) == _ref(client, clone, "FETCH_HEAD") == after and
                _ref(client, clone, "HEAD") == before and _ref(client, clone, RT_NESTED) == before and
                client.cmd(clone, "show", after + ":Note.cs").stdout == NOTE, "Main fetch bytes/refs differ")
        unchanged = _measure(client, clone, work, "same-tip", ("fetch", "origin"), edge, tokens["reader"])
        require(unchanged["pack_bytes"] == 0 and unchanged["pack_objects"] == 0 and
                _ref(client, clone, RT_MAIN) == after and _ref(client, clone, "FETCH_HEAD") == after,
                "Unchanged main performed work or changed tracking")

        # Nesting and an older lightweight tag coexist with the new fetch mode.
        # The nested branch forks from the already-held old main, not the new
        # main, and its update must not send objects belonging only to new main.
        client.cmd(author, "switch", "-c", "release/work/cam", before)
        (author / "BranchNote.cs").write_bytes(NESTED_NOTE)
        nested_tip = client.commit(author, "One nested branch note").decode("ascii")
        nested_ids = _closure(client, author, nested_tip)
        require(len(nested_ids - after_ids) == 3 and (after_ids - before_ids).isdisjoint(nested_ids),
                "Fixture nested branch is not independent from revised main")
        client.push(author, edge, tokens["writer"], slug=SLUG, branch="release/work/cam", full=True)
        nested = _measure(client, clone, work, "next-nested", ("fetch", "origin"), edge, tokens["reader"])
        _check_pack(nested, enabled, after_ids, nested_ids, old_blobs)
        remote = _remote(client, work, edge, tokens["reader"])
        require(remote == {MAIN: after, NESTED: nested_tip, TAG: tag_oid} and
                _ref(client, clone, RT_MAIN) == after and _ref(client, clone, RT_NESTED) == nested_tip and
                _ref(client, clone, TAG) == tag_oid and _ref(client, clone, "HEAD") == before and
                client.cmd(clone, "show", nested_tip + ":BranchNote.cs").stdout == NESTED_NOTE,
                "Nested fetch or tag preservation differs from stock refs/content")
        for row in revisions:
            payload = client.cmd(clone, "cat-file", "blob", row["blob_oid"]).stdout
            require(len(payload) == row["bytes"] and hashlib.sha256(payload).hexdigest() == row["sha256"],
                    "Exact old binary history did not survive the incremental fetch")
        client.cmd(clone, "fsck", "--strict")
        edge.assert_clean(redaction)
        final = dict(enabled=enabled, mode="large-tagged-named-branches",
                     stock_git=client.cmd(work, "--version").stdout.decode("ascii").strip(),
                     stock_fsck_strict=True, checked_out_head=before, refs=remote,
                     acl="anonymous, valid outsider and wrong-repository read PAT denied; same user's account can read sibling",
                     revisions=revisions, main_text_bytes=len(NOTE), nested_text_bytes=len(NESTED_NOTE),
                     first_clone=first, fetch_main=changed, fetch_unchanged=unchanged, fetch_nested=nested)
        redaction.check(json.dumps(final, sort_keys=True).encode("ascii"))
        return final


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--mode", choices=("both", "off", "on"), default="both")
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rv-large-git024-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        target = _qemu_checkout(HERE, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else HERE
        nginx = args.nginx.resolve(strict=True)
        modes = (False, True) if args.mode == "both" else (args.mode == "on",)
        results = [run(work / ("enabled" if enabled else "disabled"), target, nginx, enabled)
                   for enabled in modes]
    report = dict(execution="x86-64 native guests via QEMU" if args.qemu else "native",
                  source_sha256={f: _sha(HERE / f) for f in (
                      "forge_server.py", "forge_large_http.py", "forge_large_multi.py", "forge_large_graph.py",
                      "forge_large_negotiate.py", "smart_http.py", "nginx-stream014.conf", "rv-blobstream")
                                 if (HERE / f).is_file()}, cases=results)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for run_result in results:
        print("PASS fetch enabled=" + str(run_result["enabled"]) + " PACK bytes " +
              ", ".join(f"{p}={run_result[p]['pack_bytes']}" for p in
                        ("first_clone", "fetch_main", "fetch_unchanged", "fetch_nested")))
