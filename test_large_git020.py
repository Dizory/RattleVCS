"""Offline stock Git/Nginx acceptance for the owner-gated 0.20 history profile.

  python3 -B test_large_git020.py --work-root /disk/scratch
  python3 -B test_large_git020.py --work-root /disk/scratch --qemu /path/to/qemu-x86_64
  python3 -B test_large_git020.py --mode old --release-zip /path/to/v0.19.zip
  python3 -B test_large_git020.py --mode off

Stores only ephemeral fixture data. Uses port zero for every HTTPS listener.
Only PACK bytes from stock pack-objects are captured; no credentials or traces.
"""

import argparse
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess as sp
import sys
import tempfile

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Meter, Redactor, StockGit, _filesystem_type,
                               _qemu_checkout, _sha, _snapshot_pids, _tree_pids, certpair, make_blob, serve)
from test_large_git015 import _login, _post
from test_large_git016 import _capture, _repo, _text
from test_large_git017 import MAIN, _git_file, _objects, _ref, _refs_rows
from test_large_git018 import _extract
from test_stream_native_corpus import _object_header, _rows


ACTIVE = "history-model"
MANY = "history-many"
FEATURE = "feature/parallel"
MODEL = "CAD/synthetic.step"
SIZE = 24 * MIB
CLASSIC = 56 * MIB
EXTENDED = 192 * MIB
INCOMING = 128
EXTENDED_OBJECTS = 512
GIT_EPOCH = 1735689600  # Reproducible, equal old/off/on commit IDs.


def _remote(client, work, edge, account, slug):
    out = client.cmd(work, "ls-remote", "--refs", edge.url(slug), account=account).stdout
    return _refs_rows(out)


def _commit(client, source, title, index):
    # Reuse the same actual Git commits across the historical and opt-in
    # comparisons; nothing depends on when a runner starts pipelining tests.
    keys = ("GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE")
    vals = {key: client.env.get(key) for key in keys}
    client.env.update({key: f"{GIT_EPOCH + index} +0000" for key in keys})
    try:
        return client.commit(source, title).decode("ascii")
    finally:
        for key in keys:
            if vals[key] is None:
                client.env.pop(key, None)
            else:
                client.env[key] = vals[key]


def _revision(path, number):
    if number == 1:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return make_blob(path, SIZE // MIB, "noise")
    # Keep a nearly random file incompressible, but permit stock Git to send a
    # tiny delta for each ordinary editing operation. Every record is unique.
    replacement = (f"RattleVCS synthetic local change {number:02d}: new fixture geometry parameters.").encode("ascii")
    offset = (number * 3 * MIB + 271 * number) % (SIZE - len(replacement))
    with path.open("r+b") as stream:
        require(path.stat().st_size == SIZE, "Synthetic model file length changed")
        stream.seek(offset)
        old = stream.read(len(replacement))
        stream.seek(offset)
        stream.write(replacement)
    require(old != replacement, "Fixture revision did not edit any bytes")
    return _sha(path)


def _header(archive):
    size = archive.stat().st_size
    with archive.open("rb") as stream:
        raw = stream.read(12)
    require(32 <= size <= 40 * MIB and raw[:4] == b"PACK" and raw[4:8] == b"\x00\x00\x00\x02",
            "Actual stock receive PACK was not captured in the normal bounded wire format")
    return {"pack_bytes": size, "objects": int.from_bytes(raw[8:12], "big")}


def _push(client, work, edge, source, actor, slug, label, name, *, accept=True, capture=True, meter=True):
    before = len(edge.access_rows())
    if capture:
        from contextlib import nullcontext
        with _capture(client, work, name) as archive:
            with Meter(edge) if meter else nullcontext() as sample:
                proc = client.cmd(source, "push", edge.url(slug), "HEAD:" + label, account=actor, allowed=None)
        stats = sample.result if meter else {}
        require(archive.exists(), "A supposed fixture update created no real stock Git PACK")
        proof = _header(archive)
        stats["http"] = edge.assert_access(before, "POST", slug, "git-receive-pack", 200)
    else:
        archive, proof, stats = None, None, {}
        proc = client.cmd(source, "push", edge.url(slug), "HEAD:" + label, account=actor, allowed=None)
    require((proc.returncode == 0) is accept,
            f"Real stock Git update {name} did not match the expected admission policy")
    return archive, proof, stats


def _thin_proof(client, work, source, archive, old, revision):
    count = _header(archive)["objects"]
    require(archive.stat().st_size < 512 * 1024, "Representative live change was not a small thin PACK")
    oracle = _repo(client, work / "stock-thin-oracle")
    missing = client.cmd(oracle, "index-pack", str(archive), allowed=None)
    require(missing.returncode != 0 and b"unresolved delta" in missing.stderr.lower(),
            "Independent empty stock Git unexpectedly indexed the thin push")
    client.cmd(oracle, "fetch", "--no-tags", str(source), old)
    p = oracle / ".git" / "objects" / "pack"
    known = set(p.glob("*.idx"))
    with archive.open("rb") as source_file:
        fixed = sp.run(["git", "index-pack", "--stdin", "--fix-thin", "--strict"],
                       env=client.env, cwd=oracle, stdin=source_file, capture_output=True,
                       check=False, timeout=100)
    client.redact.check(fixed.stderr)
    require(fixed.returncode == 0, "Stock Git did not repair the actual captured thin push with its old revision")
    indexes = set(p.glob("*.idx")) - known
    require(len(indexes) == 1, "Missing independently fixed stock index")
    rows = _rows(oracle, indexes.pop())
    base = _ref(client, source, old + ":" + MODEL).encode("ascii")
    target = _ref(client, source, revision + ":" + MODEL).encode("ascii")
    require(len(rows) == count + 1 and rows[target]["delta"][-1] == base and
            rows[base]["offset"] >= archive.stat().st_size - 20,
            "The active change was not a self-evident external delta with exactly one omitted base")
    with archive.open("rb") as inp:
        kind, _, _ = _object_header(inp, rows[target]["offset"])
        require(kind == 7 and inp.read(20).hex() == base.decode("ascii"),
                "Raw incoming prefix does not describe the expected REF_DELTA external base")
    return {"type": "REF_DELTA", "old_object": base.decode("ascii"), "new_object": target.decode("ascii"),
            "incoming_bytes": archive.stat().st_size, "wire_objects": count, "fixed_objects": len(rows)}


def _meta(repo):
    raw = (repo / "config").read_bytes()
    marker = b"[rattlevcs]\n\thistoryprofile = 1\n" in raw
    stable = {name: _sha(repo / name) for name in ("config", "HEAD", ".rv-forge-registration")}
    return marker, stable


def _durable(repo):
    payload = (repo / "objects")
    logical = disk = files = 0
    for root, dirs, names in os.walk(payload, followlinks=False):
        for name in names:
            m = (Path(root) / name).lstat()
            require(stat.S_ISREG(m.st_mode), "Unexpected file in ordinary local Git object storage")
            logical += m.st_size
            disk += m.st_blocks * 512
            files += 1
    return {"durable_files": files, "durable_logical_bytes": logical, "durable_allocated_bytes": disk,
            "filesystem": _filesystem_type(repo), "device": repo.stat().st_dev}


def _activation(edge, slug, cookie, csrf, confirm):
    return edge.call("/large/history/enable", cookie=cookie,
                     form={"slug": slug, "csrf": csrf, "confirm": confirm})


def _setup(edge, store, redaction, owner, reader, writer):
    admin, admin_csrf = _login(edge, redaction, owner)
    for slug in (ACTIVE, MANY):
        _post(edge, "/repos", admin, admin_csrf, slug=slug)
        _post(edge, "/stream/enable", admin, admin_csrf, slug=slug)
    _post(edge, "/users", admin, admin_csrf, username=reader[0], password=reader[1], role="reader")
    _post(edge, "/users", admin, admin_csrf, username=writer[0], password=writer[1], role="writer")
    for slug in (ACTIVE, MANY):
        _post(edge, "/access", admin, admin_csrf, slug=slug, username=writer[0], level="contributor")
        _post(edge, "/access", admin, admin_csrf, slug=slug, username=reader[0], level="viewer")
    reader_session, reader_csrf = _login(edge, redaction, reader)
    writer_session, writer_csrf = _login(edge, redaction, writer)
    _, read_secret = store.issue_pat(reader[0], ACTIVE, "read", 1, "Long model natural reader")
    _, write_secret = store.issue_pat(writer[0], ACTIVE, "write", 1, "Long model natural writer")
    read_pat = reader[0], read_secret
    write_pat = writer[0], write_secret
    redaction.account(read_pat)
    redaction.account(write_pat)
    return (admin, admin_csrf), (reader_session, reader_csrf), (writer_session, writer_csrf), read_pat, write_pat


def _many_files(work, client, edge, actor, admin, root, enabled):
    src = _repo(client, work / "many-source")
    _text(src, "readme.txt", "Small ordinary base for incremental incoming and closure limits.\n")
    base = _commit(client, src, "Many-file initial base", 100)
    client.push(src, edge, actor, slug=MANY)
    repo = root / "repos" / (MANY + ".git")
    start = _meta(repo)
    require(len(_objects(client, src, base)) == 3, "Initial Git fixture is not 3 unique objects")
    if enabled:
        result = _activation(edge, MANY, *admin, "extended")
        require(result.status == 303 and _meta(repo)[0], "Could not activate history only for many-file fixture")

    def add(first, amount):
        for n in range(first, first + amount):
            _text(src, f"line-{n:04d}.txt", f"Distinct ordinary tiny fixture file number {n:04d}.\n")

    checks = {"initial": 3, "batches": []}
    add(0, 127)
    _commit(client, src, "Exactly 129 incoming objects", 101)
    _, oversize, _ = _push(client, work, edge, src, actor, MANY, MAIN, "many-incoming-129", accept=False, meter=False)
    require(oversize["objects"] == INCOMING + 1 and _remote(client, work, edge, actor, MANY) == {MAIN: base},
            "Ordinary Git 129-object push violated unchanged independent admission budget")
    checks["rejected_incoming_count"] = oversize["objects"]
    client.cmd(src, "reset", "--hard", base)

    prefix, accepted = 0, base
    for i, amount in enumerate((126, 126, 126, 123), 1):
        add(prefix, amount)
        candidate = _commit(client, src, f"Independent small increment {i}", 101 + i)
        inventory = _objects(client, src, candidate)
        _, info, _ = _push(client, work, edge, src, actor, MANY, MAIN,
                           f"many-batch-{i}", accept=enabled, meter=False)
        require(info["objects"] == amount + 2 <= INCOMING, "Unexpected actual stock object count in candidate batch")
        checks["batches"].append({"incoming_objects": info["objects"], "candidate_closure": len(inventory),
                                  "accepted": enabled})
        if not enabled:
            require(len(inventory) == 131 and _remote(client, work, edge, actor, MANY) == {MAIN: base}
                    and _meta(repo) == start, "Classic many-file fixture did not enforce 128-object closure")
            return checks
        prefix += amount
        accepted = candidate
        require(_remote(client, work, edge, actor, MANY) == {MAIN: accepted}, "Small increment did not update exact main")
    require(len(_objects(client, src, accepted)) == EXTENDED_OBJECTS, "Extended fixture didn't reach the exact 512 bound")
    add(prefix, 1)
    overflow = _commit(client, src, "A new file is outside the 512 object closure", 110)
    _, info, _ = _push(client, work, edge, src, actor, MANY, MAIN, "many-closure-515", accept=False, meter=False)
    refused = len(_objects(client, src, overflow))
    require(info["objects"] == 3 and refused == 515 and _remote(client, work, edge, actor, MANY) == {MAIN: accepted},
            "Distinct >512 closure rejection failed or affected exact refs")
    checks["rejected_closure_count"] = refused
    checks["stored_end"] = EXTENDED_OBJECTS
    client.cmd(work, "clone", edge.url(MANY), "many-clone", account=actor)
    clone = work / "many-clone"
    require(client.tip(clone).decode("ascii") == accepted and len(_objects(client, clone, "HEAD")) == EXTENDED_OBJECTS,
            "Stock many-file clone did not recover exact extended closure")
    client.cmd(clone, "fsck", "--strict")
    return checks


class VolumeMeter(Meter):
    """Distinguish a real anonymous export on Forge's volume from stage scratch."""
    def sample(self):
        super().sample()
        children, _ = _snapshot_pids()
        seen = {"forge_volume": {}, "application_scratch": {}}
        locations = (str(self.edge.repo_top) + "/", str(self.edge.temp_dirs[0]) + "/")
        for pid in _tree_pids(self.edge.roots["forge"], children):
            try:
                for fd in Path(f"/proc/{pid}/fd").iterdir():
                    try:
                        name = os.readlink(fd)
                        st = fd.stat()
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 0:
                            continue
                        group = ("forge_volume" if name.startswith(locations[0]) else
                                 "application_scratch" if name.startswith(locations[1]) else None)
                        if group:
                            seen[group][(st.st_dev, st.st_ino)] = st.st_blocks * 512
                    except OSError:
                        continue
            except OSError:
                continue
        for group, files in seen.items():
            name = group + "_anonymous_spool_bytes"
            self.result[name] = max(self.result.get(name, 0), sum(files.values()))


def _verify_clone(client, work, target, refs, revisions, pivot, *, tip_check=True):
    client.cmd(target, "fsck", "--strict")
    require(_ref(client, target, "refs/remotes/origin/main") == refs[MAIN] and
            _ref(client, target, "refs/remotes/origin/" + FEATURE) == refs["refs/heads/" + FEATURE],
            "Full Git clone/fetch omitted an expected exact branch")
    if tip_check:
        require(client.tip(target).decode("ascii") == refs[MAIN], "Stock default clone checkout did not use main")
    graph = _objects(client, target, *refs.values())
    require(sum(size for _, size in graph.values()) >= 7 * SIZE, "History contents are not full ordinary Git blobs")
    order = client.cmd(target, "rev-list", "--first-parent", "refs/remotes/origin/main").stdout.decode("ascii").splitlines()
    require(order[:7] == [oid for oid, _ in reversed(revisions)], "Ordinary Git retained different old commits")
    for oid, sha in revisions:
        _git_file(client, work, target, oid, MODEL, SIZE // MIB, sha)
    body = client.cmd(target, "show", "refs/remotes/origin/" + FEATURE + ":feature-note.txt").stdout
    require(body.decode("utf-8").strip() == "Отдельная ветка делит прежнюю модель.",
            "Expected branch-only file was lost")
    require(client.cmd(target, "merge-base", "refs/remotes/origin/main",
                       "refs/remotes/origin/" + FEATURE).stdout.decode("ascii").strip() == pivot,
            "The ordinary stock histories did not actually diverge")


def run(work, app, nginx, mode, skip_many):
    enabled = mode == "enabled"
    forge = work / "forge"
    forge.mkdir(mode=0o700)
    owner, reader, writer = ((name, secrets.token_urlsafe(27)) for name in
                            ("fixture-owner", "fixture-reader", "fixture-writer"))
    redaction = Redactor()
    for principal in (owner, reader, writer):
        redaction.account(principal)
    store = Store(forge / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redaction)
    source = _repo(client, work / "model-source")
    repo = forge / "repos" / (ACTIVE + ".git")
    report = {"filesystem": _filesystem_type(work), "os_tmp_filesystem": _filesystem_type(Path("/tmp")),
              "mode": mode, "phases": {},
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "note": "non-concurrent /proc process tree RSS sampled ~20ms; client, page cache, provably unsampled peaks excluded"}
    stats = report["phases"]
    flags = {"history_enabled": True} if enabled else {}
    common = dict(delta_enabled=True, thin_enabled=True, branch_enabled=True)
    with serve(work / "edge", forge, app, nginx, cert, key, "branch", **common, **flags) as edge:
        admin, view, contributor, read_pat, write_pat = _setup(edge, store, redaction, owner, reader, writer)
        report["spool_filesystems"] = [
            {"scope": folder.name, "filesystem": _filesystem_type(folder), "device": folder.stat().st_dev}
            for folder in edge.temp_dirs
        ]
        _text(source, "README.md", "# Проверяемая история синтетической оснастки\n")
        blank = _commit(client, source, "Ordinary tiny baseline", 0)
        client.push(source, edge, write_pat, slug=ACTIVE)
        revisions = []
        proofs = []
        for i in range(1, 3):
            sha = _revision(source / MODEL, i)
            oid = _commit(client, source, f"Ordinary 24 MiB revision {i}", i)
            archive, evidence, stats[f"push_v{i}"] = _push(client, work, edge, source, write_pat, ACTIVE,
                                                            MAIN, f"ordinary-v{i}")
            if i == 2:
                report["live_thin_evidence"] = _thin_proof(client, work, source, archive, revisions[0][0], oid)
            else:
                require(evidence["pack_bytes"] >= SIZE, "Initial real Git push didn't send a complete 24 MiB blob")
            proofs.append(evidence)
            revisions.append((oid, sha))
            require(_remote(client, work, edge, read_pat, ACTIVE) == {MAIN: oid}, "Mistaken visible classic head")

        pre = _meta(repo)
        classic = {MAIN: revisions[-1][0]}
        require(not pre[0], "Owner opt-in marker existed before any opt-in")
        if enabled:
            for denied in (_activation(edge, ACTIVE, *view, "extended"),
                           _activation(edge, ACTIVE, *contributor, "extended"),
                           _activation(edge, ACTIVE, *admin, "wrong")):
                require(denied.status in (400, 403, 404, 409), "Unauthorized or unconfirmed activation succeeded")
            require(_meta(repo) == pre, "Denied Owner/confirmation checks changed durable marker")
        else:
            denied = _activation(edge, ACTIVE, *admin, "extended")
            require(denied.status in (400, 403, 404, 409, 503) and _meta(repo) == pre,
                    "Flag-off or published previous release activated a profile")

        sha = _revision(source / MODEL, 3)
        third = _commit(client, source, "Ordinary 24 MiB revision 3", 3)
        total = sum(size for _, size in _objects(client, source, third).values())
        require(CLASSIC < total < EXTENDED, "Third revision didn't isolate classic 56MiB closure")
        _, control, stats["classic_third_refused"] = _push(
            client, work, edge, source, write_pat, ACTIVE, MAIN, "classic-v3", accept=False)
        require(_remote(client, work, edge, read_pat, ACTIVE) == classic and _meta(repo) == pre,
                "Classic rejections moved a ref or profile marker")
        report["classic_third_control"] = {"attempt_oid": third, "unique_bytes": total,
                                          "stock_wire": control, "retained_head": classic[MAIN]}
        report["ordinary_commit_baseline"] = blank

        if not enabled:
            if not skip_many:
                report["many_small_files"] = _many_files(work, client, edge, owner, admin, forge, False)
            edge.assert_clean(redaction)
            print(f"PASS {mode}: exact ordinary third history revision refused under classic limits, heads and marker unchanged")
            return report

        enabled_reply = _activation(edge, ACTIVE, *admin, "extended")
        post = _meta(repo)
        require(enabled_reply.status == 303 and post[0] and post[1]["config"] != pre[1]["config"] and
                post[1]["HEAD"] == pre[1]["HEAD"] and post[1][".rv-forge-registration"] == pre[1][".rv-forge-registration"],
                "Explicit owner activation did not change only the canonical profile metadata")
        require(_remote(client, work, edge, read_pat, ACTIVE) == classic,
                "Activating history rewrote existing refs")
        report["profile_marker"] = post[1]
        client.cmd(work, "clone", edge.url(ACTIVE), "before-history", account=read_pat)
        fetched = work / "before-history"

        _, evidence, stats["push_v3"] = _push(client, work, edge, source, write_pat, ACTIVE, MAIN, "extended-v3")
        proofs.append(evidence)
        revisions.append((third, sha))
        require(_remote(client, work, edge, read_pat, ACTIVE) == {MAIN: third}, "Same marked revision did not publish")
        client.cmd(source, "switch", "-c", FEATURE, third)
        _text(source, "feature-note.txt", "Отдельная ветка делит прежнюю модель.\n")
        sibling = _commit(client, source, "Independent ordinary nested branch", 80)
        client.push(source, edge, write_pat, slug=ACTIVE, branch=FEATURE)
        client.cmd(source, "switch", "main")
        for i in range(4, 8):
            sha = _revision(source / MODEL, i)
            oid = _commit(client, source, f"Ordinary 24 MiB revision {i}", i)
            _, evidence, stats[f"push_v{i}"] = _push(client, work, edge, source, write_pat, ACTIVE,
                                                     MAIN, f"extended-v{i}")
            require(evidence["pack_bytes"] < 512 * 1024, "Stock edit unexpectedly transmitted a whole model")
            proofs.append(evidence)
            revisions.append((oid, sha))
            require(_remote(client, work, edge, read_pat, ACTIVE) == {MAIN: oid, "refs/heads/" + FEATURE: sibling},
                    "Stock history push changed or lost an independent branch")
        refs = {MAIN: revisions[-1][0], "refs/heads/" + FEATURE: sibling}
        report["commits"] = [dict(oid=oid, sha256=sha, **wire) for (oid, sha), wire in zip(revisions, proofs)]
        union = _objects(client, source, *refs.values())
        addition = sum(size for ref in refs.values() for _, size in _objects(client, source, ref).values())
        totals = sum(size for _, size in union.values())
        require(len({sha for _, sha in revisions}) == 7 and 7 * SIZE <= totals < EXTENDED < addition,
                "Large same-history branch objects were not shared, or fixture lacks 7 unique full histories")
        report["decoded_union"] = {"bytes": totals, "objects": len(union), "naive_sum_bytes": addition}
        report["retained_git_objects"] = _durable(repo)

        _revision(source / MODEL, 8)
        eighth = _commit(client, source, "Ordinary 24 MiB revision 8", 8)
        over = sum(size for _, size in _objects(client, source, *refs.values(), eighth).values())
        require(over > EXTENDED and over - EXTENDED < MIB, "Eighth revision did not straddle exact expanded 192MiB closure")
        _, rejected, stats["eighth_refused"] = _push(
            client, work, edge, source, write_pat, ACTIVE, MAIN, "extended-v8", accept=False)
        require(_remote(client, work, edge, read_pat, ACTIVE) == refs and _meta(repo) == post,
                "Out-of-profile revision mutated live references or durable marker")
        report["extended_eighth_control"] = {"attempt_oid": eighth, "unique_bytes": over,
                                             "stock_wire": rejected, "retained_head": refs[MAIN]}

        before = len(edge.access_rows())
        with VolumeMeter(edge) as sample:
            client.cmd(fetched, "fetch", "origin", account=read_pat)
        stats["full_history_fetch"] = sample.result
        stats["full_history_fetch"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        _verify_clone(client, work, fetched, refs, revisions, third, tip_check=False)
        if not skip_many:
            report["many_small_files"] = _many_files(work, client, edge, owner, admin, forge, True)
        edge.assert_clean(redaction)

    # Disabled global feature must not yield a partial or older-looking
    # history; prove the marker and ordinary Git bytes were left on disk.
    with serve(work / "history-disabled-after-activation", forge, app, nginx, cert, key, "branch", **common) as edge:
        readback = edge.call(f"/git/{ACTIVE}.git/info/refs?service=git-upload-pack", account=read_pat)
        require(readback.status == 503 and refs[MAIN].encode("ascii") not in readback.body,
                "Extended Git exposed a partial or downgraded view with its runtime feature off")
        failed = client.cmd(work, "ls-remote", edge.url(ACTIVE), account=read_pat, allowed=None)
        require(failed.returncode != 0 and not failed.stdout, "Stock Git got an extended view while flag was disabled")
        # Browser sessions created earlier must regain only the expected
        # policy, not get a substitute from the ordinary marker dispatcher.
        for endpoint in (f"/r/{ACTIVE}",
                         f"/r/{ACTIVE}/large/raw?branch=main&tip={refs[MAIN]}&path=CAD%2Fsynthetic.step",
                         f"/r/{ACTIVE}/large/archive.zip?branch=main&tip={refs[MAIN]}"):
            denied = edge.call(endpoint, cookie=view[0])
            require(denied.status == 503 and "Content-Disposition" not in denied.headers,
                    "Disabled feature rendered/downloaded extended contents")
        require(_meta(repo) == post and _durable(repo) == report["retained_git_objects"],
                "Disabled staged startup changed profile or retained history")
        edge.assert_clean(redaction)

    with serve(work / "history-enabled-after-restart", forge, app, nginx, cert, key, "branch", **common, **flags) as edge:
        require(_meta(repo) == post and _remote(client, work, edge, read_pat, ACTIVE) == refs,
                "Explicit history profile and exact refs did not survive service restart")
        before = len(edge.access_rows())
        with VolumeMeter(edge) as sample:
            client.cmd(work, "clone", edge.url(ACTIVE), "extended-fresh", account=read_pat)
        stats["full_history_clone"] = sample.result
        stats["full_history_clone"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        wire = stats["full_history_clone"]["http"]["response_body_bytes"]
        require(7 * SIZE <= wire < 196 * MIB, "Observed fresh clone transfer did not fit the real full history export")
        require(stats["full_history_clone"].get("forge_volume_anonymous_spool_bytes", 0) >= 160 * MIB,
                "No sufficiently large anonymous PACK observed on the actual Forge filesystem")
        _verify_clone(client, work, work / "extended-fresh", refs, revisions, third)
        edge.assert_clean(redaction)
    client.cmd(work, "--git-dir", str(repo), "fsck", "--strict")
    print("PASS owner-gated actual stock HTTPS/Nginx extended history; 7×24MiB exact old/new blobs, nested branch dedup, full fetch + clone + strict fsck")
    print("PASS classic 3rd and extended 8th refused without ref movement; flag-off closed access with intact marker/data; restart restored exact history")
    if not skip_many:
        print("PASS stock many-file increments: 129 incoming rejected, independent 128/frame and 512 closure, then 515 refused unchanged")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--mode", choices=("enabled", "off", "old"), default="enabled")
    parser.add_argument("--app", type=Path)
    parser.add_argument("--release-zip", type=Path)
    parser.add_argument("--skip-many", action="store_true", help="Quick history-only during integration")
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    require(not (args.app and args.release_zip), "Choose one release source")
    parent = args.work_root.resolve(strict=True) if args.work_root else None
    release = (args.release_zip or (HERE / "fixtures" / "releases" / "RattleVCS-Forge-0.19-Dokploy-ARM64.zip"
                                    if args.mode == "old" and not args.app else None))
    selected = args.app or HERE
    with tempfile.TemporaryDirectory(prefix="rv-large-git020-", dir=parent) as tmp:
        work = Path(tmp).resolve()
        fs = os.statvfs(work)
        require(fs.f_bavail * fs.f_frsize >= 2 * 1024 * MIB,
                "Allow at least 2GiB of free space for this safe multi-clone fixture")
        require(_filesystem_type(work) != "tmpfs" or args.mode != "enabled",
                "Select --work-root on persistent scratch; do not stage this extended benchmark on tmpfs")
        app = _extract(release.resolve(strict=True), work / "published-release") if release else selected.resolve(strict=True)
        files = ("forge_server.py", "forge_large_http.py", "forge_large_multi.py", "forge_large_graph.py",
                 "forge_history_profile.py", "forge_large_bases.py", "forge_large_browse.py",
                 "nginx-stream014.conf", "rv-blobstream", "rv-deltastream")
        hashes = {name: _sha(app / name) for name in files if (app / name).is_file()}
        target = _qemu_checkout(app, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else app
        sys.path.insert(0, str(target))
        report = run(work, target, args.nginx.resolve(strict=True), args.mode, args.skip_many)
    report["execution"] = "x86-64 native guests via QEMU" if args.qemu else "native"
    report["selected_source_sha256"] = hashes
    report["zip_sha256"] = _sha(release.resolve()) if release else None
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
