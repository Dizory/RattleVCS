"""Offline v0.18 stock Git thin-pack proof with real Nginx/HTTPS.

python3 -B test_large_git018.py --work-root /disk/scratch
python3 -B test_large_git018.py --work-root /disk/scratch --qemu /path/to/qemu-x86_64
python3 -B test_large_git018.py --mode old --layout branches --release-zip /path/to/v0.17.zip
python3 -B test_large_git018.py --mode off --layout main

All fixtures are ephemeral and on loopback. The Git-side capture records only
stdout from regular pack-objects; no HTTP headers, credentials, or git traces.
"""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import subprocess as sp
import sys
import tempfile
import zipfile

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Meter, Redactor, StockGit, _filesystem_type,
                               _qemu_checkout, _sha, certpair, make_blob, serve)
from test_large_git015 import _login, _post
from test_large_git016 import _capture, _pack_header, _repo, _text
from test_large_git017 import MAIN, _git_file, _objects, _ref, _refs_rows
from test_stream_native_corpus import _object_header, _rows


ACTIVE = "thin-cad-fixture"
SIBLING = "thin-cad-sibling"
FEATURE = "refs/heads/feature/work"
ASSET = "assembly/model-fixture.step"
SIZE = 22
MAX_SMALL = 512 * 1024


def _remote(client, work, edge, account, slug=ACTIVE):
    out = client.cmd(work, "ls-remote", "--refs", edge.url(slug), account=account).stdout
    return _refs_rows(out)


def _advertisement(edge, slug, auth, *, thin):
    result = edge.call(f"/git/{slug}.git/info/refs?service=git-receive-pack", account=auth)
    require(result.status == 200 and result.headers.get("Content-Type", "").startswith(
            "application/x-git-receive-pack-advertisement"), "Missing stock Smart HTTP advertisement")
    caps = []
    pos = 0
    data = result.body
    for _ in range(20):
        if pos + 4 > len(data):
            break
        count = int(data[pos:pos + 4], 16)
        if count == 0:
            pos += 4
            continue
        row = data[pos + 4:pos + count]
        pos += count
        if b"\0" in row:
            caps.extend(row.split(b"\0", 1)[1].split())
    require(b"report-status" in caps and b"ofs-delta" in caps and (b"no-thin" not in caps) is thin,
            "Actual capability advertisement differs from controlled thin behavior")
    return [value.decode("ascii") for value in caps]


def _rotate(path, offset, message):
    payload = message.encode("ascii")
    with path.open("r+b") as stream:
        require(path.stat().st_size == SIZE * MIB and offset + len(payload) < SIZE * MIB,
                "Invalid localized synthetic edit")
        stream.seek(offset)
        before = stream.read(len(payload))
        stream.seek(offset)
        stream.write(payload)
    require(before != payload, "Localized fixture did not change")
    return _sha(path)


def _thin_evidence(client, where, original, source, anchors, base_oid, new_oid):
    count = _pack_header(original)
    require(original.stat().st_size < MAX_SMALL, "Incoming thin pack unexpectedly contains full large source bytes")
    empty = _repo(client, where)
    unresolved = client.cmd(empty, "index-pack", str(original), allowed=None)
    require(unresolved.returncode != 0 and b"unresolved delta" in unresolved.stderr.lower(),
            "Stock Git indexed the received packet without its external base")
    client.cmd(empty, "fetch", "--no-tags", str(source), *dict.fromkeys(anchors))
    have = empty / ".git" / "objects" / "pack"
    prior = set(have.glob("*.idx"))
    with original.open("rb") as stream:
        result = sp.run(["git", "index-pack", "--stdin", "--fix-thin", "--strict"],
                        cwd=empty, env=client.env, stdin=stream, stdout=sp.PIPE, stderr=sp.PIPE,
                        check=False, timeout=120)
    client.redact.check(result.stdout)
    client.redact.check(result.stderr)
    require(result.returncode == 0, "Stock Git couldn't repair the actual received thin pack with the expected base")
    fixed = set(have.glob("*.idx")) - prior
    require(len(fixed) == 1, "Missing independently repaired stock pack")
    index = fixed.pop()
    rows = _rows(empty, index)
    known = (base_oid,) if isinstance(base_oid, str) else tuple(base_oid)
    revised = new_oid.encode("ascii")
    require(revised in rows and rows[revised]["delta"], "Fixed stock object did not retain a delta dependency")
    base = rows[revised]["delta"][-1]
    require(base in rows and base.decode("ascii") in known and len(rows) == count + 1,
            "Stock repaired pack did not append exactly the expected missing delta base")
    size = original.stat().st_size
    require(rows[base]["size"] == SIZE * MIB and rows[base]["offset"] >= size - 20,
            "Supplied base was unexpectedly present in the incoming packet")
    delta_offset = rows[revised]["offset"]
    with original.open("rb") as inp:
        kind, _, _ = _object_header(inp, delta_offset)
        require(kind == 7 and inp.read(20).hex() == base.decode("ascii"), "Original raw data is not REF_DELTA to the expected base")
    return {"incoming_pack_bytes": size, "incoming_objects": count, "fixed_objects": len(rows),
            "type": "REF_DELTA", "external_base": True, "base_oid": base.decode("ascii"),
            "delta_oid": new_oid, "pack_sha256": _sha(original)}


def _full_evidence(client, directory, archive, revision, source):
    count = _pack_header(archive)
    oracle = _repo(client, directory)
    client.cmd(oracle, "index-pack", str(archive))
    rows = _rows(oracle, archive.with_suffix(".idx"))
    wanted = _ref(client, source, revision + ":" + ASSET).encode("ascii")
    with archive.open("rb") as inp:
        kind, _, _ = _object_header(inp, rows[wanted]["offset"])
    require(count == len(rows) and rows[wanted]["size"] == SIZE * MIB
            and rows[wanted]["kind"] == b"blob" and kind == 3 and not rows[wanted]["delta"],
            "Baseline did not contain the expected complete ordinary stock Git blob")
    size = archive.stat().st_size
    require(SIZE * MIB <= size < (SIZE + 1) * MIB, "Incomplete or unknown reference wire baseline")
    return {"incoming_pack_bytes": size, "incoming_objects": count, "type": "blob", "external_base": False,
            "pack_sha256": _sha(archive)}


def _setup(edge, store, redaction, owner, reader, writer):
    cookie, csrf = _login(edge, redaction, owner)
    for slug in (ACTIVE, SIBLING):
        _post(edge, "/repos", cookie, csrf, slug=slug)
        _post(edge, "/stream/enable", cookie, csrf, slug=slug)
    _post(edge, "/users", cookie, csrf, username=reader[0], password=reader[1], role="reader")
    _post(edge, "/users", cookie, csrf, username=writer[0], password=writer[1], role="writer")
    _post(edge, "/access", cookie, csrf, slug=ACTIVE, username=reader[0], level="viewer")
    for slug in (ACTIVE, SIBLING):
        _post(edge, "/access", cookie, csrf, slug=slug, username=writer[0], level="contributor")
    tokens = {}
    for kind, account, scope, slug in (("read", reader, "read", ACTIVE), ("write", writer, "write", ACTIVE),
                                      ("sibling", writer, "write", SIBLING)):
        token_id, value = store.issue_pat(account[0], slug, scope, 1, "Fixture " + kind)
        pat = account[0], value
        redaction.account(pat)
        tokens[kind] = pat, token_id
    return tokens


def _normal_push(client, source, work, edge, account, branch, *, no_thin=False, reject=False, name):
    before = len(edge.access_rows())
    with _capture(client, work, name) as archive:
        with Meter(edge) as sample:
            options = ["--no-thin"] if no_thin else []
            call = client.cmd(source, "push", *options, edge.url(ACTIVE), "HEAD:" + branch,
                              account=account, allowed=None)
    require(reject is None or bool(call.returncode) is reject, "Actual stock Git push was not expected to fail/succeed")
    require(archive.exists(), "Real stock Git push sent no stock PACK")
    sample.result["http"] = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)
    return archive, sample.result, call


def _verify_clone(client, work, target, original, accepted, branch, old_sha, new_sha):
    client.cmd(target, "fsck", "--strict")
    require(_ref(client, target, "HEAD") == accepted, "Stock Git checkout expected the actual new visible branch")
    _git_file(client, work, target, original, ASSET, SIZE, old_sha)
    _git_file(client, work, target, accepted, ASSET, SIZE, new_sha)
    if branch:
        require(_ref(client, target, "refs/remotes/origin/main") == original and
                _ref(client, target, "refs/remotes/origin/feature/work") == accepted,
                "Full branch clone omitted one expected ref")


def run(work, app, nginx, mode, layout):
    work.mkdir(mode=0o700)
    thin = mode == "enabled"
    branches = layout == "branches"
    root = work / "forge"
    root.mkdir(mode=0o700)
    owner, reader, writer = ((name, secrets.token_urlsafe(27)) for name in
                            ("fixture-owner", "fixture-reader", "fixture-writer"))
    redact = Redactor()
    for principal in (owner, reader, writer):
        redact.account(principal)
    store = Store(root / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redact)
    source = _repo(client, work / "source")
    _text(source, "README.md", "# Синтетическая сборка\nПроверка локального изменения.\n")
    start = client.commit(source, "Общие текстовые параметры").decode("ascii")
    label = FEATURE if branches else MAIN
    short = label.removeprefix("refs/heads/")
    report = {"filesystem": _filesystem_type(work), "mode": mode, "layout": layout, "phases": {},
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "note": "non-concurrent Linux /proc RSS sampled every ~20ms, client/cache/unsampled peaks not measured"}
    stats = report["phases"]
    flags = {"branch_enabled": True} if branches else {}
    if thin:
        flags["thin_enabled"] = True
    with serve(work / "edge", root, app, nginx, cert, key, "branch", delta_enabled=True, **flags) as edge:
        tokens = _setup(edge, store, redact, owner, reader, writer)
        read_pat, write_pat = tokens["read"][0], tokens["write"][0]
        client.push(source, edge, write_pat, slug=ACTIVE)
        (source / ASSET).parent.mkdir(mode=0o700, parents=True)
        old_sha = make_blob(source / ASSET, SIZE, "noise")
        original = client.commit(source, "Оригинальная модель 22 МиБ").decode("ascii")
        old_blob = _ref(client, source, original + ":" + ASSET)
        original_pack, stats["initial_full_push"], _ = _normal_push(
            client, source, work, edge, write_pat, MAIN, name="initial-full")
        report["baseline_wire"] = _full_evidence(client, work / "stock-initial-oracle", original_pack, original, source)
        require(_remote(client, work, edge, read_pat) == {MAIN: original}, "Initial complete blob did not publish")
        report["capabilities"] = _advertisement(edge, ACTIVE, write_pat, thin=thin)

        if branches:
            # The normal user workflow is branching from the visible current
            # model. Stock Git chooses the existing blob as its delta base
            # when a later commit edits that file on the named branch.
            client.cmd(source, "push", edge.url(ACTIVE), original + ":" + FEATURE, account=write_pat)
            require(_remote(client, work, edge, read_pat) == {MAIN: original, FEATURE: original},
                    "Stock named branch of the reachable model commit did not publish")
            client.cmd(source, "switch", "-c", short, original)
        expected_old = {MAIN: original, **({FEATURE: original} if branches else {})}
        client.cmd(work, "clone", edge.url(ACTIVE), "before-change", account=read_pat)
        fetched = work / "before-change"
        _git_file(client, work, fetched, original, ASSET, SIZE, old_sha)
        new_sha = _rotate(source / ASSET, 7 * MIB + 39, "local fixture edit 018: axis geometry record changes")
        require(new_sha != old_sha, "Second binary version did not change")
        accepted = client.commit(source, "Небольшое изменение внутри модели").decode("ascii")
        changed_blob = _ref(client, source, accepted + ":" + ASSET)
        change_pack, stats["default_edit_push"], reply = _normal_push(
            client, source, work, edge, write_pat, label, name="default-localized",
            reject=False if thin else None)
        if thin or reply.returncode != 0:
            report["default_edit_pack"] = _thin_evidence(
                client, work / "stock-wire-oracle", change_pack, source,
                (original, start), old_blob, changed_blob)
        else:
            report["default_edit_pack"] = _full_evidence(
                client, work / "stock-control-oracle", change_pack, accepted, source)
        if not thin:
            require(reply.returncode == 0 or _remote(client, work, edge, read_pat) == expected_old,
                    "Old or off service partially accepted an unsupported pack")
            if reply.returncode != 0:
                require(b"Unsupported PACK delta" in reply.stderr or b"no ref update" in reply.stderr,
                        "Old/off natural stock refusal not attributable to controlled thin handling")
                fallback, stats["no_thin_edit_push"], _ = _normal_push(
                    client, source, work, edge, write_pat, label, name="no-thin-localized", no_thin=True)
                report["equivalent_full_edit"] = _full_evidence(
                    client, work / "stock-fallback-oracle", fallback, accepted, source)
            else:
                report["equivalent_full_edit"] = report["default_edit_pack"]
            require(report["equivalent_full_edit"]["incoming_pack_bytes"] >= SIZE * MIB,
                    "Historical mode did not send the ordinary full 22 MiB replacement")
        else:
            require(report["default_edit_pack"]["incoming_pack_bytes"] * 20 < report["baseline_wire"]["incoming_pack_bytes"],
                    "Real second push did not achieve large transfer reduction")

        expected = {**expected_old, label: accepted}
        require(_remote(client, work, edge, read_pat) == expected, "Exact accepted heads were not advertised")
        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(fetched, "fetch", "origin", account=read_pat)
        stats["fetch"] = sample.result
        stats["fetch"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        tracked = "refs/remotes/origin/" + short
        require(_ref(client, fetched, tracked) == accepted, "Stock fetch did not recover exact updated head")
        _git_file(client, work, fetched, accepted, ASSET, SIZE, new_sha)
        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(work, "clone", "--branch", short, edge.url(ACTIVE), "fresh", account=read_pat)
        stats["clone"] = sample.result
        stats["clone"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        _verify_clone(client, work, work / "fresh", original, accepted, branches, old_sha, new_sha)

        if not thin:
            edge.assert_clean(redact)
            print(f"PASS {mode}/{layout}: ordinary historical control, exact old/new blobs and no accepted external-base packet")
            return report

        sibling = _repo(client, work / "sibling-source")
        _text(sibling, "README.md", "Независимый приватный репозиторий.\n")
        sibling_base = client.commit(sibling, "Independent ordinary history").decode("ascii")
        client.push(sibling, edge, tokens["sibling"][0], slug=SIBLING)
        require(_remote(client, work, edge, tokens["sibling"][0], SIBLING) == {MAIN: sibling_base},
                "Authorized sibling scope did not publish")
        pat_cross = client.cmd(work, "ls-remote", edge.url(SIBLING), account=write_pat, allowed=None)
        other_cross = client.cmd(work, "ls-remote", edge.url(ACTIVE), account=tokens["sibling"][0], allowed=None)
        require(all(p.returncode != 0 and not p.stdout for p in (pat_cross, other_cross)),
                "Repo-bound credentials crossed the fixture boundary")

        # Generate the ordinary next push of a third distinct full model.
        # Its tiny real PACK is valid, but the verified reachable union would
        # exceed 56 MiB if another full 22 MiB object entered history.
        third_sha = _rotate(source / ASSET, 13 * MIB + 64, "another local fixture edit 018: one record")
        rejected_tip = client.commit(source, "Третья крупная версия за пределом суммы").decode("ascii")
        objects = _objects(client, source, *set(expected.values()), rejected_tip)
        require(third_sha != new_sha and sum(size for _, size in objects.values()) > 56 * MIB,
                "Aggregate fixture must use distinct valid large model contents")
        extra_pack, stats["aggregate_refusal"], _ = _normal_push(
            client, source, work, edge, write_pat, label, name="over-limit-localized", reject=True)
        evidence_head = _ref(client, source, rejected_tip + ":" + ASSET)
        report["aggregate_refusal_evidence"] = _thin_evidence(
            client, work / "stock-limit-oracle", extra_pack, source, (original, accepted),
            (changed_blob, old_blob), evidence_head)
        report["aggregate_rejected_unique_bytes"] = sum(size for _, size in objects.values())
        require(_remote(client, work, edge, read_pat) == expected, "Rejected aggregate update advanced a current ref")

        client.cmd(source, "reset", "--hard", accepted)
        _text(source, "ready-for-write.txt", "Правомерный маленький следующий коммит.\n")
        next_tip = client.commit(source, "Правомерное обновление для проверки прав").decode("ascii")
        require(next_tip != accepted and _ref(client, source, "HEAD^") == accepted,
                "Credential negative fixture needs a genuine valid fast-forward")
        client.push(source, edge, read_pat, slug=ACTIVE, branch=short, expected=False)
        require(store.revoke_pat(writer[0], tokens["write"][1]), "Live write PAT not revoked")
        client.push(source, edge, write_pat, slug=ACTIVE, branch=short, expected=False)
        require(_remote(client, work, edge, read_pat) == expected, "Unauthorized update changed accepted heads")
        require(store.revoke_pat(reader[0], tokens["read"][1]), "Live read PAT not revoked")
        denied = client.cmd(work, "ls-remote", edge.url(ACTIVE), account=read_pat, allowed=None)
        require(denied.returncode != 0 and not denied.stdout and _remote(client, work, edge, owner) == expected,
                "Revoked read PAT discovered private heads")
        edge.assert_clean(redact)

    with serve(work / "edge-restart", root, app, nginx, cert, key, "branch", delta_enabled=True, **flags) as edge:
        require(_remote(client, work, edge, owner) == expected, "Restart moved ordinary accepted fixture heads")
        require(_remote(client, work, edge, tokens["sibling"][0], SIBLING) == {MAIN: sibling_base},
                "Restart or independent scope changed sibling")
        revoked = client.cmd(work, "ls-remote", edge.url(ACTIVE), account=read_pat, allowed=None)
        require(revoked.returncode != 0 and not revoked.stdout, "Restart restored a revoked repo token")
        edge.assert_clean(redact)
    for slug in (ACTIVE, SIBLING):
        client.cmd(work, "--git-dir", str(root / "repos" / (slug + ".git")), "fsck", "--strict")
    print(f"PASS enabled/{layout}: stock Git emits a genuine external REF_DELTA, clone/fetch old and new exact, "
          "decoded union cap and revoked scope refused without advancing refs")
    return report


def _extract(archive, destination):
    destination.mkdir(mode=0o700)
    with zipfile.ZipFile(archive) as source:
        for record in source.infolist():
            rel = PurePosixPath(record.filename)
            perms = (record.external_attr >> 16) & 0xFFFF
            require(not rel.is_absolute() and ".." not in rel.parts and not stat.S_ISLNK(perms),
                    "Selected release ZIP has an unexpected path or link")
            source.extract(record, destination)
            if perms & 0o111 and not record.is_dir():
                (destination / rel).chmod((destination / rel).stat().st_mode | 0o700)
    require((destination / "forge_server.py").is_file(), "ZIP is not the expected Forge release checkout")
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--mode", choices=("enabled", "off", "old"), default="enabled")
    parser.add_argument("--layout", choices=("main", "branches", "both"), default="both")
    parser.add_argument("--app", type=Path)
    parser.add_argument("--release-zip", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    require(not (args.app and args.release_zip), "Choose one release source")
    release = (args.release_zip or (HERE / "fixtures" / "releases" / "RattleVCS-Forge-0.17-Dokploy-ARM64.zip"
                                    if args.mode == "old" and not args.app else None))
    selected = args.app or HERE
    with tempfile.TemporaryDirectory(prefix="rv-large-git018-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        app = _extract(release.resolve(strict=True), work / "published-release") if release else selected.resolve(strict=True)
        files = ("forge_server.py", "forge_large_http.py", "forge_large_bases.py", "forge_large_delta.py",
                 "forge_large_multi.py", "forge_large_graph.py", "forge_large_objects.py", "nginx-stream014.conf",
                 "rv-blobstream", "rv-deltastream")
        hashes = {name: _sha(app / name) for name in files if (app / name).is_file()}
        target = _qemu_checkout(app, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else app
        sys.path.insert(0, str(target))
        layouts = ("main", "branches") if args.layout == "both" else (args.layout,)
        report = {"execution": "x86-64 native guests via QEMU" if args.qemu else "native",
                  "selected_source_sha256": hashes, "zip_sha256": _sha(release.resolve()) if release else None,
                  "cases": [run(work / layout, target, args.nginx.resolve(strict=True),
                                args.mode, layout) for layout in layouts]}
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
