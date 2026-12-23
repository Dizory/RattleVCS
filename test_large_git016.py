"""Offline stock-Git HTTPS acceptance of self-contained Large Git PACK deltas.

  python3 -B test_large_git016.py --work-root /disk/scratch --include-limits
  python3 -B test_large_git016.py --work-root /disk/scratch --qemu /path/to/qemu-x86_64
  python3 -B test_large_git016.py --app ./fixtures/releases/0.15 --mode old

All accounts and listeners are disposable and loopback-only. A client-side
stock pack-objects tee saves only PACK bytes, never HTTP or credentials.
"""

import argparse
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import random
import re
import shutil
import secrets
import subprocess as sp
import sys
import tempfile

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Meter, Redactor, StockGit, _assert_blob,
                               _basic, _filesystem_type, _qemu_checkout, _sha, certpair, serve)
from test_large_git015 import _get, _login, _meta, _post, _size, ls_tree, url as browse_url
from test_stream_native_corpus import _object_header, _rows


ACTIVE = "delta-active"
SIBLING = "delta-unshared"
THIN = "thin-policy"
BODY_LIMIT = "delta-decoded-limit"
REF_CASE = "delta-ref-compat"
A = "versions/base/model.step"
B = "versions/edited/model.step"
BASELINE = "README.md"
ASSET_MIB = 22
LEFTOVERS = ("fresh-before", "fresh-after")


# The system Git still builds and sends every packet. This runs only its
# pack-objects worker, whose stdout is PACK bytes, through an ordinary tee.
# Neither the wrapper nor the evidence writer sees HTTP headers or URLs.
CAPTURE_SHIM = r"""
import os, subprocess, sys
from pathlib import Path
real = os.environ["RV_FIXTURE_REAL_GIT"]
args = sys.argv[1:]
if not args or args[0] != "pack-objects" or "--stdout" not in args or "RV_FIXTURE_PACK_ONLY" not in os.environ:
    os.execv(real, [real, *args])
capture = Path(os.environ["RV_FIXTURE_PACK_ONLY"])
env = {k:v for k,v in os.environ.items() if k not in
       {"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "RV_FIXTURE_PACK_ONLY"}}
fd = os.open(capture, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
with os.fdopen(fd, "wb", buffering=0) as evidence:
    with subprocess.Popen([real, *args], stdout=subprocess.PIPE, env=env) as proc:
        while True:
            data = proc.stdout.read1(128 * 1024)
            if not data:
                break
            evidence.write(data)
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        raise SystemExit(proc.wait())
"""


@contextmanager
def _capture(client, work, name):
    real = shutil.which("git", path=client.env.get("PATH"))
    require(real is not None, "Stock Git executable is missing")
    current = Path(real).resolve(strict=True)
    actual_exec_path = client.cmd(work, "--exec-path").stdout.decode().strip()
    shims = work / "git-client-bin"
    shims.mkdir(mode=0o700, exist_ok=True)
    helper = shims / "git"
    if not helper.exists():
        helper.write_text("#!" + sys.executable + "\n" + CAPTURE_SHIM, encoding="utf-8")
        helper.chmod(0o700)
    artifact = work / (name + ".pack")
    require(not artifact.exists(), "Duplicate PACK capture name")
    before = client.env.copy()
    client.env.update(RV_FIXTURE_PACK_ONLY=str(artifact), RV_FIXTURE_REAL_GIT=str(current),
                      GIT_EXEC_PATH=str(shims), PATH=os.pathsep.join((str(shims), actual_exec_path, before["PATH"])))
    try:
        # Keep the outer Git binary real as well: the shim merely execs it
        # unchanged, and intercepts only its pack-objects stdout child.
        yield artifact
    finally:
        client.env.clear()
        client.env.update(before)


def _repo(client, directory):
    directory.mkdir(mode=0o700)
    client.cmd(directory, "init", "--object-format=sha1", "-b", "main", "-q")
    client.cmd(directory, "config", "gc.auto", "0")
    return directory


def _text(where, name, content):
    path = where / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_pair(where, size_mib, names=(A, B)):
    """Two deterministic random blobs with sparse edits, streamed in MiB chunks."""
    rand = random.Random(160922 + size_mib)
    pair = [where / n for n in names]
    for path in pair:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    sums = [hashlib.sha256(), hashlib.sha256()]
    with pair[0].open("wb") as left, pair[1].open("wb") as right:
        for i in range(size_mib):
            data = rand.randbytes(MIB)
            off = 4096 + i * 139
            replacement = b"Fixture: revised section at one sparse offset."
            revised = data[:off] + replacement + data[off + len(replacement):]
            require(len(revised) == MIB and revised != data, "Invalid related binary fixture")
            left.write(data)
            right.write(revised)
            sums[0].update(data)
            sums[1].update(revised)
    return tuple(value.hexdigest() for value in sums)


def _pack_header(archive):
    require(archive.is_file() and 32 <= archive.stat().st_size <= 40 * MIB,
            "Expected one privately captured normal Git pack within wire cap")
    with archive.open("rb") as stream:
        magic = stream.read(4)
        version = int.from_bytes(stream.read(4), "big")
        count = int.from_bytes(stream.read(4), "big")
    require(magic == b"PACK" and version == 2 and 0 < count <= 128, "Unexpected normal Git pack header")
    return count


def _stock_pack(client, repo, target, exclude, output, *options):
    arguments = ["git", "pack-objects", "--stdout", "--revs", *options]
    with output.open("xb") as file:
        call = sp.run(arguments, cwd=repo, env=client.env, input=(target + "\n^" + exclude + "\n").encode("ascii"),
                      stdout=file, stderr=sp.PIPE, check=False, timeout=100)
    client.redact.check(call.stderr)
    require(call.returncode == 0, "Stock Git pack-objects could not generate a normal fixture")
    return _pack_header(output)


def _self_contained(client, empty, archive, source, tip, paths, decoded_mib):
    count = _pack_header(archive)
    client.cmd(empty, "index-pack", str(archive))
    rows = _rows(empty, archive.with_suffix(".idx"))
    require(count == len(rows), "Stock verify-pack disagrees with transmitted object count")
    ids = {client.cmd(source, "rev-parse", tip + ":" + path).stdout.strip() for path in paths}
    require(len(ids) == 2 and set(rows).issuperset(ids), "Live PACK lacks both expected binary objects")
    with archive.open("rb") as stream:
        shapes = {oid: _object_header(stream, row["offset"])[0] for oid, row in rows.items()}
    for oid in ids:
        require(rows[oid]["kind"] == b"blob", "A related binary was not emitted as an ordinary blob")
    full = [oid for oid in ids if shapes[oid] == 3]
    deltas = [oid for oid in ids if shapes[oid] in (6, 7)]
    require(len(full) == 1 and len(deltas) == 1 and rows[deltas[0]]["delta"][-1] == full[0],
            "Stock pack did not use an in-pack delta between the two independent binary fixtures")
    require(rows[full[0]]["size"] == decoded_mib * MIB, "Base blob decoded to the wrong size")
    # verify-pack's first size for a delta is encoded instructions, not the
    # result, so use Git's separate real cat-file view of each source object.
    true_sizes = [int(client.cmd(source, "cat-file", "-s", oid.decode("ascii")).stdout) for oid in ids]
    require(true_sizes == [decoded_mib * MIB] * 2, "Fixture delta base/results don't have the expected file lengths")
    require(archive.stat().st_size >= decoded_mib * MIB and archive.stat().st_size < (decoded_mib + 1) * MIB,
            "Stock pack is unexpectedly compressed or failed to exploit unchanged bytes")
    return {"objects": count, "type": "OFS_DELTA" if shapes[deltas[0]] == 6 else "REF_DELTA",
            "decoded_blob_bytes": sum(true_sizes), "pack_bytes": archive.stat().st_size,
            "sha256_pack": _sha(archive)}


def _pkt(value):
    return f"{len(value) + 4:04x}".encode("ascii") + value


def _push_canonical(edge, slug, auth, old, new, archive):
    """Offer an unmodified, ordinary stock Git PACK using standard Smart HTTP."""
    fixed = _pkt(f"{old} {new} refs/heads/main".encode("ascii") + b"\0report-status object-format=sha1\n") + b"0000"

    def body():
        yield fixed
        with archive.open("rb") as stream:
            while data := stream.read(128 * 1024):
                yield data

    conn = http.client.HTTPSConnection("127.0.0.1", edge.port, context=edge.tls, timeout=160)
    try:
        conn.request("POST", f"/git/{slug}.git/git-receive-pack", body=body(), headers={
            "Authorization": _basic(auth),
            "Content-Type": "application/x-git-receive-pack-request",
            "Accept": "application/x-git-receive-pack-result",
            "Content-Length": str(len(fixed) + archive.stat().st_size),
        })
        with conn.getresponse() as result:
            return result.status, result.read(8192)
    finally:
        conn.close()


def _advertisement(edge, slug, auth, *, enabled):
    result = edge.call(f"/git/{slug}.git/info/refs?service=git-receive-pack", account=auth)
    require(result.status == 200 and result.headers.get("Content-Type", "").startswith(
            "application/x-git-receive-pack-advertisement"), "Missing legitimate Smart HTTP advertisement")
    caps = []
    pos = 0
    data = result.body
    for _ in range(10):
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
    require(b"report-status" in caps and b"no-thin" in caps and (b"ofs-delta" in caps) is enabled,
            "Actual capability advertisement differs from self-contained-only opt-in")
    return [value.decode("ascii") for value in caps]


def _setup(edge, store, redaction, owner, reader, writer, lids):
    cookie, csrf = _login(edge, redaction, owner)
    for slug in lids:
        _post(edge, "/repos", cookie, csrf, slug=slug)
        _post(edge, "/stream/enable", cookie, csrf, slug=slug)
    _post(edge, "/users", cookie, csrf, username=reader[0], password=reader[1], role="reader")
    _post(edge, "/users", cookie, csrf, username=writer[0], password=writer[1], role="writer")
    _post(edge, "/access", cookie, csrf, slug=ACTIVE, username=reader[0], level="viewer")
    _post(edge, "/access", cookie, csrf, slug=ACTIVE, username=writer[0], level="contributor")
    read_id, read_secret = store.issue_pat(reader[0], ACTIVE, "read", 1, "Synthetic read")
    write_id, write_secret = store.issue_pat(writer[0], ACTIVE, "write", 1, "Synthetic write")
    read_pat = (reader[0], read_secret)
    write_pat = (writer[0], write_secret)
    redaction.account(read_pat)
    redaction.account(write_pat)
    return read_pat, write_pat, read_id, write_id


def _ref_delta_case(work, client, edge, owner, source, empty, base, candidate, digests):
    # No --delta-base-offset: default stock pack-objects emits OID-based
    # REF_DELTA, with the full counterpart of this pair in the same PACK.
    archive = work / "legitimate-ref-delta.pack"
    _stock_pack(client, source, candidate, base, archive)
    report = _self_contained(client, empty, archive, source, candidate, (A, B), ASSET_MIB)
    require(report["type"] == "REF_DELTA", "Unmodified stock pack did not exercise the REF_DELTA compatibility case")
    client.cmd(source, "push", edge.url(REF_CASE), base + ":refs/heads/main", account=owner)
    require(client.remote(work, edge, owner, REF_CASE) == base.encode("ascii"), "REF_DELTA case lacks an exact baseline")
    status, readback = _push_canonical(edge, REF_CASE, owner, base, candidate, archive)
    client.redact.check(readback)
    require(status == 200 and b"unpack ok\n" in readback and b"ok refs/heads/main\n" in readback,
            "Self-contained stock REF_DELTA failed the ordinary Smart HTTP exchange")
    require(client.remote(work, edge, owner, REF_CASE) == candidate.encode("ascii"), "REF_DELTA published wrong main")
    client.cmd(work, "clone", "--branch", "main", edge.url(REF_CASE), "ref-compat-clone", account=owner)
    compat = work / "ref-compat-clone"
    for path, digest in zip((A, B), digests):
        _assert_blob(client, compat, path, ASSET_MIB * MIB, digest)
    print("PASS valid in-pack REF_DELTA from stock pack-objects accepted via standard fixed-length Git request")
    return report


def _thin_case(work, client, edge, owner):
    # A true thin PACK is legal stock Git output, but deliberately not part of
    # this app's admitted subset, even when its missing base exists remotely.
    src = _repo(client, work / "thin-source")
    first = "versions/base/model.step"
    staging = "quiet-local-copy.tmp"
    digests = _make_pair(src, ASSET_MIB, (first, staging))
    staged = work / "saved-revised.step"
    (src / staging).rename(staged)
    tip = client.commit(src, "Original compressed-on-the-wire ordinary file").decode("ascii")
    client.push(src, edge, owner, slug=THIN, full=True)
    require(client.remote(work, edge, owner, THIN) == tip.encode("ascii"), "Thin control baseline did not publish")
    existing = client.cmd(src, "rev-parse", tip + ":" + first).stdout.strip()
    staged.replace(src / first)
    current = client.commit(src, "Same large object with sparse edits").decode("ascii")
    archive = work / "legitimate-thin.pack"
    count = _stock_pack(client, src, current, tip, archive, "--thin")
    require(archive.stat().st_size < 2 * MIB, "Thin proof did not omit its 22 MiB base")
    strict = _repo(client, work / "thin-oracle-empty")
    no_base = client.cmd(strict, "index-pack", str(archive), allowed=None)
    require(no_base.returncode != 0 and b"unresolved delta" in no_base.stderr.lower(),
            "Independent Git did not find an unresolved delta in the stock thin pack")
    client.cmd(strict, "fetch", str(src), tip)
    with archive.open("rb") as stock:
        fixed = sp.run(["git", "index-pack", "--stdin", "--fix-thin", "--strict"], cwd=strict,
                       env=client.env, stdin=stock, stdout=sp.PIPE, stderr=sp.PIPE, check=False, timeout=100)
    client.redact.check(fixed.stdout)
    client.redact.check(fixed.stderr)
    require(fixed.returncode == 0, "Known baseline does not close the legal stock thin pack")
    evidence = list((strict / ".git" / "objects" / "pack").glob("*.idx"))
    repaired = [_rows(strict, index) for index in evidence]
    candidate = client.cmd(src, "rev-parse", current + ":" + first).stdout.strip()
    derived = [rows for rows in repaired if candidate in rows and existing in rows
               and rows[candidate]["delta"] and rows[candidate]["delta"][-1] == existing]
    require(len(derived) == 1 and len(derived[0]) > count, "Stock Git did not append the absent base when repairing")
    require(_sha(src / first) == digests[1], "Thin proof used unexpected local content")
    status, rejected = _push_canonical(edge, THIN, owner, tip, current, archive)
    client.redact.check(rejected)
    require(status == 200 and b"ng refs/heads/main " in rejected and b"ok refs/heads/main" not in rejected,
            "Thin wire push did not return a genuine Git ref refusal")
    require(client.remote(work, edge, owner, THIN) == tip.encode("ascii"), "Unsupported thin push advanced main")
    print("PASS legal stock thin PACK rejected even with its base on the server; independent Git repairs with that base")
    return {"pack_bytes": archive.stat().st_size, "wire_objects": count, "repaired_objects": len(derived[0]),
            "sha256_pack": _sha(archive)}


def _limit_case(work, client, edge, owner, empty):
    # Two 25 MiB blobs yield a <=26MiB legal self-contained pack. The full
    # graph is below the aggregate repository limit, but 50MiB decoded on
    # this one push must exceed the explicit 48MiB transaction quota.
    src = _repo(client, work / "aggregate-quota-source")
    _text(src, BASELINE, "This baseline fits the Large Git graph budget.\n")
    tip = client.commit(src, "Small aggregate-limit baseline").decode("ascii")
    client.push(src, edge, owner, slug=BODY_LIMIT)
    _make_pair(src, 25)
    current = client.commit(src, "Two blobs just outside the aggregate transfer budget").decode("ascii")
    with _capture(client, work, "aggregate-wire") as archive:
        rejected = client.push(src, edge, owner, slug=BODY_LIMIT, expected=False)
    require(b"rejected" in rejected.stderr.lower() and b"unpack" in rejected.stderr.lower(),
            "Git did not identify checkout quota refusal at unpack")
    data = _self_contained(client, empty, archive, src, current, (A, B), 25)
    require(48 * MIB < data["decoded_blob_bytes"] < 56 * MIB,
            "Aggregate control did not isolate decoded transaction from graph limit")
    require(client.remote(work, edge, owner, BODY_LIMIT) == tip.encode("ascii"),
            "Over-limit self-contained delta push advanced main")
    print("PASS legal self-contained delta with 50 MiB decoded rejected as a bounded push; same old ref")
    return data


def run(work, app, nginx, mode, include_limits):
    new = mode == "enabled"
    forge = work / "forge"
    forge.mkdir(mode=0o700)
    owner, reader, writer = ((name, secrets.token_urlsafe(27)) for name in
                            ("fixture-owner", "fixture-reader", "fixture-writer"))
    redact = Redactor()
    for principal in (owner, reader, writer):
        redact.account(principal)
    store = Store(forge / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redact)
    source = _repo(client, work / "source")
    empty = _repo(client, work / "stock-index-empty")
    _text(source, BASELINE, "# Сборка\nСинтетический проект RattleVCS.\n")
    _text(source, "settings.txt", "Исходное значение: A=42.\n")
    original = client.commit(source, "Малый исходный коммит").decode("ascii")
    report = {"fixture_filesystem_type": _filesystem_type(work), "mode": mode, "phases": {},
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "note": "local ext4 runs, 20ms process RSS samples, excludes clients and filesystem cache; "
                      "temp estimates count allocated server fixture spool blocks, not client-side PACK evidence"}
    stats = report["phases"]
    slugs = (ACTIVE, SIBLING, REF_CASE, THIN, BODY_LIMIT) if new and include_limits else (ACTIVE, SIBLING)
    with serve(work / "edge", forge, app, nginx, cert, key, "branch", delta_enabled=new) as edge:
        read_pat, write_pat, read_id, write_id = _setup(edge, store, redact, owner, reader, writer, slugs)
        client.push(source, edge, owner, slug=SIBLING)
        client.push(source, edge, write_pat, slug=ACTIVE)
        report["receive_capabilities"] = _advertisement(edge, ACTIVE, write_pat, enabled=new)
        client.cmd(work, "clone", "--branch", "main", edge.url(ACTIVE), LEFTOVERS[0], account=read_pat)
        fetched = work / LEFTOVERS[0]
        require(client.tip(fetched).decode("ascii") == original, "Expected known good audited baseline")
        digests = _make_pair(source, ASSET_MIB)
        _text(source, "settings.txt", "Параметр обработки: A=44,5.\n")
        secret_plan = client.commit(source, "Добавлены две версии крупной детали").decode("ascii")
        require(client.tip(source, "HEAD^").decode("ascii") == original, "Candidate is not a fast-forward")
        before = len(edge.access_rows())
        with _capture(client, work, "stock-default-wire") as archive:
            with Meter(edge) as sample:
                outcome = client.push(source, edge, write_pat, slug=ACTIVE, expected=new)
        stats["default_push"] = sample.result
        stats["default_push"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)
        report["pack_default_push"] = _self_contained(
            client, empty, archive, source, secret_plan, (A, B), ASSET_MIB)
        require(stats["default_push"]["http"]["transfer_encoding"] == "chunked" and
                0 < stats["default_push"]["http"]["request_bytes"] - archive.stat().st_size < 8192,
                "Actual stock HTTPS write didn't carry the captured pack length and bounded framing")
        if not new:
            require(b"PACK deltas are not supported" in outcome.stderr, "Old explicit delta refusal missing")
            require(client.remote(work, edge, read_pat, ACTIVE) == original.encode("ascii"),
                    "Disabled delta path moved main")
            edge.assert_clean(redact)
            print(f"PASS {mode}: stock default {report['pack_default_push']['type']} refused, exact ref remains")
            return report
        require(client.remote(work, edge, read_pat, ACTIVE) == secret_plan.encode("ascii"),
                "Accepted self-contained delta did not publish exact ref")
        require(client.remote(work, edge, owner, SIBLING) == original.encode("ascii"),
                "Accepted delta unexpectedly affected sibling")
        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(fetched, "fetch", edge.url(ACTIVE), "refs/heads/main", account=read_pat)
        stats["fetch"] = sample.result
        stats["fetch"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        require(client.tip(fetched, "FETCH_HEAD").decode("ascii") == secret_plan, "Fetch didn't return exact tip")
        client.cmd(fetched, "merge", "--ff-only", "FETCH_HEAD")
        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(work, "clone", "--branch", "main", edge.url(ACTIVE), LEFTOVERS[1], account=read_pat)
        stats["clone"] = sample.result
        stats["clone"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        clone = work / LEFTOVERS[1]
        for target in (fetched, clone):
            require(client.tip(target).decode("ascii") == secret_plan, "Fetch/clone did not resolve accepted PACK")
            require(ls_tree(client, target, "HEAD") == ls_tree(client, source, secret_plan),
                    "Accepted PACK produced a different stock Git tree")
            for path, digest in zip((A, B), digests):
                _assert_blob(client, target, path, ASSET_MIB * MIB, digest)
            require((target / "settings.txt").read_bytes() == (source / "settings.txt").read_bytes(),
                    "Text alongside large blobs was not preserved")
        web, _ = _login(edge, redact, reader)
        p = report["pages"] = {}
        root = _get(edge, f"/r/{ACTIVE}", web, p, "root")
        _meta(root, secret_plan)
        for tag, path in (("original", A), ("revised", B)):
            page = _get(edge, browse_url("file", secret_plan, slug=ACTIVE, path=path), web, p, tag,
                        content_cap=32 * 1024)
            _size(page, ASSET_MIB * MIB)
            require(page.find("large-file-preview") is None and p[tag]["elements"] < 350,
                    "Large file binary metadata page rendered content or excessive DOM")
        text = _get(edge, browse_url("file", secret_plan, slug=ACTIVE, path="settings.txt"), web, p, "text")
        require(text.find("large-file-preview").text() == (source / "settings.txt").read_text(),
                "Actual UTF-8 web source lost its content after accepting deltas")

        read_cross = client.cmd(work, "ls-remote", edge.url(SIBLING), account=read_pat, allowed=None)
        write_cross = client.cmd(work, "ls-remote", edge.url(SIBLING), account=write_pat, allowed=None)
        require(all(call.returncode != 0 and not call.stdout for call in (read_cross, write_cross)),
                "Scoped PAT unexpectedly discovered sibling Git refs")
        require(edge.call(f"/r/{SIBLING}", cookie=web).status in (403, 404),
                "Scoped reader session unexpectedly browsed the sibling")
        _text(source, "unpublished.txt", "A valid forward update kept private by authorization.\n")
        pending = client.commit(source, "Valid but not authorized").decode("ascii")
        require(pending != secret_plan and client.tip(source, "HEAD^").decode("ascii") == secret_plan,
                "Authorization negative is not an ordinary valid fast-forward")
        client.push(source, edge, read_pat, slug=ACTIVE, expected=False)
        require(store.revoke_pat(writer[0], write_id), "Expected live write PAT to revoke")
        client.push(source, edge, write_pat, slug=ACTIVE, expected=False)
        require(client.remote(work, edge, read_pat, ACTIVE) == secret_plan.encode("ascii"),
                "Read-only/revoked update advanced refs")
        require(store.revoke_pat(reader[0], read_id), "Expected live read PAT to revoke")
        denied = client.cmd(work, "ls-remote", edge.url(ACTIVE), account=read_pat, allowed=None)
        require(denied.returncode != 0 and not denied.stdout and
                client.remote(work, edge, owner, ACTIVE) == secret_plan.encode("ascii"),
                "Revoked read PAT got access or good data was lost")
        if include_limits:
            report["ref_delta_compat"] = _ref_delta_case(work, client, edge, owner, source, empty,
                                                       original, secret_plan, digests)
            report["thin_policy"] = _thin_case(work, client, edge, owner)
            report["aggregate_limit"] = _limit_case(work, client, edge, owner, empty)
        edge.assert_clean(redact)
    for name in (ACTIVE, SIBLING):
        client.cmd(work, "--git-dir", str(forge / "repos" / (name + ".git")), "fsck", "--strict")
    print(f"PASS enabled: stock default {report['pack_default_push']['type']} push, exact SHA-256, Git trees and fsck, "
          "ordinary fetch/clone and web metadata, scoped/revoked PATs")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--app", type=Path, help="Checkout to exercise; defaults to fixtures/releases/0.15 for --mode old")
    parser.add_argument("--mode", choices=("enabled", "disabled", "old"), default="enabled")
    parser.add_argument("--include-limits", action="store_true")
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    require(not args.include_limits or args.mode == "enabled", "Limit controls need the delta-enabled service")
    app = (args.app or (HERE / "fixtures" / "releases" / "0.15" if args.mode == "old" else HERE)).resolve(strict=True)
    files = ("forge_server.py", "forge_large_http.py", "forge_large_browse.py", "forge_large_graph.py",
             "forge_large_objects.py", "forge_large_delta.py", "nginx-stream014.conf", "rv-blobstream", "rv-deltastream")
    selected = {name: _sha(app / name) for name in files if (app / name).is_file()}
    with tempfile.TemporaryDirectory(prefix="rv-large-git016-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        target = _qemu_checkout(app, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else app
        # serve() imports pilot lazily. Its Nginx template and the independently
        # launched app child must come from the same selected checkout.
        sys.path.insert(0, str(target))
        report = run(work, target, args.nginx.resolve(strict=True), args.mode, args.include_limits)
    report["execution"] = "x86-64 native guests via QEMU" if args.qemu else "native"
    report["selected_source_sha256"] = selected
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
