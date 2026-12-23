"""Offline v0.17 -> v0.18 thin off/on -> exact v0.17 -> v0.18 off.

The compatibility case transmits a real stock-generated thin PACK over the
usual authorized Git HTTP endpoint and independently identifies its external
base with stock Git. Full clone/FF and all private fixtures are local only.
"""
import contextlib
import hashlib
import json
import os
import random
from pathlib import Path
import secrets
import sqlite3
import struct
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

import forge_auth
import persist_probe
import receive_pack
import smart_http
from test_forge_large_graph import _git as _raw_git
from test_v09_upgrade import (
    FORGE_URL, Harness, _check_ports, _commit, _db_version, _git, _http,
    _snapshot, require,
)
from test_v011_upgrade import _auth_demo
from test_v012_upgrade import request
from test_v015_upgrade import (
    BLOB_SIZE, FIRST_TEXT, LARGE, LARGE_ADVERT, LARGE_REPO, LARGE_URL, LEGACY_README,
    LFS_OBJECTS, ORDINARY_BRANCH, _forms, _large_web, _regular, _token,
)
from test_v016_upgrade import _exact_large, _runtime
from test_v017_upgrade import GIT_PATH, MULTI, MULTI_URL, NESTED, REPO_PAGE, _multi_preview, _refs, _seed_source

HERE = Path(__file__).resolve().parent
OLD_TEXT = b"Original 0.17 nested branch.\n"
THIN_TEXT = b"0.18 materialized a true stock Git thin delta on this nested branch.\n"
STOCK_TEXT = b"Default stock Git push appended a second local branch update.\n"
DETAIL = "docs/detail.bin"
LATER_TEXT = b"Exact 0.17 accepted another ordinary full-only append after that delta.\n"


def _guest_parity(old, new):
    require(_runtime(old, "0.17") == _runtime(new, "0.18"), "The prior native executables changed")
    old_manifest = (old / "rv-deltastream.sha256").read_bytes()
    require(old_manifest == (new / "rv-deltastream.sha256").read_bytes(), "Delta guest manifest changed")
    expected, name = old_manifest.decode("ascii").split()
    for app in (old, new):
        guest = app / "guest" / name
        if not guest.is_file():
            guest = app / name
        with guest.open("rb") as file:
            require(hashlib.file_digest(file, "sha256").hexdigest() == expected,
                    "Old or new delta guest differs from the declared identity")


def _seed_owner(old, store_root, owner):
    configured = sp.run(
        [sys.executable, "-B", "-c",
         "import json,sys; from pathlib import Path;"
         "from forge_auth import Store; Store(Path(sys.argv[1])/'auth').bootstrap(*json.load(sys.stdin))",
         str(store_root)], cwd=old, input=json.dumps(owner).encode(), capture_output=True, timeout=20)
    require(not configured.returncode, "Original 0.17 owner bootstrap failed")


def _verify_mode(on, owner):
    result = _http(GIT_PATH + "/info/refs?service=git-receive-pack", account=owner)
    require(result.status == 200 and ((b"no-thin" not in result.body) == on),
            "Git discovery did not accurately advertise the thin receive state")


def _no_external_clone(argv, cwd, payload):
    """Stock index-pack on a new, empty bare repo cannot resolve this base."""
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "CURL_")) and not key.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    return sp.run(["git", *argv], cwd=cwd, input=payload, env=env, capture_output=True, timeout=30)


def _thin_fixture(work, source, old_tip):
    model_path = source / "model.step"
    base = _git(source, "rev-parse", "HEAD:model.step")
    proof = work / "reference-proof.git"
    _git(work, "clone", "--bare", "--no-local", "-q", str(source), str(proof))
    empty = work / "empty-proof.git"
    _git(work, "init", "--bare", "--object-format=sha1", "-q", str(empty))
    with model_path.open("r+b") as model:
        model.seek(7 * 1024 * 1024)
        original = model.read(4096)
        model.seek(-len(original), os.SEEK_CUR)
        model.write(bytes(value ^ 0x8e for value in original))
        model.seek(0)
        digest = hashlib.file_digest(model, "sha256").digest()
    _git(source, "add", "model.step")
    new_tip = _commit(source, "docs/note.txt", THIN_TEXT)
    changed = _git(source, "rev-parse", "HEAD:model.step")
    require(base != changed and _git(source, "rev-parse", "HEAD^") == old_tip,
            "The synthetic thin specimen did not change a blob as a fast-forward")
    with tempfile.TemporaryFile(mode="w+b", dir=work) as file:
        _raw_git(source, "pack-objects", "--stdout", "--revs", "--thin",
                 data=new_tip + b"\n^" + old_tip + b"\n", out=file)
        file.seek(0)
        pack = file.read(2 * 1024 * 1024 + 1)
    require(32 <= len(pack) <= 2 * 1024 * 1024, "Stock Git did not produce the expected small thin PACK")
    magic, version, original_count = struct.unpack("!4sII", pack[:12])
    require((magic, version) == (b"PACK", 2), "Unexpected stock Git wire format")
    refused = _no_external_clone(["index-pack", "--stdin"], empty, pack)
    require(refused.returncode != 0 and b"unresolved delta" in refused.stderr.lower(),
            "Independent empty stock Git repo did not refuse the external base")
    repaired = _raw_git(proof, "index-pack", "--stdin", "--fix-thin", data=pack)
    fixed_id = repaired.split()[-1].decode("ascii")
    fixed_pack = proof / "objects" / "pack" / ("pack-" + fixed_id + ".pack")
    with fixed_pack.open("rb") as file:
        _, _, repaired_count = struct.unpack("!4sII", file.read(12))
    require(repaired_count > original_count, "Stock Git did not need to append any external base")
    rows = _git(proof, "verify-pack", "-v", str(fixed_pack.with_suffix(".idx"))).splitlines()
    require(any(len(row) >= 7 and row[0] == changed and row[6] == base for row in map(bytes.split, rows)),
            "Stock Git did not report the retained 20 MiB blob as the derived object's own delta base")
    require(_git(proof, "cat-file", "-s", changed.decode()) == str(BLOB_SIZE).encode(),
            "The external-base delta did not reconstruct an ordinary 20 MiB blob")
    return new_tip, pack, digest


def _push_thin(old_tip, new_tip, pack, owner, *, accepted):
    wire_command = receive_pack.pkt(old_tip + b" " + new_tip + b" refs/heads/" + NESTED.encode()
                                    + b"\0report-status object-format=sha1\n")
    status, body = request(GIT_PATH + "/git-receive-pack", owner, "POST", wire_command + b"0000" + pack,
                           "application/x-git-receive-pack-request")
    require(status == 200, "The authenticated request did not reach Smart HTTP")
    rows = list(smart_http.packets(body))
    wire_ref = b"refs/heads/" + NESTED.encode()
    if accepted:
        require(rows == [b"unpack ok\n", b"ok " + wire_ref + b"\n", None], "Thin receive did not publish the exact ref")
    else:
        require(any(row and row.startswith(b"ng " + wire_ref + b" ") for row in rows)
                and any(row and b"in-pack bases or full objects" in row for row in rows)
                and all(new_tip not in row for row in rows if row), "Feature-off did not explicitly refuse the thin base")


def _stock_append(source, owner, previous):
    path = source / DETAIL
    with path.open("r+b") as detail:
        detail.seek(16384)
        old = detail.read(256)
        detail.seek(-len(old), os.SEEK_CUR)
        detail.write(bytes(value ^ 0x11 for value in old))
        detail.seek(0)
        digest = hashlib.file_digest(detail, "sha256").digest()
    _git(source, "add", DETAIL)
    tip = _commit(source, "docs/note.txt", STOCK_TEXT)
    require(_git(source, "rev-parse", "HEAD^") == previous, "Stock specimen did not fast-forward")
    # Default stock Git (no --thin override, pack.window or stock backend
    # changes) negotiates the advertised enabled transport directly.
    _git(source, "push", MULTI_URL, NESTED, account=owner)
    return tip, digest


def _assert_multi(work, label, owner, owner_cookie, main_tip, original_hash, nested_tip, latest_hash, text, detail=None):
    _refs(work, owner, {"main": main_tip, NESTED: nested_tip})
    for index, (branch, tip, digest, content) in enumerate((
            ("main", main_tip, original_hash, FIRST_TEXT), (NESTED, nested_tip, latest_hash, text))):
        folder = f"{label}-branch-{index}"
        _git(work, "clone", "-q", "--branch", branch, MULTI_URL, folder, account=owner)
        clone = work / folder
        require(_git(clone, "rev-parse", "HEAD") == tip
                and _git(clone, "symbolic-ref", "--short", "HEAD") == branch.encode()
                and (clone / "docs" / "note.txt").read_bytes() == content,
                "Stock clone changed branch identity or its committed text")
        model = clone / "model.step"
        with model.open("rb") as data:
            require(hashlib.file_digest(data, "sha256").digest() == digest, "Stock clone changed model bytes")
        require(model.stat().st_size == BLOB_SIZE and _git(clone, "cat-file", "-t", "HEAD:model.step") == b"blob",
                "The materialized large object is not in ordinary Git format")
        _git(clone, "fsck", "--strict")
        if branch == NESTED and detail is not None:
            with (clone / DETAIL).open("rb") as file:
                require(hashlib.file_digest(file, "sha256").digest() == detail, "Stock follow-on push changed detail bytes")
        preview = _http(_multi_preview(branch, tip), cookie=owner_cookie)
        require(preview.status == 200 and content.strip() in preview.body, "Existing pinned browser preview changed")


def _revoked(owner_scope, reader_cookie):
    require(_http(LARGE_ADVERT, account=owner_scope).status == 401
            and _http(LARGE_REPO, cookie=reader_cookie).status == 404
            and _http(REPO_PAGE, cookie=reader_cookie).status == 404,
            "Prior revoked PAT or ACL unexpectedly returned")


def exercise(old, new, nginx):
    _check_ports()
    require(old != new, "Release and candidate must be different local trees")
    _guest_parity(old, new)
    owner, reader = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)))
    payload = b"Established independent rollback LFS specimen.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    with tempfile.TemporaryDirectory(prefix="rv-v018-lifecycle-") as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, single, multi = (work / "lfs", work / "standard", work / "single", work / "multi")
        for root in (lfs, standard, single, multi):
            root.mkdir(mode=0o700)
        single_tip, single_digest = _seed_source(single, 3141592601)
        main_tip, original_hash = _seed_source(multi, 3141592602)
        _git(multi, "switch", "-c", NESTED)
        (multi / DETAIL).write_bytes(random.Random(3141592618).randbytes(384 * 1024))
        _git(multi, "add", DETAIL)
        starting_nested = _commit(multi, "docs/note.txt", OLD_TEXT)
        _git(standard, "init", "--object-format=sha1", "-b", "main", "-q")
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True,
                    delta_enabled=True, branch_enabled=True)
        repos = h.old / "repos"
        multi_repo = repos / (MULTI + ".git")
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-017", old, h.old, policy="fresh", lfs_policy="fresh", **args):
                _seed_owner(old, h.old, owner)
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                for slug in (LARGE, MULTI):
                    _forms("/repos", oc, ox, slug=slug)
                    _forms("/stream/enable", oc, ox, slug=slug)
                    _forms("/access", oc, ox, slug=slug, username=reader[0], level="viewer")
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _git(single, "-c", "pack.window=0", "push", LARGE_URL, "main", account=owner)
                _git(multi, "-c", "pack.window=0", "push", MULTI_URL, "main", account=owner)
                _git(multi, "-c", "pack.window=0", "push", MULTI_URL, NESTED, account=owner)
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, ORDINARY_BRANCH, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                _verify_mode(False, owner)
                _assert_multi(work, "original", owner, rc, main_tip, original_hash, starting_nested, original_hash, OLD_TEXT)
                _exact_large(work, "original-single", dead, single_tip, single_digest, FIRST_TEXT)
                _regular(work, "original", auth, regular_tip, pointer, payload, lfs_key)
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                for slug in (LARGE, MULTI):
                    _forms("/access", oc, ox, slug=slug, username=reader[0], level="none")
                _revoked(dead, rc)
            baseline = (_snapshot(h.data), _snapshot(lfs))
            mode_marker = (multi_repo / "config").read_bytes()
            root_names = {item.name for item in multi_repo.iterdir()}
            frozen = _snapshot(repos)
            thin_tip, pack, new_hash = _thin_fixture(work, multi, starting_nested)

            with h.ready("stage-018-off", new, h.old, policy="existing", **args):
                _verify_mode(False, owner)
                _regular(work, "before-thin", auth, regular_tip, pointer, payload, lfs_key)
                _push_thin(starting_nested, thin_tip, pack, owner, accepted=False)
                _refs(work, owner, {"main": main_tip, NESTED: starting_nested})
                _revoked(dead, rc)
            require(_snapshot(repos) == frozen, "Feature-off external-base rejection changed prior Git data")
            print(f"PASS 0.18 off: real stock thin PACK ({len(pack)} bytes) rejected without changes", flush=True)

            with h.ready("active-018", new, h.old, policy="existing", thin_enabled=True, **args):
                _verify_mode(True, owner)
                _push_thin(starting_nested, thin_tip, pack, owner, accepted=True)
                _assert_multi(work, "thin-materialized", owner, oc, main_tip, original_hash, thin_tip, new_hash, THIN_TEXT)
                latest, detail = _stock_append(multi, owner, thin_tip)
                _refs(work, owner, {"main": main_tip, NESTED: latest})
                _large_web(single_tip, (), oc, FIRST_TEXT)
                _regular(work, "thin-on", auth, regular_tip, pointer, payload, lfs_key)
                _revoked(dead, rc)
            require(_db_version(h.old) == 4 and (multi_repo / "config").read_bytes() == mode_marker
                    and {item.name for item in multi_repo.iterdir()} == root_names,
                    "Thin support introduced a new schema/config marker or persistent repo entry")
            after_thin = _snapshot(repos)
            print("PASS 0.18 enabled: same bytes accepted, native 20 MiB changed model is exact", flush=True)

            with h.ready("rollback-017", old, h.old, policy="existing", **args):
                _verify_mode(False, owner)
                _revoked(dead, rc)
                _assert_multi(work, "rollback-read", owner, oc, main_tip, original_hash, latest, new_hash, STOCK_TEXT, detail)
                _large_web(single_tip, (), oc, FIRST_TEXT)
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                require(_snapshot(repos) == after_thin, "The old read changed materialized loose Git data")
                rollback_tip = _commit(multi, "docs/note.txt", LATER_TEXT)
                _git(multi, "-c", "pack.window=0", "push", MULTI_URL, NESTED, account=owner)
                _assert_multi(work, "rollback-write", owner, oc, main_tip, original_hash, rollback_tip, new_hash, LATER_TEXT, detail)
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            after_rollback = _snapshot(repos)

            with h.ready("return-018-off", new, h.old, policy="existing", **args):
                _verify_mode(False, owner)
                _regular(work, "return", auth, regular_tip, pointer, payload, lfs_key)
                _assert_multi(work, "return-thin-off", owner, oc, main_tip, original_hash, rollback_tip, new_hash, LATER_TEXT, detail)
                _exact_large(work, "return-single", owner, single_tip, single_digest, FIRST_TEXT)
                require(_http(_multi_preview(NESTED, latest), cookie=oc).status == 409,
                        "A superseded old branch pin was unexpectedly accepted")
                _revoked(dead, rc)
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            require(_snapshot(repos) == after_rollback, "Return on unchanged repos mutated bare Git data")

        require((_snapshot(h.data), _snapshot(lfs)) == baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes) == vol_ids
                and not any(h.new.iterdir()), "Version switches created or replaced a persistent volume")
        require(_db_version(h.old) == 4 and (multi_repo / "config").read_bytes() == mode_marker,
                "Schema or repository format changed")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version, enabled in ((2, "0.17", False), (3, "0.18", False), (4, "0.18", True),
                                        (5, "0.17", False), (6, "0.18", False)):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and b"RATTLE_STREAM014_READY" in log and b"RATTLE_LFS_READY" in log
                    and b"RATTLE_BRANCH017_READY" in log and (b"RATTLE_THIN018_READY" in log) == enabled
                    and f"RATTLE_DELTA016_READY in_pack=yes thin={'yes' if enabled else 'no'} selfcheck=pass".encode() in log
                    and (not enabled or b"RATTLE_THIN018_READY bases=reachable max_distinct=16 max_unique_mib=64" in log),
                    "Unexpected startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: exact 0.17 -> 0.18 thin off/on -> exact 0.17 -> 0.18 off; materialized 20 MiB, "
          "exact branch bytes/full-only rollback FF, same 3 volumes and schema4, prior guest parity, "
          "sessions, revoked ACL/PAT, legacy TLS, LFS and ZIP")


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V017_APP", HERE / "fixtures" / "releases" / "0.17")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
