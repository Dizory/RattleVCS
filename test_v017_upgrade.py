"""Offline v0.16 -> v0.17 branch off/on -> exact v0.16 -> v0.17 rehearsal.

Uses actual stock Git, Nginx, and the shipped guests. Scratch directories stand
in for Docker mounts; all listeners and clients stay on local loopback.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import sqlite3
import subprocess as sp
import sys
import tempfile
from urllib.parse import urlencode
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
    LFS_OBJECTS, ORDINARY_BRANCH, _browse, _forms, _large_web, _regular, _token,
)
from test_v016_upgrade import _exact_large, _runtime


HERE = Path(__file__).resolve().parent
MULTI = "retained-branches"
MULTI_URL = FORGE_URL.rsplit("/", 1)[0] + "/" + MULTI + ".git"
REPO_PAGE = "/r/" + MULTI
GIT_PATH = "/git/" + MULTI + ".git"
NESTED = "fixture/manufacturing/finish"
MAIN_TEXT = b"main persisted after 0.17 ordinary Git push.\n"
NESTED_TEXT = b"Solely the nested Large Git branch contains this fixture.\n"
SINGLE_ROLLBACK = b"An ordinary single-main Large Git write performed by 0.16 after rollback.\n"
BLOCKED_TEXT = b"This candidate must not enter the multi-branch repo while older mode is active.\n"


def _guest_parity(old, new):
    require(_runtime(old, "0.16") == _runtime(new, "0.17"),
            "The four original guest executables changed")
    old_manifest = (old / "rv-deltastream.sha256").read_bytes()
    require(old_manifest == (new / "rv-deltastream.sha256").read_bytes(), "Delta guest manifest changed")
    expected, name = old_manifest.decode("ascii").split()
    guest = new / "guest" / name
    if not guest.is_file():
        guest = new / name
    with guest.open("rb") as file:
        require(hashlib.file_digest(file, "sha256").hexdigest() == expected,
                "Delta guest no longer matches the recorded exact 0.16 checksum")


def _seed_source(repo, digest_seed):
    _git(repo, "init", "--object-format=sha1", "-b", "main", "-q")
    body = random.Random(digest_seed).randbytes(BLOB_SIZE)
    (repo / "model.step").write_bytes(body)
    digest = hashlib.sha256(body).digest()
    del body
    (repo / "docs").mkdir()
    _git(repo, "add", "model.step")
    return _commit(repo, "docs/note.txt", FIRST_TEXT), digest


def _seed_owner(old, store_root, owner):
    configured = sp.run(
        [sys.executable, "-B", "-c",
         "import json,sys; from pathlib import Path;"
         "from forge_auth import Store; Store(Path(sys.argv[1])/'auth').bootstrap(*json.load(sys.stdin))",
         str(store_root)], cwd=old, input=json.dumps(owner).encode(), capture_output=True, timeout=20)
    require(not configured.returncode, "Original 0.16 owner bootstrap failed")


def _refs(work, account, expected):
    got = set(_git(work, "ls-remote", "--refs", MULTI_URL, account=account).splitlines())
    wanted = {tip + b"\trefs/heads/" + name.encode("ascii") for name, tip in expected.items()}
    require(got == wanted, "Wrong set of advertised Large Git branch refs")


def _multi_preview(branch, tip, *, view="file", path="docs/note.txt"):
    args = {"view": view, "branch": branch, "tip": tip.decode("ascii")}
    if path:
        args["path"] = path
    return REPO_PAGE + "/large?" + urlencode(args)


def _assert_multi(work, label, owner, owner_cookie, main_tip, nested_tip, digest):
    _refs(work, owner, {"main": main_tip, NESTED: nested_tip})
    # Clone both branches explicitly through the normal upload service, then
    # compare the chosen branch tip and files with the independent stock copy.
    for index, (branch, tip, text) in enumerate(((NESTED, nested_tip, NESTED_TEXT),
                                                  ("main", main_tip, MAIN_TEXT))):
        folder = f"{label}-branch-{index}"
        _git(work, "clone", "-q", "--branch", branch, MULTI_URL, folder, account=owner)
        clone = work / folder
        require(_git(clone, "rev-parse", "HEAD") == tip
                and _git(clone, "symbolic-ref", "--short", "HEAD") == branch.encode("ascii")
                and (clone / "docs" / "note.txt").read_bytes() == text,
                "A cloned Large Git branch has wrong tip/name or source bytes")
        binary = clone / "model.step"
        with binary.open("rb") as file:
            require(hashlib.file_digest(file, "sha256").digest() == digest,
                    "Cloned ordinary 20 MiB object changed")
        require(binary.stat().st_size == BLOB_SIZE and _git(clone, "cat-file", "-t", "HEAD:model.step") == b"blob",
                "Cloned model no longer stores its ordinary native Git blob")
        _git(clone, "fsck", "--strict")
        preview = _http(_multi_preview(branch, tip), cookie=owner_cookie)
        require(preview.status == 200 and text.strip() in preview.body,
                "Pinned Large Git browse returned the wrong branch contents")
    head = _git(work, "ls-remote", "--symref", MULTI_URL, "HEAD", account=owner)
    require(b"ref: refs/heads/main\tHEAD" in head and main_tip + b"\tHEAD" in head,
            "Named refs changed the default main checkout")


def _refused_without_bytes(response, tips, where):
    status, body = response
    require((status >= 400 or b"ERR " in body or b"ng refs/heads/" in body)
            and b"PACK" not in body and b"ok refs/heads/" not in body
            and all(value not in body for value in (*tips, MAIN_TEXT.strip(), NESTED_TEXT.strip())),
            "Incompatible app served branch data or accepted " + where)


def _deny_multi(owner, cookie, main_tip, nested_tip, candidate, candidate_pack):
    tips = (main_tip, nested_tip, candidate)
    for service in (smart_http.UPLOAD, smart_http.RECEIVE):
        advert = _http(GIT_PATH + "/info/refs?service=" + service, account=owner)
        _refused_without_bytes((advert.status, advert.body), tips, "Git discovery")
    upload = smart_http.pkt(b"want " + main_tip + b"\n") + b"0000" + smart_http.pkt(b"done\n")
    _refused_without_bytes(request(GIT_PATH + "/git-upload-pack", owner, "POST", upload,
                                   "application/x-git-upload-pack-request"), tips, "main upload-pack")
    # Use a normal, self-contained stock full-object PACK and one legitimate
    # intended fast-forward. Testing direct service refusal does not rely
    # solely on discovery refusing before stock Git would send a write.
    wire = receive_pack.pkt(main_tip + b" " + candidate + b" refs/heads/main\0report-status object-format=sha1\n")
    wire += b"0000" + candidate_pack
    _refused_without_bytes(request(GIT_PATH + "/git-receive-pack", owner, "POST", wire,
                                   "application/x-git-receive-pack-request"), tips, "main receive-pack")
    archive = REPO_PAGE + "/archive.zip?" + urlencode({"branch": NESTED, "oid": nested_tip.decode("ascii")})
    for path in (REPO_PAGE, REPO_PAGE + "?" + urlencode({"branch": NESTED}),
                 _multi_preview(NESTED, nested_tip), _browse("tree", main_tip, slug=MULTI), archive):
        result = _http(path, cookie=cookie)
        _refused_without_bytes((result.status, result.body), tips, "browser content")


def _candidate(work, repo, main_tip):
    blocked = _commit(repo, "docs/note.txt", BLOCKED_TEXT)
    require(_git(repo, "rev-parse", "HEAD^") == main_tip, "Refusal specimen is not a main fast-forward")
    with tempfile.TemporaryFile(mode="w+b", dir=work) as pack:
        _raw_git(repo, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=blocked + b"\n^" + main_tip + b"\n", out=pack)
        pack.seek(0)
        data = pack.read(1024 * 1024 + 1)
    require(data.startswith(b"PACK") and 32 <= len(data) <= 1024 * 1024,
            "Unexpected refusal specimen PACK size")
    return blocked, data


def exercise(old, new, nginx):
    _check_ports()
    require(old != new, "Release and candidate must be different local trees")
    _guest_parity(old, new)
    owner, reader = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)))
    payload = b"Established independent LFS specimen.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    with tempfile.TemporaryDirectory(prefix="rv-v017-lifecycle-") as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, single, multi = (work / "lfs", work / "standard", work / "single", work / "multi")
        for root in (lfs, standard, single, multi):
            root.mkdir(mode=0o700)
        single_tip, single_digest = _seed_source(single, 3141592601)
        starting_multi, multi_digest = _seed_source(multi, 3141592602)
        _git(standard, "init", "--object-format=sha1", "-b", "main", "-q")
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True, delta_enabled=True)
        repos = h.old / "repos"
        multi_repo = repos / (MULTI + ".git")
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-016", old, h.old, policy="fresh", lfs_policy="fresh", **args):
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
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, ORDINARY_BRANCH, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                _large_web(single_tip, (), rc, FIRST_TEXT)
                _exact_large(work, "original-single", dead, single_tip, single_digest, FIRST_TEXT)
                _refs(work, owner, {"main": starting_multi})
                _regular(work, "original", auth, regular_tip, pointer, payload, lfs_key)
            baseline = (_snapshot(h.data), _snapshot(lfs))
            mode_marker = (multi_repo / "config").read_bytes()
            root_names = {item.name for item in multi_repo.iterdir()}

            with h.ready("stage-017-off", new, h.old, policy="existing", **args):
                _regular(work, "before-branch", auth, regular_tip, pointer, payload, lfs_key)
                _large_web(single_tip, (), rc, FIRST_TEXT)
                _refs(work, owner, {"main": starting_multi})
                result = _http("/large/branches", cookie=oc, form=dict(csrf=ox, slug=MULTI,
                               source="main", tip=starting_multi.decode(), name=NESTED))
                require(result.status in (400, 403, 404, 409, 503),
                        "Flag-off release accepted an explicit named branch mutation")
                _refs(work, owner, {"main": starting_multi})

            with h.ready("active-017", new, h.old, policy="existing", branch_enabled=True, **args):
                _git(multi, "switch", "-c", NESTED)
                nested_tip = _commit(multi, "docs/note.txt", NESTED_TEXT)
                _git(multi, "-c", "pack.window=0", "push", MULTI_URL, NESTED, account=owner)
                require(_git(multi, "rev-parse", "HEAD^") == starting_multi, "Unexpected nested branch parent")
                _git(multi, "switch", "main")
                main_tip = _commit(multi, "docs/note.txt", MAIN_TEXT)
                _git(multi, "-c", "pack.window=0", "push", MULTI_URL, "main", account=owner)
                _assert_multi(work, "new", owner, oc, main_tip, nested_tip, multi_digest)
                _large_web(single_tip, (), rc, FIRST_TEXT)
                _regular(work, "branch-on", auth, regular_tip, pointer, payload, lfs_key)
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                for slug in (LARGE, MULTI):
                    _forms("/access", oc, ox, slug=slug, username=reader[0], level="none")
                require(_http(REPO_PAGE, cookie=rc).status == 404 and _http(LARGE_ADVERT, account=dead).status == 401,
                        "Scoped revocation did not take effect")
            require(_db_version(h.old) == 4 and (multi_repo / "config").read_bytes() == mode_marker
                    and {item.name for item in multi_repo.iterdir()} == root_names,
                    "Branch support introduced a new schema/config marker or persistent repo entry")
            frozen_multi = _snapshot(multi_repo)
            blocked, pack = _candidate(work, multi, main_tip)
            print("PASS 0.17 enabled: nested stock push + next main, 2 exact full clones", flush=True)

            with h.ready("rollback-016", old, h.old, policy="existing", **args):
                _deny_multi(owner, oc, main_tip, nested_tip, blocked, pack)
                require(_snapshot(multi_repo) == frozen_multi, "Old read or write changed the multi-branch repo")
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(LARGE_ADVERT, account=dead).status == 401
                        and _http(LARGE_REPO, cookie=rc).status == 404,
                        "Revoked PAT or ACL returned after rollback")
                _large_web(single_tip, (), oc, FIRST_TEXT)
                _exact_large(work, "rollback-single", owner, single_tip, single_digest, FIRST_TEXT)
                newer_single = _commit(single, "docs/note.txt", SINGLE_ROLLBACK)
                _git(single, "-c", "pack.window=0", "push", LARGE_URL, "main", account=owner)
                _exact_large(work, "rollback-single-write", owner, newer_single, single_digest, SINGLE_ROLLBACK)
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            require(_snapshot(multi_repo) == frozen_multi, "Exact 0.16 altered multi-branch Git data")
            print("PASS exact 0.16: multi repo closed for content and Git writes; single main still writable", flush=True)

            with h.ready("return-017-off", new, h.old, policy="existing", **args):
                _deny_multi(owner, oc, main_tip, nested_tip, blocked, pack)
                _large_web(newer_single, (single_tip,), oc, SINGLE_ROLLBACK)
                _regular(work, "return-off", auth, regular_tip, pointer, payload, lfs_key)
            require(_snapshot(multi_repo) == frozen_multi, "0.17 flag-off altered multi-branch Git data")

            with h.ready("return-017-on", new, h.old, policy="existing", branch_enabled=True, **args):
                _regular(work, "return-on", auth, regular_tip, pointer, payload, lfs_key)
                _assert_multi(work, "return", owner, oc, main_tip, nested_tip, multi_digest)
                _large_web(newer_single, (single_tip,), oc, SINGLE_ROLLBACK)
                _exact_large(work, "return-single", owner, newer_single, single_digest, SINGLE_ROLLBACK)
                require(_http(_multi_preview(NESTED, nested_tip), cookie=rc).status == 404
                        and _http(LARGE_ADVERT, account=dead).status == 401,
                        "Revoked browser or Git access unexpectedly returned")
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            require(_snapshot(multi_repo) == frozen_multi, "Returning current version mutated bare Git data")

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
        for index, version, enabled in ((2, "0.16", False), (3, "0.17", False), (4, "0.17", True),
                                        (5, "0.16", False), (6, "0.17", False), (7, "0.17", True)):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and b"RATTLE_STREAM014_READY" in log and b"RATTLE_LFS_READY" in log
                    and (b"RATTLE_BRANCH017_READY" in log) == enabled, "Unexpected startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: exact 0.16 -> 0.17 off/on -> exact 0.16 -> 0.17 off/on, same 3 volumes and schema4; "
          "single-main kept working, multi branch refused intact off/old; exact nested recovery, "
          "prior guest parity, retained sessions, revoked ACL/PAT, legacy TLS, LFS and ZIP")


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V016_APP", HERE / "fixtures" / "releases" / "0.16")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
