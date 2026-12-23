"""Offline stock-Git/loopback Nginx 0.22 -> 0.23 import -> 0.22 -> 0.23."""

import contextlib
import hashlib
import os
from pathlib import Path
import random
import runpy
import secrets
import sqlite3
import tempfile
from urllib.parse import urlencode
from unittest.mock import patch
import zipfile

import forge_auth
import persist_probe
from test_v09_upgrade import Harness, FORGE_URL, PROJECT, _check_ports, _commit, _db_version, _git, _http, _snapshot, require
from test_v011_upgrade import _auth_demo
from test_v012_upgrade import request
from test_v015_upgrade import LEGACY_README, LFS_OBJECTS, ORDINARY_BRANCH, _forms, _regular
from test_v016_upgrade import _runtime
from test_v018_upgrade import _seed_owner
from test_v019_upgrade import _download_headers, _transfer
from test_v020_upgrade import HISTORY, HISTORY_PATH, HISTORY_URL, HISTORY_PAGE, PROFILE_FORM
from test_v021_upgrade import REGULAR_PR_BRANCH, ORDINARY_COMMENT, _comment, _number, _ordinary_pr, _token
from test_v022_upgrade import _remote, _stock_failure, ACTIVATE, TAG, TAG_REF, TAG_READY

HERE = Path(__file__).resolve().parent
PREFLIGHT = runpy.run_path(str(HERE / "preflight-downgrade023.py"))
BRANCH = "fixtures/after-import"
BRANCH_REF = "refs/heads/" + BRANCH
MAIN = "refs/heads/main"
MODEL = "fixture.step"
NOTE = "rollback-note.txt"
LATEST = b"Ordinary stock Git fast-forward written by the old service.\n"
EXPECTED_COUNT = 399
CLASSIC = "unmarked-import-control"
CLASSIC_URL = FORGE_URL.rsplit("/", 1)[0] + "/" + CLASSIC + ".git"
CLASSIC_TEXT = b"Unmarked Large Git remains functional and retains its previous size ceiling.\n"


def _guest_parity(old, new):
    require(_runtime(old, "0.22") == _runtime(new, "0.23"), "Prior native executables changed")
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


def _preflight(root):
    before = _snapshot(root)
    PREFLIGHT["check"](root, uid=os.geteuid(), verify_mount=lambda path: require(path == root, "Unexpected mount"))
    require(_snapshot(root) == before, "Downgrade gate touched existing working volumes")


def _seed_import(cwd):
    # A stock Git commit with 397 distinct blobs and one tree. The fixture
    # isn't counted using the submitted pack header or application claims.
    _git(cwd, "init", "--object-format=sha1", "-b", "main", "-q")
    data = random.Random(31415926023).randbytes(8 * 1024 * 1024)
    (cwd / MODEL).write_bytes(data)
    for index in range(396):
        (cwd / f"part-{index:03d}.txt").write_text(f"Unique synthetic CAM part {index}.\n", encoding="ascii")
    _git(cwd, "add", "--all")
    _git(cwd, "-c", "user.name=Forge test", "-c", "user.email=fixture@example.invalid",
         "commit", "-qm", "Import a synthetic project with 397 distinct files")
    tip = _git(cwd, "rev-parse", "HEAD")
    ids = {row.split()[0] for row in _git(cwd, "rev-list", "--objects", "--all").splitlines()}
    require(len(ids) == EXPECTED_COUNT, "Fixture does not really contain 399 reachable objects")
    _git(cwd, "fsck", "--strict")
    return tip, ids, hashlib.sha256(data).digest()


def _cloned(work, label, owner, wanted, original_ids, digest, *, extra, checked_out):
    clone = work / label
    _git(work, "clone", "-q", HISTORY_URL, str(clone), account=owner)
    require(_git(clone, "rev-parse", "HEAD") == checked_out
            and _git(clone, "rev-parse", TAG_REF) == wanted[TAG_REF],
            "Imported Git HEAD or immutable tag changed")
    if BRANCH_REF in wanted:
        require(_git(clone, "rev-parse", "refs/remotes/origin/" + BRANCH) == wanted[BRANCH_REF],
                "Nested branch added by old Forge vanished after switching versions")
    else:
        require(not _git(clone, "branch", "-r", "--list", "*/" + BRANCH), "Unexpected nested branch")
    ids = {row.split()[0] for row in _git(clone, "rev-list", "--objects", "--all").splitlines()}
    require(original_ids <= ids and len(ids) == EXPECTED_COUNT + extra,
            "Stock Git did not preserve the exact imported reachable object inventory")
    require((clone / MODEL).stat().st_size == 8 * 1024 * 1024
            and (clone / "part-395.txt").read_bytes() == b"Unique synthetic CAM part 395.\n",
            "Imported project tree did not match stock Git")
    with (clone / MODEL).open("rb") as model:
        require(hashlib.file_digest(model, "sha256").digest() == digest, "Git changed the imported 8 MiB model")
    if extra:
        require((clone / NOTE).read_bytes() == LATEST, "Old-version stock append is missing")
    _git(clone, "fsck", "--strict")
    return clone


def _web(owner_cookie, revoked_cookie, tip, digest, *, full_archive):
    taglist = _http(HISTORY_PAGE + "/large-tags", cookie=owner_cookie)
    require(taglist.status == 200 and TAG.encode() in taglist.body and tip in taglist.body,
            "Previously shipped immutable tag listing changed")
    pin = dict(branch="main", tip=tip.decode("ascii"))
    route = HISTORY_PAGE + "/large/raw?" + urlencode({**pin, "path": MODEL})
    with _transfer(route, owner_cookie, "HEAD") as (status, headers, size, _):
        require(_download_headers(status, headers, "application/octet-stream") == 8 * 1024 * 1024
                and size == 0, "Large raw route HEAD did not match the model")
    with _transfer(route, revoked_cookie, "HEAD") as (status, _, size, _):
        require(status == 404 and size == 0, "Revoked session still has raw file access")
    if full_archive:
        with _transfer(HISTORY_PAGE + "/large/archive.zip?" + urlencode(pin), owner_cookie) as (
                status, headers, size, output):
            require(_download_headers(status, headers, "application/zip") == size,
                    "Large ZIP failed on stock imported objects")
            with zipfile.ZipFile(output) as archive:
                require(len(archive.namelist()) == 397 and archive.testzip() is None,
                        "ZIP did not preserve all project files")
                with archive.open(MODEL) as stream:
                    require(hashlib.file_digest(stream, "sha256").digest() == digest,
                            "ZIP model did not match stock Git")



def exercise(old, new, nginx):
    _check_ports()
    require(old != new, "Release and candidate must be different local trees")
    _guest_parity(old, new)
    owner, reader = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)))
    payload = b"Established independent LFS fixture for Forge rollback.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    parent = os.environ.get("RV_TEST_IMPORT_WORKDIR")
    with tempfile.TemporaryDirectory(prefix="rv-v023-lifecycle-", dir=parent) as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, native, classic = (work / n for n in ("lfs", "standard", "native", "classic"))
        for path in (lfs, standard, native, classic):
            path.mkdir(mode=0o700)
        tip, ids, model_digest = _seed_import(native)
        for repo in (standard, classic):
            _git(repo, "init", "--object-format=sha1", "-b", "main", "-q")
        classic_tip = _commit(classic, "initial.txt", CLASSIC_TEXT)
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        _git(standard, "switch", "-c", REGULAR_PR_BRANCH)
        _commit(standard, "proposal.txt", b"Existing ordinary PR with preserved history.\n")
        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True,
                    delta_enabled=True, branch_enabled=True, thin_enabled=True,
                    history_enabled=True, large_pr_enabled=True, large_tags_enabled=True)
        repos = h.old / "repos"
        imported_repo, classic_repo = (repos / (slug + ".git") for slug in (HISTORY, CLASSIC))
        preserve = {MAIN: tip, TAG_REF: tip}
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-022", old, h.old, policy="fresh", lfs_policy="fresh", **args):
                _seed_owner(old, h.old, owner)
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                for slug in (HISTORY, CLASSIC):
                    _forms("/repos", oc, ox, slug=slug)
                    _forms("/stream/enable", oc, ox, slug=slug)
                    _forms("/access", oc, ox, slug=slug, username=reader[0], level="viewer")
                _forms(PROFILE_FORM, oc, ox, slug=HISTORY, confirm="extended")
                _forms(ACTIVATE, oc, ox, slug=HISTORY, confirm="tags")
                for branch in ("main", ORDINARY_BRANCH, REGULAR_PR_BRANCH):
                    _git(standard, "push", FORGE_URL, branch, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                reg = _number(PROJECT, oc, ox, REGULAR_PR_BRANCH, "Old ordinary PR")
                _comment(PROJECT, reg, rc, rx, ORDINARY_COMMENT)
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _remote(work, HISTORY_URL, dead, {})
                _regular(work, "old", auth, regular_tip, pointer, payload, lfs_key)
                _ordinary_pr(reg, rc)
                _stock_failure(native, owner, "-c", "pack.window=0", "push", HISTORY_URL, "main")
                _remote(work, HISTORY_URL, owner, {})
            baseline = (_snapshot(h.data), _snapshot(lfs))
            expected_profiles = tuple((p / "config").read_bytes() for p in (imported_repo, classic_repo))
            before = tuple(_snapshot(p) for p in (imported_repo, classic_repo))
            _preflight(h.old)
            with h.ready("stage-023-off", new, h.old, policy="existing", **args):
                _stock_failure(native, owner, "-c", "pack.window=0", "push", HISTORY_URL, "main")
                _remote(work, HISTORY_URL, owner, {})
                require(tuple(_snapshot(p) for p in (imported_repo, classic_repo)) == before,
                        "Disabled import changed the working repository")
            with h.ready("active-023", new, h.old, policy="existing", import_enabled=True, **args):
                _stock_failure(native, owner, "-c", "pack.window=0", "push", CLASSIC_URL, "main")
                require(_snapshot(classic_repo) == before[1], "Import affected the not opted-in Large profile")
                _git(classic, "push", CLASSIC_URL, "main", account=owner)
                _remote(work, CLASSIC_URL, owner, {MAIN: classic_tip})
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, "main", account=owner)
                _git(native, "tag", TAG, tip.decode("ascii"))
                _git(native, "push", HISTORY_URL, TAG_REF, account=owner)
                _remote(work, HISTORY_URL, owner, preserve)
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                _forms("/access", oc, ox, slug=HISTORY, username=reader[0], level="none")
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401,
                        "Operation widened revoked access")
                _web(oc, rc, tip, model_digest, full_archive=True)
                _cloned(work, "imported-new", owner, preserve, ids, model_digest, extra=0, checked_out=tip)
            require(_db_version(h.old) == 4 and
                    tuple((p / "config").read_bytes() for p in (imported_repo, classic_repo)) == expected_profiles,
                    "Import changed schema or profile marker")
            imported_state = _snapshot(imported_repo)
            _preflight(h.old)
            print("PASS exact .22 and .23 flag-off reject giant send; .23 opt-in stock Git imports 399 authentic reachable objects", flush=True)

            with h.ready("rollback-022", old, h.old, policy="existing", **args):
                _remote(work, HISTORY_URL, owner, preserve)
                clone = _cloned(work, "imported-old", owner, preserve, ids, model_digest, extra=0, checked_out=tip)
                require(_snapshot(imported_repo) == imported_state, "Old Git reads changed the imported contents or metadata")
                append = _commit(clone, NOTE, LATEST)
                _git(clone, "-c", "pack.window=0", "push", "origin", "main", account=owner)
                _git(clone, "branch", BRANCH)
                _git(clone, "push", "origin", BRANCH, account=owner)
                preserve.update({MAIN: append, BRANCH_REF: append})
                _remote(work, HISTORY_URL, owner, preserve)
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                _ordinary_pr(reg, rc)
                _remote(work, CLASSIC_URL, owner, {MAIN: classic_tip})
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401
                        and _http(HISTORY_PAGE, cookie=rc).status == 404, "Old service restored revoked access")
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)

            _preflight(h.old)
            final_state = _snapshot(imported_repo)
            with h.ready("return-023-off", new, h.old, policy="existing", **args):
                _remote(work, HISTORY_URL, owner, preserve)
                _cloned(work, "imported-returned", owner, preserve, ids, model_digest, extra=3, checked_out=append)
                _regular(work, "return", auth, regular_tip, pointer, payload, lfs_key)
                _ordinary_pr(reg, rc)
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401
                        and _http(HISTORY_PAGE, cookie=rc).status == 404, "Returning service restored revoked access")
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            require(_snapshot(imported_repo) == final_state, "Read-only return changed old appended Git content")
        require((_snapshot(h.data), _snapshot(lfs)) == baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes) == vol_ids
                and not any(h.new.iterdir()), "Version switches replaced a persistent volume")
        require(_db_version(h.old) == 4 and
                tuple((p / "config").read_bytes() for p in (imported_repo, classic_repo)) == expected_profiles,
                "Schema or profile marker changed")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version, enabled in ((2, "0.22", False), (3, "0.23", False), (4, "0.23", True),
                                        (5, "0.22", False), (6, "0.23", False)):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and (b"RATTLE_IMPORT023_READY" in log) == enabled and TAG_READY in log
                    and b"RATTLE_LARGEPR021_READY" in log and b"RATTLE_BRANCH017_READY" in log
                    and b"RATTLE_LFS_READY" in log, "Unexpected executable startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: exact 0.22 -> 0.23 399 objects with 8 MiB ordinary blob -> read-only gate -> exact 0.22 "
          "stock clone/fsck + three-object FF and nested branch -> 0.23 import-off stock clone/fsck; "
          "immutable tag, flags and profile unchanged, revoked ACL/PAT, old PR/ZIP/LFS/TLS/auth retained", flush=True)


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V022_APP", HERE / "fixtures" / "releases" / "0.22")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
