"""Offline v0.14 -> v0.15 -> v0.14 -> v0.15 using one scratch volume triple.

Uses actual Python services, Nginx, shipped Rattle guests and stock Git.
The inherited harness substitutes exact mount evidence for disposable local
paths and binds origin to loopback. This is not a Docker or public TLS test.
"""
import contextlib
import hashlib
import io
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
import zipfile

import forge_auth
import persist_probe
from test_v09_upgrade import (
    FORGE_URL, PROJECT, Harness, _check_ports, _clone_and_check, _commit,
    _db_version, _git, _http, _snapshot, require,
)
from test_v011_upgrade import PAT, _auth_demo, _verify_inherited
from test_v012_upgrade import request


HERE = Path(__file__).resolve().parent
LARGE = "retained-stream"
LARGE_REPO = "/r/" + LARGE
LARGE_URL = FORGE_URL.rsplit("/", 1)[0] + "/" + LARGE + ".git"
LARGE_ADVERT = f"/git/{LARGE}.git/info/refs?service=git-upload-pack"
LFS_OBJECTS = f"/git/{PROJECT}.git/info/lfs/objects/"
ORDINARY_BRANCH = "fixtures/retained"
LEGACY_README = b"An ordinary Forge Git source file.\n"
FIRST_TEXT = b"Original large-repository browser preview.\n"
NEW_TEXT = b"Text pushed under Forge v0.15.\n"
ROLLBACK_TEXT = b"Text pushed using original Forge v0.14 after rollback.\n"
BLOB_SIZE = 20 * 1024 * 1024


def _browse(view, tip, *, path=None, slug=LARGE):
    parts = {"view": view, "tip": tip.decode("ascii")}
    if path is not None:
        parts["path"] = path
    return "/r/" + slug + "/large?" + urlencode(parts)


def _forms(path, cookie, csrf, **fields):
    require(_http(path, cookie=cookie, form=dict(csrf=csrf, **fields)).status == 303,
            "Fixture form rejected at " + path)


def _token(owner_store, account, cookie, csrf):
    label = "Revocable large-repository fixture"
    result = _http("/tokens/issue", cookie=cookie, form=dict(
        csrf=csrf, slug=LARGE, scope="read", days="3", label=label))
    tokens = PAT.findall(result.body)
    require(result.status == 200 and len(tokens) == 1, "Large project PAT not issued")
    matching = [row["id"] for row in owner_store.list_pats(account[0]) if row["label"] == label]
    require(len(matching) == 1, "Large project PAT id missing")
    return (account[0], tokens[0].decode("ascii")), matching[0]


def _large_clone(work, label, owner, tip, digest, text):
    _git(work, "clone", "-q", LARGE_URL, label, account=owner)
    clone = work / label
    blob = clone / "model.step"
    with blob.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").digest() == digest, "Large Git clone changed blob bytes")
    require(blob.stat().st_size == BLOB_SIZE and _git(clone, "cat-file", "-t", "HEAD:model.step") == b"blob",
            "The 20 MiB object is no longer an ordinary native blob")
    require(_git(clone, "rev-parse", "HEAD") == tip and (clone / "docs" / "note.txt").read_bytes() == text,
            "Large Git clone changed native ref or text")
    _git(clone, "fsck", "--strict")


def _large_web(tip, ancestors, account_cookie, text):
    req = lambda url: _http(url, cookie=account_cookie)
    landing = req(LARGE_REPO)
    require(landing.status == 200 and b'id="large-tree"' in landing.body
            and b'model.step' in landing.body and b'docs' in landing.body,
            "New Large Git landing omits its real tree")
    root = req(_browse("tree", tip))
    require(root.status == 200 and b'id="large-tree"' in root.body and tip in root.body,
            "Pinned root tree fails or does not show the current tip")
    nested = req(_browse("tree", tip, path="docs"))
    require(nested.status == 200 and b'id="large-breadcrumbs"' in nested.body and b"note.txt" in nested.body,
            "Pinned nested tree not shown")
    preview = req(_browse("file", tip, path="docs/note.txt"))
    require(preview.status == 200 and b'id="large-file-preview"' in preview.body and text.strip() in preview.body,
            "Current pinned text content missing")
    model = req(_browse("file", tip, path="model.step"))
    require(model.status == 200 and b'id="large-file-size"' in model.body
            and b'id="large-file-preview"' not in model.body,
            "Large blob should expose metadata, not content")
    history = req(_browse("history", tip))
    require(history.status == 200 and b'id="large-history"' in history.body,
            "Pinned Large Git history missing")
    offsets = [history.body.find(b'title="' + value + b'"', history.body.index(b'id="large-history"'))
               for value in (tip, *ancestors)]
    require(offsets[0] >= 0 and offsets == sorted(set(offsets)),
            "Current or ancestor commit absent or misordered in Large Git history")


def _regular(work, label, auth, tip, pointer, payload, lfs_key):
    _verify_inherited(*auth)
    viewer, token = auth[2], auth[-1]
    require(request(LFS_OBJECTS + lfs_key, token) == (200, payload), "Existing LFS file did not survive")
    zip_path = f"/r/{PROJECT}/archive.zip?" + urlencode({"branch": ORDINARY_BRANCH, "oid": tip.decode("ascii")})
    response = _http(zip_path, cookie=viewer)
    require(response.status == 200, "Existing regular nested-branch ZIP unavailable")
    with zipfile.ZipFile(io.BytesIO(response.body)) as archive:
        require(archive.testzip() is None and archive.read("existing.txt") == LEGACY_README
                and archive.read("material.step") == pointer, "ZIP no longer preserves committed LFS pointer bytes")
    refs = _git(work, "ls-remote", "--refs", FORGE_URL, account=token).splitlines()
    require(tip + b"\trefs/heads/" + ORDINARY_BRANCH.encode("ascii") in refs
            and tip + b"\trefs/heads/main" in refs, "Regular Git refs did not survive")
    _clone_and_check(work, label + "-regular", token, tip, filename="existing.txt", content=LEGACY_README)


def exercise(old, new, nginx):
    _check_ports()
    owner = ("owner", secrets.token_urlsafe(27))
    reader = ("reader", secrets.token_urlsafe(27))
    payload = b"Original synthetic LFS object.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = (f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n").encode()
    require(old != new and "RATTLE_FORGE_READY version=0.14 " in (old / "pilot.py").read_text(),
            "Use the exact extracted 0.14 tree as RV_TEST_V014_APP")
    require("RATTLE_FORGE_READY version=0.15 " in (new / "pilot.py").read_text(),
            "Use the 0.15 tree as RV_TEST_NEW_APP")

    with tempfile.TemporaryDirectory(prefix="rv-v015-lifecycle-") as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs = work / "lfs"
        standard, native = work / "standard", work / "large"
        for root in (lfs, standard, native):
            root.mkdir(mode=0o700)
        for repo in (standard, native):
            _git(repo, "init", "--object-format=sha1", "-b", "main", "-q")

        # A stock Git ordinary graph distinguishable from either a compressible
        # tiny PACK or an LFS pointer. It never uses an external repository.
        model = random.Random(31415926).randbytes(BLOB_SIZE)
        digest = hashlib.sha256(model).digest()
        (native / "model.step").write_bytes(model)
        del model
        (native / "docs").mkdir()
        _git(native, "add", "model.step")
        origin_tip = _commit(native, "docs/note.txt", FIRST_TEXT)

        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in (h.data, h.old, lfs))
        mount_args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True)
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("seed-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("init-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-014", old, h.old, policy="fresh", lfs_policy="fresh", **mount_args):
                bootstrap = sp.run(
                    [sys.executable, "-B", "-c",
                     "import json,sys; from pathlib import Path;"
                     "from forge_auth import Store; Store(Path(sys.argv[1])/'auth').bootstrap(*json.load(sys.stdin))",
                     str(h.old)], cwd=old, input=json.dumps(owner).encode(), capture_output=True, timeout=20)
                require(not bootstrap.returncode, "Original 0.14 owner bootstrap failed")
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                _forms("/repos", oc, ox, slug=LARGE)
                _forms("/stream/enable", oc, ox, slug=LARGE)
                _forms("/access", oc, ox, slug=LARGE, username=reader[0], level="viewer")
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _git(native, "-c", "pack.window=0", "push", LARGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, ORDINARY_BRANCH, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                _large_clone(work, "original-large", dead, origin_tip, digest, FIRST_TEXT)
                _regular(work, "original", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(_browse("history", origin_tip), cookie=oc).status == 404,
                        "Fixture old image unexpectedly already provides new browse route")
            data_baseline, lfs_baseline = _snapshot(h.data), _snapshot(lfs)
            original_repos = _snapshot(h.old / "repos")

            with h.ready("upgrade-015", new, h.old, policy="existing", **mount_args):
                _regular(work, "upgrade", auth, regular_tip, pointer, payload, lfs_key)
                _large_web(origin_tip, (), oc, FIRST_TEXT)
                _large_web(origin_tip, (), rc, FIRST_TEXT)
                require(_http(_browse("tree", origin_tip), account=dead).status == 403,
                        "Git Basic PAT unexpectedly authorizes private HTML")
                require(_http(_browse("tree", origin_tip, slug=PROJECT), cookie=oc).status == 404,
                        "New Large Git view accepted a normal repository")
                require(_snapshot(h.old / "repos") == original_repos, "Read-only browsing mutated Git storage")
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                require(_http(LARGE_ADVERT, account=dead).status == 401, "Unrevoked Large Git PAT")
                _forms("/access", oc, ox, slug=LARGE, username=reader[0], level="none")
                require(_http(_browse("file", origin_tip, path="docs/note.txt"), cookie=rc).status == 404,
                        "Revoked repo ACL still permits file preview")
                new_tip = _commit(native, "docs/note.txt", NEW_TEXT)
                _git(native, "-c", "pack.window=0", "push", LARGE_URL, "main", account=owner)
                require(_http(_browse("history", origin_tip), cookie=oc).status == 409,
                        "Stale pin accepted after fast-forward")
                _large_web(new_tip, (origin_tip,), oc, NEW_TEXT)
                _large_clone(work, "upgraded-large", owner, new_tip, digest, NEW_TEXT)
            require(_db_version(h.old) == 4, "0.15 silently changed the SQLite version")

            with h.ready("rollback-014", old, h.old, policy="existing", **mount_args):
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(LARGE_ADVERT, account=dead).status == 401, "Revoked PAT returned after 0.14 rollback")
                require(_http(LARGE_REPO, cookie=rc).status == 404, "Revoked ACL returned after 0.14 rollback")
                page = _http(LARGE_REPO, cookie=oc)
                require(page.status == 200 and new_tip in page.body and b'id="large-tree"' not in page.body
                        and _http(_browse("tree", new_tip), cookie=oc).status == 404,
                        "Old 0.14 landing no longer works or exposes a 0.15 browse route")
                _large_clone(work, "rollback-large", owner, new_tip, digest, NEW_TEXT)
                rollback_tip = _commit(native, "docs/note.txt", ROLLBACK_TEXT)
                _git(native, "-c", "pack.window=0", "push", LARGE_URL, "main", account=owner)
                require(_git(work, "ls-remote", LARGE_URL, "refs/heads/main", account=owner)
                        == rollback_tip + b"\trefs/heads/main", "0.14 rollback did not accept a normal Large Git write")
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            repos_after_rollback = _snapshot(h.old / "repos")

            with h.ready("return-015", new, h.old, policy="existing", **mount_args):
                _regular(work, "return", auth, regular_tip, pointer, payload, lfs_key)
                _large_web(rollback_tip, (new_tip, origin_tip), oc, ROLLBACK_TEXT)
                _large_clone(work, "return-large", owner, rollback_tip, digest, ROLLBACK_TEXT)
                require(_http(_browse("tree", new_tip), cookie=oc).status == 409, "Returned version accepted a stale pin")
                require(_http(_browse("history", rollback_tip), cookie=rc).status == 404
                        and _http(LARGE_ADVERT, account=dead).status == 401,
                        "Revoked browser or Git access unexpectedly returned")
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            require(_snapshot(h.old / "repos") == repos_after_rollback, "Return on unchanged repos mutated Git storage")
        require(_snapshot(h.data) == data_baseline and _snapshot(lfs) == lfs_baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in (h.data, h.old, lfs)) == vol_ids
                and not any(h.new.iterdir()), "Version switches created or replaced a persistent volume")
        require(_db_version(h.old) == 4, "Restarts changed schema4")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version in ((2, "0.14"), (3, "0.15"), (4, "0.14"), (5, "0.15")):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and b"RATTLE_STREAM014_READY" in log and b"RATTLE_LFS_READY" in log,
                    "Unexpected executable startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: active 0.14 -> 0.15 -> 0.14 -> 0.15, same schema4 and three volumes; "
          "native 20 MiB Git push/clone/fsck and new pinned tree/text/history; "
          "retained sessions, revoked ACL/PAT, legacy TLS, regular refs, LFS and ZIP")


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V014_APP", HERE / "fixtures" / "releases" / "0.14")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
