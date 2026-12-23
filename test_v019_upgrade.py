"""Offline v0.18 -> v0.19 downloads -> exact v0.18 -> v0.19.

Real stock Git, Nginx, and the shipped guests. Scratch directories stand in
for Docker mounts. HTTP fixtures and all services stay on loopback.
"""
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess as sp
import sys
import tempfile
from urllib.parse import urlencode
import zipfile

from unittest.mock import patch

import forge_auth
import persist_probe
from test_v09_upgrade import (
    FORGE_URL, Harness, ORIGIN_PORT, _check_ports, _commit, _db_version, _git,
    _headers, _http, _snapshot, require,
)
from test_v011_upgrade import _auth_demo
from test_v012_upgrade import request
from test_v015_upgrade import BLOB_SIZE, FIRST_TEXT, LARGE, LARGE_ADVERT, LEGACY_README, LFS_OBJECTS, ORDINARY_BRANCH, _forms, _regular, _token
from test_v016_upgrade import _runtime
from test_v017_upgrade import MULTI, MULTI_URL, NESTED, REPO_PAGE, _multi_preview, _refs, _seed_source
from test_v018_upgrade import _seed_owner

HERE = Path(__file__).resolve().parent
NESTED_TEXT = b"The private nested branch is downloadable byte-for-byte only in 0.19.\n"
ROLLBACK_TEXT = b"New 0.18 stock Git append after the rollback remains in the next download.\n"
UNRELATED = "revoked-reader"
ATTACHMENT = "model.step"
MAX_TEST_WIRE = 64 * 1024 * 1024
READY = b"RATTLE_DOWNLOAD019_READY raw_mib=32 zip_content_mib=56 zip_wire_mib=64"


def _guest_parity(old, new):
    require(_runtime(old, "0.18") == _runtime(new, "0.19"), "The prior native executables changed")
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


def _raw(branch, tip, path):
    return REPO_PAGE + "/large/raw?" + urlencode({"branch": branch, "tip": tip.decode("ascii"), "path": path})


def _archive(branch, tip):
    return REPO_PAGE + "/large/archive.zip?" + urlencode({"branch": branch, "tip": tip.decode("ascii")})


@contextlib.contextmanager
def _transfer(path, cookie, method="GET"):
    headers = _headers()
    headers.update(Cookie=cookie, Connection="close")
    conn = http.client.HTTPConnection("127.0.0.1", ORIGIN_PORT, timeout=30)
    try:
        conn.request(method, path, headers=headers)
        with conn.getresponse() as result, tempfile.TemporaryFile(mode="w+b") as output:
            size = 0
            while block := result.read(128 * 1024):
                size += len(block)
                require(size <= MAX_TEST_WIRE, "Unexpectedly large download in synthetic fixture")
                output.write(block)
            output.seek(0)
            yield result.status, result.headers, size, output
    finally:
        conn.close()


def _download_headers(status, headers, expected_media):
    require(status == 200 and headers.get("Content-Type") == expected_media
            and headers.get("Content-Disposition", "").startswith("attachment;")
            and "no-store" in headers.get("Cache-Control", "")
            and headers.get("X-Content-Type-Options") == "nosniff"
            and "sandbox" in headers.get("Content-Security-Policy", ""),
            "Download response missing private/no-store attachment protections")
    length = headers.get("Content-Length", "")
    require(length.isascii() and length.isdecimal(), "Missing exact bounded attachment length")
    exact = int(length)
    require(0 < exact <= MAX_TEST_WIRE, "Unreasonable attachment length")
    return exact


def _check_downloads(owner_cookie, viewer_cookie, main_tip, nested_tip, digest, text):
    nested_raw = _raw(NESTED, nested_tip, ATTACHMENT)
    nested_zip = _archive(NESTED, nested_tip)
    # Large raw and ZIP are really read, not only status probes. Exact hash is
    # computed incrementally; no endpoint input or disk writes to the live repo.
    with _transfer(nested_raw, viewer_cookie) as (status, headers, size, blob):
        raw_length = _download_headers(status, headers, "application/octet-stream")
        require(raw_length == size == BLOB_SIZE and hashlib.file_digest(blob, "sha256").digest() == digest,
                "Large raw download changed committed bytes")
    with _transfer(nested_zip, owner_cookie) as (status, headers, size, zipped):
        zip_length = _download_headers(status, headers, "application/zip")
        require(zip_length == size and size >= raw_length, "ZIP length mismatch")
        with zipfile.ZipFile(zipped) as archive:
            require(archive.testzip() is None and set(archive.namelist()) == {
                ATTACHMENT, "docs/", "docs/note.txt", "nested-only.txt",
            }, "Archive is not the selected tracked tree")
            require(archive.read("docs/note.txt") == text
                    and archive.read("nested-only.txt") == b"Present only on this nested branch.\n",
                    "Archive changed the selected branch's text")
            with archive.open(ATTACHMENT) as blob:
                require(hashlib.file_digest(blob, "sha256").digest() == digest, "ZIP changed the committed model")
    for path, mime, needed in ((nested_raw, "application/octet-stream", raw_length),
                               (nested_zip, "application/zip", zip_length)):
        with _transfer(path, viewer_cookie, "HEAD") as (status, headers, size, output):
            require(_download_headers(status, headers, mime) == needed and size == 0 and not output.read(1),
                    "HEAD sent bytes or a different length")
    raw_main = _http(_raw("main", main_tip, "docs/note.txt"), cookie=viewer_cookie)
    require(raw_main.status == 200 and raw_main.body == FIRST_TEXT,
            "Raw endpoint switched from selected main to the nested branch")
    require(_http(_raw("main", main_tip, "nested-only.txt"), cookie=viewer_cookie).status == 404,
            "Raw endpoint disclosed a file from a different branch")


def _check_restrictions(who, revoked_cookie, viewer_cookie, basic_pat, main_tip, nested_tip):
    valid = (_raw(NESTED, nested_tip, ATTACHMENT), _archive(NESTED, nested_tip))
    for url in valid:
        for response, statuses in (
            (_http(url), {403, 404}),
            (_http(url, account=basic_pat), {403, 404}),
            (_http(url, cookie=revoked_cookie), {403, 404}),
        ):
            require(response.status in statuses and not response.headers.get("Content-Disposition")
                    and nested_tip not in response.body and NESTED_TEXT.strip() not in response.body,
                    "Unauthorized response exposed a private attachment, ref, or data")
    require(_http(valid[0].replace(REPO_PAGE, "/r/" + who), cookie=viewer_cookie).status == 404,
            "A reader could use a different unregistered repository path")
    require(_http(_raw(NESTED, main_tip, ATTACHMENT), cookie=viewer_cookie).status == 409
            and _http(_archive(NESTED, main_tip), cookie=viewer_cookie).status == 409,
            "A well-formed pin from the wrong branch was accepted")
    require(_http(_raw(NESTED, nested_tip, "not-present.txt"), cookie=viewer_cookie).status == 404,
            "An absent tree path was fetched unexpectedly")


def _old_endpoints_absent(cookie, tip):
    for url in (_raw(NESTED, tip, ATTACHMENT), _archive(NESTED, tip)):
        response = _http(url, cookie=cookie)
        require(response.status == 404 and not response.headers.get("Content-Disposition"),
                "Exact 0.18 unexpectedly exposed a new 0.19 attachment route")


def _classic_git(work, label, owner, cookie, main_tip, branch_tip, digest, text):
    _refs(work, owner, {"main": main_tip, NESTED: branch_tip})
    folder = label + "-classic-branch"
    _git(work, "clone", "-q", "--branch", NESTED, MULTI_URL, folder, account=owner)
    clone = work / folder
    require(_git(clone, "rev-parse", "HEAD") == branch_tip and (clone / "docs" / "note.txt").read_bytes() == text,
            "Stock Git did not preserve the old branch tip/text")
    model = clone / ATTACHMENT
    with model.open("rb") as file:
        require(hashlib.file_digest(file, "sha256").digest() == digest and model.stat().st_size == BLOB_SIZE,
                "Stock Git changed the ordinary 20 MiB blob")
    _git(clone, "fsck", "--strict")
    response = _http(_multi_preview(NESTED, branch_tip), cookie=cookie)
    require(response.status == 200 and text.strip() in response.body, "Existing pinned browser preview changed")


def _metadata(h):
    return _snapshot(h.old / "repos"), _snapshot(h.old / "auth")


def exercise(old, new, nginx):
    _check_ports()
    require(old != new, "Release and candidate must be different local trees")
    _guest_parity(old, new)
    owner, reader, removed = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)),
                             (UNRELATED, secrets.token_urlsafe(27)))
    payload = b"Established independent rollback LFS specimen.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    with tempfile.TemporaryDirectory(prefix="rv-v019-lifecycle-") as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, native = (work / "lfs", work / "standard", work / "native")
        for root in (lfs, standard, native):
            root.mkdir(mode=0o700)
        main_tip, digest = _seed_source(native, 3141592602)
        _git(native, "switch", "-c", NESTED)
        (native / "nested-only.txt").write_bytes(b"Present only on this nested branch.\n")
        _git(native, "add", "nested-only.txt")
        origin_tip = _commit(native, "docs/note.txt", NESTED_TEXT)
        _git(standard, "init", "--object-format=sha1", "-b", "main", "-q")
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True,
                    delta_enabled=True, branch_enabled=True, thin_enabled=True)
        repo = h.old / "repos" / (MULTI + ".git")

        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-018", old, h.old, policy="fresh", lfs_policy="fresh", **args):
                _seed_owner(old, h.old, owner)
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                for slug in (MULTI, LARGE):
                    _forms("/repos", oc, ox, slug=slug)
                    _forms("/stream/enable", oc, ox, slug=slug)
                    _forms("/access", oc, ox, slug=slug, username=reader[0], level="viewer")
                _forms("/users", oc, ox, username=removed[0], password=removed[1], role="reader")
                deleted_cookie = _http("/login", form=dict(zip(("username", "password"), removed))).session_cookie()
                _forms("/access", oc, ox, slug=MULTI, username=removed[0], level="viewer")
                require(_http(REPO_PAGE, cookie=deleted_cookie).status == 200,
                        "Fixture revoked reader never had access")
                _forms("/access", oc, ox, slug=MULTI, username=removed[0], level="none")

                # Also retain an actual old revoked Git PAT alongside the
                # normal scoped PAT (which remains usable for regular Git).
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                require(_http(LARGE_ADVERT, account=dead).status == 401, "Old PAT was not revoked")

                _git(native, "-c", "pack.window=0", "push", MULTI_URL, "main", account=owner)
                _git(native, "-c", "pack.window=0", "push", MULTI_URL, NESTED, account=owner)
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, ORDINARY_BRANCH, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                _classic_git(work, "old", owner, rc, main_tip, origin_tip, digest, NESTED_TEXT)
                _regular(work, "old", auth, regular_tip, pointer, payload, lfs_key)
                _old_endpoints_absent(oc, origin_tip)
            baseline = (_snapshot(h.data), _snapshot(lfs))
            expected = _metadata(h)
            mode_marker = (repo / "config").read_bytes()
            root_names = {item.name for item in repo.iterdir()}

            with h.ready("upgrade-019", new, h.old, policy="existing", **args):
                _check_downloads(oc, rc, main_tip, origin_tip, digest, NESTED_TEXT)
                _check_restrictions(UNRELATED, deleted_cookie, rc, pat, main_tip, origin_tip)
                require(_metadata(h) == expected, "Downloads or denied requests altered auth/branch records")
                _classic_git(work, "current", owner, rc, main_tip, origin_tip, digest, NESTED_TEXT)
                _regular(work, "current", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(LARGE_ADVERT, account=dead).status == 401, "Revoked PAT returned after update")
            require(_metadata(h) == expected and (repo / "config").read_bytes() == mode_marker
                    and {item.name for item in repo.iterdir()} == root_names,
                    "New downloads changed bytes, ACL/PAT/session DB, or the repo layout")
            print("PASS 0.19 Raw/ZIP GET+HEAD: exact 20 MiB blob, pinned selected paths, unchanged Git/auth inventories", flush=True)

            with h.ready("rollback-018", old, h.old, policy="existing", **args):
                _old_endpoints_absent(oc, origin_tip)
                _classic_git(work, "rollback-read", owner, rc, main_tip, origin_tip, digest, NESTED_TEXT)
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(REPO_PAGE, cookie=deleted_cookie).status == 404
                        and _http(LARGE_ADVERT, account=dead).status == 401,
                        "Old ACL or PAT unexpectedly returned on rollback")
                require(_metadata(h) == expected, "Old read or restart changed persistent bytes")
                rollback_tip = _commit(native, "docs/note.txt", ROLLBACK_TEXT)
                _git(native, "-c", "pack.window=0", "push", MULTI_URL, NESTED, account=owner)
                _classic_git(work, "rollback-write", owner, rc, main_tip, rollback_tip, digest, ROLLBACK_TEXT)
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            after_rollback = _metadata(h)
            require(after_rollback[1] == expected[1], "Old Git fast-forward changed authentication records")
            print("PASS exact 0.18 rollback: endpoints absent, same read data, stock full-only branch append", flush=True)

            with h.ready("return-019", new, h.old, policy="existing", **args):
                _check_downloads(oc, rc, main_tip, rollback_tip, digest, ROLLBACK_TEXT)
                _check_restrictions(UNRELATED, deleted_cookie, rc, pat, main_tip, rollback_tip)
                old_raw, old_zip = (_http(_raw(NESTED, origin_tip, ATTACHMENT), cookie=rc),
                                    _http(_archive(NESTED, origin_tip), cookie=rc))
                require(old_raw.status == old_zip.status == 409
                        and not old_raw.headers.get("Content-Disposition")
                        and not old_zip.headers.get("Content-Disposition"), "A superseded old branch pin was accepted")
                _classic_git(work, "return", owner, rc, main_tip, rollback_tip, digest, ROLLBACK_TEXT)
                _regular(work, "return", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(LARGE_ADVERT, account=dead).status == 401, "Revoked PAT unexpectedly returned")
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            require(_metadata(h) == after_rollback, "Downloads after return mutated the repository or auth DB")

        require((_snapshot(h.data), _snapshot(lfs)) == baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes) == vol_ids
                and not any(h.new.iterdir()), "Version switches created or replaced a persistent volume")
        require(_db_version(h.old) == 4 and (repo / "config").read_bytes() == mode_marker,
                "Schema or repository format changed")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version in ((2, "0.18"), (3, "0.19"), (4, "0.18"), (5, "0.19")):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and (READY in log) == (version == "0.19") and b"RATTLE_THIN018_READY" in log
                    and b"RATTLE_BRANCH017_READY" in log and b"RATTLE_LFS_READY" in log,
                    "Unexpected executable startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), removed[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
                deleted_cookie.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: exact 0.18 -> 0.19 private Raw/ZIP -> exact 0.18 stock write -> 0.19; "
          "same 3 volumes/schema4, exact branch bytes and unchanged auth inventory, old sessions/revocations, "
          "guest parity, ordinary ZIP/LFS, legacy TLS")


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V018_APP", HERE / "fixtures" / "releases" / "0.18")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
