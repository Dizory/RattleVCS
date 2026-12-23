"""Authenticated source ZIP acceptance over disposable loopback HTTP + stock Git."""
from contextlib import contextmanager
import hashlib
from html.parser import HTMLParser
from io import BytesIO
from pathlib import Path
import socket
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit
import zipfile

import forge_auth
import forge_git
import forge_lfs_store
import forge_source_archive as archives
from forge_server import make_server
from test_forge_roundtrip import Client, ORIGIN, basic, commit, git, log_in

SLUG = "synthetic-project"
OTHER = "other-project"
BRANCH = "feature/cam/check"
PASSWORD = "disposable source archive account secret"
LFS_DATA = b"Synthetic hydrated LFS data; it must not replace the pointer in ZIP.\x00"
LFS_OID = hashlib.sha256(LFS_DATA).hexdigest()
POINTER = f"version https://git-lfs.github.com/spec/v1\noid sha256:{LFS_OID}\nsize {len(LFS_DATA)}\n".encode()
PAYLOAD = {
    ".gitattributes": b"*.cad filter=lfs diff=lfs merge=lfs -text\n",
    "README.md": "Тестовый текст.\r\nСохранить байты без изменений.\r\n".encode(),
    "nested/данные.bin": bytes(range(256)) + b"\x00\xff\x00",
    "nested/empty.txt": b"",
    "nested/models/demo.cad": POINTER,
    "scripts/check.sh": b"#!/bin/sh\nprintf '%s\\n' 'synthetic fixture'\n",
}


@contextmanager
def _running(root, lfs):
    server = make_server(root, ("127.0.0.1", 0), ORIGIN, lfs=lfs)
    loop = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    loop.start()
    try:
        yield Client(server.server_address[1]), server
    finally:
        server.shutdown()
        loop.join(timeout=10)
        server.server_close()
        assert not loop.is_alive(), "Disposable loopback server did not stop"


class ArchiveMarkup(HTMLParser):
    def __init__(self, value):
        super().__init__()
        self.link = None
        self.label = ""
        self._active = False
        self.feed(value.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("id") == "source-archive-link":
            if self.link is not None:
                raise AssertionError("Multiple source archive links")
            self._active = True
            self.link = attrs

    def handle_endtag(self, tag):
        if tag == "a":
            self._active = False

    def handle_data(self, value):
        if self._active:
            self.label += value


class SourceArchiveHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="rv-test-source-archive-http-")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        root = self.work / "forge"
        root.mkdir(mode=0o700)
        lfs_root = self.work / "lfs"
        lfs_root.mkdir(mode=0o700)
        self.auth = forge_auth.Store(root / "auth")
        self.auth.bootstrap("owner", PASSWORD)
        self.auth.add_user("viewer", PASSWORD, "reader")
        self.auth.add_user("unrelated", PASSWORD, "writer")
        for slug in (SLUG, OTHER):
            self.auth.register_repo(slug)
            forge_git.create(root, slug)
        self.auth.grant(SLUG, "viewer", "viewer")
        self.auth.grant(OTHER, "unrelated", "contributor")
        self.objects = forge_lfs_store.LFSStore.initialize(lfs_root, free_floor=0)
        self.objects.upload(SLUG, LFS_OID, len(LFS_DATA), BytesIO(LFS_DATA))
        context = _running(root, self.objects)
        self.http, self.server = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.owner_account = ("owner", PASSWORD)
        self.owner = log_in(self.http, *self.owner_account)
        self.viewer = log_in(self.http, "viewer", PASSWORD)
        self.unrelated = log_in(self.http, "unrelated", PASSWORD)
        self.local = self.work / "stock-worktree"
        self.local.mkdir(mode=0o700)
        git(self.local, "init", "--object-format=sha1", "-b", "main", "-q")
        self.main_oid = commit(self.local, "main-only.txt", b"Keep out of the selected branch.\n")
        self.url = self.http.git_url(SLUG)
        git(self.local, "push", self.url, "main", account=self.owner_account)
        # Reuse the stock Git main commit as an ancestor but remove its unrelated
        # path to exercise exact snapshot content rather than worktree archiving.
        git(self.local, "switch", "-c", BRANCH)
        (self.local / "main-only.txt").unlink()
        for name, value in PAYLOAD.items():
            path = self.local / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value)
        (self.local / "scripts/check.sh").chmod(0o755)
        git(self.local, "add", "-A")
        git(self.local, "-c", "user.name=Archive Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "Selected synthetic branch")
        self.oid = git(self.local, "rev-parse", "HEAD").decode("ascii")
        git(self.local, "push", self.url, BRANCH, account=self.owner_account)

    def path(self, branch=BRANCH, oid=None, slug=SLUG):
        if oid is None:
            oid = self.oid
        return f"/r/{slug}/archive.zip?" + urlencode({"branch": branch, "oid": oid})

    def assert_zip_headers(self, response, oid=None):
        oid = self.oid if oid is None else oid
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers.get("Content-Type"), "application/zip")
        self.assertEqual(response.headers.get("Content-Disposition"), f'attachment; filename="{SLUG}-{oid[:12]}.zip"')
        self.assertIn("private", response.headers.get("Cache-Control", ""))
        self.assertIn("no-store", response.headers.get("Cache-Control", ""))
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertNotIn("Set-Cookie", response.headers)

    def assert_denied(self, response, expected):
        self.assertEqual(response.status, expected)
        self.assertNotEqual(response.headers.get("Content-Type"), "application/zip")
        self.assertIsNone(response.headers.get("Content-Disposition"))
        self.assertFalse(response.body.startswith(b"PK\x03\x04"))

    def _raw_head(self, path, cookie):
        req = (f"HEAD {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
               f"Cookie: {cookie}\r\nConnection: close\r\n\r\n").encode("ascii")
        with socket.create_connection(("127.0.0.1", self.http.port), timeout=10) as sock:
            sock.sendall(req)
            with sock.makefile("rb") as stream:
                return stream.read(1024 * 1024)

    def test_selected_branch_code_link_and_byte_exact_zip_for_owner_and_viewer(self):
        code_url = f"/r/{SLUG}?" + urlencode({"branch": BRANCH})
        for cookie in (self.owner, self.viewer):
            page = self.http.get(code_url, cookie=cookie)
            self.assertEqual(page.status, 200)
            link = ArchiveMarkup(page.body)
            self.assertIsNotNone(link.link, "Code view omitted the archive link for a valid current tip")
            self.assertIn("ZIP", link.label)
            target = urlsplit(link.link["href"])
            self.assertEqual((target.scheme, target.netloc, target.path, target.fragment),
                             ("", "", f"/r/{SLUG}/archive.zip", ""))
            self.assertEqual(parse_qs(target.query, strict_parsing=True),
                             {"branch": [BRANCH], "oid": [self.oid]})
            result = self.http.get(link.link["href"], cookie=cookie)
            self.assert_zip_headers(result)
            self.assertEqual(int(result.headers["Content-Length"]), len(result.body))
            with zipfile.ZipFile(BytesIO(result.body)) as archive:
                self.assertIsNone(archive.testzip())
                expected_dirs = {"nested/", "nested/models/", "scripts/"}
                self.assertEqual(set(archive.namelist()), set(PAYLOAD) | expected_dirs)
                for name, content in PAYLOAD.items():
                    info = archive.getinfo(name)
                    self.assertEqual(info.create_system, 3)
                    self.assertEqual(info.external_attr >> 16,
                                     stat.S_IFREG | (0o755 if name.endswith(".sh") else 0o644))
                    self.assertEqual(archive.read(info), content)
                for name in expected_dirs:
                    info = archive.getinfo(name)
                    self.assertTrue(info.is_dir())
                    self.assertEqual(info.external_attr >> 16, stat.S_IFDIR | 0o755)
                self.assertEqual(archive.read("nested/models/demo.cad"), POINTER)
                self.assertNotEqual(archive.read("nested/models/demo.cad"), LFS_DATA)
        self.assertEqual(self.objects.size(SLUG, LFS_OID), len(LFS_DATA))
        head = self.http.call("HEAD", self.path(), cookie=self.viewer)
        self.assert_zip_headers(head)
        self.assertEqual(int(head.headers["Content-Length"]), len(result.body))
        self.assertEqual(head.body, b"")
        raw_headers, divider, raw_body = self._raw_head(self.path(), self.viewer).partition(b"\r\n\r\n")
        self.assertEqual(divider, b"\r\n\r\n")
        self.assertTrue(raw_headers.startswith(b"HTTP/1.1 200"))
        self.assertEqual(raw_body, b"", "HEAD sent archive bytes on the wire")

    def test_no_archive_metadata_or_build_for_anonymous_basic_unrelated_and_revoked(self):
        route = self.path()
        with patch.object(archives, "build", side_effect=AssertionError("archive build ran before authorization")) as build:
            self.assert_denied(self.http.get(route), 403)
            self.assert_denied(self.http.get(route, headers={"Authorization": basic(*self.owner_account)}), 403)
            self.assert_denied(self.http.get(route, cookie=self.unrelated), 404)
            self.assert_denied(self.http.get(f"/r/{SLUG}", cookie=self.unrelated), 404)
            self.auth.grant(SLUG, "viewer", "none")
            self.assert_denied(self.http.get(route, cookie=self.viewer), 404)
            self.assert_denied(self.http.call("HEAD", route, cookie=self.viewer), 404)
            build.assert_not_called()

    def test_old_or_unrelated_git_oid_is_not_retrievable_as_archive(self):
        current = self.path()
        self.assert_denied(self.http.get(self.path(oid=self.main_oid.decode()), cookie=self.owner), 409)
        self.assert_denied(self.http.get(self.path(branch="feature/nonexistent"), cookie=self.viewer), 404)
        self.assert_denied(self.http.get(current + "&oid=" + self.oid, cookie=self.viewer), 400)
        self.assert_denied(self.http.get(self.path(oid="0" * 40), cookie=self.viewer), 400)
        self.assert_denied(self.http.get(f"/r/{SLUG}/archive.zip", cookie=self.viewer), 400)
        self.assert_denied(self.http.post(current, {}, cookie=self.viewer), 404)
        moved = commit(self.local, "latest.txt", b"New selected branch tip.\n").decode()
        git(self.local, "push", self.url, BRANCH, account=self.owner_account)
        self.assert_denied(self.http.get(current, cookie=self.viewer), 409)
        refreshed = self.http.get(f"/r/{SLUG}?" + urlencode({"branch": BRANCH}), cookie=self.viewer)
        link = ArchiveMarkup(refreshed.body)
        self.assertEqual(parse_qs(urlsplit(link.link["href"]).query), {"branch": [BRANCH], "oid": [moved]})
        reply = self.http.get(link.link["href"], cookie=self.viewer)
        self.assert_zip_headers(reply, oid=moved)
        with zipfile.ZipFile(BytesIO(reply.body)) as other:
            self.assertEqual(other.read("latest.txt"), b"New selected branch tip.\n")

    def test_rechecks_branch_pin_after_build_before_response(self):
        real_build = archives.build
        real_transaction = self.server.transaction
        new_tip = commit(self.local, "raced-tip.txt", b"Stock Git moves the source after the ZIP build.\n").decode()
        built = []
        moved = False

        def mark_build(*args):
            result = real_build(*args)
            built.append(result)
            return result

        @contextmanager
        def interleave_next_ref_update(*args, **kwargs):
            nonlocal moved
            with real_transaction(*args, **kwargs):
                yield
            if built and not moved:
                # The first route guard has released its repo lock. Exercise
                # normal stock Git push before the second response guard,
                # not a raw edit to a bare ref or a timing-dependent sleep.
                moved = True
                git(self.local, "push", self.url, BRANCH, account=self.owner_account)

        with patch.object(archives, "build", side_effect=mark_build), \
                patch.object(self.server, "transaction", side_effect=interleave_next_ref_update):
            refused = self.http.get(self.path(), cookie=self.viewer)
        self.assertTrue(moved)
        self.assert_denied(refused, 409)
        self.assertEqual(len(built), 1)
        self.assertTrue(built[0].file.closed)
        self.assert_zip_headers(self.http.get(self.path(oid=new_tip), cookie=self.viewer), oid=new_tip)

    def test_build_budgets_and_concurrency_failure_have_no_partial_zip(self):
        with patch.object(archives, "MAX_FILES", 1):
            self.assert_denied(self.http.get(self.path(), cookie=self.owner), 413)
        with patch.object(archives, "MAX_ARCHIVE_BYTES", 128):
            self.assert_denied(self.http.get(self.path(), cookie=self.owner), 413)
        self.assertTrue(self.server.archives.acquire(False))
        self.assertTrue(self.server.archives.acquire(False))
        try:
            self.assert_denied(self.http.get(self.path(), cookie=self.owner), 429)
        finally:
            self.server.archives.release()
            self.server.archives.release()
        self.assert_zip_headers(self.http.get(self.path(), cookie=self.owner))

    def test_rechecks_live_permissions_after_build_and_closes_private_archive(self):
        real_build = archives.build
        ready = []

        def revoke_before_response(*args):
            built = real_build(*args)
            ready.append(built)
            # Deterministic fixture boundary: SQLite ACL changes once a genuine
            # Rattle ZIP has completed, while the route has not sent headers.
            self.auth.grant(SLUG, "viewer", "none")
            return built

        with patch.object(archives, "build", side_effect=revoke_before_response):
            response = self.http.get(self.path(), cookie=self.viewer)
        self.assert_denied(response, 404)
        self.assertEqual(len(ready), 1)
        self.assertTrue(ready[0].file.closed)
        self.assert_zip_headers(self.http.get(self.path(), cookie=self.owner))


if __name__ == "__main__":
    unittest.main()
