"""Private 0.19 HTTP attachment fixtures with real Forge auth and Rattle objects."""
from contextlib import contextmanager
from email.message import Message
import hashlib
import http.client
import io
from pathlib import Path
import tempfile
import threading
import time
from urllib.parse import unquote_to_bytes, urlencode
import unittest
from unittest.mock import patch
import zipfile

import forge_auth as auth
import forge_catalogue as catalogue
import forge_git as git
import forge_large_download as download
import forge_large_download_routes as routes
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_objects as objects
from forge_server import COOKIE, arguments, make_server
from test_forge_large_graph import STOCK_GIT, _deadline, _git


SLUG = "download-fixture"
OTHER = "private-second"
NORMAL = "normal-fixture"
BRANCH = "team/spec"
NAME = "план 2%'.step"
RAW_PATH = "docs/" + NAME
BODY = b"\x00\xff Private Large Git source bytes.\r\n" * 8192
POINTER = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a"*64 + b"\nsize 12\n"
PASSWORD = "disposable local attachment test password"
ORIGIN = "https://git.example.invalid"


class Capture:
    def __init__(self, server, *, command="GET", expected_slot=True):
        self.server = server
        self.command = command
        self.expected_slot = expected_slot
        self.responses, self.timeouts, self.parts = [], [], []
        self.headers = Message()
        self.sent_headers = {}
        self.connection = self.wfile = self
        self.fail_socket = False

    def _no_repo_locks(self):
        assert not any(lock.locked() for lock in self.server.repo_locks.values())

    def _has_download_slot(self):
        self._no_repo_locks()
        if self.server.stream_slots.acquire(False):
            self.server.stream_slots.release()
            raise AssertionError("stream slot released before attachment was sent")

    def settimeout(self, value):
        self._no_repo_locks()
        self.timeouts.append(value)

    def send_response(self, code):
        if self.expected_slot:
            self._has_download_slot()
        self.responses.append(code)

    def send_header(self, key, value):
        self.sent_headers[key.lower()] = value

    def end_headers(self):
        self._no_repo_locks()

    def write(self, payload):
        if self.expected_slot:
            self._has_download_slot()
        if self.fail_socket:
            raise BrokenPipeError()
        self.parts.append(payload)
        return len(payload)

    def flush(self):
        if self.expected_slot:
            self._has_download_slot()

    def reply(self, status, body, extra=()):
        self._no_repo_locks()
        self.responses.append(status)
        self.sent_headers.update((key.lower(), value) for key, value in extra)
        if self.command != "HEAD":
            self.parts.append(body)
        return status


@unittest.skipUnless(STOCK_GIT, "stock Git needed for independent offline commit/pack fixtures")
class DownloadRoutesTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-download-http-"))).resolve()
        self.root = self.work / "forge"
        self.root.mkdir(mode=0o700)
        (self.root / "repos").mkdir(mode=0o700)
        self.store = auth.Store(self.root / "auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", PASSWORD)
            self.store.add_user("viewer", PASSWORD, "reader")
            self.store.add_user("contributor", PASSWORD, "writer")
            self.store.add_user("unrelated", PASSWORD, "reader")
            self.tokens = {name: self.store.login(name, PASSWORD)[0]
                           for name in ("owner", "viewer", "contributor", "unrelated")}
        self.sessions = {name: self.store.session(token) for name, token in self.tokens.items()}
        for slug in (SLUG, OTHER, NORMAL):
            catalogue.create(self.root, self.store, slug)
        self.repo = git.repo_path(self.root, SLUG)
        mode.activate(self.repo)
        mode.activate(git.repo_path(self.root, OTHER))
        self.store.grant(SLUG, "viewer", "viewer")
        self.store.grant(SLUG, "contributor", "contributor")
        self.store.grant(NORMAL, "viewer", "viewer")
        self.store.grant(OTHER, "unrelated", "viewer")
        self.server = make_server(self.root, ("127.0.0.1", 0), ORIGIN, stream_enabled=True, branch_enabled=True)
        self.addCleanup(self.server.server_close)
        self.handler = Capture(self.server)
        self.source = self.work / "source"
        self.source.mkdir(mode=0o700)
        _git(self.source, "init", "--object-format=sha1", "-b", "main", "-q")
        (self.source / "docs").mkdir()
        (self.source / RAW_PATH).write_bytes(BODY)
        (self.source / "lfs-pointer.step").write_bytes(POINTER)
        (self.source / "empty").touch()
        self.pin = self._commit_all()
        self._push("main", graph.ZERO, self.pin)
        multi.receive_branch(self.repo, BRANCH, graph.ZERO, self.pin, {},
                             deadline=_deadline(), authorize=lambda: True)

    def _commit_all(self):
        _git(self.source, "add", "-A")
        _git(self.source, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "commit", "-qm", "Synthetic committed source")
        return _git(self.source, "rev-parse", "HEAD").decode("ascii")

    def _push(self, branch, old, new, *, repo=None):
        revisions = new + "\n" + ("^" + old + "\n" if old != graph.ZERO else "")
        with tempfile.TemporaryDirectory(dir=self.work) as area, tempfile.TemporaryFile(mode="w+b") as incoming:
            _git(self.source, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=revisions.encode("ascii"), out=incoming)
            incoming.seek(0)
            stage = objects.stage_pack(incoming, Path(area), deadline=_deadline())
            multi.receive_branch(self.repo if repo is None else repo, branch, old, new, stage,
                                 deadline=_deadline(), authorize=lambda: True)

    def query(self, kind, branch=BRANCH, pin=None, **changes):
        args = {"branch": branch, "tip": self.pin if pin is None else pin}
        if kind == "raw":
            args["path"] = RAW_PATH
        return args | changes

    def invoke(self, kind="raw", *, slug=SLUG, name="viewer", command="GET", args=None, token=None, fields=()):
        self.handler = Capture(self.server, command=command)
        for key, val in fields:
            self.handler.headers[key] = val
        packet = self.query(kind) if args is None else args
        return routes.serve(self.handler, kind, slug, packet, self.sessions.get(name),
                            self.tokens.get(name) if token is None else token)

    def _slot_free(self):
        self.assertTrue(self.server.stream_slots.acquire(False))
        self.server.stream_slots.release()

    def _want(self, status):
        self.assertEqual(self.handler.responses, [status])
        self.assertNotIn("content-disposition", self.handler.sent_headers)
        self.assertNotIn("content-length", self.handler.sent_headers)
        self._slot_free()

    @contextmanager
    def _service(self):
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            yield
        finally:
            self.server.shutdown()
            thread.join(10)
            self.assertFalse(thread.is_alive())

    def _http(self, method, kind, name="viewer", **changes):
        leaf = "raw" if kind == "raw" else "archive.zip"
        path = f"/r/{SLUG}/large/{leaf}?" + urlencode(self.query(kind, **changes))
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=15)
        try:
            headers = {} if name is None else {"Cookie": f"{COOKIE}={self.tokens[name]}"}
            connection.request(method, path, headers=headers)
            with connection.getresponse() as result:
                return result.status, {key.lower(): val for key, val in result.getheaders()}, result.read()
        finally:
            connection.close()

    def test_real_http_exact_bytes_head_headers_and_private_attachment_policy(self):
        with self._service():
            for kind, name in (("raw", "viewer"), ("zip", "contributor")):
                with self.subTest(kind=kind):
                    status, headers, body = self._http("GET", kind, name)
                    self.assertEqual(status, 200)
                    hstatus, head, absent = self._http("HEAD", kind, name)
                    self.assertEqual((hstatus, absent), (200, b""))
                    self.assertEqual({k:v for k,v in headers.items() if k != "date"},
                                     {k:v for k,v in head.items() if k != "date"})
                    self.assertEqual(int(headers["content-length"]), len(body))
                    self.assertEqual(headers["cache-control"], "private, no-store")
                    self.assertEqual(headers["x-content-type-options"], "nosniff")
                    self.assertEqual(headers["referrer-policy"], "no-referrer")
                    self.assertEqual(headers["accept-ranges"], "none")
                    self.assertEqual(headers["cross-origin-resource-policy"], "same-origin")
                    self.assertEqual(headers["content-security-policy"], "default-src 'none'; sandbox")
                    self.assertEqual(headers["content-type"], routes.MEDIA[kind])
                    attachment = headers["content-disposition"]
                    self.assertRegex(attachment, r'^attachment; filename="[A-Za-z0-9._-]+"; filename\*=UTF-8\'\'')
                    encoded = attachment.split("filename*=UTF-8''", 1)[1]
                    decoded = unquote_to_bytes(encoded).decode("utf-8")
                    if kind == "raw":
                        self.assertEqual(decoded, NAME)
                        self.assertIn("%25%27", encoded)
                        self.assertEqual(hashlib.sha256(body).digest(), hashlib.sha256(BODY).digest())
                    else:
                        self.assertEqual(decoded, f"{SLUG}-{self.pin[:12]}.zip")
                        with zipfile.ZipFile(io.BytesIO(body), "r") as archive:
                            self.assertIsNone(archive.testzip())
                            self.assertEqual(archive.read(RAW_PATH), BODY)
                            self.assertEqual(archive.read("empty"), b"")
                            self.assertEqual(archive.read("lfs-pointer.step"), POINTER)
            for identity, response in ((None, 403), ("unrelated", 404)):
                status, headers, _ = self._http("GET", "raw", identity)
                self.assertEqual(status, response)
                self.assertNotIn("content-disposition", headers)

    def test_unauthorized_wrong_bearer_normal_mode_and_disabled_never_prepare(self):
        with patch.object(download, "prepare_raw", side_effect=AssertionError("not a permitted download")):
            for params, error in (
                ({"name": "unrelated"}, FileNotFoundError),
                ({"slug": OTHER}, FileNotFoundError),
                ({"name": None}, PermissionError),
                ({"token": self.tokens["unrelated"]}, PermissionError),
                ({"slug": NORMAL}, FileNotFoundError),
            ):
                with self.subTest(params=params), self.assertRaises(error):
                    self.invoke(**params)
                self.assertEqual(self.handler.responses, [])
                self._slot_free()
            with patch.object(self.server, "stream_enabled", False), self.assertRaises(FileNotFoundError):
                self.invoke()
            with patch.object(self.server, "branch_enabled", False):
                self.invoke()
                self._want(409)

    def test_existing_main_only_marker_and_empty_raw_head(self):
        repo = git.repo_path(self.root, OTHER)
        self._push("main", graph.ZERO, self.pin, repo=repo)
        self.assertEqual((repo / "config").read_bytes(), graph.LARGE_CONFIG)
        args = self.query("raw", branch="main", path="empty")
        with patch.object(self.server, "branch_enabled", False):
            for command in ("GET", "HEAD"):
                self.invoke("raw", slug=OTHER, name="owner", command=command, args=args)
                self.assertEqual(self.handler.responses, [200])
                self.assertEqual(self.handler.sent_headers["content-length"], "0")
                self.assertEqual(self.handler.parts, [])
                self._slot_free()
            self.invoke("raw", slug=OTHER, name="owner", args=args | {"path": RAW_PATH})
            self.assertEqual(b"".join(self.handler.parts), BODY)
            real_headers = self.handler.sent_headers
            self.invoke("raw", slug=OTHER, name="owner", command="HEAD", args=args | {"path": RAW_PATH})
            self.assertEqual(self.handler.responses, [200])
            self.assertEqual(self.handler.sent_headers, real_headers)
            self.assertEqual(self.handler.parts, [])

    def test_bad_args_whitespace_separators_control_invalid_pin_and_unneeded_range(self):
        with patch.object(download, "prepare_raw", side_effect=AssertionError("must not prepare malformed query")):
            for failure in (
                None, {}, self.query("raw", path="docs//a"),
                self.query("raw", path="docs/.git/a"), self.query("raw", path="docs/.."),
                self.query("raw", path="docs/zwj\u200d.txt"), self.query("raw", path=""),
                self.query("raw", path="a/\x00.txt"), self.query("raw", path="/abs"),
                self.query("raw", branch="refs/../heads"), self.query("raw", pin="0"*40),
                self.query("raw", path="a\\file"), self.query("raw", oid=self.pin),
            ):
                if failure is None:
                    # Missing path, not the helper's default fixture mapping.
                    failure = self.query("zip")
                with self.subTest(failure=failure), self.assertRaises(ValueError):
                    self.invoke(args=failure)
                self.assertEqual(self.handler.responses, [])
                self._slot_free()
            for fields in ((("Transfer-Encoding", "chunked"),), (("Content-Length", "1"),)):
                with self.assertRaises(ValueError):
                    self.invoke(fields=fields)
            with self.assertRaises(ValueError):
                arguments("branch=main&tip="+self.pin+"&%74ip="+self.pin, 3)
            self.invoke(fields=(("Range", "bytes=0-0"),))
            self._want(416)

    def test_stale_missing_busy_and_readiness_statuses_no_prepared_output(self):
        with patch.object(download, "prepare_raw", side_effect=AssertionError("bounded before prepare")):
            self.invoke(args=self.query("raw", pin="b"*40))
            self._want(409)
            self.invoke(args=self.query("raw", branch="no/such"))
            self._want(404)
            self.assertTrue(self.server.stream_slots.acquire(False))
            try:
                self.invoke()
                self.assertEqual(self.handler.responses, [429])
                self.assertEqual(self.handler.sent_headers["retry-after"], "30")
                self.assertNotIn("content-disposition", self.handler.sent_headers)
            finally:
                self.server.stream_slots.release()

        for error, code in (
            (download.ArchiveLimit("synthetic cap"), 413),
            (download.ArchiveUnsupported("synthetic portable tree refusal"), 409),
            (download.ArchiveConflict("synthetic stale tip"), 409),
            (FileNotFoundError("synthetic missing selected path"), 404),
            (download.ArchiveUnavailable("synthetic corrupt store details"), 503),
        ):
            with self.subTest(code=code), patch.object(download, "prepare_raw", side_effect=error):
                self.invoke()
                self._want(code)
                self.assertNotIn(b"synthetic", b"".join(self.handler.parts))
        self.invoke(args=self.query("raw", path="docs/unknown"))
        self._want(404)

    def test_prepared_payload_discarded_for_late_acl_or_session_revocation(self):
        actual = download.prepare_raw
        for revocation in (lambda: self.store.grant(SLUG, "viewer", "none"),
                           lambda: self.store.logout(self.tokens["viewer"])):
            prepared = []

            def revoke(*args, **kwargs):
                payload = actual(*args, **kwargs)
                prepared.append(payload)
                revocation()
                return payload

            with patch.object(download, "prepare_raw", side_effect=revoke):
                with self.assertRaises((PermissionError, FileNotFoundError)):
                    self.invoke()
            self.assertEqual(self.handler.responses, [])
            self.assertEqual(len(prepared), 1)
            self.assertTrue(prepared[0].file.closed)
            self._slot_free()
            self.store.grant(SLUG, "viewer", "viewer")

    def test_prepared_bytes_never_sent_if_selected_branch_moves(self):
        (self.source / RAW_PATH).write_bytes(b"New branch bytes after the old preparation.")
        new = self._commit_all()
        actual, spools = download.prepare_zip, []

        def move(*args, **kwargs):
            payload = actual(*args, **kwargs)
            spools.append(payload)
            self._push(BRANCH, self.pin, new)
            return payload

        with patch.object(download, "prepare_zip", side_effect=move):
            self.invoke("zip")
        self._want(409)
        self.assertTrue(spools[0].file.closed)
        self.assertEqual(multi.heads(self.repo), {"main": self.pin, BRANCH: new})
        self.invoke("raw", args=self.query("raw", branch="main"))
        self.assertEqual(self.handler.responses, [200])
        self.assertEqual(b"".join(self.handler.parts), BODY)

    def test_prepared_size_pin_binding_and_anonymous_file_validated(self):
        actual = download.prepare_raw
        for attribute, value, code in (("size", 1, 503), ("oid", "e"*40, 503),
                                       ("filename", "wrong.step", 503), ("size", download.RAW+1, 413)):
            prepared = []

            def malformed(*args, **kwargs):
                payload = actual(*args, **kwargs)
                setattr(payload, attribute, value)
                prepared.append(payload)
                return payload

            with self.subTest(attribute=attribute), patch.object(download, "prepare_raw", side_effect=malformed):
                self.invoke()
                self._want(code)
            self.assertTrue(prepared[0].file.closed)

    def test_disconnect_and_overall_deadline_release_slot_and_close_prepared_file(self):
        for command in ("disconnect", "slow client"):
            prepared = []
            actual = download.prepare_raw

            def retain(*args, **kwargs):
                value = actual(*args, **kwargs)
                prepared.append(value)
                return value

            handler = Capture(self.server)
            handler.fail_socket = command == "disconnect"
            write = handler.write

            # Only the transfer clock run inside _send is advanced here.
            clock = [None]
            tick = time.monotonic
            original_send = routes._send

            def send(*args, **kwargs):
                clock[0] = tick()
                with patch.object(routes.time, "monotonic", side_effect=lambda: clock[0]):
                    return original_send(*args, **kwargs)

            def slow_write(payload):
                result = write(payload)
                clock[0] += routes.TRANSFER_SECONDS + 1
                return result

            if not handler.fail_socket:
                handler.write = slow_write
            with (patch.object(download, "prepare_raw", side_effect=retain),
                  patch.object(routes, "_send", side_effect=send)):
                routes.serve(handler, "raw", SLUG, self.query("raw"),
                             self.sessions["viewer"], self.tokens["viewer"])
            self.assertEqual(handler.responses, [200])
            self.assertEqual(len(handler.parts), 0 if handler.fail_socket else 1)
            self.assertTrue(all(0 < value <= routes.IDLE_SECONDS for value in handler.timeouts))
            self.assertTrue(prepared[0].file.closed)
            self._slot_free()


if __name__ == "__main__":
    unittest.main()
