"""Offline defensive checks. The graph boundary is stubbed for unit isolation."""

from contextlib import contextmanager
from email.message import Message
from io import BytesIO
from pathlib import Path
import tempfile
import shutil
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import forge_large_http as http
import forge_large_objects as objects
import receive_pack
import smart_http

OID = "a" * 40
OTHER = "b" * 40
PACK = b"PACK" + b"\x00" * 96


def command(old=receive_pack.ZERO, new=OID.encode(), ref=http.REF):
    return receive_pack.pkt(old + b" " + new + b" " + ref + b"\0report-status object-format=sha1\n") + b"0000"


def chunk(payload):
    return f"{len(payload):x}\r\n".encode() + payload + b"\r\n"


class TrackedStream(BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.sizes = []

    def read1(self, size):
        self.sizes.append(size)
        return super().read1(size)


class Handler:
    def __init__(self, body=b"", *, method="POST", headers=()):
        self.command = method
        self.headers = Message()
        for key, value in headers:
            self.headers[key] = value
        self.rfile = TrackedStream(body)
        self.wfile = BytesIO()
        self.status = []
        self.reply_headers = []
        self.connection = SimpleNamespace(settimeout=lambda _: None)
        self.guard_open = False

    def send_response(self, status):
        assert not self.guard_open
        self.status.append(status)

    send_response_only = send_response

    def send_header(self, key, value):
        self.reply_headers.append((key, value))

    def end_headers(self):
        pass

    def reply(self, status, body, mime="text/plain", extra=()):
        self.send_response(status)
        self.reply_headers.extend(extra)
        self.send_header("Content-Type", mime)
        for block in body if isinstance(body, tuple) else (body,):
            self.wfile.write(block)


class FramingTests(unittest.TestCase):
    def copy(self, handler, limit=1024, deadline=None):
        data = BytesIO()
        size = http.copy_request(handler, data, limit, deadline or time.monotonic() + 10)
        self.assertEqual(size, len(data.getvalue()))
        return data.getvalue()

    def test_exact_lengths_and_chunked_partial_streams(self):
        body = b"a" * (http.BLOCK_BYTES * 3 + 15)
        cl = Handler(body, headers=(("Content-Length", str(len(body))),))
        self.assertEqual(self.copy(cl, len(body)), body)
        self.assertLessEqual(max(cl.rfile.sizes), http.BLOCK_BYTES)
        c = Handler(chunk(body[:7]) + chunk(body[7:]) + b"0\r\n\r\n",
                    headers=(("Transfer-Encoding", "Chunked"), ("Expect", "100-continue")))
        self.assertEqual(self.copy(c, len(body)), body)
        self.assertEqual(c.status, [100])
        self.assertLessEqual(max(c.rfile.sizes), http.BLOCK_BYTES)

    def test_reject_ambiguous_or_unsupported_before_any_reads(self):
        for headers, status in (
            ((), 400), ((("Content-Length", "1"), ("Content-Length", "1")), 400),
            ((("Transfer-Encoding", "chunked"), ("Content-Length", "1")), 400),
            ((("Transfer-Encoding", "gzip, chunked"),), 400), ((("Content-Length", "1500"),), 413),
            ((("Content-Length", "1"), ("Content-Encoding", "gzip")), 415),
            ((("Content-Length", "1"), ("Expect", "other")), 417),
            ((("Transfer-Encoding", "chunked"), ("Trailer", "Content-MD5")), 400),
        ):
            with self.subTest(headers=headers):
                request = Handler(b"a", headers=headers)
                with self.assertRaises(http.RequestError) as error:
                    self.copy(request)
                self.assertEqual(error.exception.status, status)
                self.assertEqual(request.rfile.sizes, [])
                self.assertEqual(request.status, [])

    def test_fail_incomplete_and_exact_deadline(self):
        for wire, headers, expected in (
            (b"a", (("Content-Length", "2"),), 400),
            (b"7\r\nshort\r\n", (("Transfer-Encoding", "chunked"),), 400),
            (b"1\nb\r\n0\r\n\r\n", (("Transfer-Encoding", "chunked"),), 400),
            (b"1;a=b\r\nb\r\n0\r\n\r\n", (("Transfer-Encoding", "chunked"),), 400),
            (b"1\r\nb\r\n0\r\nMore: 1\r\n\r\n", (("Transfer-Encoding", "chunked"),), 400),
            (b"0\r\n\r\n", (("Transfer-Encoding", "chunked"),), 400),
            (b"999\r\n", (("Transfer-Encoding", "chunked"),), 413),
        ):
            with self.subTest(wire=wire):
                with self.assertRaises(http.RequestError) as error:
                    self.copy(Handler(wire, headers=headers))
                self.assertEqual(error.exception.status, expected)
        with self.assertRaises(http.RequestError) as error:
            self.copy(Handler(b"x", headers=(("Content-Length", "1"),)),
                      deadline=time.monotonic() - 0.1)
        self.assertEqual(error.exception.status, 408)
        with patch.object(http, "MAX_CHUNKS", 1):
            with self.assertRaises(http.RequestError) as error:
                self.copy(Handler(chunk(b"x") + chunk(b"y") + b"0\r\n\r\n",
                                  headers=(("Transfer-Encoding", "chunked"),)))
            self.assertEqual(error.exception.status, 413)


class RouteTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.repo = Path(root)
        self.current = None
        self.allow = True
        self.limits = SimpleNamespace(extended=False, pack_bytes=57 * http.MIB)
        self.graph = SimpleNamespace(tip=lambda repo: self.current, export=self.export, receive=self.receive,
                                     profile_limits=lambda repo, *, multiref=False: self.limits,
                                     MAX_PACK_BYTES=57 * http.MIB, PublicationUncertain=type('Uncertain', (ValueError,), {}))
        self.packs = []
        self.quarantines = []
        self.publications = []
        self.slots = threading.BoundedSemaphore(1)
        self.recheck = None
        self.enterContext(patch.dict("sys.modules", {"forge_large_graph": self.graph}))
        self.enterContext(patch.object(objects, "stage_pack", side_effect=self.stage))

    def export(self, repo, tip, *, deadline, expected_limits):
        self.assertEqual((repo, tip), (self.repo, OID))
        self.assertIs(expected_limits, self.limits)
        self.assertGreater(deadline, time.monotonic())
        self.assertTrue(self.handler.guard_open)
        f = tempfile.TemporaryFile(dir=repo)
        f.write(PACK)
        f.seek(0)
        self.packs.append(f)
        if self.recheck is not None:
            self.recheck()
        return f, len(PACK)

    def stage(self, file, quarantine, *, deadline):
        self.assertTrue(self.handler.guard_open)
        self.assertTrue(quarantine.is_dir() and not quarantine.is_relative_to(self.repo))
        self.assertEqual(quarantine.parent, Path(tempfile.gettempdir()))
        self.assertEqual(file.tell(), 0)
        self.assertEqual(file.read(), PACK)
        self.quarantines.append(quarantine)
        if self.recheck is not None:
            self.recheck()
        return {"staged": quarantine}

    def receive(self, repo, old, new, staged, *, deadline, authorize, expected_limits):
        self.assertEqual((repo, old, new), (self.repo, self.current or "0" * 40, OID))
        self.assertIs(expected_limits, self.limits)
        self.assertTrue(self.handler.guard_open)
        self.assertTrue(staged["staged"].is_dir())
        authorize()
        self.current = new
        self.publications.append(staged["staged"])

    @contextmanager
    def guard(self):
        self.assertFalse(self.handler.guard_open)
        self.handler.guard_open = True
        try:
            yield
        finally:
            self.handler.guard_open = False

    def run_route(self, h, service, *, tail=None):
        self.handler = h
        return http.serve(h, self.repo, tail if tail is not None else "/" + service,
                          guard=self.guard, reauthorize=lambda: self.allow, slots=self.slots)

    def request(self, service, body, *, chunked=False, expect=False, limit_bytes=None):
        headers = [("Content-Type", "application/x-" + service + "-request")]
        if chunked:
            headers.append(("Transfer-Encoding", "chunked"))
            body = chunk(body[:5]) + chunk(body[5:]) + b"0\r\n\r\n" if len(body) > 5 else chunk(body) + b"0\r\n\r\n"
        else:
            headers.append(("Content-Length", str(limit_bytes if limit_bytes is not None else len(body))))
        if expect:
            headers.append(("Expect", "100-continue"))
        return Handler(body, headers=headers)

    def fetch(self, oid=OID, ready=True):
        return self.request(smart_http.UPLOAD, smart_http.pkt(("want " + oid + "\n").encode())
                            + b"0000" + (smart_http.pkt(b"done\n") if ready else b""))

    def test_reference_discovery_advertises_exact_capabilities_and_main(self):
        for service in (smart_http.UPLOAD, smart_http.RECEIVE):
            with self.subTest(service=service):
                path = "/info/refs?service=" + service
                handler = Handler(method="GET")
                self.run_route(handler, service, tail=path)
                self.assertEqual(handler.status, [200])
                rows = list(smart_http.packets(handler.wfile.getvalue()))
                self.assertIn(b"capabilities^{}", rows[2])
                if service == smart_http.RECEIVE:
                    self.assertEqual(rows[2].split(b"\0")[1].strip().split(),
                                     [b"report-status", b"no-thin", b"object-format=sha1"])
                self.current = OID
                marked = Handler(method="GET")
                self.run_route(marked, service, tail=path)
                public = marked.wfile.getvalue()
                self.assertIn(b"refs/heads/main", public)
                self.assertNotIn(b"refs/tags/", public)
                self.current = None

    def test_fixed_pack_fetch_negotiation_and_final_tip_pin(self):
        self.current = OID
        draft = self.fetch(ready=False)
        self.run_route(draft, smart_http.UPLOAD)
        self.assertEqual(draft.wfile.getvalue(), smart_http.pkt(b"NAK\n"))
        self.assertEqual(self.packs, [])
        other = self.fetch(oid=OTHER)
        self.run_route(other, smart_http.UPLOAD)
        self.assertIn(b"not advertised", other.wfile.getvalue())
        self.assertEqual(self.packs, [])
        complete = self.fetch()
        self.run_route(complete, smart_http.UPLOAD)
        expected = smart_http.pkt(b"NAK\n") + PACK
        self.assertEqual(complete.wfile.getvalue(), expected)
        self.assertIn(("Content-Length", str(len(expected))), complete.reply_headers)
        self.assertIn(("X-Accel-Buffering", "no"), complete.reply_headers)
        self.assertTrue(self.packs[-1].closed)
        self.recheck = lambda: setattr(self, "current", OTHER)
        moved = self.fetch()
        self.run_route(moved, smart_http.UPLOAD)
        self.assertIn(b"branch changed", moved.wfile.getvalue())
        self.assertTrue(self.packs[-1].closed)

    def test_denial_after_export_closes_and_sends_no_pack(self):
        self.current = OID
        self.recheck = lambda: setattr(self, "allow", False)
        client = self.fetch()
        with self.assertRaises(PermissionError):
            self.run_route(client, smart_http.UPLOAD)
        self.assertEqual(client.status, [])
        self.assertEqual(client.wfile.getvalue(), b"")
        self.assertTrue(self.packs[-1].closed)

    def test_receive_initial_probe_then_exact_stream_and_private_cleanup(self):
        initial = self.request(smart_http.RECEIVE, smart_http.FLUSH)
        self.run_route(initial, smart_http.RECEIVE)
        self.assertEqual(initial.status, [200])
        self.assertEqual(self.publications, [])
        client = self.request(smart_http.RECEIVE, command() + PACK, chunked=True, expect=True)
        self.run_route(client, smart_http.RECEIVE)
        self.assertEqual(client.status, [100, 200])
        self.assertEqual(list(smart_http.packets(client.wfile.getvalue())),
                         [b"unpack ok\n", b"ok refs/heads/main\n", None])
        self.assertEqual(len(self.publications), 1)
        self.assertEqual(self.current, OID)
        self.assertFalse(self.quarantines[0].exists())
        self.assertEqual(list(self.repo.iterdir()), [])

    def test_no_publication_from_short_refusal_final_revocation_or_non_main(self):
        for wire, length, response in (
            (command() + PACK[:20], len(command() + PACK), b"oversized"),
            (command() + PACK[:20], None, b"missing PACK"),
            (command(ref=b"refs/heads/another") + PACK, None, b"only non-delete"),
            (command(new=receive_pack.ZERO) + PACK, None, b"only non-delete"),
            (command(old=OID.encode()) + PACK, None, b"stale main"),
        ):
            with self.subTest(wire=wire[:4], length=length):
                client = self.request(smart_http.RECEIVE, wire, limit_bytes=length)
                self.run_route(client, smart_http.RECEIVE)
                self.assertIn(response, client.wfile.getvalue())
                self.assertEqual(self.quarantines, [])
                self.assertEqual(self.publications, [])
                self.assertEqual(list(self.repo.iterdir()), [])
        self.recheck = lambda: setattr(self, "allow", False)
        late = self.request(smart_http.RECEIVE, command() + PACK)
        with self.assertRaises(PermissionError):
            self.run_route(late, smart_http.RECEIVE)
        self.assertEqual(late.status, [])
        self.assertEqual(len(self.quarantines), 1)
        self.assertFalse(self.quarantines[0].exists())
        self.assertEqual(self.publications, [])
        self.assertEqual(list(self.repo.iterdir()), [])

    def test_typed_delta_refusal_has_actionable_fixed_status(self):
        with patch.object(objects, "stage_pack", side_effect=objects.UnsupportedDelta("internal detail")):
            client = self.request(smart_http.RECEIVE, command() + PACK)
            self.run_route(client, smart_http.RECEIVE)
        self.assertIn(b"pack.window=0", client.wfile.getvalue())
        self.assertNotIn(b"internal detail", client.wfile.getvalue())
        self.assertEqual(self.publications, [])
        self.assertEqual(list(self.repo.iterdir()), [])

    def test_initial_denial_does_not_read_or_ack_expect_and_cleans_slot(self):
        self.allow = False
        client = self.request(smart_http.RECEIVE, command() + PACK, expect=True)
        with self.assertRaises(PermissionError):
            self.run_route(client, smart_http.RECEIVE)
        self.assertEqual(client.status, [])
        self.assertEqual(client.rfile.sizes, [])
        self.assertTrue(self.slots.acquire(False))
        try:
            self.allow = True
            busy = self.request(smart_http.RECEIVE, command() + PACK, expect=True)
            self.run_route(busy, smart_http.RECEIVE)
            self.assertEqual(busy.status, [429])
            self.assertEqual(busy.rfile.sizes, [])
        finally:
            self.slots.release()


@unittest.skipUnless(shutil.which("git"), "stock Git needed for transport interoperability")
class StockGitTest(unittest.TestCase):
    def test_real_private_git_main_roundtrip_and_single_ref_policy(self):
        import forge_auth
        import forge_git
        import forge_large_graph
        import forge_large_mode
        from forge_server import make_server
        from test_forge_roundtrip import Client, ORIGIN, commit, git

        with tempfile.TemporaryDirectory(prefix="rv-large-http-qa-") as work:
            root = Path(work)
            volume, client = root / "forge", root / "stock"
            volume.mkdir(mode=0o700)
            client.mkdir(mode=0o700)
            auth = forge_auth.Store(volume / "auth")
            fixture_account = ("owner", "synthetic disposable git password")
            auth.bootstrap(*fixture_account)
            auth.register_repo("project")
            repo = forge_git.create(volume, "project")
            self.assertTrue(forge_large_mode.activate(repo))
            server = make_server(volume, ("127.0.0.1", 0), ORIGIN, stream_enabled=True)
            self.addCleanup(server.server_close)
            loop = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
            loop.start()
            try:
                url = Client(server.server_port).git_url("project")
                git(client, "init", "--object-format=sha1", "-b", "main", "-q")
                first = commit(client, "drawing.txt", b"fixture revision 1\n")
                git(client, "-c", "pack.window=0", "push", url, "main", account=fixture_account)
                self.assertEqual(forge_large_graph.tip(repo), first.decode())
                second = commit(client, "drawing.txt", b"fixture revision 2\n")
                git(client, "-c", "pack.window=0", "push", url, "main", account=fixture_account)
                self.assertEqual(forge_large_graph.tip(repo), second.decode())
                git(client, "-c", "pack.window=0", "push", url, "main:other", account=fixture_account, expect_failure=True)
                git(client, "-c", "pack.window=0", "push", url, ":main", account=fixture_account, expect_failure=True)
                checkout = root / "clone"
                git(root, "clone", "-q", url, str(checkout), account=fixture_account)
                self.assertEqual((checkout / "drawing.txt").read_bytes(), b"fixture revision 2\n")
                self.assertEqual(git(checkout, "rev-parse", "HEAD"), second)
                git(checkout, "fsck", "--strict", "--no-dangling")
                self.assertEqual(set(p.name for p in (repo / "refs" / "heads").iterdir()), {"main"})
            finally:
                server.shutdown()
                loop.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
