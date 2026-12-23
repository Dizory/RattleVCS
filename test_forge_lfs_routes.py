"""Private Basic protocol validation against disposable authentication and storage."""
from email.message import Message
import hashlib
from io import BytesIO
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_lfs_routes as lfs
import forge_lfs_store as disk

ORIGIN = "https://forge.synthetic.test:9443"
PASSWORD = "disposable Basic LFS test password"
DATA = b"Small synthetic LFS file.\x00\xff"
OID = hashlib.sha256(DATA).hexdigest()
MISSING = hashlib.sha256(b"missing-test-bytes").hexdigest()
PATH = "/git/alpha.git/info/lfs/objects/"
BATCH = PATH + "batch"


class Socket:
    def __init__(self):
        self.timeouts = []

    def settimeout(self, size):
        assert 0 < size <= lfs.IDLE_SECONDS
        self.timeouts.append(size)


class Input(BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.reads = 0
        self.before_read = lambda: None

    def read1(self, size):
        self.before_read()
        self.reads += 1
        return super().read1(size)


class Handler:
    request_version = "HTTP/1.1"

    def __init__(self, store, objects, *, method, target, body=b"", header=(), secret=None, origin=ORIGIN):
        self.server = SimpleNamespace(store=store, lfs=objects, origin=origin)
        self.command, self.path = method, target
        self.requestline = f"{method} {target} HTTP/1.1"
        self.secret = secret
        self.headers = Message()
        self.headers["Host"] = "untrusted-header.invalid"
        for key, value in header:
            self.headers[key] = str(value)
        self.rfile = Input(body)
        self.wfile = BytesIO()
        self.connection = Socket()
        self.replies, self.continues, self.response_headers = [], [], {}
        self.close_connection = False

    def basic(self, slug):
        if not self.secret:
            return None
        name, credential = self.secret
        witnessed = self.server.store.authenticate_git(name, credential, slug)
        return (name, witnessed) if witnessed is not None else None

    def reply(self, status, body=b"", content_type="text/plain", challenge=False, extra=()):
        self.replies.append((status, body, content_type, challenge, tuple(extra)))
        self.wfile.write(body)
        self.close_connection = True

    def send_response(self, status):
        self.replies.append((status, b"", None, False, ()))

    def send_response_only(self, status):
        self.continues.append(status)

    def send_header(self, name, value):
        self.response_headers[name] = value

    def end_headers(self):
        pass

    @property
    def status(self):
        assert len(self.replies) == 1
        return self.replies[0][0]

    def json(self):
        return json.loads(self.wfile.getvalue())


class BasicTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        store = home / "lfs"
        store.mkdir(mode=0o700)
        self.store = auth.Store(home / "auth")
        self.store.bootstrap("owner", PASSWORD)
        self.store.add_user("writer", PASSWORD, "writer")
        self.store.add_user("reader", PASSWORD, "reader")
        self.store.add_user("outside", PASSWORD, "writer")
        for slug in ("alpha", "beta"):
            self.store.register_repo(slug)
        self.store.grant("alpha", "writer", "contributor")
        self.store.grant("alpha", "reader", "viewer")
        self.store.grant("beta", "outside", "contributor")
        self.disk = disk.LFSStore.initialize(store, free_floor=0)
        self.owner = ("owner", PASSWORD)
        self.writer = ("writer", PASSWORD)
        self.reader = ("reader", PASSWORD)
        self.outside = ("outside", PASSWORD)

    def batch(self, operation, *, secret=None, objects=None, extra=None, **options):
        request = {"operation": operation, "objects": [{"oid": OID, "size": len(DATA)}] if objects is None else objects}
        request.update(extra or {})
        body = json.dumps(request).encode()
        response = Handler(self.store, self.disk, method="POST", target=BATCH,
                           body=body, secret=secret or self.writer,
                           header=(("Content-Type", lfs.MIME), ("Content-Length", len(body))), **options)
        lfs.handle(response, lfs.match(response.path))
        return response

    def put(self, value=DATA, *, secret=None, target=PATH + OID, limit=None, headers=()):
        response = Handler(self.store, self.disk, method="PUT", target=target, body=value,
                           secret=secret or self.writer,
                           header=(("Content-Length", len(value) if limit is None else limit),) + headers)
        lfs.handle(response, lfs.match(response.path))
        return response

    def get(self, *, secret=None, target=PATH + OID, headers=()):
        response = Handler(self.store, self.disk, method="GET", target=target,
                           secret=secret or self.reader, header=headers)
        lfs.handle(response, lfs.match(response.path))
        return response

    def test_batch_and_object_roundtrip_without_bearer_in_actions(self):
        token_id, token = self.store.issue_pat("writer", "alpha", "write", 1, "test write")
        writer = "writer", token
        batch = self.batch("upload", secret=writer, extra={"ref": {"name": "refs/heads/feature/one"},
                                                            "transfers": ["tus", "basic"], "hash_algo": "sha256"})
        self.assertEqual(batch.status, 200)
        parsed = batch.json()
        self.assertEqual(parsed["transfer"], "basic")
        self.assertFalse(parsed["objects"][0]["authenticated"])
        self.assertEqual(parsed["objects"][0]["actions"]["upload"], {"href": ORIGIN + PATH + OID})
        self.assertNotIn(token.encode(), batch.wfile.getvalue())
        self.assertNotIn(b"Authorization", batch.wfile.getvalue())
        self.assertNotIn(b"untrusted-header", batch.wfile.getvalue())
        self.assertIsNone(self.disk.size("alpha", OID))
        uploaded = self.put(secret=writer, headers=(("Content-Type", "text/plain; charset=utf-8"),))
        self.assertEqual(uploaded.status, 200)
        self.assertEqual(self.disk.size("alpha", OID), len(DATA))
        self.assertEqual(self.batch("upload", secret=writer).json()["objects"], [{"oid": OID, "size": len(DATA)}])

        _, read_token = self.store.issue_pat("reader", "alpha", "read", 1, "test read")
        reader = "reader", read_token
        receipt = self.batch("download", secret=reader, objects=[{"oid": OID, "size": len(DATA)},
                                                                 {"oid": MISSING, "size": 0}])
        rows = receipt.json()["objects"]
        self.assertEqual(rows[0]["actions"]["download"]["href"], ORIGIN + PATH + OID)
        self.assertEqual(rows[1]["error"]["code"], 404)
        self.assertNotIn(read_token.encode(), receipt.wfile.getvalue())
        file = self.get(secret=reader)
        self.assertEqual((file.status, file.wfile.getvalue()), (200, DATA))
        self.assertEqual(file.response_headers["Content-Length"], str(len(DATA)))
        self.assertEqual(file.response_headers["Content-Disposition"], "attachment")
        self.assertEqual(file.response_headers["Content-Type"], lfs.OCTETS)
        self.assertIn("no-store", file.response_headers["Cache-Control"])
        self.assertEqual(self.put(secret=reader).status, 403)
        target = PATH.replace("alpha", "beta") + OID
        self.assertEqual(self.get(target=target, secret=self.outside).status, 404)
        self.assertEqual(self.get(target=target, secret=reader).status, 401)
        self.store.revoke_pat("writer", token_id)
        self.assertEqual(self.put(secret=writer).status, 401)

    def test_no_metadata_or_body_before_authorization(self):
        for keyword, secret, want in (("PUT", None, 401), ("POST", self.outside, 404), ("PUT", self.reader, 403)):
            action = OID if keyword == "PUT" else "batch"
            responder = Handler(self.store, self.disk, method=keyword, target=PATH + action,
                                secret=secret, body=DATA,
                                header=(("Content-Length", len(DATA)), ("Expect", "100-continue")))
            with patch.object(self.disk, "size", side_effect=AssertionError("read object metadata prematurely")), \
                 patch.object(self.disk, "upload", side_effect=AssertionError("started upload prematurely")):
                lfs.handle(responder, lfs.match(responder.path))
            self.assertEqual(responder.status, want)
            self.assertEqual(responder.rfile.reads, 0)
            self.assertFalse(responder.continues)
            if want == 401:
                self.assertTrue(responder.replies[0][3])
        self.assertEqual(self.batch("upload", secret=self.reader).status, 403)

    def test_expect_continue_and_late_auth_revocation(self):
        timed = self.put(headers=(("Expect", "100-Continue"),))
        self.assertEqual((timed.status, timed.continues), (200, [100]))
        duplicate = self.put(headers=(("Expect", "100-continue"),))
        self.assertEqual((duplicate.status, duplicate.continues), (200, [100]))
        postponed_data = b"the final ACL check must deny this"
        postponed_id = hashlib.sha256(postponed_data).hexdigest()
        token_id, token = self.store.issue_pat("writer", "alpha", "write", 1, "temporary")
        write = Handler(self.store, self.disk, method="PUT", target=PATH + postponed_id, secret=("writer", token),
                        body=postponed_data, header=(("Content-Length", len(postponed_data)),))
        write.rfile.before_read = lambda: self.store.revoke_pat("writer", token_id)
        lfs.handle(write, lfs.match(write.path))
        self.assertEqual(write.status, 403)
        self.assertIsNone(self.disk.size("alpha", postponed_id))

    def test_http_framing_bounds_and_checksum(self):
        wrong = self.put(DATA + b"bad", target=PATH + OID)
        self.assertEqual(wrong.status, 422)
        self.assertIsNone(self.disk.size("alpha", OID))
        short = self.put(DATA[:-1], limit=len(DATA))
        self.assertEqual(short.status, 400)
        for headers in (
            (("Content-Length", "0"),), (("Transfer-Encoding", "chunked"),),
            (("Content-Encoding", "gzip"),), (("Content-Range", "bytes 0-1/2"),),
        ):
            result = self.put(headers=headers)
            self.assertEqual((result.status, result.rfile.reads), (400, 0))
        too_big = self.put(limit=lfs.MAX_OBJECT_BYTES + 1, headers=(("Expect", "100-continue"),))
        self.assertEqual((too_big.status, too_big.continues, too_big.rfile.reads), (413, [], 0))
        passed = self.put(DATA + b"other pipeline bytes", limit=len(DATA))
        self.assertEqual((passed.status, passed.rfile.tell()), (200, len(DATA)))
        self.assertEqual(self.get(headers=(("Range", "bytes=0-1"),)).status, 416)
        self.assertEqual(self.get(headers=(("Content-Length", "1"),)).status, 400)
        empty = hashlib.sha256(b"").hexdigest()
        self.assertEqual(self.put(b"", target=PATH + empty).status, 200)
        self.assertEqual(self.get(target=PATH + empty).wfile.getvalue(), b"")
        self.assertEqual(self.disk.size("alpha", empty), 0)

    def test_batch_refuses_non_basic_invalid_json_and_out_of_budget_metadata(self):
        self.assertEqual(self.batch("delete").status, 422)
        self.assertEqual(self.batch("upload", extra={"transfers": ["tus"]}).status, 422)
        self.assertEqual(self.batch("upload", extra={"hash_algo": "sha1"}).status, 422)
        self.assertEqual(self.batch("upload", objects=[]).status, 400)
        objects = [{"oid": f"{number:064x}", "size": 0} for number in range(65)]
        self.assertEqual(self.batch("download", objects=objects).status, 413)
        self.assertEqual(self.batch("download", objects=objects[:64]).status, 200)
        for size in (-1, True, 1.0, lfs.MAX_OBJECT_BYTES + 1):
            self.assertEqual(self.batch("download", objects=[{"oid": OID, "size": size}]).status, 422)
        for oid in (OID.upper(), "a" * 63, "a" * 65):
            self.assertEqual(self.batch("download", objects=[{"oid": oid, "size": 1}]).status, 400)
        self.assertEqual(self.batch("download", objects=[{"oid": OID, "size": 1}] * 2).status, 400)
        malformed = b'{"operation":"upload","operation":"download"}'
        response = Handler(self.store, self.disk, method="POST", target=BATCH, body=malformed, secret=self.writer,
                           header=(("Content-Length", len(malformed)), ("Content-Type", lfs.MIME + "; Charset=UTF-8")))
        lfs.handle(response, lfs.match(response.path))
        self.assertEqual(response.status, 400)
        size = lfs.MAX_BATCH_BYTES + 1
        response = Handler(self.store, self.disk, method="POST", target=BATCH, secret=self.writer,
                           header=(("Content-Length", size), ("Content-Type", lfs.MIME)))
        lfs.handle(response, lfs.match(response.path))
        self.assertEqual((response.status, response.rfile.reads), (413, 0))

    def test_route_origin_concurrency_and_timeout_boundaries(self):
        for path in (BATCH + "?", PATH + OID + "/verify", PATH + OID + "?auth=ignored",
                     "/git/Alpha.git/info/lfs/objects/batch", PATH + "%61" * 64, "//" + BATCH[1:]):
            self.assertIsNone(lfs.match(path))
        for bad in ("http://forge.synthetic.test", ORIGIN + "/", ORIGIN + "\n",
                    "https://user@forge.synthetic.test", ORIGIN + "?", ORIGIN + "#"):
            with self.assertRaises(ValueError):
                lfs.canonical_origin(bad)
            self.assertEqual(self.batch("upload", origin=bad).status, 503)
        self.assertEqual(lfs.canonical_origin("https://[::1]:9443"), "https://[::1]:9443")
        response = Handler(self.store, None, method="POST", target=BATCH)
        lfs.handle(response, lfs.match(response.path))
        self.assertEqual(response.status, 404)
        response = Handler(self.store, self.disk, method="POST", target=PATH + OID, secret=self.writer)
        lfs.handle(response, lfs.match(response.path))
        self.assertEqual(response.status, 405)
        with patch.object(lfs, "_GATE", threading.BoundedSemaphore(0)):
            self.assertEqual(self.batch("download").status, 429)
        response = Handler(self.store, self.disk, method="PUT", target=PATH + OID, body=DATA,
                           secret=self.writer, header=(("Content-Length", len(DATA)),))
        with patch.object(response.rfile, "read1", side_effect=TimeoutError()):
            lfs.handle(response, lfs.match(response.path))
        self.assertEqual(response.status, 408)
        self.assertIsNone(self.disk.size("alpha", OID))
        body = lfs._Body(response, len(DATA), 50)
        with patch.object(lfs.time, "monotonic", return_value=51), self.assertRaises(lfs._Request) as stopped:
            body.read(1)
        self.assertEqual(stopped.exception.status, 408)
        self.assertEqual(response.rfile.reads, 0)


if __name__ == "__main__":
    unittest.main()
