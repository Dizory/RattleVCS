"""Actual signed webhook over private-CA HTTPS to an explicitly local fixture."""

from contextlib import contextmanager
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import subprocess as sp
import tempfile
import threading
import time
import unittest

import forge_webhooks as hooks
import test_forge_webhooks as fixtures

ENDPOINT, SLUG = fixtures.ENDPOINT, fixtures.SLUG


class FakeClock:
    def __init__(self):
        self.now = int(time.time())

    def __call__(self):
        return self.now


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        try:
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            timestamp = self.headers["X-Rattle-Timestamp"]
            supplied = self.headers["X-Rattle-Signature"]
            expected = hmac.new(self.server.key.encode("ascii"), timestamp.encode("ascii") + b"." + raw,
                                hashlib.sha256).hexdigest()
            obj = json.loads(raw)
            accepted = (
                self.path == ENDPOINT.path and self.headers["Host"] == ENDPOINT.host
                and self.headers["Content-Type"] == "application/json"
                and hmac.compare_digest(supplied, "v1=" + expected)
                and obj == self.server.expected and self.headers["X-Rattle-Event-Id"] == obj["event_id"]
                and abs(int(timestamp) - self.server.clock()) <= 2
            )
            if not accepted:
                self.send_error(403)
                return
            identity = obj["event_id"]
            self.server.received.append((identity, raw, supplied))
            # The first response fails after the receiver stored its logical
            # result. A repeated delivery must not repeat that effect.
            first = identity not in self.server.seen
            if first:
                self.server.seen.add(identity)
                self.server.effects += 1
            self.send_response(503 if first and self.server.fail_once else 204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (OSError, ValueError, TypeError, KeyError):
            self.send_error(400)


@contextmanager
def _receiver(directory, clock, *, fail_once=True):
    prefix = directory / "certs"
    prefix.mkdir(mode=0o700)
    ca, ca_key, cert, key, csr = (prefix / name for name in ("ca.pem", "ca.key", "tls.pem", "tls.key", "tls.csr"))
    extensions = prefix / "leaf.ext"
    extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:fixture.example\n", encoding="ascii")

    def openssl(*command):
        sp.run(["openssl", *map(str, command)], cwd=prefix, check=True, capture_output=True, timeout=15)

    openssl("req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
            "-subj", "/CN=Disposable Webhook Test CA", "-keyout", ca_key, "-out", ca)
    openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=fixture.example",
            "-keyout", key, "-out", csr)
    openssl("x509", "-req", "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-in", csr, "-out", cert,
            "-days", "1", "-extfile", extensions)
    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
        server.daemon_threads = True
        server.clock, server.fail_once = clock, fail_once
        server.received, server.seen, server.effects = [], set(), 0
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server, ca
        finally:
            server.shutdown()
            thread.join(2)


@contextmanager
def _explicit_loopback(server, ca, allowed, endpoint, deadline, *, after_connect=None):
    if endpoint != allowed or server.server_address[0] != "127.0.0.1":
        raise AssertionError("Only this exact approved synthetic target fixture may open")
    # Explicit test adapter. There is no loopback enable switch in the
    # production Endpoint or socket connector. TLS verifies the real test CA
    # and canonical hostname. No external pin, host, or proxy can be dialed.
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(hooks._left(deadline))
        raw.connect(("127.0.0.1", server.server_address[1]))
        raw.settimeout(hooks._left(deadline))
        with ctx.wrap_socket(raw, server_hostname=endpoint.host) as tls:
            if after_connect:
                after_connect()
            yield hooks._PinnedWire(tls, endpoint)


class WebhookHTTPS(unittest.TestCase):
    def setUp(self):
        # Reuse the real, disposable SQLite + committed event fixtures without
        # inheriting their mocked-transport test cases in this TestCase.
        self.fixture = fixtures.WebhookTests(methodName="test_default_and_scratch_staging_never_open_socket")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def backend(self, server, ca, clock, allowed=ENDPOINT, after_connect=None):
        def open_wire(target, deadline):
            return _explicit_loopback(server, ca, allowed, target, deadline, after_connect=after_connect)
        return hooks.WebhookStore(self.fixture.data._connection, manage=self.fixture.manage, live=self.fixture.live,
                                  targets=(allowed,), enabled=True, signing_key=hooks.SigningKey(bytes(range(32))),
                                  open_wire=open_wire, clock=clock)

    def test_signed_private_ca_receiver_dedupes_retry_without_private_content(self):
        clock = FakeClock()
        with _receiver(self.fixture.home, clock) as (server, ca):
            db = self.backend(server, ca, clock)
            reg = db.register(SLUG, ENDPOINT.name, kinds=hooks.NOTIFY_KINDS, actor=self.fixture.actors["owner"])
            event_id = self.fixture.emit(kind="discussion.topic.created", entity="topic:7",
                                         payload={"topic":7,"category":3})
            server.expected = {"event_id":event_id, "slug":SLUG, "kind":"discussion.topic.created", "entity":"topic:7"}
            server.key = reg.secret
            self.assertEqual(db.stage(reg.hook_id), 1)
            self.assertEqual(db.dispatch_once(reg.hook_id), "queued")
            self.assertEqual(db.dispatch_once(reg.hook_id), "idle")
            clock.now += 15
            self.assertEqual(db.dispatch_once(reg.hook_id), "delivered")
            self.assertEqual([row[0] for row in server.received], [event_id, event_id])
            self.assertEqual(server.effects, 1)
            for _, raw, signature in server.received:
                self.assertEqual(json.loads(raw), server.expected)
                self.assertNotIn(reg.secret.encode(), raw)
                self.assertNotIn(b"writer", raw)
                self.assertNotIn(b"category", raw)
                self.assertNotIn(reg.secret, signature)
            stored = (self.fixture.home / "auth" / "auth.sqlite3").read_bytes()
            self.assertNotIn(reg.secret.encode("ascii"), stored)
            self.assertNotIn(bytes(range(32)), stored)

    def test_hostname_mismatch_and_live_owner_cancellation_send_no_http(self):
        clock = FakeClock()
        with _receiver(self.fixture.home, clock, fail_once=False) as (server, ca):
            different = hooks.Endpoint("different", "https://other.example/forge/updates", ENDPOINT.address)
            bad = self.backend(server, ca, clock, allowed=different)
            bad_id = bad.register(SLUG, different.name, kinds=hooks.NOTIFY_KINDS, actor=self.fixture.actors["owner"]).hook_id
            bad.queue_test(SLUG, bad_id, actor=self.fixture.actors["owner"])
            self.assertEqual(bad.dispatch_once(bad_id), "queued")
            self.assertEqual(server.received, [])
            good = self.backend(server, ca, clock, after_connect=lambda: self.fixture.data.set_role("owner", "reader"))
            reg = good.register(SLUG, ENDPOINT.name, kinds=hooks.NOTIFY_KINDS, actor=self.fixture.actors["owner"])
            eid = good.queue_test(SLUG, reg.hook_id, actor=self.fixture.actors["owner"])
            server.key = reg.secret
            server.expected = {"event_id":eid, "slug":SLUG, "kind":"webhook.test", "entity":"test"}
            self.assertEqual(good.dispatch_once(reg.hook_id), "cancelled")
            self.assertEqual(server.received, [])
            self.assertEqual(server.effects, 0)


if __name__ == "__main__":
    unittest.main()
