"""Private synthetic webhook tests. Every network operation here is mocked."""

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
APP = Path(os.environ.get("RV_TEST_FORGE_APP", str(HERE / "fixtures" / "releases" / "0.24"))).resolve()
if str(APP) not in sys.path:
    sys.path.append(str(APP))
import forge_auth as auth
import forge_agent_identity as identity
import forge_events as events
import forge_webhooks as hooks

P = "Disposable local webhook fixture password"
T0 = 1_786_000_000
SLUG = "alpha"
OTHER = "other"
PIN = "9.9.9.9"  # only passed to mocked socket; no external test connection
ENDPOINT = hooks.Endpoint("approved", "https://fixture.example/forge/updates", PIN)


class WebhookTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-webhook-fixture-")))
        self.data = auth.Store(self.home / "auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.data.bootstrap("owner", P)
            self.data.add_user("second-owner", P, "owner")
            self.data.add_user("writer", P, "writer")
            self.data.add_user("reader", P, "reader")
            self.actors = {name: self.data.login(name, P) for name in ("owner", "second-owner", "writer", "reader")}
        for slug in (SLUG, OTHER):
            self.data.register_repo(slug)
        self.data.grant(SLUG, "writer", "contributor")
        self.data.grant(SLUG, "reader", "viewer")
        with self.data._connection(write=True) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            self.assertEqual(version, 6)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forge_webhook_filters").fetchone(), (0,))
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.binding = {SLUG: "a"*64, OTHER: "b"*64}
        self.now = T0
        self.opens, self.posts = [], []
        self.codes = []
        self.before_send = None
        self.db = self.make()

    def make(self, *, enabled=True, endpoint=ENDPOINT):
        return hooks.WebhookStore(self.data._connection, manage=self.manage, live=self.live,
                                  targets=(endpoint,), enabled=enabled, open_wire=self.open,
                                  signing_key=hooks.SigningKey(bytes(range(32))),
                                  clock=lambda: self.now)

    def manage(self, conn, slug, actor):
        if actor is None or slug not in self.binding:
            raise hooks.WebhookDenied("No live synthetic owner")
        try:
            auth._check_actor(conn, actor, owner=True)
            row = auth._session_row(conn, auth._token_digest(actor[0]), int(time.time()))
            name = row[0]
            role, _salt, _digest, revision = auth._credentials(conn, name)
            if role == "owner" and auth._access(conn, name, slug) == "owner":
                return self.binding[slug], f"{name}:{revision}"
        except auth.ActorDenied:
            pass
        raise hooks.WebhookDenied("No live synthetic owner")

    def live(self, conn, slug, binding, owner):
        if self.binding.get(slug) != binding:
            return False
        name, revision = owner.split(":")
        row = auth._credentials(conn, name)
        return bool(row and row[0] == "owner" and str(row[-1]) == revision
                    and auth._access(conn, name, slug) == "owner")

    @contextmanager
    def open(self, endpoint, deadline):
        self.opens.append(endpoint)
        if self.before_send is not None:
            self.before_send()

        class Wire:
            def send(inner, body, headers, send_deadline):
                self.assertEqual(send_deadline, deadline)
                self.posts.append((body, headers))
                code = self.codes.pop(0) if self.codes else 204
                if isinstance(code, Exception):
                    raise code
                return code
        yield Wire()

    def emit(self, slug=SLUG, *, number=1, **kw):
        fields = dict(slug=slug, kind="discussion.topic.created", actor="writer",
                      entity=f"topic:{number}", payload={"topic":number, "category":3})
        fields.update(kw)
        with self.data._connection(write=True) as conn:
            return events.emit(conn, **fields)

    def reg(self, name="owner", slug=SLUG, kinds=hooks.NOTIFY_KINDS):
        return self.db.register(slug, ENDPOINT.name, kinds=kinds, actor=self.actors[name])

    def test_default_and_scratch_staging_never_open_socket(self):
        self.emit()
        locked = self.make(enabled=False)
        with self.assertRaises(hooks.WebhookDenied):
            locked.register(SLUG, ENDPOINT.name, kinds=hooks.NOTIFY_KINDS, actor=self.actors["owner"])
        self.assertEqual(locked.stage("0"*32), 0)
        self.assertEqual(locked.dispatch_once("0"*32), "idle")
        reg = self.reg()
        self.emit(number=2)
        self.assertEqual(self.db.stage(reg.hook_id), 1)
        self.assertEqual((self.opens, self.posts), ([], []))

    def test_exact_repo_cursor_old_and_narrow_recipient_records_not_delivered(self):
        old = self.emit()
        sibling = self.emit(OTHER, number=1)
        reg = self.reg()
        first = self.emit(number=2)
        with self.assertRaisesRegex(RuntimeError, "^synthetic rolled-back domain action$"):
            with self.data._connection(write=True) as conn:
                events.emit(conn, slug=SLUG, kind="issue.opened", actor="writer",
                            entity="issue:77", payload={"issue":77})
                raise RuntimeError("synthetic rolled-back domain action")
        self.emit(kind="discussion.mention.created", entity="topic:2",
                  payload={"topic":2, "mentioned_agent":"m"*22})
        second = self.emit(kind="pr.opened", entity="pr:8", payload={"pr":8})
        self.assertEqual(self.db.stage(reg.hook_id), 2)
        self.assertEqual(self.db.stage(reg.hook_id), 0)
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "delivered")
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "delivered")
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
        wakes = [json.loads(body) for body, _ in self.posts]
        self.assertEqual({row["event_id"] for row in wakes}, {first, second})
        self.assertTrue(all(set(row) == {"event_id", "slug", "kind", "entity"} and row["slug"] == SLUG for row in wakes))
        joined = b"".join(body for body, _ in self.posts)
        self.assertTrue(all(value.encode() not in joined for value in (old, sibling, "mentioned_agent", "writer", reg.secret)))
        self.assertNotIn(reg.secret, repr(reg))
        self.assertNotIn(reg.secret, repr(self.db.status(SLUG, reg.hook_id, actor=self.actors["owner"])))
        for body, headers in self.posts:
            stamp = headers["X-Rattle-Timestamp"]
            self.assertEqual(headers["X-Rattle-Event-Id"], json.loads(body)["event_id"])
            self.assertEqual(headers["X-Rattle-Signature"], "v1=" + hmac.new(
                reg.secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest())

    def test_explicit_typed_filter_excludes_unselected_and_internal_only_kinds(self):
        for invalid in ((), ("*",), ["discussion.topic.created"]*2,
                        ("pr.mention.created",), ("discussion.mention.created",), ("git.ref.updated",),
                        ("discussion.content.hidden",), (True,), "discussion.topic.created"):
            with self.subTest(invalid=invalid), self.assertRaises(hooks.WebhookError):
                self.reg(kinds=invalid)
        reg = self.reg(kinds=("issue.opened",))
        self.emit(number=4)  # real event, not selected by this recipient
        self.emit(kind="pr.merged", entity="pr:2", payload={"pr":2})  # supported, but this filter excludes it
        selected = self.emit(kind="issue.opened", entity="issue:2", payload={"issue":2})
        self.assertEqual(self.db.stage(reg.hook_id), 1)
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "delivered")
        self.assertEqual(self.posts[0][1]["X-Rattle-Event-Id"], selected)
        actor = self.actors["owner"]
        self.assertEqual(self.db.list(SLUG, actor=actor)[0]["kinds"], ("issue.opened",))
        self.db.rotate(SLUG, reg.hook_id, actor=actor)
        self.assertEqual(self.db.list(SLUG, actor=actor)[0]["kinds"], ("issue.opened",))
        self.emit(number=5)
        self.assertEqual(self.db.stage(reg.hook_id), 0)
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
        self.db.disable(SLUG, reg.hook_id, actor=actor)
        self.db.register(SLUG, ENDPOINT.name, kinds=("discussion.topic.created",), actor=actor)
        self.assertEqual(self.db.list(SLUG, actor=actor)[0]["kinds"], ("discussion.topic.created",))
        self.assertEqual(self.db.stage(reg.hook_id), 0)
        fresh = self.emit(number=6)
        self.assertEqual(self.db.stage(reg.hook_id), 1)
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "delivered")
        self.assertEqual(self.posts[-1][1]["X-Rattle-Event-Id"], fresh)
        self.db.disable(SLUG, reg.hook_id, actor=actor)
        merged=self.db.register(SLUG, ENDPOINT.name, kinds=("pr.merged",), actor=actor)
        selected_merge=self.emit(kind="pr.merged", entity="pr:3", payload={"pr":3})
        self.assertEqual(self.db.stage(merged.hook_id),1)
        self.assertEqual(self.db.dispatch_once(merged.hook_id),"delivered")
        self.assertEqual(json.loads(self.posts[-1][0]),
                         {"event_id":selected_merge,"slug":SLUG,"kind":"pr.merged","entity":"pr:3"})

    def test_acl_binding_and_target_configuration_change_fail_closed(self):
        for who in ("writer", "reader"):
            with self.assertRaises(hooks.WebhookDenied):
                self.reg(who)
        reg = self.reg()
        self.emit(number=2)
        self.assertEqual(self.db.stage(reg.hook_id), 1)
        with self.assertRaises(hooks.WebhookDenied):
            self.db.queue_test(OTHER, reg.hook_id, actor=self.actors["owner"])
        new_config = self.make(endpoint=hooks.Endpoint(ENDPOINT.name, "https://fixture.example/replaced", PIN))
        self.assertEqual(new_config.dispatch_once(reg.hook_id), "idle")
        with self.assertRaises(hooks.WebhookDenied):
            new_config.rotate(SLUG, reg.hook_id, actor=self.actors["owner"])
        self.binding[SLUG] = "c"*64
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
        self.assertEqual(self.opens, [])

    def test_revocation_after_connect_cancels_before_bytes(self):
        reg = self.reg()
        self.db.queue_test(SLUG, reg.hook_id, actor=self.actors["owner"])
        self.before_send = lambda: self.data.set_role("owner", "reader")
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "cancelled")
        self.assertEqual(self.posts, [])
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
        self.db.disable(SLUG, reg.hook_id, actor=self.actors["second-owner"])
        with self.data._connection(snapshot=True) as conn:
            self.assertEqual(conn.execute("SELECT enabled,key_salt FROM forge_webhooks").fetchone(), (0, ""))

    def test_explicit_reapproval_of_disabled_endpoint_uses_new_generation(self):
        old = self.reg()
        self.emit()
        self.db.stage(old.hook_id)
        self.db.disable(SLUG, old.hook_id, actor=self.actors["second-owner"])
        self.emit(number=2)
        new_config = self.make(endpoint=hooks.Endpoint(ENDPOINT.name, "https://fixture.example/reapproved", PIN))
        new = new_config.register(SLUG, ENDPOINT.name, kinds=hooks.NOTIFY_KINDS, actor=self.actors["second-owner"])
        self.assertEqual(new.hook_id, old.hook_id)
        self.assertNotEqual(new.secret, old.secret)
        self.assertEqual(new_config.stage(new.hook_id), 0)
        self.assertEqual(new_config.dispatch_once(new.hook_id), "idle")
        eid = self.emit(number=3)
        self.assertEqual(new_config.stage(new.hook_id), 1)
        self.assertEqual(new_config.dispatch_once(new.hook_id), "delivered")
        self.assertEqual(self.posts[0][1]["X-Rattle-Event-Id"], eid)
        with self.assertRaises(hooks.WebhookDenied):
            new_config.rotate(SLUG, new.hook_id, actor=self.actors["owner"])

    def test_key_rotation_cancels_pending_and_manual_test_is_local_only(self):
        reg = self.reg()
        self.emit(number=1)
        self.assertEqual(self.db.stage(reg.hook_id), 1)
        first = self.db.queue_test(SLUG, reg.hook_id, actor=self.actors["owner"])
        with self.assertRaises(hooks.WebhookError):
            self.db.queue_test(SLUG, reg.hook_id, actor=self.actors["owner"])
        new = self.db.rotate(SLUG, reg.hook_id, actor=self.actors["owner"])
        self.assertNotEqual(reg.secret, new.secret)
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
        self.assertEqual(len(self.opens), 0)
        self.now += 60
        second = self.db.queue_test(SLUG, reg.hook_id, actor=self.actors["owner"])
        self.assertNotEqual(first, second)
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "delivered")
        body, headers = self.posts[0]
        self.assertEqual(json.loads(body), {"event_id":second, "slug":SLUG, "kind":"webhook.test", "entity":"test"})
        with self.data._connection(snapshot=True) as conn:
            self.assertEqual(len(events.read_after(conn, slug=SLUG)), 1)
        signature = headers["X-Rattle-Signature"]
        self.assertNotEqual(signature, "v1=" + hmac.new(
            reg.secret.encode(), headers["X-Rattle-Timestamp"].encode() + b"." + body, "sha256").hexdigest())

    def test_retries_bounded_stable_id_and_do_not_follow_redirect(self):
        reg = self.reg()
        eid = self.db.queue_test(SLUG, reg.hook_id, actor=self.actors["owner"])
        self.codes = [503, TimeoutError("synthetic unsent detail"), 429, 503]
        for delay in (15, 60, 300):
            self.assertEqual(self.db.dispatch_once(reg.hook_id), "queued")
            self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
            self.now += delay
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "dead")
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
        self.assertEqual([x["X-Rattle-Event-Id"] for _, x in self.posts], [eid]*4)
        self.db.queue_test(SLUG, reg.hook_id, actor=self.actors["owner"])
        self.codes = [302]
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "dead")
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
        self.assertEqual(self.opens, [ENDPOINT]*5)

    def test_queue_backpressure_does_not_skip_durable_feed_and_lease_recovers(self):
        reg = self.reg()
        for n in range(1, hooks._MAX_QUEUE+3):
            self.emit(number=n)
        self.assertEqual(sum(self.db.stage(reg.hook_id) for _ in range(8)), hooks._MAX_QUEUE)
        self.assertEqual(self.db.stage(reg.hook_id), 0)
        # Simulate lost worker after claiming but before sending any bytes.
        issued = self.db._claim(reg.hook_id)
        self.assertEqual(self.db.dispatch_once(reg.hook_id), "idle")
        self.now += hooks._LEASE
        reclaimed = self.db._claim(reg.hook_id)
        self.assertEqual(issued[3], reclaimed[3])
        self.assertEqual(reclaimed[6], issued[6] + 1)
        self.assertNotEqual(issued[-1], reclaimed[-1])
        self.assertEqual(self.db._complete(reg.hook_id, issued[3], issued[-1], issued[6], "delivered"), "cancelled")
        self.assertEqual(self.db._complete(reg.hook_id, reclaimed[3], reclaimed[-1], reclaimed[6], "delivered"), "delivered")
        self.assertEqual(self.db.stage(reg.hook_id), 1)


class PinnedTransportTests(unittest.TestCase):
    def test_noncanonical_and_nonpublic_addresses_are_refused_without_network(self):
        for address in ("127.0.0.1", "10.0.0.1", "169.254.0.1", "224.1.1.1", "0.0.0.0", "100.64.0.1", "::1"):
            with self.subTest(address=address), self.assertRaises(hooks.WebhookError):
                hooks.Endpoint("approved", ENDPOINT.url, address)
        for url in (
            "http://fixture.example/update", "https://fixture.example:8443/update",
            "https://fixture.example/a/../update", "https://fixture.example/%2f", "https://fixture.example/a?x=y",
            "https://fixture.example/a#frag", "https://fixture.example/a\r\nUnexpected: header",
            "https://127.0.0.1/a", "https://operator@fixture.example/a", "https://fixture.example//a",
        ):
            with self.subTest(url=url), self.assertRaises(hooks.WebhookError):
                hooks.Endpoint("approved", url, PIN)

    def test_pinned_literal_sni_validation_and_bounded_http(self):
        calls = []

        class FakeSocket:
            def __enter__(self):
                return self
            def __exit__(self, *_):
                pass
            def settimeout(self, seconds):
                self.assert_positive = seconds > 0
            def connect(self, address):
                calls.append(("connect", address))
            def sendall(self, data):
                calls.append(("bytes", data))
            def recv(self, cap):
                data = b"HTTP/1.1 204 No Content\r\nX-Synthetic: ok\r\n\r\n"
                assert len(data) <= cap
                return data

        class FakeContext:
            def wrap_socket(self, tcp, *, server_hostname):
                calls.append(("sni", server_hostname))
                return tcp

        fake = FakeContext()
        with patch.object(hooks.socket, "socket", return_value=FakeSocket()) as factory, patch.object(
                hooks.socket, "getaddrinfo", side_effect=AssertionError("DNS must not be used")), patch.object(
                hooks.ssl, "create_default_context", return_value=fake):
            deadline = time.monotonic() + 3
            with hooks._open_pinned(ENDPOINT, deadline) as wire:
                self.assertEqual(wire.send(b"{}", {}, deadline), 204)
        factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.assertEqual(fake.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(fake.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(fake.check_hostname)
        self.assertEqual(calls[:2], [("connect", (PIN, 443)), ("sni", "fixture.example")])
        self.assertIn(b"POST /forge/updates HTTP/1.1\r\nHost: fixture.example\r\n", calls[2][1])
        self.assertTrue(calls[2][1].endswith(b"\r\n\r\n{}"))


if __name__ == "__main__":
    unittest.main()
