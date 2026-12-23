"""Owner/UI, operator bootstrap and periodic wake tests, local fixtures only."""

from contextlib import contextmanager
from email.message import Message
import json
from pathlib import Path
import re
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_forge_webhooks as fixtures
import forge_auth as auth
import forge_boot
import forge_catalogue
import forge_webhooks as hooks
import forge_webhook_routes as routes
import pilot

SLUG = fixtures.SLUG
ORIGIN = "https://forge.example"


class FakeHandler:
    def __init__(self, server, origin=ORIGIN):
        self.server = server
        self.headers = Message()
        if origin is not None:
            self.headers["Origin"] = origin

    def reply(self, status, body=b"", content_type=None):
        return status, body, content_type

    def redirect(self, path):
        return 303, path, None


class RouteTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-webhook-ui-")))
        self.root = directory / "forge"
        self.root.mkdir(mode=0o700)
        lock = forge_boot.prepare(self.root, b"independent webhook UI test identity")
        import os
        os.close(lock)
        self.store = auth.Store(self.root / "auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", fixtures.P)
            self.store.add_user("reader", fixtures.P, "reader")
            self.actors = {name: self.store.login(name, fixtures.P) for name in ("owner", "reader")}
        forge_catalogue.create(self.root, self.store, SLUG)
        forge_catalogue.create(self.root, self.store, "other")
        self.store.grant(SLUG, "reader", "viewer")
        with self.store._connection(write=True) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            self.assertIn(version, (4,5))
            if version == 4:
                for stmt in fixtures.identity.AGENT_SCHEMA_SQL + fixtures.events.EVENT_SCHEMA_SQL + hooks.WEBHOOK_SCHEMA_SQL:
                    conn.execute(stmt)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forge_webhook_filters").fetchone(), (0,))
        self.svc = SimpleNamespace(root=self.root, store=self.store, origin=ORIGIN, transaction=self.tx,
                                   webhooks=None, webhook_worker=None)
        self.svc.webhooks, _unused = routes.make(self.svc, targets=(fixtures.ENDPOINT,),
                                                 signing_key=hooks.SigningKey(bytes(range(32))), enabled=True)
        self.dir = directory / "operator"
        self.dir.mkdir(mode=0o700)

    @contextmanager
    def tx(self, slug, name, write=False, session_token=None):
        row = self.store.session(session_token)
        if row is None or row[0] != name or self.store.access(name,slug) == "none":
            raise PermissionError()
        yield

    def get(self, name="owner", slug=SLUG, query=None, session=None):
        token = self.actors[name][0]
        if session is None:
            session = self.store.session(token)
        return routes.get(FakeHandler(self.svc), routes.ROUTE.fullmatch(routes.base_url(slug)), query or {}, session, token)

    def form(self, action, *, name="owner", slug=SLUG, origin=ORIGIN, session=None, **fields):
        token, key = self.actors[name]
        if session is None:
            session = self.store.session(token)
        data = {"csrf":key, "slug":slug, **fields}
        return routes.post(FakeHandler(self.svc, origin), "/webhooks/" + action, data, session, token)

    def test_owner_only_exact_csrf_origin_and_target_name(self):
        with self.assertRaises(FileNotFoundError):
            self.get(name="reader")
        with self.assertRaises(FileNotFoundError):
            self.form("register", name="reader", target=fixtures.ENDPOINT.name, events="discussion.topic.created")
        with self.assertRaises(PermissionError):
            self.form("register", origin="https://elsewhere.example", target=fixtures.ENDPOINT.name, events="discussion.topic.created")
        with self.assertRaises(PermissionError):
            self.form("register", csrf="q"*43, target=fixtures.ENDPOINT.name, events="discussion.topic.created")
        with self.assertRaises(ValueError):
            self.form("register", url=fixtures.ENDPOINT.url, target=fixtures.ENDPOINT.name, events="discussion.topic.created")
        with self.assertRaises(hooks.WebhookDenied):
            self.form("register", target="unapproved", events="discussion.topic.created")
        with self.assertRaises(ValueError):
            self.form("register", target=fixtures.ENDPOINT.name)
        for unsupported in ("", "pr.merged", "discussion.mention.created", "git.ref.updated", "*",
                            "discussion.topic.created,discussion.topic.created"):
            self.assertEqual(self.form("register", target=fixtures.ENDPOINT.name, events=unsupported)[0], 409)
        content = self.get()[1]
        for unsupported in ("pr.merged", "discussion.mention.created", "git.ref.updated", "discussion.content.hidden"):
            self.assertNotIn(unsupported.encode(), content)

        status, page, _ = self.form("register", target=fixtures.ENDPOINT.name, events="discussion.topic.created")
        self.assertEqual(status, 200)
        key = re.search(rb"<code>([A-Za-z0-9_-]{43})</code>", page)[1]
        status, info, _ = self.get()
        self.assertEqual(status, 200)
        self.assertNotIn(key, info)
        self.assertNotIn(fixtures.ENDPOINT.url.encode(), info)
        self.assertNotIn(fixtures.ENDPOINT.address.encode(), info)
        id_ = self.svc.webhooks.list(SLUG, actor=self.actors["owner"])[0]["hook_id"]
        with self.assertRaises(hooks.WebhookDenied):
            self.form("rotate", slug="other", hook=id_)

    def test_stale_owner_and_manual_history_no_unsigned_publication(self):
        old_session = self.store.session(self.actors["owner"][0])
        self.assertEqual(self.form("register", target=fixtures.ENDPOINT.name, events="discussion.topic.created")[0], 200)
        id_ = self.svc.webhooks.list(SLUG, actor=self.actors["owner"])[0]["hook_id"]
        # The route queues, never sends unsigned/direct. The real store won't
        # start network without its explicit periodic worker.
        with patch.object(self.svc.webhooks, "dispatch_once", side_effect=AssertionError("not a route operation")):
            self.assertEqual(self.form("test", hook=id_)[0], 303)
            status, body, _ = self.get(query={"hook": id_})
            self.assertEqual(status, 200)
            self.assertIn(b"webhook.test", body)
            self.assertEqual(self.form("retry", hook=id_, event="a"*32)[0], 409)
        self.store.logout(self.actors["owner"][0])
        with self.assertRaises(PermissionError):
            self.form("rotate", hook=id_, session=old_session)

    def test_operator_exact_read_only_mount_denies_unsafe_and_no_thread_without_grant(self):
        p = self.dir / "endpoints.json"
        p.write_text(json.dumps({"version":1,"endpoints":{fixtures.ENDPOINT.name:{
            "url":fixtures.ENDPOINT.url, "address":fixtures.ENDPOINT.address}}}), encoding="ascii")
        p.chmod(0o600)
        key = self.dir / "signing.key"
        key.write_bytes(bytes(range(32)))
        key.chmod(0o400)
        with patch.object(routes, "_load_operator", side_effect=AssertionError("disabled must not read")):
            self.assertIsNone(routes.configure_from_env(self.svc, {}))
        self.svc.webhooks = None
        with patch.object(routes, "OPERATOR_DIR", self.dir), patch.object(pilot, "exact_mount", return_value=False):
            with self.assertRaises(hooks.WebhookError):
                routes.configure_from_env(self.svc, {"RV_WEBHOOK025":"1"})
        with patch.object(routes, "OPERATOR_DIR", self.dir), patch.object(
                pilot,"exact_mount", side_effect=lambda path,*,readonly: path == self.dir and readonly), patch.object(
                pilot,"no_submounts", side_effect=lambda path: path == self.dir):
            worker = routes.configure_from_env(self.svc, {"RV_WEBHOOK025":"1"})
            self.addCleanup(worker.close)
            self.assertIsNone(worker._thread)
            self.assertFalse(worker.arm())
            self.assertTrue(routes.available(self.svc))
            self.svc.webhook_worker = None
            self.svc.webhooks = None
            # Canonical field set and no unsafe key reuse.
            key.chmod(0o644)
            with self.assertRaises(hooks.WebhookError):
                routes.configure_from_env(self.svc, {"RV_WEBHOOK025":"1"})
            key.chmod(0o400)
            p.write_text('{"version":1,"version":1,"endpoints":{}}', encoding="ascii")
            with self.assertRaises(hooks.WebhookError):
                routes.configure_from_env(self.svc, {"RV_WEBHOOK025":"1"})


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WebhookTests(methodName="test_default_and_scratch_staging_never_open_socket")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def test_requires_saved_grant_and_periodically_stages_real_committed_event(self):
        db = self.fixture.db
        worker = routes.Worker(db, interval=1)
        self.addCleanup(worker.close)
        self.assertFalse(worker.arm())
        reg = self.fixture.reg()
        sent = threading.Event()
        dispatch = db.dispatch_once

        def watched(hook_id):
            outcome = dispatch(hook_id)
            if outcome == "delivered":
                sent.set()
            return outcome

        with patch.object(db, "dispatch_once", side_effect=watched):
            self.fixture.emit()
            self.assertTrue(worker.arm())
            self.assertTrue(sent.wait(3))
            db.disable(SLUG, reg.hook_id, actor=self.fixture.actors["owner"])
            self.fixture.emit(number=2)
            limit = time.monotonic() + 4
            while worker._thread is not None and time.monotonic() < limit:
                time.sleep(0.1)
            self.assertIsNone(worker._thread)
            self.assertEqual(len(self.fixture.posts), 1)
        self.assertFalse(worker.arm())

    def test_manual_retry_keeps_event_identity_attempt_budget_and_binding(self):
        db = self.fixture.db
        reg = self.fixture.reg()
        actor = self.fixture.actors["owner"]
        eid = db.queue_test(SLUG, reg.hook_id, actor=actor)
        self.fixture.codes = [410, 410, 204]
        self.assertEqual(db.dispatch_once(reg.hook_id), "dead")
        self.assertTrue(db.history(SLUG, reg.hook_id, actor=actor)[0]["retry"])
        db.retry(SLUG, reg.hook_id, eid, actor=actor)
        with self.assertRaises(hooks.WebhookError):
            db.retry(SLUG, reg.hook_id, eid, actor=actor)
        self.assertEqual(db.dispatch_once(reg.hook_id), "dead")
        db.retry(SLUG, reg.hook_id, eid, actor=actor)
        self.assertEqual(db.dispatch_once(reg.hook_id), "delivered")
        self.assertEqual(db.history(SLUG, reg.hook_id, actor=actor)[0]["attempts"], 3)
        self.assertEqual([x["X-Rattle-Event-Id"] for _, x in self.fixture.posts], [eid]*3)
        with self.assertRaises(hooks.WebhookError):
            db.retry(SLUG, reg.hook_id, eid, actor=actor)
        self.fixture.now += 60
        old_undelivered = db.queue_test(SLUG, reg.hook_id, actor=actor)
        self.fixture.codes = [400]
        self.assertEqual(db.dispatch_once(reg.hook_id), "dead")
        db.rotate(SLUG, reg.hook_id, actor=actor)
        with self.assertRaises(hooks.WebhookError):
            db.retry(SLUG, reg.hook_id, old_undelivered, actor=actor)


if __name__ == "__main__":
    unittest.main()
