"""Owner wake settings through literal HTTP against the inherited Forge Handler.

python3 -B -m unittest -q test_forge_wake_ui

Sockets are local socketpairs; the fixture repositories, CSRF, bearer and
outbox are disposable. No worker or outbound service is started.
"""

from contextlib import contextmanager
from email.parser import BytesParser
from pathlib import Path
import socket
import tempfile
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import forge_auth as auth
import forge_agent_identity as identity
import forge_catalogue
import forge_events as events
import forge_large_mode
from forge_server import Handler
import forge_wake_ui as web


ORIGIN = "https://forge.example.test"
PASSWORD = "disposable local browser fixture password"
SLUG, OTHER = "synthetic-wake", "private-sibling"


class WakeUI(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-wake-ui-")))
        self.root = self.home / "forge"
        self.root.mkdir(mode=0o700)
        (self.root / "repos").mkdir(mode=0o700)
        self.store = auth.Store(self.root / "auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", PASSWORD)
            self.store.add_user("reader", PASSWORD, "reader")
            self.owner = self.store.login("owner", PASSWORD)
            self.reader = self.store.login("reader", PASSWORD)
        for slug in (SLUG, OTHER):
            forge_catalogue.create(self.root, self.store, slug)
        self.store.grant(SLUG, "reader", "viewer")
        with self.store._connection(write=True) as db:
            if auth._SCHEMA_VERSION == 4:
                for stmt in identity.AGENT_SCHEMA_SQL + events.EVENT_SCHEMA_SQL:
                    db.execute(stmt)
        self.own_agent, self.token = self.issue(SLUG, "forge-mcp", "wake.consume")
        self.read_agent, self.read_token = self.issue(SLUG, "forge-api", "repo.read")
        self.foreign_agent, self.foreign_token = self.issue(OTHER, "forge-api", "wake.consume")
        self.api_agent, self.api_token = self.issue(SLUG, "forge-api", "wake.consume")

        @contextmanager
        def guarded(slug, name, *, session_token):
            with self.store._connection(snapshot=True) as db:
                row = auth._session_row(db, auth._token_digest(session_token), 0)
                if row is None or row[0] != name or auth._access(db, row[0], slug) == "none":
                    raise FileNotFoundError()
            yield
        self.service = SimpleNamespace(store=self.store, root=self.root, origin=ORIGIN, transaction=guarded,
                                       wake_enabled=True, discussions_enabled=True)

    def issue(self, slug, audience, scope):
        with self.store._connection(write=True) as db:
            grant = identity.issue(db, slug=slug, actor=self.owner, audience=audience,
                                   scopes=(scope,), label="Synthetic runner")
        return grant.principal.credential_id, grant.take_token()

    def request(self, mode=None, *, form=None, raw=None, actor="owner", slug=SLUG, method=None, origin=ORIGIN, extra=()):
        source = self
        class Live(Handler):
            def action(self):
                token = self.cookie()
                session = self.server.store.session(token) if token else None
                match = web.ROUTE.fullmatch(self.path)
                if match is None:
                    return self.reply(404)
                return web.serve(self, *match.groups(), session, token)
            def handle(self):
                # Empty/unsupported action paths use the normal Forge response,
                # while BaseHTTPRequestHandler still reads exact HTTP bytes.
                return super().handle()

        path = f"/r/{slug}/settings/wake" + ("/" + mode if mode else "")
        method = method or ("POST" if mode else "GET")
        headers = [("Host", "forge.example.test")]
        pair = None if actor is None else getattr(source, actor)
        if pair:
            headers.append(("Cookie", "__Host-rvsession=" + pair[0]))
        if origin is not None:
            headers.append(("Origin", origin))
        if form is not None:
            pairs = list(form.items()) if isinstance(form, dict) else list(form)
            if pair and "csrf" not in {row[0] for row in pairs}:
                pairs.append(("csrf", pair[1]))
            raw = urlencode(pairs).encode("ascii")
        if raw is not None:
            headers += [("Content-Type", "application/x-www-form-urlencoded"), ("Content-Length", str(len(raw)))]
        headers += list(extra)
        head = (f"{method} {path} HTTP/1.1\r\n" + "".join(f"{key}: {value}\r\n" for key, value in headers)
                + "\r\n").encode("ascii")
        client, server = socket.socketpair()
        client.settimeout(8)
        server.settimeout(8)
        failures = []
        def run():
            try:
                with server:
                    Live(server, ("local", 1), self.service)
            except Exception:
                failures.append(True)
        worker = Thread(target=run, daemon=True)
        worker.start()
        with client:
            client.sendall(head + (raw or b""))
            client.shutdown(socket.SHUT_WR)
            output = b""
            while len(output) < 512 * 1024:
                block = client.recv(4096)
                if not block:
                    break
                output += block
        worker.join(timeout=8)
        self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [])
        head, body = output.split(b"\r\n\r\n", 1)
        status, headers = head.split(b"\r\n", 1)
        decoded = BytesParser().parsebytes(headers+b"\r\n\r\n")
        self.assertEqual(decoded["Cache-Control"], "no-store")
        self.assertEqual(decoded["Referrer-Policy"], "same-origin")
        if method != "HEAD":
            self.assertEqual(int(decoded["Content-Length"]), len(body))
        for secret in (self.token, self.read_token, self.foreign_token, self.api_token):
            self.assertNotIn(secret.encode("ascii"), body)
        return int(status.split()[1]), body.decode("utf-8"), decoded

    def form(self, *, agent=None, audience="forge-mcp", confirm="subscribe", kinds=("issue.opened",)):
        result = [("agent_id", agent or self.own_agent), ("audience", audience)]
        if confirm is not None:
            result.append(("confirm", confirm))
        return result + [("kind", value) for value in kinds]

    def rows(self, query, values=()):
        with self.store._connection(snapshot=True) as db:
            return db.execute(query, values).fetchall()

    def publish(self, number, *, slug=SLUG):
        with self.store._connection(write=True) as db:
            return events.emit(db, slug=slug, kind="issue.opened", actor="reader",
                               entity=f"issue:{number}", payload={"issue": number})

    def test_owner_only_no_unavailable_options_or_credentials(self):
        code, page, _ = self.request()
        self.assertEqual(code, 200)
        self.assertIn('id="wake-subscribe"', page)
        self.assertIn(self.own_agent, page)
        self.assertIn(self.api_agent, page)
        self.assertNotIn(self.read_agent, page)
        self.assertNotIn(self.foreign_agent, page)
        self.assertNotIn("Synthetic runner", page)
        self.assertIn('name="confirm" value="subscribe" required', page)
        self.assertNotIn(" checked", page)
        self.assertIn("Репозитории", page)
        self.assertIn("Заданий пока нет", page)
        for kind in web._LABELS:
            self.assertIn(f'name="kind" value="{kind}"', page)
        for unsupported in ("discussion.mention.created", "issue.mention.created", "pr.mention.created",
                            "git.push", "wake.consume&"):
            self.assertNotIn(f'value="{unsupported}"', page)
        self.assertNotIn("lease_token", page)
        self.assertNotIn("payload", page)
        self.assertEqual(self.request(method="HEAD")[:2], (200, ""))
        self.assertEqual(self.request("subscribe", method="GET")[0], 405)
        self.assertEqual(self.request(actor="reader")[0], 403)
        self.assertEqual(self.request(actor=None)[0], 403)
        self.service.wake_enabled = False
        self.assertEqual(self.request()[0], 404)
        self.assertEqual(self.request("subscribe", form=self.form())[0], 404)

    def test_subscribe_requires_live_owner_csrf_origin_consent_and_real_event(self):
        failures = [
            (403, dict(form=self.form(), actor="reader")),
            (403, dict(form=self.form(), actor=None)),
            (403, dict(form=self.form(), origin="https://invalid.example")),
            (403, dict(form=self.form()+[("csrf", self.reader[1])])),
            (400, dict(form=self.form(confirm=None))),
            (400, dict(form=self.form(confirm="yes"))),
            (400, dict(form=self.form(kinds=()))),
            (400, dict(form=self.form(kinds=("issue.opened", "issue.opened")))),
            (400, dict(form=self.form(kinds=("discussion.mention.created",)))),
            (400, dict(form=self.form(kinds=("git.push",)))),
            (400, dict(form=self.form()+[("csrf", self.owner[1]), ("csrf", self.owner[1])])),
            (403, dict(form=self.form(audience="forge-api"))),
            (403, dict(form=self.form(agent=self.foreign_agent, audience="forge-api"))),
            (403, dict(form=self.form(agent=self.read_agent, audience="forge-api"))),
        ]
        for number, (expected, options) in enumerate(failures):
            with self.subTest(case=number):
                self.assertEqual(self.request("subscribe", **options)[0], expected)
        self.assertEqual(self.rows("SELECT id FROM forge_wake_subscriptions"), [])
        self.assertEqual(self.request("subscribe", form=self.form(kinds=tuple(web._LABELS)))[0], 303)
        self.assertEqual(self.rows("SELECT slug,agent_id,audience FROM forge_wake_subscriptions"),
                         [(SLUG, self.own_agent, "forge-mcp")])
        self.assertEqual({kind for (kind,) in self.rows("SELECT kind FROM forge_wake_filters")}, set(web._LABELS))
        self.assertIn(("pr.merged",), self.rows("SELECT kind FROM forge_wake_filters"))
        page = self.request()[1]
        self.assertIn('name="kind" value="pr.merged"', page)
        self.assertIn("Запрос успешно слит", page)
        self.assertEqual(self.request("subscribe", form=self.form(kinds=tuple(web._LABELS)))[0], 303)
        self.assertEqual(len(self.rows("SELECT id FROM forge_wake_subscriptions")), 1)

    def test_real_jobs_metadata_cancel_and_disable_binding(self):
        self.assertEqual(self.request("subscribe", form=self.form())[0], 303)
        event_id = self.publish(1)
        self.publish(99, slug=OTHER)
        with self.store._connection(write=True) as db:
            lease = events.claim(db, slug=SLUG, token=self.token, agent_id=self.own_agent, audience="forge-mcp")
        self.assertIsNotNone(lease)
        code, page, _ = self.request()
        self.assertEqual(code, 200)
        self.assertIn(event_id, page)
        self.assertIn("Получено агентом", page)
        self.assertIn(f'id="wake-job-{lease.job_id}"', page)
        self.assertNotIn(lease.lease_token, page)
        self.assertNotIn("issue:99", page)
        self.assertNotIn('name="agent_id" value="', page)
        self.assertIn('name="confirm" value="cancel" required', page)
        self.assertEqual(self.request("cancel-job", form={"job_id": str(lease.job_id)})[0], 400)
        self.assertEqual(self.request("cancel-job", form={"job_id": str(lease.job_id), "confirm": "cancel"})[0], 303)
        rows = self.rows("SELECT state,lease_digest FROM forge_wake_jobs")
        self.assertEqual(rows, [("cancelled", None)])
        self.publish(2)
        self.assertEqual(self.request("unsubscribe", form={"subscription_id": "1", "confirm": "cancel"})[0], 303)
        self.assertEqual(self.rows("SELECT state FROM forge_wake_jobs ORDER BY id"), [("cancelled",), ("cancelled",)])
        self.publish(3)
        self.assertEqual(len(self.rows("SELECT id FROM forge_wake_jobs")), 2)
        self.assertIn("Отменена", self.request()[1])

    def test_jobs_latest_only_and_stale_binding_cancellable(self):
        self.assertEqual(self.request("subscribe", form=self.form())[0], 303)
        identifiers = [self.publish(i) for i in range(1, web._MAX_JOBS + 3)]
        with self.store._connection(write=True) as db:
            identity.revoke(db, slug=SLUG, actor=self.owner, credential_id=self.own_agent)
        code, page, _ = self.request()
        self.assertEqual(code, 200)
        self.assertIn("Токен недоступен", page)
        self.assertEqual(page.count('id="wake-job-'), web._MAX_JOBS)
        self.assertNotIn(identifiers[0], page)
        self.assertNotIn(identifiers[1], page)
        self.assertIn(identifiers[-1], page)
        self.assertNotIn(f'value="{self.own_agent}"', page)
        self.assertEqual(self.request("unsubscribe", form={"subscription_id": "1", "confirm": "cancel"})[0], 303)

    def test_large_without_pulls_or_disabled_discussions_filters_choices(self):
        path = self.root / "repos" / (SLUG + ".git")
        self.assertTrue(forge_large_mode.activate(path))
        self.service.discussions_enabled = False
        code, page, _ = self.request()
        self.assertEqual(code, 200)
        self.assertNotIn('value="pr.opened"', page)
        self.assertNotIn('value="discussion.topic.created"', page)
        self.assertIn('value="issue.opened"', page)
        for kind in ("pr.opened", "discussion.topic.created"):
            self.assertEqual(self.request("subscribe", form=self.form(kinds=(kind,)))[0], 400)
        self.assertEqual(self.request("subscribe", form=self.form())[0], 303)

    def test_settings_link_requires_explicit_feature_and_owner(self):
        owner = dict(slug=SLUG, role="owner", permission="owner", wake_settings_available=True)
        self.assertIn(f'href="/r/{SLUG}/settings/wake"', web.settings_link(owner))
        for changes in ({"role": "reader"}, {"permission": "viewer"},
                        {"wake_settings_available": False}, {"slug": "../bad"}):
            self.assertEqual(web.settings_link({**owner, **changes}), "")


if __name__ == "__main__":
    unittest.main()
