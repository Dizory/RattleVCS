"""Real Chromium HTTPS form regression against the isolated identity routes.

Run: python3 -B -m unittest -v test_forge_agent_identity_browser.
Optional RV_TEST_CHROMIUM overrides the local Chrome/Chromium executable path.
Set RV_TEST_AGENT_ASSEMBLED=1 with PYTHONPATH pointing at a staged schema-5
app to exercise the actual Forge handler, browser login and settings link.
No live services are contacted. Screenshot is optional and contains no credentials.
"""
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest

from test_forge_agent_identity import TEST_PASSWORD, auth, agent
from forge_agent_identity_routes import ROUTE, serve


HERE = Path(__file__).resolve().parent
CHROMIUM = Path(os.environ.get("RV_TEST_CHROMIUM", "/usr/bin/chromium"))
SLUG = "synthetic-agent"
BASE = f"/r/{SLUG}/settings/agents"
COOKIE = "__Host-rvsession"
LABEL = "Synthetic browser integration"
SCOPE = "issue.write"


class FixtureHandler(BaseHTTPRequestHandler):
    def _dispatch(self):
        target = ROUTE.fullmatch(self.path)
        if target is None:
            self.send_error(404)
            return
        if self.command == "POST":
            self.server.post_log.append((self.path, tuple(self.headers.get_all("Origin", []))))
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        marker = cookies.get(COOKIE)
        token = marker.value if marker is not None else None
        session = self.server.store.session(token)
        serve(self, *target.groups(), session, token)

    do_GET = do_HEAD = do_POST = _dispatch

    def log_message(self, _format, *_args):
        pass  # do not log raw requests or response secrets


def _cert(work):
    certificate, key = work / "cert.pem", work / "key.pem"
    subprocess.run(
        ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
         "-days", "1", "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1",
         "-keyout", str(key), "-out", str(certificate)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=15,
    )
    return certificate, key


@contextmanager
def _fixture(work, assembled):
    cert, key = _cert(work)
    if assembled:
        import forge_catalogue
        import forge_server
        root = work / "forge"
        root.mkdir(mode=0o700)
        service = forge_server.make_server(root, ("127.0.0.1", 0), "https://127.0.0.1",
                                           discussions_enabled=True)
        service.store.bootstrap("owner", TEST_PASSWORD)
        forge_catalogue.create(root, service.store, SLUG)
        original = service.RequestHandlerClass

        class RecordObservedOrigin(original):
            def do_POST(self):
                if ROUTE.fullmatch(self.path):
                    self.server.post_log.append((self.path, tuple(self.headers.get_all("Origin", []))))
                return super().do_POST()

        service.RequestHandlerClass = RecordObservedOrigin
    else:
        store = auth.Store(work / "auth")
        store.bootstrap("owner", TEST_PASSWORD)
        store.register_repo(SLUG)
        with store._connection(write=True) as conn:
            assert conn.execute("PRAGMA user_version").fetchone() == (5,)
            assert conn.execute("SELECT 1 FROM sqlite_master WHERE name='agent_credentials'").fetchone() == (1,)
        service = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        service.store = store
    with service as server:
        server.origin = f"https://127.0.0.1:{server.server_port}"
        server.post_log = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=3)


class IdentityBrowserTests(unittest.TestCase):
    def test_owner_real_forms_issue_rotate_and_revoke_over_https(self):
        try:
            from playwright.sync_api import sync_playwright
        except ModuleNotFoundError:
            self.skipTest("local Playwright is not installed")
        chromium = Path(os.environ.get("RV_TEST_CHROMIUM", str(CHROMIUM))).resolve()
        if not (chromium.is_file() and os.access(chromium, os.X_OK) and shutil.which("openssl")):
            self.skipTest("local Chromium and openssl are required")
        with tempfile.TemporaryDirectory(prefix="rv-service-forms-browser-") as directory:
            work = Path(directory)
            assembled = True  # Packaged acceptance always uses the real staged Forge.
            with _fixture(work, assembled) as server, sync_playwright() as playwright:
                store = server.store
                with store._connection(snapshot=True) as conn:
                    self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (5,))
                owner_token = None if assembled else store.login("owner", TEST_PASSWORD)[0]
                browser = playwright.chromium.launch(executable_path=str(chromium), args=["--disable-dev-shm-usage"])
                try:
                    for layout in ({"width": 1280, "height": 850}, {"width": 360, "height": 810}):
                        with self.subTest(width=layout["width"]):
                            self._check_flow(browser, server, store, owner_token, layout)
                    self.assertEqual(server.post_log,
                                     [(BASE + action, (server.origin,))
                                      for _ in range(2) for action in ("/create", "/rotate", "/revoke")])
                finally:
                    browser.close()

    def _check_flow(self, browser, server, store, owner_token, viewport):
        context = browser.new_context(viewport=viewport, ignore_https_errors=True)
        def local_only(route):
            if route.request.url.startswith(server.origin + "/"):
                route.continue_()
            else:
                route.abort()

        try:
            context.route("**/*", local_only)
            if owner_token is not None:
                context.add_cookies([{"name": COOKIE, "value": owner_token, "url": server.origin,
                                      "secure": True, "httpOnly": True, "sameSite": "Strict"}])
            page = context.new_page()
            page.set_default_timeout(5000)
            errors = []
            page.on("pageerror", lambda _: errors.append("browser runtime error"))
            page.on("console", lambda message: errors.append("browser console error") if message.type == "error" else None)
            if owner_token is None:
                page.goto(server.origin)
                page.get_by_label("Имя пользователя").fill("owner")
                page.get_by_label("Пароль").fill(TEST_PASSWORD)
                page.get_by_role("button", name="Войти", exact=True).click()
                page.get_by_role("heading", name="Репозитории", exact=True).wait_for()
                page.goto(server.origin + f"/r/{SLUG}/settings")
                with page.expect_response(lambda response: response.url == server.origin + BASE) as event:
                    page.get_by_role("link", name="Доступ для агентов (MCP и API)", exact=True).click()
                listing = event.value
            else:
                listing = page.goto(server.origin + BASE)
            self.assertEqual(listing.status, 200)
            self.assertEqual(listing.headers["referrer-policy"], "same-origin")
            self.assertTrue(page.get_by_role("heading", name="Сервисные токены · " + SLUG).is_visible())
            form = page.locator('form[action$="/create"]')
            form.locator('input[name="label"]').fill(LABEL)
            form.locator('select[name="audience"]').select_option("forge-mcp")
            form.locator('input[name="scope_issue_write"]').check()
            first = self._submit(page, "create", "Выпустить токен", 201)
            before = self._principal(store, first)
            self.assertIsNotNone(before)
            self.assertEqual(before.scopes, frozenset({SCOPE}))

            page.get_by_role("link", name="Вернуться к токенам").click()
            self.assertTrue(page.get_by_text(LABEL, exact=True).is_visible())
            self.assertTrue(first not in page.content(), "first bearer was displayed again")
            fresh = self._submit(page, "rotate", "Заменить токен", 200)
            self.assertTrue(fresh != first, "rotation did not issue a new bearer")
            self.assertIsNone(self._principal(store, first))
            after = self._principal(store, fresh)
            self.assertIsNotNone(after)
            self.assertEqual(after.credential_id, before.credential_id)
            self.assertEqual(after.generation, before.generation + 1)

            page.get_by_role("link", name="Вернуться к токенам").click()
            self.assertTrue(fresh not in page.content(), "rotated bearer was displayed again")
            self._submit(page, "revoke", "Отозвать токен", 303)
            self.assertTrue(page.get_by_text("Токенов нет.", exact=True).is_visible())
            self.assertEqual(page.get_by_text(LABEL, exact=True).count(), 0)
            self.assertIsNone(self._principal(store, fresh))
            self.assertEqual(page.locator("#service-token").count(), 0)
            self.assertEqual(page.evaluate("document.documentElement.scrollWidth"), viewport["width"])
            self.assertEqual(errors, [])
            if os.environ.get("RV_TEST_AGENT_SCREENSHOT"):
                page.screenshot(path=str(Path(os.environ["RV_TEST_AGENT_SCREENSHOT"]) /
                                         f"identity-settings-{viewport['width']}.png"))
        finally:
            context.close()

    def _submit(self, page, action, label, expected):
        path = BASE + "/" + action
        form = page.locator(f'form[action="{path}"]').first
        with page.expect_response(lambda response: response.request.method == "POST" and response.url.endswith(path)) as evt:
            form.get_by_role("button", name=label, exact=True).click()
        response = evt.value
        self.assertEqual(response.status, expected)
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertEqual(response.headers["referrer-policy"], "same-origin")
        if action == "revoke":
            self.assertEqual(response.headers["location"], BASE)
            page.wait_for_url("**" + BASE)
            return None
        raw = page.locator("#service-token").inner_text()
        self.assertTrue(raw.startswith("rva_mcp_") and len(raw) == 51, "one-time credential missing")
        self.assertTrue(raw not in page.url, "credential appeared in the URL")
        self.assertTrue(all(raw not in value for value in response.headers.values()),
                        "credential appeared in response headers")
        return raw

    @staticmethod
    def _principal(store, raw):
        with store._connection(snapshot=True) as conn:
            return agent.authenticate(conn, raw, audience="forge-mcp", slug=SLUG, scope=SCOPE)


if __name__ == "__main__":
    unittest.main()
