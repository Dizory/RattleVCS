#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Chromium journeys against the live, isolated paired fixture.
Run after a fresh owner launch in an isolated loopback test namespace.
Synthetic credentials are read from stdin. No access to deployed accounts.
"""
from http.client import HTTPConnection
from pathlib import Path
import http.server
import ssl
import subprocess
import tempfile
import threading
import re
import runpy
import socket
import sys
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright, expect

api = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
repo, host, value, check = (api[k] for k in ("REPO", "HOST", "value", "check"))
origin = "https://" + host


def prepare(owner):
    pages = repo + "/projects"
    csrf = value(owner.page(pages), "csrf")

    def send(where, action, **data):
        return owner.page(repo + "/" + where, dict(data, csrf=csrf, action=action), 303)

    send("projects", "create-project", name="RattleVCS")
    send("projects", "create-label", name="UI", color="blue")
    send("projects", "create-label", name="Git", color="green")
    send("projects", "create-milestone", name="0.31", due="2032-03-21")
    for pos, title in enumerate(["Сравнение двух веток", "Адаптивная навигация", "Проверка прав при слиянии",
                                 "Экспорт релиза в ZIP", "Поиск по коду", "История файла"], 1):
        where = owner.page(repo + "/issues/create", dict(csrf=csrf, slug="sandbox", title=title,
                                                        description="Подготовить изменения и проверить сценарий."), 303)
        n = where.split("/")[-1]
        send("projects", "tag", issue=n, version=0, label=1 + (pos % 2))
        if pos in (2, 4):
            send("projects", "ticket", issue=n, assignee="owner", priority=2, milestone=1, version=1)
        send("projects", "move", issue=n, version=0, project=1, stage=1 + (pos - 1) % 4)

    pin = re.search(r'<option value="([a-f0-9]{40}:main)"', owner.page(repo + "/environments"))[1]
    send("actions", "define", id=0, version=0, name="Documentation", trigger="*", enabled=1,
         script="require README.md\ntext README.md")
    send("actions", "run", id=1, version=1, pin=pin)
    send("pages", "build", title="Team guide", path="README.md", pin=pin)
    send("pages", "deploy", version=0, build=1)
    send("releases", "draft", tag="v1.0", title="Первый релиз", notes="Архив исходников готов к загрузке.", pin=pin)
    send("packages", "publish-package", name="handbook", version="1.0", path="README.md", pin=pin)
    send("environments", "create", name="Работа с документацией", pin=pin)
    send("environments", "add", id=1, version=1, path="docs/start.md", contents="# RattleVCS\n\nДокументация проекта\n")


class Edge(http.server.BaseHTTPRequestHandler):
    def forward(self):
        if self.headers.get("Host") != host or not self.path.startswith("/") or self.path.startswith("//"):
            self.send_error(404)
            return
        headers = {"Host": host, "X-Forwarded-Proto": "https"}
        for k in ("Cookie", "Content-Type", "Accept", "Origin", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-Site"):
            if k in self.headers:
                headers[k] = self.headers[k]
        length = int(self.headers.get("Content-Length", 0))
        check(0 <= length <= 65536, "bounded browser test")
        conn = HTTPConnection("127.0.0.1", 18081, timeout=16)
        try:
            conn.request(self.command, self.path, body=self.rfile.read(length) if length else None, headers=headers)
            res = conn.getresponse()
            data = res.read()
            self.send_response_only(res.status)
            for k, v in res.getheaders():
                if k.lower() not in ("connection", "transfer-encoding", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            try:
                self.end_headers()
                self.wfile.write(data)
            except (ssl.SSLEOFError, BrokenPipeError, ConnectionResetError):
                # Chromium may cancel a pending request when closing the tab.
                pass
        finally:
            conn.close()

    do_GET = do_POST = forward

    def log_message(self, fmt, *args):
        pass


def mock_proxy():
    # Bound to an isolated loopback namespace with no external interfaces.
    with tempfile.TemporaryDirectory() as tmp:
        key, crt = Path(tmp, "proxy.key"), Path(tmp, "proxy.crt")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=" + host, "-addext", "subjectAltName=DNS:" + host,
                        "-keyout", key, "-out", crt], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(crt, key)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Edge)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def check_width(page, errors):
    bad = page.evaluate("""() => [...document.querySelectorAll(
        'html,body,main,.gh-code-tools,.gh-code-primary,.ws,.ws-menu,.ws-head,.ws-stage,.ws-filter,.wb-tab-strip,.ws-progress,.ws-item,' +
        '.ws-card,.ws-insights,.ws-add,.ws-links,.ws-toolbar,.ws-tree,.ws-apps,.ws-lab,.ws-panel,.ws-flow,.ws-site,' +
        '.account-card,.account-fields,.factor,.signin-form,.factor-actions,.backup-codes'
        )].filter(el=>el.clientWidth>0 && el.scrollWidth>el.clientWidth+1)
        .map(el=>[el.className || el.nodeName, el.scrollWidth-el.clientWidth])""")
    if bad:
        errors.append((urlsplit(page.url).path, page.viewport_size["width"], bad))


def check_authenticator(page, ctx, password, errors):
    """Keep receipts in this disposable browser. Never screenshot the secret or print it."""
    otp = runpy.run_path(str(Path(__file__).with_name("verify-native-two-factor.py")))["otp"]
    url = origin + "/account/two-factor"
    page.goto(url)
    page.locator('.factor input[name="password"]').fill(password)
    page.locator('.factor button[value="begin"]').click()
    expect(page.locator("svg.enrollment-qr")).to_be_visible()
    page.locator(".manual-key summary").click()
    seed = page.locator(".enrollment-key").inner_text()
    for width in (1440, 390, 320):
        page.set_viewport_size(dict(width=width, height=754))
        check_width(page, errors)
    page.locator('.factor input[name="otp"]').fill(otp(seed, 0))
    page.locator('.factor button[value="confirm"]').click()
    codes = page.locator(".backup-codes code")
    expect(codes).to_have_count(8)
    spare = codes.first.inner_text()
    check_width(page, errors)
    ctx.clear_cookies()
    page.goto(origin + "/login")
    page.locator('#signin-username').fill("owner")
    page.locator('#signin-form input[name="password"]').fill(password)
    page.locator('#signin-form button[type=submit]').click()
    expect(page.locator("#signin-code")).to_be_visible()
    check_width(page, errors)
    page.locator("#signin-code").fill(otp(seed, 1))
    page.locator('#signin-form button[type=submit]').click()
    expect(page).to_have_url(origin + "/")
    page.goto(url)
    check_width(page, errors)
    page.locator('.factor input[name="password"]').fill(password)
    page.locator('.factor input[name="otp"]').fill(spare)
    page.locator('.factor button[value="disable"]').click()
    expect(page.locator('.factor button[value="begin"]')).to_be_visible()


def run(owner, out, password):
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--host-resolver-rules=MAP " + host + " 127.0.0.1"])
        errors = []
        shots = {"projects?project=1": "board", "environments?id=1": "work", "actions": "actions",
                 "extensions": "extensions", "insights": "activity", "": "code", "issues": "issues",
                 "issues/2": "ticket", "actions?delivery=1": "delivery", "/": "catalogue", "/account": "account"}
        routes = ["", "projects?project=1", "projects?manage=1", "projects?project=1&issue=2",
                  "environments", "environments?id=1", "environments?id=1&file=docs%2Fstart.md",
                  "extensions", "actions", "actions?edit=1", "actions?run=1", "rules", "security",
                  "webhooks", "webhooks?edit=0", "notifications?tab=all", "insights", "organizations",
                  "releases", "releases?edit=1", "packages", "pages", "pages?manage=1",
                  "dependencies", "dependencies?manage=1", "actions?delivery=1",
                  "issues", "issues/2", "/account", "/u/owner", "/", "/account/security",
                  "/account/two-factor", "/repos/new", "/repos/new?import"]
        for locale, theme in (("ru", "dark"), ("en", "light")):
            ctx = browser.new_context(color_scheme=theme, service_workers="block", ignore_https_errors=True)
            session = next(x for x in owner.cookie.split("; ") if x.startswith("__Host-rvsession="))
            ctx.add_cookies([{"name": name, "value": v, "url": origin, "secure": True}
                             for name, v in [session.split("=", 1), ("__Host-rvlocale", locale)]])
            page = ctx.new_page()
            page.on("pageerror", lambda err: errors.append(("page", str(err))))
            page.on("console", lambda m: errors.append(("console", m.type, m.text[:100])) if m.type in ("error","warning") else None)
            for path in routes:
                url = origin + (path if path.startswith("/") else repo + ("/" + path if path else ""))
                response = page.goto(url)
                check(response.ok and page.url == url and "RattleVCS Forge" in page.title(), "render " + path)
                expect(page.locator("main")).to_be_visible()
                check(len(page.locator("main").inner_text()) > 20, "substantial content")
                check(page.locator("vite-error-overlay, nextjs-portal").count() == 0, "no error overlay")
                page.evaluate("document.fonts.ready")
                for width, height in ((1440, 900), (1024, 768), (768, 840), (390, 844), (320, 680)):
                    page.set_viewport_size(dict(width=width, height=height))
                    check_width(page, errors)
                    if width in (1440, 390) and path in shots:
                        page.screenshot(path=str(out / f"{shots[path]}-{locale}-{width}.png"))
                    if not path:
                        toggle = page.locator(".gh-code-extra > summary")
                        toggle.press("Enter")
                        panel = page.locator(".gh-code-extra-panel")
                        expect(panel).to_be_visible()
                        for suffix in ("fork", "template", "edit?mode=add"):
                            expect(panel.locator(f'a[href*="/{suffix}"]')).to_be_visible()
                        rect = panel.bounding_box()
                        check(0 <= rect["x"] <= width - rect["width"] + 1, "code actions inside viewport")
                        check_width(page, errors)
                        if width == 390:
                            page.screenshot(path=str(out / f"code-menu-{locale}-{width}.png"))
                        page.locator(".gh-code-menu > summary").press("Enter")
                        expect(panel).to_be_hidden()
                        expect(page.locator(".wb-clone-field input")).to_be_visible()
                        check_width(page, errors)
                        page.locator(".gh-code-menu > summary").press("Enter")
                    if path == "projects?project=1":
                        toggle = page.locator(".ws-switch summary")
                        toggle.press("Enter")
                        expect(page.locator(".ws-menu")).to_be_visible()
                        check_width(page, errors)
                        if width == 390:
                            page.screenshot(path=str(out / f"menu-{locale}-{width}.png"))
                        toggle.press("Enter")
                if path == "extensions":
                    page.locator(".ws-apps details summary").first.click()
                    check_width(page, errors)
            page.set_viewport_size(dict(width=390, height=844))
            page.goto(origin + repo + "/projects")
            page.locator(".ws-switch summary").press("Enter")
            page.locator('.ws-menu a[href$="/environments"]').click()
            page.locator('.ws-feed a[href$="environments?id=1"]').click()
            page.locator('.ws-tree a[href*="docs%2Fstart.md"]').click()
            editor = page.locator('textarea[name="contents"]')
            expect(editor).to_be_visible()
            draft = "# RattleVCS\n\nПравки из редактора " + locale
            editor.fill(draft)
            page.locator(".ws-file > form button").first.click()
            expect(editor).to_have_value(draft)
            page.locator('.ws-file form[action$="/edit"] button').click()
            expect(page.locator("#file-editor")).to_be_visible()
            expect(page.locator('#file-editor textarea[name="text"]')).to_have_value(draft)
            check_width(page, errors)
            if locale == "en":
                check_authenticator(page, ctx, password, errors)
            ctx.close()
        browser.close()
        check(not errors, str(list(dict.fromkeys(str(err) for err in errors))[:24]))
        print(f"Chromium checked {len(routes)} real routes, two languages, two themes, five widths, both editor journeys and authenticator sign-in.")


if __name__ == "__main__":
    check(len(sys.argv) == 3 and sys.argv[1] == "127.0.0.1" and socket.if_nameindex() == [(1,"lo")],
          "requires the isolated loopback test network")
    password = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", password), "test password shape")
    owner = api["Client"](sys.argv[1])
    owner.page("/login", dict(username="owner", password=password), 303)
    prepare(owner)
    with mock_proxy() as server:
        run(owner, Path(sys.argv[2]), password)
