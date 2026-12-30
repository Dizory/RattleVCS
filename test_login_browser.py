"""Optional real Chromium regression. Run `python3 -B test_login_browser.py`.

Requires OpenSSL, Playwright for Python, and its Chromium (installed via
`python3 -m playwright install chromium`), or supply `--chromium /path/to/bin`.
Uses temporary storage and HTTPS on 127.0.0.1 only. No injected request headers:
Chromium submits the real login, repository and logout forms, and the HTTP
handler observes the Origin that arrived. Device profiles are emulations.
"""

import argparse
import contextlib
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading

from forge_auth import Store
from forge_server import Handler, make_server


@contextlib.contextmanager
def fixture(work, tls, *, old_policy=False):
    root = work / ("old" if old_policy else "new")
    root.mkdir(mode=0o700)
    password = secrets.token_urlsafe(27)
    Store(root / "auth").bootstrap("owner", password)
    seen = []

    class Capture(Handler):
        def do_POST(self):
            # Never collect the body or any cookies, credentials, or query strings.
            seen.append((self.path.partition("?")[0], tuple(self.headers.get_all("Origin", []))))
            super().do_POST()

        def send_header(self, keyword, value):
            # Reproduce precisely the old response-policy behavior on the same
            # production handler. Do not construct or modify any browser request.
            if old_policy and keyword.lower() == "referrer-policy":
                value = "no-referrer"
            super().send_header(keyword, value)

    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1") as server:
        origin = f"https://127.0.0.1:{server.server_address[1]}"
        server.origin = origin
        server.RequestHandlerClass = Capture
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield origin, password, seen
        finally:
            server.shutdown()
            worker.join(timeout=5)


def within_origin(context, origin):
    # Contain browser traffic without supplying or altering its request headers.
    context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
    return context


def click_form(page, origin, path, button, status):
    with page.expect_response(lambda response: response.url == origin + path and response.request.method == "POST") as got:
        button.click()
    assert got.value.status == status, f"POST {path}: expected {status}, got {got.value.status}"


def fill_login(page, origin, password, expected_policy):
    first = page.goto(origin + "/")
    assert first.status == 200 and first.header_value("referrer-policy") == expected_policy
    form = page.locator('form[action="/login"]')
    form.locator('input[name="username"]').fill("owner")
    form.locator('input[name="password"]').fill(password)
    return form.locator('button[type="submit"]')


def check_reveal(page, password, mobile):
    field = page.locator("#signin-password")
    toggle = page.locator("#signin-reveal")
    assert field.get_attribute("type") == "password"
    assert toggle.is_visible() and toggle.get_attribute("aria-label") == "Показать пароль"
    assert toggle.evaluate("b => b.type === 'button' && b.form.id === 'signin-form'")
    initial = field.bounding_box()
    press = toggle.tap if mobile else toggle.click
    press()
    assert field.get_attribute("type") == "text" and field.input_value() == password
    assert field.bounding_box() == initial
    assert toggle.get_attribute("aria-label") == "Скрыть пароль"
    assert page.locator(".eye-off").is_visible() and not page.locator(".eye").is_visible()
    press()
    assert field.get_attribute("type") == "password" and field.input_value() == password
    toggle.press("Space")
    assert field.get_attribute("type") == "text"
    toggle.press("Escape")
    assert field.get_attribute("type") == "password"
    toggle.press("Enter")
    assert field.get_attribute("type") == "text" and field.input_value() == password
    assert field.evaluate("e => Array.from(new FormData(e.form).keys()).join(',') === 'username,password'")
    # Submit the real form while revealed to check the native login path.


def run(chromium, sync_playwright, expect):
    with tempfile.TemporaryDirectory(prefix="rv-login-browser-") as temp, sync_playwright() as pw:
        work = Path(temp)
        cert, key = work / "localhost.pem", work / "localhost.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            "-out", str(cert), "-keyout", str(key),
        ], check=True, capture_output=True, timeout=15)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        browser = pw.chromium.launch(headless=True, executable_path=chromium,
                                     args=["--disable-dev-shm-usage"])
        try:
            with fixture(work, tls, old_policy=True) as (origin, password, seen):
                context = within_origin(browser.new_context(ignore_https_errors=True), origin)
                page = context.new_page()
                button = fill_login(page, origin, password, "no-referrer")
                click_form(page, origin, "/login", button, 403)
                expect(page.get_by_text("Доступ запрещён.")).to_be_visible()
                assert seen == [("/login", ("null",))], "Old policy did not send literal Origin: null"
                assert not context.cookies(), "Rejected login issued a browser cookie"
                context.close()
            with fixture(work, tls) as (origin, password, seen):
                profiles = (
                    ("desktop", {"viewport": {"width": 1440, "height": 900}}),
                    ("mobile", {"viewport": {"width": 390, "height": 664},
                                "device_scale_factor": 3, "is_mobile": True, "has_touch": True}),
                )
                for name, profile in profiles:
                    seen.clear()
                    context = within_origin(browser.new_context(**profile, ignore_https_errors=True), origin)
                    page = context.new_page()
                    button = fill_login(page, origin, password, "same-origin")
                    icon = page.locator('head link[rel="icon"][type="image/svg+xml"]')
                    assert icon.get_attribute("href") == "/assets/forge-mark.svg"
                    assert icon.evaluate("""async link => {
                        const img = new Image();
                        img.src = link.href;
                        await img.decode();
                        return img.naturalWidth === 36 && img.naturalHeight === 36;
                    }""")
                    fallback = context.request.get(origin + "/favicon.ico")
                    assert fallback.status == 200 and fallback.headers["content-type"] == "image/svg+xml"
                    assert fallback.body() == context.request.get(origin + "/assets/forge-mark.svg").body()
                    head = context.request.head(origin + "/assets/forge-mark.svg")
                    assert head.status == 200 and head.headers["content-type"] == "image/svg+xml"
                    assert int(head.headers["content-length"]) > 0 and not head.body()
                    assert not context.cookies()
                    expect(page.locator(".forge-signin h1")).to_have_css("font-weight", "400")
                    expect(button).to_have_css("font-weight", "500")
                    check_reveal(page, password, name == "mobile")
                    assert not seen and not context.cookies()
                    require_no_overflow(page, name)
                    click_form(page, origin, "/login", button, 303)
                    expect(page.get_by_role("heading", name="Репозитории", exact=True)).to_be_visible()
                    assert not page.locator("script,#signin-reveal").count()
                    cookies = context.cookies()
                    assert len(cookies) == 1 and cookies[0]["name"] == "__Host-rvsession" and cookies[0]["secure"]
                    assert cookies[0]["httpOnly"] and cookies[0]["sameSite"] == "Strict"
                    require_no_overflow(page, name)
                    slug = "browser-" + name
                    page.locator(".create-repo > summary").click()
                    create = page.locator('form[action="/repos"]')
                    create.locator('input[name="slug"]').fill(slug)
                    click_form(page, origin, "/repos", create.locator('button[type="submit"]'), 303)
                    expect(page.get_by_role("heading", name=slug, exact=True)).to_be_visible()
                    require_no_overflow(page, name)
                    navigation = page.locator(".forge-account")
                    navigation.locator(".account-trigger").click()
                    click_form(page, origin, "/logout", navigation.locator('form[action="/logout"] button'), 303)
                    expect(page.get_by_role("heading", name="Вход в Forge", exact=True)).to_be_visible()
                    assert not context.cookies(), "Logout did not clear the browser cookie"
                    assert page.locator("#signin-password").get_attribute("type") == "password"
                    assert seen == [(path, (origin,)) for path in ("/login", "/repos", "/logout")], (
                        "Browser did not send intact same-origin metadata for all three real forms"
                    )
                    context.close()
                    print(f"PASS: Chromium {name}: login, secure session, create repo, logout; real Origin")
        finally:
            browser.close()
        print("PASS: original no-referrer behavior: real Chromium Origin null -> 403")


def require_no_overflow(page, profile):
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), (
        f"Unexpected document-level horizontal overflow in {profile} viewport"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", default=None, help="Use an existing Chromium binary")
    args = parser.parse_args()
    try:
        from playwright.sync_api import expect, sync_playwright
    except ImportError as exc:
        raise SystemExit("Optional test requires Python Playwright and a Chromium executable.") from exc
    run(args.chromium, sync_playwright, expect)


if __name__ == "__main__":
    main()
