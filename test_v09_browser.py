"""Optional v0.9 Chrome acceptance over private ephemeral HTTPS only.

Requires OpenSSL, stock Git, Playwright for Python, and its Chromium or
`--chromium /path/to/bin`. Files and credentials are synthetic and disposable.
Pass `--screenshots /path/outside/release` for UI captures; no token reveal,
login password field, or user data is captured. Mobile is Chromium emulation.
"""

import argparse
import base64
import http.client
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile
from urllib.parse import urlsplit

from test_forge_roundtrip import commit, git
from test_login_browser import fixture, require_no_overflow


SLUG = "postprocessor-demo"
MEMBER = "qa-programmer"
LABEL = "Локальная копия"
PAT = re.compile(r"rvp_[A-Za-z0-9_-]{43}\Z")


def post(page, origin, path, button, status=303):
    with page.expect_response(lambda response: response.url == origin + path and response.request.method == "POST") as got:
        button.click()
    response = got.value
    assert response.status == status, f"POST {path}: expected {status}, got {response.status}"
    return response


def login(page, origin, name, password, expect):
    response = page.goto(origin + "/")
    assert response.status == 200 and response.header_value("referrer-policy") == "same-origin"
    form = page.locator('form[action="/login"]')
    form.locator('input[name="username"]').fill(name)
    form.locator('input[name="password"]').fill(password)
    post(page, origin, "/login", form.locator("button"))
    expect(page.get_by_role("heading", name="Репозитории", exact=True)).to_be_visible()
    cookies = page.context.cookies()
    assert len(cookies) == 1 and cookies[0]["name"] == "__Host-rvsession" and cookies[0]["secure"]
    assert cookies[0]["httpOnly"] and cookies[0]["sameSite"] == "Strict"


def nav(page, mobile, path):
    if mobile:
        page.locator('.mobile-menu summary').click()
    page.locator(f'{".mobile" if mobile else ".sidebar"} .navigation a[href="{path}"]').click()


def change_access(page, origin, member, level, expect):
    access = page.locator('.acl-form[action="/access"]')
    if not access.count():
        page.locator('nav.repo-subnav a[href$="/settings"]').click()
    access.locator('select[name="username"]').select_option(member)
    access.locator('select[name="level"]').select_option(level)
    post(page, origin, "/access", access.locator("button"))
    row = page.locator(".access-panel .member-list li").filter(has_text=member)
    expect(row.locator(".record-meta")).to_have_text({"viewer": "Просмотр", "contributor": "Участник"}[level])


def create_branch(page, origin, source, name, expect):
    details = page.locator(".branch-create")
    expect(details).to_be_visible()
    details.locator("summary").click()
    form = details.locator('form[action="/branches"]')
    form.locator('input[name="new"]').fill(name)
    form.locator('select[name="source"]').select_option(source)
    post(page, origin, "/branches", form.locator("button"))
    expect(page).to_have_url(origin + f"/r/{SLUG}?branch={name}")
    expect(page.locator('select[name="branch"]')).to_have_value(name)
    expect(page.get_by_role("link", name="sample.nc", exact=True)).to_be_visible()


def advert(origin, account, *, write=False):
    target = urlsplit(origin)
    assert target.scheme == "https" and target.hostname == "127.0.0.1"
    route = "git-receive-pack" if write else "git-upload-pack"
    auth = base64.b64encode(":".join(account).encode()).decode("ascii")
    connection = http.client.HTTPSConnection(target.hostname, target.port, timeout=10,
                                             context=ssl._create_unverified_context())
    try:
        connection.request("GET", f"/git/{SLUG}.git/info/refs?service={route}",
                           headers={"Authorization": "Basic " + auth})
        with connection.getresponse() as response:
            response.read()
            return response.status
    finally:
        connection.close()


def assert_private_token(page, debug, observed, secret):
    history = debug.send("Page.getNavigationHistory")["entries"]
    urls = observed + [value for entry in history for field in ("url", "userTypedURL")
                       if (value := entry.get(field))]
    assert all(secret not in u for u in urls + [page.url]), "Raw PAT entered a navigation, network URL, or browser history URL"


def screenshot(page, directory, name):
    if directory:
        assert not page.locator(".token-secret").count(), "Refusing to capture the token reveal"
        page.screenshot(path=str(directory / (name + ".png")), full_page=True, animations="disabled")


def profile(browser, tls, work, name, options, screenshots, expect, Error):
    with fixture(work, tls) as (origin, owner_password, seen):
        member_password = secrets.token_urlsafe(27)
        account = (MEMBER, member_password)
        is_mobile = name == "mobile"
        owner = browser.new_context(**options, ignore_https_errors=True)
        member = browser.new_context(**options, ignore_https_errors=True)
        try:
            root = owner.new_page()
            login(root, origin, "owner", owner_password, expect)
            create = root.locator('form[action="/repos"]')
            create.locator('input[name="slug"]').fill(SLUG)
            post(root, origin, "/repos", create.locator("button"))
            expect(root.get_by_role("heading", name=SLUG, exact=True)).to_be_visible()
            require_no_overflow(root, name)

            nav(root, is_mobile, "/settings")
            create_user = root.locator('form[action="/users"]')
            create_user.locator('input[name="username"]').fill(MEMBER)
            create_user.locator('input[name="password"]').fill(member_password)
            create_user.locator('select[name="role"]').select_option("writer")
            post(root, origin, "/users", create_user.locator("button"))
            expect(root.locator(".member-name").get_by_text(MEMBER, exact=True)).to_be_visible()
            require_no_overflow(root, name)

            observer = member.new_page()
            observed = []
            observer.on("request", lambda request: observed.append(request.url))
            debug = member.new_cdp_session(observer)
            login(observer, origin, MEMBER, member_password, expect)
            assert observer.goto(origin + "/r/" + SLUG).status == 404
            assert root.goto(origin + "/r/" + SLUG).status == 200
            change_access(root, origin, MEMBER, "viewer", expect)
            assert observer.goto(origin + "/r/" + SLUG).status == 200
            assert advert(origin, account) == 200 and advert(origin, account, write=True) == 403

            source = work / "client"
            source.mkdir(mode=0o700)
            git(source, "init", "--object-format=sha1", "-b", "main", "-q")
            commit(source, "README.md", b"# Demo postprocessor\nSynthetic QA fixture. No customer data.\n")
            commit(source, "sample.nc", b"(Synthetic demo, not for a machine)\nM30\n")
            git(source, "-c", "http.sslVerify=false", "push", f"{origin}/git/{SLUG}.git", "main",
                account=("owner", owner_password))
            assert observer.reload().status == 200
            assert not observer.locator('.branch-create').count(), "Viewer was offered branch creation"
            assert root.goto(origin + "/r/" + SLUG).status == 200
            expect(root.get_by_role("link", name="sample.nc", exact=True)).to_be_visible()
            require_no_overflow(root, name)
            if not root.locator('.acl-form[action="/access"]').count():
                root.locator('nav.repo-subnav a[href$="/settings"]').click()
                require_no_overflow(root, name)
            screenshot(root, screenshots, name + "-repository-acl")

            nav(observer, is_mobile, "/tokens")
            issue = observer.locator('form[action="/tokens/issue"]')
            issue.locator('select[name="slug"]').select_option(SLUG)
            scope = issue.locator('select[name="scope"]')
            if scope.count():
                scope.select_option("read")
            else:
                assert issue.locator('input[name="scope"]').input_value() == "read"
            issue.locator('input[name="days"]').fill("30")
            issue.locator('input[name="label"]').fill(LABEL)
            result = post(observer, origin, "/tokens/issue", issue.locator("button"), 200)
            assert result.header_value("Cache-Control") == "no-store"
            revealed = observer.locator(".token-secret")
            expect(revealed).to_be_visible()
            secret = revealed.inner_text()
            assert PAT.fullmatch(secret), "Expected one valid token reveal"
            assert_private_token(observer, debug, observed, secret)
            assert secret not in repr(result.all_headers()), "Token leaked into response headers"
            assert advert(origin, (MEMBER, secret)) == 200
            assert advert(origin, (MEMBER, secret), write=True) == 403
            require_no_overflow(observer, name)
            observer.get_by_role("link", name="Вернуться к токенам").click()
            expect(observer).to_have_url(origin + "/tokens")
            assert secret not in observer.content(), "Token leaked into the ordinary listing"
            assert_private_token(observer, debug, observed, secret)
            require_no_overflow(observer, name)
            screenshot(observer, screenshots, name + "-tokens")

            # Chromium may decline to restore a POST page and show a built-in
            # resubmission warning. Do not retry the POST or confirm that prompt.
            issued_before_back = seen.count(("/tokens/issue", (origin,)))
            try:
                observer.go_back(wait_until="domcontentloaded", timeout=5000)
            except Error as exc:
                if "ERR_CACHE_MISS" not in str(exc):
                    raise
            # Chromium can commit its built-in error document shortly after
            # go_back reports ERR_CACHE_MISS. Locator waits for the real DOM.
            assert secret not in observer.locator("html").inner_text(timeout=6000), (
                "Back navigation exposed the raw token again"
            )
            assert seen.count(("/tokens/issue", (origin,))) == issued_before_back, "Back navigation reissued the token"
            assert_private_token(observer, debug, observed, secret)
            assert observer.goto(origin + "/tokens").status == 200
            revoke = observer.get_by_role("button", name=f"Отозвать токен: {LABEL}")
            post(observer, origin, "/tokens/revoke", revoke)
            expect(observer.get_by_text("Токенов пока нет", exact=True)).to_be_visible()
            assert advert(origin, (MEMBER, secret)) == 401
            assert_private_token(observer, debug, observed, secret)

            change_access(root, origin, MEMBER, "contributor", expect)
            assert advert(origin, account, write=True) == 200
            assert observer.goto(origin + "/r/" + SLUG).status == 200
            create_branch(observer, origin, "main", "setup-check", expect)
            assert root.goto(origin + "/r/" + SLUG).status == 200
            create_branch(root, origin, "setup-check", "owner-sample", expect)
            require_no_overflow(root, name)
            screenshot(root, screenshots, name + "-named-branch")
            if not root.locator('.acl-form[action="/access"]').count():
                root.locator('nav.repo-subnav a[href$="/settings"]').click()
            revoke_access = root.get_by_role("button", name=f"Отозвать доступ: {MEMBER}")
            post(root, origin, "/access", revoke_access)
            expect(root.get_by_text("Выданных доступов нет", exact=True)).to_be_visible()
            assert observer.goto(origin + "/r/" + SLUG).status == 404
            assert advert(origin, account) == 404
            browser_posts = [(path, origins) for path, origins in seen if not path.startswith("/git/")]
            assert all(origins == (origin,) for _, origins in browser_posts), "Browser POST Origin changed or was missing"
        finally:
            member.close()
            owner.close()
    print(f"PASS: Chromium {name}: HTML forms, ACL changes, named branches, scoped token issue/revoke, safe history and layout")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", default=None, help="Use an existing Chromium binary")
    parser.add_argument("--screenshots", type=Path, help="Save synthetic screenshots outside the app folder")
    args = parser.parse_args()
    shots = args.screenshots.resolve() if args.screenshots else None
    if shots:
        if shots.is_relative_to(Path(__file__).resolve().parent):
            parser.error("Screenshots must live outside the release folder")
        shots.mkdir(parents=True, exist_ok=True)
    try:
        from playwright.sync_api import Error, expect, sync_playwright
    except ImportError as exc:
        raise SystemExit("Optional test requires Python Playwright, Chromium, and OpenSSL.") from exc
    with tempfile.TemporaryDirectory(prefix="rv-v09-browser-") as temp, sync_playwright() as pw:
        work = Path(temp)
        cert, key = work / "localhost.pem", work / "localhost.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            "-out", str(cert), "-keyout", str(key),
        ], check=True, capture_output=True, timeout=15)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        browser = pw.chromium.launch(headless=True, executable_path=args.chromium,
                                     ignore_default_args=["--disable-back-forward-cache"],
                                     args=["--disable-dev-shm-usage"])
        try:
            for name, options in (
                ("desktop", {"viewport": {"width": 1440, "height": 900}, "color_scheme": "dark"}),
                ("mobile", {"viewport": {"width": 390, "height": 664}, "color_scheme": "light",
                            "device_scale_factor": 2, "is_mobile": True, "has_touch": True}),
            ):
                home = work / name
                home.mkdir(mode=0o700)
                profile(browser, tls, home, name, options, shots, expect, Error)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
