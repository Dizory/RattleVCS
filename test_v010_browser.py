"""Optional v0.10 real browser acceptance, synthetic repos/credentials and loopback TLS.

Example: python3 -B test_v010_browser.py --chromium /path/to/chromium
Optional screenshots outside the application tree via --screenshots.
Requires OpenSSL, stock Git, Playwright for Python, and its Chromium (or explicit
--chromium). The mobile run is Chromium viewport/touch emulation, not a phone.
"""

import argparse
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile

from forge_auth import Store
from test_forge_roundtrip import commit, git
from test_login_browser import fixture, require_no_overflow
from test_v09_browser import login, post, screenshot


SLUG = "qa-postprocessor"
VIEWER = "qa-viewer"
CONTRIBUTOR = "qa-contributor"
OUTSIDER = "qa-outsider"
OTHER = "qa-unrelated"
TEXT = b"Synthetic RattleVCS Forge test data only.\n"


def push(source, origin, password, branch):
    git(source, "-c", "http.sslVerify=false", "push", f"{origin}/git/{SLUG}.git", branch,
        account=("owner", password))


def check_refs(cwd, origin, account, **expected):
    url = f"{origin}/git/{SLUG}.git"
    lines = git(cwd, "-c", "http.sslVerify=false", "ls-remote", "--heads", url, account=account).splitlines()
    observed = dict((parts[1].decode().removeprefix("refs/heads/"), parts[0]) for parts in (line.split() for line in lines))
    for branch, oid in expected.items():
        assert observed.get(branch) == oid, "Unexpected remote tip for " + branch


def grant(page, origin, username, level):
    acl = page.locator('.acl-form[action="/access"]')
    if not acl.count():
        page.locator('nav.repo-subnav a[href$="/settings"]').click()
    acl.locator('select[name="username"]').select_option(username)
    acl.locator('select[name="level"]').select_option(level)
    post(page, origin, "/access", acl.locator("button"))


def set_field(form, name, value):
    control = form.locator(f'[name="{name}"]')
    if control.evaluate("node => node.tagName") == "SELECT":
        control.select_option(value)
    else:
        control.fill(value)


def pull_url(page, expect, origin, source, title):
    index = f"/r/{SLUG}/pulls"
    assert page.goto(origin + index).status == 200
    form = page.locator('#pull-create')
    if not form.is_visible():
        page.locator(".pull-create summary").click()
    set_field(form, "source", source)
    set_field(form, "target", "main")
    set_field(form, "title", title)
    set_field(form, "description", "Синтетическое изменение для проверки Forge.")
    post(page, origin, "/pulls/create", form.locator('button[type="submit"]:not([formaction])'))
    expect(page).to_have_url(re.compile(re.escape(origin + index) + r"/[1-9][0-9]*$"))
    expect(page.get_by_role("heading", name=title, exact=True)).to_be_visible()
    return page.url


def merge_form(page, expected_source, expected_target):
    form = page.locator('#pull-merge')
    assert form.locator('input[name="expected_source"]').input_value().encode() == expected_source
    assert form.locator('input[name="expected_target"]').input_value().encode() == expected_target
    return form


def run_profile(browser, tls, work, name, options, expect, shots):
    with fixture(work, tls) as (origin, owner_password, seen):
        accounts = {user: secrets.token_urlsafe(27) for user in (VIEWER, CONTRIBUTOR, OUTSIDER)}
        store = Store(work / "new" / "auth")
        for user, passwd in accounts.items():
            store.add_user(user, passwd, "writer" if user == CONTRIBUTOR else "reader")
        labels = ("owner", VIEWER, CONTRIBUTOR, OUTSIDER)
        contexts = {label: browser.new_context(**options, ignore_https_errors=True) for label in labels}
        try:
            pages = {label: context.new_page() for label, context in contexts.items()}
            owner, viewer, contributor, outsider = (pages[label] for label in labels)
            login(owner, origin, "owner", owner_password, expect)
            create = owner.locator('form[action="/repos"]')
            owner.locator(".create-repo > summary").click()
            create.locator('input[name="slug"]').fill(SLUG)
            post(owner, origin, "/repos", create.locator("button"))
            expect(owner.get_by_role("heading", name=SLUG, exact=True)).to_be_visible()
            grant(owner, origin, VIEWER, "viewer")
            grant(owner, origin, CONTRIBUTOR, "contributor")
            assert owner.goto(origin + "/").status == 200
            owner.locator(".create-repo > summary").click()
            create.locator('input[name="slug"]').fill(OTHER)
            post(owner, origin, "/repos", create.locator("button"))
            expect(owner.get_by_role("heading", name=OTHER, exact=True)).to_be_visible()
            grant(owner, origin, OUTSIDER, "viewer")

            source = work / "git-worktree"
            source.mkdir(mode=0o700)
            git(source, "init", "--object-format=sha1", "-b", "main", "-q")
            initial = commit(source, "README.md", TEXT)
            push(source, origin, owner_password, "main")
            branches = {}
            for branch, file in (("feature", "fixture-update.txt"), ("diverged", "different-update.txt")):
                git(source, "switch", "-c", branch, initial.decode())
                commit(source, file, TEXT)
                # The inherited refusal assertion needs an actual same-line
                # conflict now that independent divergence can merge in 0.11.
                branches[branch] = commit(source, "README.md", (branch + " changes the same line.\n").encode())
                push(source, origin, owner_password, branch)

            for user, page in ((VIEWER, viewer), (CONTRIBUTOR, contributor), (OUTSIDER, outsider)):
                login(page, origin, user, accounts[user], expect)
            normal = pull_url(contributor, expect, origin, "feature", "Проверка постпроцессора")
            assert viewer.goto(normal).status == 200
            assert not viewer.locator('#pull-merge').count(), "Viewer was offered merge"
            comment = viewer.locator('#pull-comment')
            comment.locator('[name="body"]').fill("Проверено на синтетическом примере.")
            post(viewer, origin, "/pulls/comment", comment.locator('button[type="submit"]:not([formaction])'))
            expect(viewer.get_by_text("Проверено на синтетическом примере.", exact=True)).to_be_visible()
            assert outsider.goto(origin + f"/r/{OTHER}/pulls").status == 200
            assert outsider.goto(origin + f"/r/{SLUG}/pulls").status == 404
            assert outsider.goto(normal).status == 404
            assert SLUG not in outsider.locator("main").inner_text(), "Unentitled user saw synthetic repository metadata"
            assert contributor.reload().status == 200
            form = merge_form(contributor, branches["feature"], initial)
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Готов к слиянию")
            expect(contributor.get_by_text("fixture-update.txt", exact=True)).to_be_visible()
            require_no_overflow(contributor, name)
            screenshot(contributor, shots, name + "-pull-ready")
            check_refs(source, origin, ("owner", owner_password), main=initial, feature=branches["feature"])
            post(contributor, origin, "/pulls/merge", form.locator('button[type="submit"]'))
            expect(contributor).to_have_url(normal)
            assert not contributor.locator('#pull-merge').count(), "Merged request still offered merge"
            expect(contributor.locator("#pull-state")).to_have_text("Слит")
            check_refs(source, origin, ("owner", owner_password), main=branches["feature"], feature=branches["feature"])
            require_no_overflow(contributor, name)
            screenshot(contributor, shots, name + "-pull-merged")

            # Create an FF-ready stale sample from the new main, then move its
            # source via stock Git after rendering the confirmation form.
            git(source, "switch", "-c", "moving-source", branches["feature"].decode())
            old = commit(source, "stale-update.txt", TEXT)
            push(source, origin, owner_password, "moving-source")
            request = pull_url(contributor, expect, origin, "moving-source", "Изменившаяся исходная ветка")
            stale_form = merge_form(contributor, old, branches["feature"])
            moved = commit(source, "moving-update.txt", TEXT)
            push(source, origin, owner_password, "moving-source")
            post(contributor, origin, "/pulls/merge", stale_form.locator('button[type="submit"]'), 409)
            check_refs(source, origin, ("owner", owner_password), main=branches["feature"], **{"moving-source": moved})
            assert contributor.goto(request).status == 200
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Сравнение устарело")
            assert not contributor.locator('#pull-merge').count(), "Pinned stale review offered merge"

            # Conflicting same-line divergence must stay unmergeable and
            # leave heads intact; independent changes are tested separately.
            diverged = pull_url(contributor, expect, origin, "diverged", "Разошедшиеся ветки")
            assert not contributor.locator('#pull-merge').count(), "Diverged comparison offered merge"
            expect(contributor.locator("#pull-comparison-state")).to_have_text("Обнаружены конфликты")
            require_no_overflow(contributor, name)
            screenshot(contributor, shots, name + "-pull-diverged")
            assert contributor.url == diverged
            check_refs(source, origin, ("owner", owner_password), main=branches["feature"], diverged=branches["diverged"])
            url = f"{origin}/git/{SLUG}.git"
            git(work, "-c", "http.sslVerify=false", "clone", url, "checked", account=(VIEWER, accounts[VIEWER]))
            checked = work / "checked"
            assert git(checked, "rev-parse", "HEAD") == branches["feature"]
            assert (checked / "fixture-update.txt").read_bytes() == TEXT
            git(checked, "fsck", "--strict")
            assert all(origins == (origin,) for path, origins in seen if not path.startswith("/git/"))
        finally:
            for context in contexts.values():
                context.close()
    print(f"PASS: Chromium {name}: ACL-hidden PRs; viewer comments/no merge; contributor FF, stale and diverged refusal; client fsck")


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
        from playwright.sync_api import expect, sync_playwright
    except ImportError as exc:
        raise SystemExit("Optional test requires Python Playwright, Chromium, and OpenSSL.") from exc
    with tempfile.TemporaryDirectory(prefix="rv-v010-browser-") as temp, sync_playwright() as pw:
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
                                     args=["--disable-dev-shm-usage"])
        try:
            for name, options in (
                ("desktop", {"viewport": {"width": 1440, "height": 900}, "color_scheme": "dark"}),
                ("mobile", {"viewport": {"width": 390, "height": 664}, "color_scheme": "light",
                            "device_scale_factor": 2, "is_mobile": True, "has_touch": True}),
            ):
                home = work / name
                home.mkdir(mode=0o700)
                run_profile(browser, tls, home, name, options, expect, shots)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
