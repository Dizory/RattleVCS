"""Optional Forge Code/Issues/PR/Search browser regression using disposable HTTPS.

Requires OpenSSL, stock Git, Python Playwright, and Chromium. Run with
`python3 -B test_github_ui_browser.py --chromium /path/to/chromium`. Add
`--screenshots /outside/the/release` for safe synthetic QA images. All URLs
serve an ephemeral 127.0.0.1 fixture; mobile is Chromium viewport emulation.
"""

import argparse
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile

from forge_auth import Store
from test_forge_roundtrip import git
from test_login_browser import fixture, require_no_overflow
from test_v010_browser import check_refs, merge_form, pull_url, push, SLUG
from test_v09_browser import post, screenshot


SECRET_REPO = "internal-postprocessor"
OTHER = "tool-library"
BRANCH = "safe-retract"
OWNER = "owner"
VIEWER = "fixture-viewer"
CONTRIBUTOR = "fixture-programmer"
OUTSIDER = "fixture-unrelated"
BRANCH_README = "Испытательная ветка для проверки отвода."
MAIN_README = "Демонстрационный репозиторий постпроцессора."
INITIAL_RULE = "    private const double ClearanceMm = 25.0;"
FEATURE_RULE = "    private const double ClearanceMm = 40.0;"
ISSUE_TITLE = "Проверить отвод перед поворотом оси"
ISSUE_DESCRIPTION = "Проверить, что сценарий использует правильную высоту отвода. Это тестовый пример."
COMMENT_FIRST = "В локальной копии новый сценарий воспроизводится."
COMMENT_REOPEN = "Добавил контрольную проверку после повторного открытия."


def add_files(root, files):
    for path, data in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data.encode() if isinstance(data, str) else data)


def record(root, subject):
    git(root, "add", "-A")
    git(root, "-c", "user.name=Forge Test", "-c", "user.email=fixture@example.invalid", "commit", "-qm", subject)
    return git(root, "rev-parse", "HEAD")


def seed(root, origin, password):
    root.mkdir(mode=0o700)
    git(root, "init", "--object-format=sha1", "-b", "main", "-q")
    source = """namespace ForgeDemo;

public sealed class PostRules
{
""" + INITIAL_RULE + """
    private const string Label = "<fixture-code> & sample";

    public double GetClearance() => ClearanceMm;
    public string Describe() => Label;
}
"""
    readme = "# Forge CAM Demo\n\n" + MAIN_README + "\n\nСинтетические данные. <fixture-readme> & текст.\n"
    add_files(root, {
        "README.md": readme,
        "src/PostRules.cs": source,
        "examples/previous.txt": "Старый синтетический сценарий.\n",
        "assets/sample.dat": b"\x00\xffold\n",
    })
    record(root, "Initial CAM fixture")
    add_files(root, {"examples/indexed-job.txt": "Проверка индексирования, без движения станка.\n"})
    main = record(root, "Document indexed-axis example")
    push(root, origin, password, "main")
    git(root, "switch", "-c", BRANCH)
    add_files(root, {
        "README.md": readme + "\n" + BRANCH_README + "\n",
        "src/PostRules.cs": source.replace(INITIAL_RULE, FEATURE_RULE),
        "examples/retract-check.txt": "Новый синтетический сценарий отвода.\n",
        "assets/sample.dat": b"\x00\x80new\n",
    })
    (root / "examples/previous.txt").unlink()
    feature = record(root, "Check retract height before indexing")
    push(root, origin, password, BRANCH)
    return main, feature


def tab(page, slug, suffix):
    candidate = f'nav.repo-subnav a[href="/r/{slug}{suffix}"]'
    available = page.locator(candidate + ":visible")
    overflow = page.locator(".repo-nav-overflow > summary:visible")
    if not available.count() and page.locator(candidate).count() and overflow.count():
        overflow.click()
    return available


def form(page, route):
    result = page.locator(f'form[action="{route}"]')
    if not result.is_visible():
        # Creation forms can be disclosed without JS through native <details>.
        summary = result.locator("xpath=ancestor::details[1]/summary")
        if summary.count():
            summary.click()
    return result


def button(form):
    return form.locator('button[type="submit"]:not([formaction])')


def login(page, origin, account, passwd, expect):
    response = page.goto(origin + "/")
    assert response.status == 200 and response.header_value("referrer-policy") == "same-origin"
    fields = form(page, "/login")
    fields.locator('input[name="username"]').fill(account)
    fields.locator('input[name="password"]').fill(passwd)
    post(page, origin, "/login", button(fields))
    expect(page.locator("#repos-title")).to_be_visible()
    assert any(item["name"] == "__Host-rvsession" and item["secure"] for item in page.context.cookies())


def setup_acl(page, origin, expect):
    for slug, grants in ((SLUG, ((VIEWER, "viewer"), (CONTRIBUTOR, "contributor"))),
                         (SECRET_REPO, ()), (OTHER, ((OUTSIDER, "viewer"),))):
        assert page.goto(origin + "/").status == 200
        page.locator(".create-repo > summary").click()
        create = form(page, "/repos")
        create.locator('input[name="slug"]').fill(slug)
        post(page, origin, "/repos", button(create))
        expect(page).to_have_url(origin + f"/r/{slug}")
        for account, level in grants:
            if page.url != origin + f"/r/{slug}/settings":
                tab(page, slug, "/settings").click()
            # /access may redirect to code, or stay on the settings tab.
            acl = page.locator('.acl-form[action="/access"]')
            acl.locator('select[name="username"]').select_option(account)
            acl.locator('select[name="level"]').select_option(level)
            post(page, origin, "/access", button(acl))


def search(page, expect, query, present, absent):
    search = page.locator("#global-q")
    if not search.is_visible():
        page.locator('.gh-menu-button').click()
        search = page.locator("#drawer-repo-query")
    expect(search).to_be_visible()
    search.fill(query)
    search.press("Enter")
    expect(page).to_have_url(re.compile(r"/\?q=" + re.escape(query) + r"$"))
    main = page.locator("main")
    for slug in present:
        expect(main.locator(f'a[href="/r/{slug}"]')).to_be_visible()
    for slug in absent:
        assert not main.locator(f'a[href="/r/{slug}"]').count(), "Repository query leaked or returned an unrelated repo"


def capture(page, shots, name):
    if shots:
        # Full-page screenshots must capture sticky navigation at the top even
        # after a Playwright click scrolled the viewport to the expanded diff.
        page.evaluate("() => { document.activeElement?.blur(); window.scrollTo({top: 0, left: 0, behavior: 'instant'}); }")
        screenshot(page, shots, name)


def code_views(page, origin, name, shots, expect):
    assert page.goto(origin + f"/r/{SLUG}").status == 200
    expect(tab(page, SLUG, "")).to_be_visible()
    expect(tab(page, SLUG, "/issues")).to_be_visible()
    expect(tab(page, SLUG, "/pulls")).to_be_visible()
    assert not tab(page, SLUG, "/settings").count(), "Viewer was offered repository settings"
    assert not page.locator('.acl-form[action="/access"]').count(), "Code tab rendered owner-only ACL form"
    expect(page.locator("#branch .branch-trigger code")).to_have_text("main")
    readme = page.locator("#readme article")
    expect(readme.get_by_role("heading", name="Forge CAM Demo", exact=True)).to_be_visible()
    expect(readme).to_contain_text(MAIN_README)
    assert not page.locator("fixture-readme").count(), "README rendered markup instead of literal file content"
    latest = page.locator(".revision-strip .revision-subject")
    history = page.locator(".timeline .commit-subject")
    expect(latest).to_have_text("Document indexed-axis example")
    expect(history).to_have_text(["Document indexed-axis example", "Initial CAM fixture"])
    expect(latest).to_have_css("font-weight", "400")
    expect(history.first).to_have_css("font-weight", "400")
    expect(page.locator('details.git-access')).to_be_visible()
    page.locator("details.git-access summary").click()
    expect(page.locator("details.git-access .wb-clone-field input")).to_have_value(
        re.compile(rf"/git/{re.escape(SLUG)}\.git$")
    )
    page.locator("details.git-access summary").click()
    require_no_overflow(page, name)
    capture(page, shots, name + "-code")
    page.locator(".branch-switcher > summary").click()
    page.locator(".branch-options").get_by_role("link", name=BRANCH, exact=True).click()
    expect(page).to_have_url(origin + f"/r/{SLUG}?branch={BRANCH}")
    expect(page.locator("#readme article")).to_contain_text(BRANCH_README)
    expect(latest).to_have_text("Check retract height before indexing")
    expect(history.first).to_have_text("Check retract height before indexing")
    page.locator('a.file-row').filter(has_text=re.compile(r"^src$")).click()
    page.locator('a.file-row').filter(has_text="PostRules.cs").click()
    expect(page.locator("pre.source code")).to_contain_text(FEATURE_RULE.strip())


def issues(contributor, viewer, outsider, origin, name, shots, expect):
    assert contributor.goto(origin + f"/r/{SLUG}").status == 200
    tab(contributor, SLUG, "/issues").click()
    expect(contributor).to_have_url(origin + f"/r/{SLUG}/issues")
    contributor.locator(".issue-create > summary").click()
    create = form(contributor, "/issues/create")
    create.locator('[name="title"]').fill(ISSUE_TITLE)
    create.locator('[name="description"]').fill(ISSUE_DESCRIPTION)
    post(contributor, origin, "/issues/create", button(create))
    expect(contributor).to_have_url(re.compile(re.escape(origin + f"/r/{SLUG}/issues/") + r"[1-9][0-9]*$"))
    expect(contributor.get_by_role("heading", name=ISSUE_TITLE, exact=True)).to_be_visible()
    issue = contributor.url
    assert outsider.goto(issue).status == 404
    assert viewer.goto(issue).status == 200
    assert not viewer.locator('form[action="/issues/close"],form[action="/issues/reopen"]').count()
    comment = form(viewer, "/issues/comment")
    comment.locator('[name="body"]').fill(COMMENT_FIRST)
    post(viewer, origin, "/issues/comment", button(comment))
    expect(viewer.get_by_text(COMMENT_FIRST, exact=True)).to_be_visible()
    assert contributor.reload().status == 200
    close = form(contributor, "/issues/close")
    post(contributor, origin, "/issues/close", button(close))
    expect(contributor.locator('form[action="/issues/reopen"]')).to_be_visible()
    assert not contributor.locator('form[action="/issues/comment"]').count(), "Closed issue allows comments"
    assert viewer.reload().status == 200
    assert not viewer.locator('form[action="/issues/comment"],form[action="/issues/reopen"]').count()
    reopen = form(contributor, "/issues/reopen")
    post(contributor, origin, "/issues/reopen", button(reopen))
    expect(contributor.locator('form[action="/issues/close"]')).to_be_visible()
    assert viewer.reload().status == 200
    comment.locator('[name="body"]').fill(COMMENT_REOPEN)
    post(viewer, origin, "/issues/comment", button(comment))
    assert contributor.reload().status == 200
    expect(contributor.get_by_text(COMMENT_FIRST, exact=True)).to_be_visible()
    expect(contributor.get_by_text(COMMENT_REOPEN, exact=True)).to_be_visible()
    require_no_overflow(contributor, name)
    capture(contributor, shots, name + "-issues")
    tab(viewer, SLUG, "/issues").click()
    expect(viewer.get_by_role("link", name=re.compile(ISSUE_TITLE))).to_be_visible()
    assert not viewer.locator('form[action="/issues/create"]').count(), "Viewer can see issue creation form"


def diff_review(contributor, viewer, origin, source, owner_password, main, feature, name, shots, expect):
    assert contributor.goto(origin + f"/r/{SLUG}").status == 200
    tab(contributor, SLUG, "/pulls").click()
    expect(contributor).to_have_url(origin + f"/r/{SLUG}/pulls")
    address = pull_url(contributor, expect, origin, BRANCH, "Проверка высоты отвода")
    assert viewer.goto(address).status == 200
    assert not viewer.locator('#pull-merge').count()
    paths = contributor.locator(".changes-list")
    for path in ("src/PostRules.cs", "assets/sample.dat", "examples/previous.txt", "examples/retract-check.txt"):
        expect(paths.get_by_text(path, exact=True)).to_be_visible()
    section = contributor.locator("details.pr-diff").filter(has_text="src/PostRules.cs")
    expect(section.locator("summary")).to_be_visible()
    if not section.locator("pre.diff-content").is_visible():
        section.locator("summary").click()
    patch = section.locator("pre.diff-content")
    expect(patch.locator(".diff-line.deletion").get_by_text(INITIAL_RULE.strip(), exact=False)).to_be_visible()
    expect(patch.locator(".diff-line.addition").get_by_text(FEATURE_RULE.strip(), exact=False)).to_be_visible()
    text = patch.inner_text()
    assert "@@" in text and "---" in text and "+++" in text, "No unified diff headers or hunks"
    assert "<fixture-code> & sample" in text and not contributor.locator("fixture-code").count(), "Diff markup not escaped"
    binary = paths.locator("li").filter(has_text="assets/sample.dat")
    expect(binary.get_by_text("Бинарный файл: текстовое сравнение недоступно.")).to_be_visible()
    assert not binary.locator("details.pr-diff").count(), "Binary rendered as a text patch"
    require_no_overflow(contributor, name)
    capture(contributor, shots, name + "-pr-diff")
    if shots:
        contributor.locator('section[aria-labelledby="pull-comparison-title"]').screenshot(
            path=str(shots / (name + "-pr-diff-detail.png")), animations="disabled"
        )
    merge = merge_form(contributor, feature, main)
    post(contributor, origin, "/pulls/merge", button(merge))
    expect(contributor.locator("#pull-state")).to_have_text("Слит")
    check_refs(source, origin, (OWNER, owner_password), main=feature, **{BRANCH: feature})


def profile(browser, tls, work, name, viewport, screenshots, expect):
    with fixture(work, tls) as (origin, owner_password, seen):
        accounts = {user: secrets.token_urlsafe(27) for user in (VIEWER, CONTRIBUTOR, OUTSIDER)}
        store = Store(work / "new" / "auth")
        for user, passwd in accounts.items():
            store.add_user(user, passwd, "writer" if user == CONTRIBUTOR else "reader")
        labels = (OWNER, VIEWER, CONTRIBUTOR, OUTSIDER)
        pages = {user: browser.new_context(**viewport, ignore_https_errors=True).new_page() for user in labels}
        try:
            owner, viewer, contributor, outsider = (pages[user] for user in labels)
            login(owner, origin, OWNER, owner_password, expect)
            setup_acl(owner, origin, expect)
            source = work / "client"
            main, feature = seed(source, origin, owner_password)
            for user in accounts:
                login(pages[user], origin, user, accounts[user], expect)
            search(owner, expect, "post", {SLUG, SECRET_REPO}, {OTHER})
            search(viewer, expect, "post", {SLUG}, {SECRET_REPO, OTHER})
            search(outsider, expect, "post", set(), {SLUG, SECRET_REPO, OTHER})
            search(outsider, expect, "tool", {OTHER}, {SLUG, SECRET_REPO})
            assert owner.goto(origin + f"/r/{SLUG}").status == 200
            tab(owner, SLUG, "/settings").click()
            expect(owner).to_have_url(origin + f"/r/{SLUG}/settings")
            expect(owner.locator('.acl-form[action="/access"]')).to_be_visible()
            assert viewer.goto(origin + f"/r/{SLUG}/settings").status == 403
            assert outsider.goto(origin + f"/r/{SLUG}/settings").status == 404
            code_views(viewer, origin, name, screenshots, expect)
            issues(contributor, viewer, outsider, origin, name, screenshots, expect)
            diff_review(contributor, viewer, origin, source, owner_password, main, feature, name, screenshots, expect)
            git(work, "-c", "http.sslVerify=false", "clone", f"{origin}/git/{SLUG}.git", "clone",
                account=(VIEWER, accounts[VIEWER]))
            clone = work / "clone"
            assert git(clone, "rev-parse", "HEAD") == feature
            assert FEATURE_RULE in (clone / "src" / "PostRules.cs").read_text()
            assert not (clone / "examples" / "previous.txt").exists()
            git(clone, "fsck", "--strict")
            assert all(origins == (origin,) for path, origins in seen if not path.startswith("/git/"))
        finally:
            for page in pages.values():
                page.context.close()
    print(f"PASS: Chromium {name}: ACL-scoped search, real Code/README/history/branches, private settings, Issues lifecycle, unified diff and FF with stock Git fsck")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", default=None, help="Use an existing Chromium binary")
    parser.add_argument("--screenshots", type=Path, help="Save synthetic screenshots outside the app folder")
    args = parser.parse_args()
    screenshots = args.screenshots.resolve() if args.screenshots else None
    if screenshots:
        if screenshots.is_relative_to(Path(__file__).resolve().parent):
            parser.error("Screenshots must live outside the release folder")
        screenshots.mkdir(parents=True, exist_ok=True)
    try:
        from playwright.sync_api import expect, sync_playwright
    except ImportError as exc:
        raise SystemExit("Optional test requires Python Playwright, Chromium, and OpenSSL.") from exc
    with tempfile.TemporaryDirectory(prefix="rv-github-browser-") as temp, sync_playwright() as pw:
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
                where = work / name
                where.mkdir(mode=0o700)
                profile(browser, tls, where, name, options, screenshots, expect)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
