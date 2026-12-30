#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Render native UI fixtures in Chromium without opening a port or contacting a server."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, quote_plus, urlsplit

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1] / "rust"
ORIGIN = "https://rv.invalid"
REVIEW_DIALOGS = ("pull-verdict", "pull-verdict-author", "pull-verdict-past")
PR_LINE_VIEWS = ("pull-line", "pull-line-merged", "pull-line-resolved", "pull-line-reader", "pull-line-starter")
AUTH_VIEWS = ("login", "login-error", "new-password", "new-password-error")
VIEWS = (
    *AUTH_VIEWS, "repos", "repos-search", "accounts", "repo-settings",
    "member-accounts", "member-access", "member-empty",
    "tokens", "tokens-issued", "tokens-scoped", "code-tree", "code-file",
    "code-markdown", "pull-list", "pull-detail", "pull-stale", "pull-draft-recovery", *REVIEW_DIALOGS, "pull-review", "pull-moved", "pull-merged",
    "pull-three-way", "pull-conflicts", "pull-merge-limited", "pull-commit-result",
    "pull-refresh", "pull-updated", "pull-update", "pull-incoming", "pull-range", "pull-since",
    "pull-resolvable", "pull-resolved", "pull-synced", "resolve-edit", "resolve-invalid", "resolve-preview", "resolve-stale",
    "pull-commits", "pull-files", "pull-files-old", *PR_LINE_VIEWS, "pull-lost", "issue-list",
    "issue-detail", "discussion-list", "discussion-detail", "discussion-hidden",
    "issue-filtered", "issue-no-results", "pull-filtered", "discussion-filtered",
    "search-results", "search-stale", "search-path", "code-dense",
    "commit-diff", "commit-binary", "commit-root", "commit-empty", "commit-context",
    "branch-compare", "branch-single", "branch-moved", "branch-tips", "branch-long",
    "branch-binary", "branch-unrelated", "branch-equal", "branch-new", "branch-draft", "branch-existing", "branch-restored",
    "file-history", "file-version", "file-version-binary", "file-history-empty",
    "file-blame", "file-blame-long", "file-blame-limit",
    "file-compare", "file-compare-binary", "file-compare-same", "file-compare-reverse",
)
SPLIT_VIEWS = ("commit-diff", "commit-context", "commit-root", *PR_LINE_VIEWS,
               "pull-update", "pull-incoming", "pull-range", "pull-since", "branch-compare", "file-compare", "file-compare-reverse")
WIDTHS = (320, 390, 768, 1024, 1440)
CSP = ("default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


def render_pages(target):
    messages = subprocess.check_output(
        ["cargo", "build", "--locked", "--offline", "-p", "rv-ui", "--example", "parity",
         "--target-dir", target, "--message-format=json-render-diagnostics"], cwd=ROOT,
    )
    binary, = [m["executable"] for m in map(json.loads, messages.splitlines())
               if m.get("executable") and m["target"]["name"] == "parity"]
    policy = subprocess.check_output([binary, "--signin-policy"], text=True)
    script = (ROOT / "ui/assets/signin.js").read_bytes()
    digest = base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")
    assert policy == f"script-src 'sha256-{digest}'"
    pages = {(lang, view): subprocess.check_output([binary, lang, view])
             for lang in ("ru", "en") for view in VIEWS}
    pages.update({(lang, "split-" + view): subprocess.check_output([binary, lang, view, "--split"])
                  for lang in ("ru", "en") for view in SPLIT_VIEWS})
    return pages, subprocess.check_output([binary, "--css"]), subprocess.check_output([binary, "--favicon"]), policy


# In the bundled two-face sans, even 510 selects Bold. Check the cascade
# at each breakpoint, including inherited weights and font shorthands.
UI_WEIGHTS = {
    "branch-new": {
        "400": [".compare-heading h1", "#pr-title", "#pr-body"],
        "500": [".compare-new label", ".compare-new button"],
    },
    "branch-compare": {
        "400": [".compare-heading h1", ".compare-select select", ".compare-log summary", ".review-row code"],
        "500": [".compare-options a[aria-current]"],
    },
    "login": {
        "400": ["label[for=signin-username]", "label[for=signin-password]", ".forge-signin h1"],
        "500": [".signin-submit"],
    },
    "code-tree": {
        "400": [".wb-tab-strip a:not([aria-current])", ".private-mark", ".gh-files .file-name",
                ".revision-subject", ".gh-history-link", ".timeline .commit-subject"],
        "500": [".brand", ".wb-tab-strip a[aria-current]", ".gh-repo-identity h1"],
    },
    "code-file": {"400": [".wb-file-head h2", ".source-lines a", ".blame-link"]},
    "issue-list": {"400": [".record-query input", ".record-states a", ".record-sort summary",
                          ".record-list .pull-title", ".record-list .record-meta", ".record-tasks"]},
    "issue-detail": {"400": [".comment-markdown", ".comment-markdown p", ".task-list-item"]},
    "file-blame": {
        "400": [".blame-origin code", ".blame-origin bdi", ".blame-text", ".blame-number"],
        "500": ["#blame-title"],
    },
    "file-compare": {
        "400": [".version-picker select", ".review-row code", ".version-before", ".version-after"],
        "500": ["#comparison-title"],
    },
    "file-history": {
        "400": [".version-heading h1", ".version-change", ".version-meta > span", ".version-open"],
        "500": ["#versions-title"],
    },
}


def check_typography(page, view):
    if view == "code-markdown":
        assert page.locator(".readme-markdown strong").first.evaluate(
            "e => Number(getComputedStyle(e).fontWeight) >= 600"
        )
    for weight, selectors in UI_WEIGHTS.get(view, {}).items():
        mismatches = page.evaluate("""({selectors, weight}) => selectors.filter(sel => {
            const nodes = [...document.querySelectorAll(sel)];
            return !nodes.length || nodes.some(e => getComputedStyle(e).fontWeight !== weight);
        })""", {"selectors": selectors, "weight": weight})
        assert not mismatches, (weight, mismatches)
    if view == "file-history":
        assert page.locator(".version-heading h1").evaluate(
            "e => getComputedStyle(e).fontSynthesisWeight === 'none'"
        )


def check_code_menu(page, width):
    # Hover highlights must leave the tab's target and active line intact.
    tab = page.locator('.wb-tab-strip a[href$="/issues"]')
    active = page.locator(".wb-tab-strip a[aria-current]")
    line = active.evaluate("e => getComputedStyle(e).borderBottomColor")
    height = tab.bounding_box()["height"]
    tab.hover()
    assert tab.bounding_box()["height"] == height
    assert tab.evaluate("""e => {
        const bg = getComputedStyle(e, '::before'), rect = e.getBoundingClientRect();
        return bg.backgroundColor !== 'rgba(0, 0, 0, 0)' &&
            parseFloat(bg.top) > 0 && bg.top === bg.bottom &&
            parseFloat(bg.height) < rect.height &&
            [rect.top + 1, rect.bottom - 1].every(y =>
                document.elementFromPoint(rect.x + rect.width / 2, y)?.closest('a') === e);
    }""")
    assert active.evaluate("e => getComputedStyle(e).borderBottomColor") == line

    # Navigate to the main landmark using the skip link, then open both menus.
    page.locator("a.skip").focus()
    page.keyboard.press("Enter")
    assert page.locator("main:focus").count() == 1
    page.locator(".gh-menu-button").click()
    assert page.locator("#workspace-drawer").is_visible()
    page.keyboard.press("Escape")
    assert page.locator("#workspace-drawer").is_hidden()
    assert "Forge Instrument Sans" in page.locator("main").evaluate("e => getComputedStyle(e).fontFamily")
    assert "Forge Instrument Mono" in page.locator(".wb-clone-field input").evaluate(
        "e => getComputedStyle(e).fontFamily")

    for summary, control in ((".account-trigger", ".wb-profile select"),
                             (".branch-trigger", '#branch a[href$="branch=main"]'),
                             (".gh-code-menu > summary", ".wb-clone-field input")):
        trigger = page.locator(summary)
        trigger.press("Enter")
        field = page.locator(control)
        box = field.bounding_box()
        assert box and 0 <= box["x"] and box["x"] + box["width"] <= width + 1, control
        if control.endswith("input"):
            field.press("Control+a")
            selected = page.evaluate("window.getSelection().toString()")
            assert selected == "https://repo.example.invalid/git/field-work.git"
            assert not field.is_editable()
        trigger.press("Enter")
        assert field.is_hidden()


def check_source(page, lang, width):
    pre = page.locator("pre.source.numbered")
    assert pre.get_attribute("tabindex") == "0"
    text = pre.locator("code").text_content()
    assert text.startswith('fn main() {\n    let x = "<a>";\n\n') and text.endswith("}\n")
    assert pre.locator("code a").count() == 0
    assert pre.locator(".source-lines a").count() == 7
    expected = ("7 строк · {} Б" if lang == "ru" else "7 lines · {} B").format(len(text.encode()))
    assert page.locator(".wb-file-kind").inner_text() == expected
    pre.evaluate("e => e.scrollLeft = 0")
    number = pre.locator("#L4 a")
    assert number.get_attribute("aria-label") == ("Строка 4" if lang == "ru" else "Line 4")
    assert number.get_attribute("tabindex") == "-1"
    number.click()
    assert page.url.endswith("#L4")
    assert pre.locator(".source-lines > :target").evaluate("""e => {
        const code = e.closest('pre').querySelector('code').firstChild;
        const offset = code.data.indexOf('Кириллица');
        const r = new Range();
        r.setStart(code, offset); r.setEnd(code, offset + 1);
        const t = r.getBoundingClientRect(), l = e.getBoundingClientRect();
        return Math.abs(l.top + l.height / 2 - t.top - t.height / 2) < 2 &&
            getComputedStyle(e).backgroundColor !== getComputedStyle(e.previousSibling).backgroundColor;
    }""")
    assert pre.evaluate("e => e.scrollHeight <= e.clientHeight + 1")
    if width <= 390:
        before = number.bounding_box()["x"]
        assert pre.evaluate("e => { e.scrollLeft = 120; return e.scrollLeft > 0 }")
        assert abs(number.bounding_box()["x"] - before) < 1
        pre.evaluate("e => e.scrollLeft = 0")
    if width == 1024:
        pre.evaluate("""e => {
            const s = getSelection(), r = new Range();
            r.selectNodeContents(e); s.removeAllRanges(); s.addRange(r);
        }""")
        page.keyboard.press("Control+c")
        assert page.evaluate("navigator.clipboard.readText()") == text
        page.evaluate("getSelection().removeAllRanges()")


def check_search(page, view):
    form = page.locator("#repo-search-form")
    assert form.get_attribute("method") == "post"
    assert form.get_attribute("action") == "/r/field-work/search"
    fields = form.evaluate("e => Object.fromEntries(new FormData(e))")
    assert set(fields) == {"branch", "expected_tip", "mode", "path", "query", "csrf"}
    assert fields["branch"] == "feature/work" and fields["path"] == "src"
    assert page.locator("#repo-search-branch input[name=query]").count() == 0
    assert page.locator("#repo-search-branch select").input_value() == "feature/work"
    assert fields["expected_tip"] == ("2" if view == "search-stale" else "1") * 40
    if view == "search-stale":
        assert page.locator("#repo-search-results").count() == 0
        assert page.locator("#repo-search-title + [role=status], .comparison-note[role=status]").is_visible()
        return
    by_path = view == "search-path"
    assert fields["mode"] == ("path" if by_path else "content")
    assert page.locator("#repo-search-incomplete").count() == int(by_path)
    target = urlsplit(page.locator("#repo-search-results a").get_attribute("href"))
    assert target.path == "/r/field-work" and not target.netloc
    assert parse_qs(target.query) == {"branch": ["feature/work"], "expected_tip": ["1" * 40],
                                      "path": ["src/часть.rs"]}
    assert target.fragment == ("" if by_path else "L2")
    if not by_path:
        assert page.locator("#repo-search-results mark").text_content() == "<a>"
        assert page.locator("#repo-search-results code a").count() == 0


def check_search_layout(page, width):
    # Keep the branch action beside its selector. On desktop all search
    # controls share one row, even when the query hint wraps in Russian.
    metrics = page.evaluate("""() => {
        const box = s => document.querySelector(s).getBoundingClientRect();
        const branch = box('#repo-search-branch select');
        const pick = box('#repo-search-branch button');
        const form = box('#repo-search-form');
        const fields = ['[name=query]', '[name=mode]', '[name=path]', 'button']
            .map(s => box('#repo-search-form ' + s));
        return {
            branch: Math.abs(branch.bottom - pick.bottom) < 2 && branch.right < pick.left,
            row: fields.every(b => Math.abs(b.bottom - fields[0].bottom) < 2),
            full: Math.abs(fields[0].width - fields[3].width) < 2,
            fits: fields.every(b => b.left >= form.left && b.right <= form.right)
        };
    }""")
    assert metrics["branch"] and metrics["fits"], metrics
    if width >= 1024:
        assert metrics["row"], metrics
    if width <= 390:
        assert metrics["full"], metrics


def check_history_link(link, revision=None, fragment="", path="src/часть.rs", base=None, blame=None):
    target = urlsplit(link.get_attribute("href"))
    assert target.path == "/r/field-work/history" and target.fragment == fragment
    expected = {"branch": ["feature/work"], "expected_tip": ["1" * 40], "path": [path]}
    if revision:
        expected["rev"] = [revision * 40]
    if base:
        expected["base"] = [base * 40]
    if blame:
        expected["blame"] = [str(blame)]
    assert parse_qs(target.query) == expected


def check_picker(page, old="2", new="1", path="src/часть.rs"):
    form = page.locator("form.version-picker")
    assert form.get_attribute("action") == "/r/field-work/history" and form.get_attribute("method") == "get"
    assert form.evaluate("f => [...new FormData(f).entries()]") == [
        ["branch", "feature/work"], ["path", path], ["expected_tip", "1" * 40],
        ["base", old * 40], ["rev", new * 40],
    ]
    for name in ("base", "rev"):
        options = form.locator(f"select[name={name}] option")
        assert options.evaluate_all("os => os.map(o => o.value)") == [
            v * 40 for v in ("12" if path.endswith(".png") else "1235")
        ]


def check_blame(page, lang, view):
    check_history_link(page.locator(".review-back"))
    check_history_link(page.locator(".blame-source"), "1")
    assert page.locator("#blame-title").inner_text().strip() == ("История строк" if lang == "ru" else "Line history")
    if view == "file-blame-limit":
        assert "git blame" in page.locator(".review-note").text_content()
        assert not page.locator(".blame-row, #blame-wrap, .blame-pages").count()
        return
    if view == "file-blame-long":
        check_history_link(page.locator(".blame-pages a"), "1", blame=1)
        assert page.locator(".blame-row").count() == 19
        assert page.locator(".earlier").count() == 5
        assert not page.locator("#L101 a.blame-origin").count()
        assert "20" in page.locator(".version-limit").text_content()
        form = page.locator(".blame-pages form")
        assert form.get_attribute("action") == "/r/field-work/history"
        assert form.evaluate("f => [...new FormData(f).entries()]") == [
            ["branch", "feature/work"], ["path", "src/часть.rs"], ["expected_tip", "1" * 40],
            ["rev", "1" * 40], ["blame", ""],
        ]
        field = form.locator("input[name=blame]")
        assert field.get_attribute("max") == "119" and field.get_attribute("min") == "1"
        return
    assert page.locator(".blame-row").count() == 7
    assert not page.locator(".blame-pages, .blame-text a, .earlier").count()
    assert page.locator("#L2 .blame-text").text_content() == '    let x = "<a>";'
    assert page.locator("#L3 .blame-text").text_content() == ""
    check_history_link(page.locator("#L2 .blame-origin"), "2", "L2")
    check_history_link(page.locator("#L7 .blame-origin"), "3", "L4")
    assert page.locator("#L3.blame-repeat .blame-origin").get_attribute("tabindex") == "-1"
    assert page.locator("#L2 .blame-number").get_attribute("href") == "#L2"


def check_blame_layout(page, width):
    page.locator("#blame-wrap").uncheck()
    scroll = page.locator(".blame-scroll")
    if width <= 390:
        assert not page.locator("#L3 .blame-origin").is_visible()
        assert page.locator("#L2 .blame-origin").bounding_box()["height"] >= 39
        assert scroll.evaluate("e => e.scrollWidth > e.clientWidth")
        assert scroll.evaluate("""e => {
            const rect = () => e.querySelector("#L2 .blame-number").getBoundingClientRect();
            const before = rect().x;
            e.scrollLeft = e.scrollWidth;
            return e.scrollLeft > 50 && Math.abs(rect().x - before) < 1;
        }""")
    if width >= 1024:
        assert page.locator("#L2 .blame-origin").bounding_box()["width"] >= 240
    page.locator("#blame-wrap").check()
    assert scroll.evaluate("e => e.scrollWidth <= e.clientWidth + 1")
    assert page.locator(".blame-text").first.evaluate("e => getComputedStyle(e).whiteSpace === 'pre-wrap'")
    page.locator("#blame-wrap").uncheck()


def check_comparison(page, lang, view):
    binary = view == "file-compare-binary"
    same = view == "file-compare-same"
    reverse = view == "file-compare-reverse"
    old, new = ("1", "2") if reverse else ("2", "2" if same else "1")
    path = "static/preview.png" if binary else "src/часть.rs"
    assert page.locator(".version-heading h1").text_content() == path
    check_picker(page, old, new, path)
    check_history_link(page.locator(".review-back"), path=path)
    check_history_link(page.locator(".version-before"), old, path=path)
    check_history_link(page.locator(".version-after"), new, path=path)
    check_history_link(page.locator(".version-swap"), old, path=path, base=new)
    assert page.locator(".version-swap").get_attribute("aria-label") == (
        "Поменять версии местами" if lang == "ru" else "Swap versions")
    if binary or same:
        assert not page.locator(".review-row, .review-counts, #review-wrap").count()
        message = page.locator(".review-note").text_content()
        if binary:
            assert ("Двоичный" if lang == "ru" else "Binary") in message
        else:
            assert ("одинаковый" if lang == "ru" else "identical") in message
        return
    assert page.locator(".review-hunk").count() == 1
    assert not page.locator(".review-code code a, .review-row.context a").count()
    for side, oid in (("plus", new), ("minus", old)):
        lines = [2, 5] if oid == "2" else [2, 3, 6]
        rows = page.locator(".review-row." + side)
        assert rows.count() == len(lines)
        assert '"<a>"' in rows.first.locator("code").text_content()
        for i, n in enumerate(lines):
            anchor = rows.nth(i).locator(".review-nums a")
            check_history_link(anchor, oid, f"L{n}")
            assert anchor.get_attribute("tabindex") == (None if i == 0 else "-1")
            assert anchor.text_content() == str(n)
            assert str(n) in anchor.get_attribute("aria-label")
    assert page.locator(".review-counts").text_content().split() == (
        ["+2", "−3"] if reverse else ["+3", "−2"])


def check_comparison_layout(page, width):
    controls = page.locator(".version-picker select, .version-picker button, .version-swap")
    assert controls.count() == 4
    if width <= 390:
        assert controls.evaluate_all("nodes => nodes.every(e => e.getBoundingClientRect().height >= 43)")
    check_wrap(page, width)


def check_history(page, lang, view):
    binary = view == "file-version-binary"
    path = "static/preview.png" if binary else "src/часть.rs"
    assert page.locator(".version-heading h1").text_content() == path
    if view.startswith("file-history"):
        current = urlsplit(page.locator(".version-current").get_attribute("href"))
        assert current.path == "/r/field-work"
        assert parse_qs(current.query) == {"branch": ["feature/work"], "path": [path],
                                           "expected_tip": ["1" * 40]}
        assert "20" in page.locator(".version-limit").text_content()
        if view == "file-history-empty":
            assert page.locator(".review-note").text_content().strip()
            assert not page.locator(".version-change, .version-open, .version-picker").count()
            return
        check_picker(page)
        assert page.locator(".version-list li").count() == 5
        assert page.locator(".version-open").count() == 4
        for i, status in enumerate("MMADA", 1):
            row = page.locator(".version-list li").nth(i - 1)
            assert row.locator(".version-meta .review-" + status).count() == 1
            diff = urlsplit(row.locator(".version-change").get_attribute("href"))
            assert diff.path == "/r/field-work/commit/" + str(i) * 40
            assert parse_qs(diff.query) == {"branch": ["feature/work"], "path": [path],
                                            "expected_tip": ["1" * 40]}
            assert diff.fragment == "patch"
            if status == "D":
                assert not row.locator(".version-open").count()
            else:
                check_history_link(row.locator(".version-open"), str(i))
        return
    check_history_link(page.locator(".review-back"), path=path)
    assert page.locator("#snapshot-title code").get_attribute("title") == "2" * 40
    if binary:
        assert not page.locator(".version-pager, .numbered").count()
        assert ("Бинарный" if lang == "ru" else "Binary") in page.locator(".review-note").text_content()
        return
    steps = page.locator(".version-pager a")
    assert steps.count() == 2
    check_history_link(steps.nth(0), "3")
    check_history_link(steps.nth(1), "1")
    assert page.locator(".numbered .source-lines a").count() == 7
    assert '<a>' in page.locator(".numbered code").text_content()
    assert page.locator(".version-caption a:not(.version-previous, .blame-link)").get_attribute("href").endswith("#patch")
    check_history_link(page.locator(".version-caption .blame-link"), "2", blame=1)
    check_history_link(page.locator(".version-previous"), "2", base="3")
    page.locator("#L2 a").click()
    assert page.url.endswith("#L2") and page.locator("#L2:target").count() == 1


def check_commit(page, lang, view):
    assert page.locator(".review-id").count() == 1
    assert page.locator(".review-id").text_content() == ("2" if view == "commit-root" else "1") * 40
    if view == "commit-empty":
        assert page.locator(".review-note").text_content().strip()
        assert not page.locator(".review-files, #patch").count()
        return
    assert page.locator('.review-files a[aria-current="page"]').count() == 1
    check_history_link(page.locator(".review-history"),
                       path="static/preview.png" if view == "commit-binary" else "src/часть.rs")
    if view == "commit-root":
        assert not page.locator(".review-meta a, .review-step").count()
        check_history_link(page.locator(".review-open"), "2", "L1")
        assert page.locator(".review-row.plus").count() == 7
        return
    parent = urlsplit(page.locator(".review-meta a").get_attribute("href"))
    assert parent.path == "/r/field-work/commit/" + "2" * 40
    assert parse_qs(parent.query) == {"branch": ["feature/work"], "expected_tip": ["1" * 40]}
    for i, href in enumerate(page.locator(".review-files a").evaluate_all(
            "links => links.map(a => a.getAttribute('href'))"), 1):
        link = urlsplit(href)
        assert link.path == "/r/field-work/commit/" + "1" * 40
        assert parse_qs(link.query) == {"branch": ["feature/work"], "expected_tip": ["1" * 40],
                                       "file": [str(i)]}
        assert link.fragment == "patch"
    if view == "commit-binary":
        assert "preview.png" in page.locator("#patch-title").text_content()
        assert not page.locator(".review-scroll").count()
        assert ("Двоичный" if lang == "ru" else "Binary") in page.locator(".review-note").text_content()
        return
    if view == "commit-context":
        assert page.locator(".review-hunk").count() == 2
        assert page.locator(".review-row.minus mark").all_inner_texts() == ["0", "0"]
        assert page.locator(".review-row.plus mark").all_inner_texts() == ["2", "5"]
        assert page.locator("#hunk-1 a").get_attribute("href") == "#hunk-2"
        assert page.locator("#hunk-2 a").get_attribute("href") == "#hunk-1"
        return
    assert page.locator(".review-row.plus").count() == 3
    assert page.locator(".review-row.minus").count() == 1
    assert page.locator(".review-row.plus code").first.text_content() == '+    let x = "<a>";'
    assert page.locator(".review-row.plus").first.locator(".review-nums i").last.text_content() == "2"
    assert page.locator(".review-open").get_attribute("href").endswith("1" * 40 + "#L2")


def check_diff_controls(page, lang, split):
    switch = page.locator(".review-layout-switch")
    if not page.locator(".review-row").count():
        assert not switch.count()
        return
    assert switch.count() == 1 and switch.get_attribute("action") == "/diff-view"
    assert switch.get_attribute("method") == "post"
    assert switch.locator("[name=csrf]").input_value()
    assert switch.locator("[name=return_to]").input_value() == page.locator(
        'form[action="/locale"] input[name=return_to]').first.input_value()
    assert switch.locator("button").all_inner_texts() == (
        ["Списком", "В две колонки"] if lang == "ru" else ["Unified", "Split"])
    pressed = switch.locator("button[aria-pressed=true]")
    assert pressed.get_attribute("value") == ("split" if split else "unified")
    assert bool(page.locator(".review-pair").count()) == split
    if split and page.locator(".pr-inline").count():
        assert page.locator('.review-pair:has([aria-current=true]) + .pr-inline').count() == 1


def check_viewed_files(page, lang, view):
    form = page.locator(".review-viewed")
    if view not in ("pull-files", "pull-files-old", "pull-since", *PR_LINE_VIEWS):
        assert not page.locator(".review-viewed, .review-progress, .review-next-file").count()
        return
    done = {"pull-line": 2, "pull-line-merged": 3}.get(view, 0)
    assert form.get_attribute("action") == "/reviewed-file" and form.get_attribute("method") == "post"
    assert form.locator("input[name=csrf]").input_value()
    assert form.locator("input[name=return_to]").input_value() == page.locator(
        'form[action="/locale"] input[name=return_to]').first.input_value()
    button = form.locator("button[name=viewed]")
    assert button.inner_text().strip() == ("Просмотрено" if lang == "ru" else "Viewed")
    assert button.get_attribute("aria-pressed") == ("true" if done else "false")
    assert button.get_attribute("value") == ("0" if done else "1")
    assert page.locator(".review-done").count() == done
    progress = page.locator(".review-progress")
    assert progress.get_attribute("value") == str(done) and progress.get_attribute("max") == "3"
    link = page.locator(".review-next-file")
    if done == 3:
        assert not link.count()
    else:
        next_file = 3 if view == "pull-files-old" else 2
        revision = "/revisions/2" if view == "pull-since" else ""
        assert link.get_attribute("href") == f"/r/field-work/pulls/42{revision}/files?file={next_file}#patch"


def check_split_layout(page, width):
    assert page.locator("#review-wrap").is_checked()
    assert page.locator(".review-scroll").evaluate("e => e.scrollWidth <= e.clientWidth + 1")
    assert page.locator(".review-split").evaluate("""pane => {
        const r = pane.getBoundingClientRect(), middle = r.x + r.width / 2;
        const rows = [...pane.querySelectorAll('.review-pair')].filter(e => e.offsetWidth);
        return rows.length && rows.every(pair => [...pair.children].every((cell, i) => {
            const box = cell.getBoundingClientRect();
            const right = i > 0 || cell.classList.contains('plus');
            return Math.abs(box.left - (right ? middle : r.left)) <= 1 &&
                Math.abs(box.width - r.width / 2) <= 1 && cell.scrollWidth <= cell.clientWidth + 1 &&
                Math.abs(box.height - pair.getBoundingClientRect().height) <= 1;
        }));
    }"""), width
    assert page.locator(".review-layout-switch button").evaluate_all("""buttons => buttons.every(button => {
        const box = button.getBoundingClientRect();
        return box.left >= 0 && box.right <= innerWidth && parseInt(getComputedStyle(button).fontWeight) <= 500;
    })""")
    if width > 760 and page.locator("#review-files-visible").count():
        toggle = page.locator("#review-files-visible")
        before = page.locator(".review-scroll").bounding_box()["width"]
        toggle.press("Space")
        assert not page.locator(".review-files").is_visible()
        assert page.locator(".review-scroll").bounding_box()["width"] > before + 100
        toggle.press("Space")
        assert page.locator(".review-files").is_visible()


def check_commit_layout(page, width):
    files, patch = (page.locator(sel).bounding_box() for sel in (".review-files", "#patch"))
    if width <= 760:
        assert patch["y"] >= files["y"] + files["height"] - 1
    else:
        assert patch["x"] >= files["x"] + files["width"] - 1
    check_wrap(page, width)


def check_wrap(page, width):
    scroll = page.locator(".review-scroll")
    toggle = page.locator("#review-wrap")
    toggle.focus()
    page.keyboard.press("Space")
    assert toggle.is_checked()
    assert scroll.evaluate("e => e.scrollWidth <= e.clientWidth + 1")
    page.keyboard.press("Space")
    if width < 400:
        assert scroll.evaluate("e => e.scrollWidth > e.clientWidth")
        gutter = page.locator(".review-nums").first
        old_x = gutter.bounding_box()["x"]
        scroll.evaluate("e => e.scrollLeft = e.scrollWidth")
        assert abs(gutter.bounding_box()["x"] - old_x) < 1
        scroll.evaluate("e => e.scrollLeft = 0")


WORKLISTS = {"issue-list", "issue-filtered", "issue-no-results", "pull-list",
             "pull-filtered", "discussion-list", "discussion-filtered"}


def check_worklist(page, lang, view):
    section = "pulls" if view.startswith("pull") else ("discussions" if view.startswith("discussion") else "issues")
    base = f"/r/field-work/{section}"
    filtered = view.endswith("-filtered")
    missing = view.endswith("-no-results")
    category = {"category": ["1"]} if section == "discussions" else {}
    form = page.locator("form.record-query")
    assert form.get_attribute("action") == base and form.get_attribute("method") == "get"
    field = form.locator("input[name=q]")
    assert field.get_attribute("placeholder") == ("Поиск" if lang == "ru" else "Search")
    assert field.get_attribute("aria-label") and form.locator("button[type=submit]").count() == 1
    assert page.locator(".record-states a[aria-current]").count() == 1
    assert page.locator(".record-sort a").count() == 4
    expected = "comments" if filtered else "newest"
    assert page.locator(".record-sort a[aria-current]").get_attribute("data-sort") == expected
    assert "author:@me" in page.locator(".record-tips").text_content()
    assert page.locator(".record-tips dd").count() == {"issues": 7, "pulls": 11, "discussions": 8}[section]
    assert page.locator(".record-review").count() == int(section == "pulls")
    if section == "pulls":
        assert page.locator(".record-review a").count() == 7
        assert "review-requested:@me" in page.locator(".record-tips").text_content()
        assert page.locator(".record-review [data-review=all]").get_attribute("aria-current")
    assert "-author:@me" in page.locator(".record-tips").text_content()
    if missing:
        assert field.input_value() == '"<missing> & #999"'
        assert not page.locator("missing, .record-list li").count()
        assert page.locator(".record-list .empty").is_visible()
        assert page.locator(".record-reset").get_attribute("href") == base
        return
    first = page.locator(".record-list .pull-row").first
    assert first.get_attribute("href") == base + "/42"
    assert first.locator(".record-tasks progress").evaluate("e => [e.value, e.max]") == [2, 3]
    assert (first.locator(".record-tasks progress").get_attribute("aria-label") or "").count("2") == 1
    if not filtered:
        assert field.input_value() == ""
        assert not page.locator(".record-pages").count()
        return
    hit = page.locator(".record-hit")
    anchor = "#discussion-reply-1" if section == "discussions" else f"?after=22#{section[:-1]}-comment-23"
    assert hit.get_attribute("href") == base + "/42" + anchor
    assert "writer" in hit.text_content() and "&" in hit.text_content()
    assert not hit.locator("tags, тегов").count()
    terms = "base:main in:comments" if section == "pulls" else "author:@me in:comments"
    state = "answered" if section == "discussions" else "open"
    q = terms + " is:" + state
    assert field.input_value() == q
    assert page.locator(".record-states a[aria-current]").get_attribute("data-state") == state
    assert page.locator(".record-states a[aria-current] span").inner_text() == "48"

    def link(selector):
        url = urlsplit(page.locator(selector).get_attribute("href"))
        assert not url.netloc and url.path == base and not url.fragment
        return parse_qs(url.query)

    args = {**category, "q": [q], "sort": ["comments"]}
    assert link(".record-reset") == category
    assert link(".record-pages a[rel=prev]") == args
    assert link(".record-pages a[rel=next]") == {**args, "before": ["42"]}
    assert link(".record-states [data-state=all]") == {**args, "q": [terms]}
    assert link(".record-sort a[data-sort=oldest]") == {**args, "sort": ["oldest"]}
    if section == "pulls":
        for key, term in (("me", "reviewed-by:@me"), ("requested", "review-requested:@me"),
                          ("approved", "review:approved"), ("changes_requested", "review:changes_requested")):
            assert link(f".record-review [data-review={key}]") == {**args, "q": [q + " " + term]}
    if section == "discussions":
        any_category = urlsplit(page.locator(".discussion-filters a").first.get_attribute("href"))
        assert parse_qs(any_category.query) == {"q": [q], "sort": ["comments"]}


def check_tabs(page, width):
    assert page.locator(".wb-tab-strip").evaluate("""el =>
        el.scrollWidth <= el.clientWidth + 1 &&
        [...el.querySelectorAll("a")].every(a => a.getAttribute("aria-label") && a.clientWidth >= 43)
    """), width


def check_worklist_layout(page, width):
    assert page.locator(".record-query input[name=q]").bounding_box()["width"] >= 65
    controls = ".record-query button,.record-mine,.record-tips summary,.record-states a,.record-sort summary,.record-review summary"
    assert page.locator(controls).evaluate_all("""(nodes,w) => nodes.every(node => {
        const r = node.getBoundingClientRect();
        return r.x >= 0 && r.right <= w+1 && r.height >= (w<=768 ? 43 : 31) && node.scrollWidth <= node.clientWidth+1;
    })""", width), width
    for menu in (".record-tips", ".record-sort", ".record-review"):
        if menu == ".record-review" and not page.locator(menu).count():
            continue
        page.locator(menu + " summary").focus()
        page.keyboard.press("Enter")
        panel = page.locator(menu + " .record-popover")
        assert panel.is_visible()
        box = panel.bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= width + 1
        assert panel.evaluate("e => e.scrollWidth <= e.clientWidth+1")
        page.keyboard.press("Enter")
        assert not panel.is_visible()


def check_members(page, view, width):
    assert page.locator(".members-page").count() == 1
    assert page.locator(".members-page .panel").evaluate_all(
        """items => items.every(e => e.scrollWidth <= e.clientWidth+1)"""), width
    if view == "member-empty":
        assert page.locator(".access-panel .panel-note a").get_attribute("href") == "/settings"
        assert not page.locator(".access-panel form").count()
        return
    if view == "member-accounts":
        assert page.locator(".member-jump").get_attribute("href") == "/r/field-work/settings"
        assert not page.locator(".role-form [value=owner]").count()
        assert page.locator(".role-form").count() == 3
        create = page.locator(".invite-form")
        assert create.get_attribute("action") == "/users"
        assert create.locator("[name=nonce]").input_value() == "B"*43
        assert create.locator("[name=role]").input_value() == "reader"
        assert create.locator("[name=password]").get_attribute("autocomplete") == "new-password"
        role = page.locator(".role-form").first
        assert role.get_attribute("action") == "/roles"
        assert role.locator("[name=nonce]").input_value() == "C"*43
        assert not role.locator("button").is_visible()
        role.locator("select").select_option("reader")
        assert role.locator("button").is_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+1")
        role.locator("select").select_option("writer")
        return
    assert page.locator(".members-page a.member-jump").get_attribute("href") == "/settings"
    form = page.locator(".acl-form")
    assert form.get_attribute("action") == "/r/field-work/settings/set"
    assert form.locator("[name=level]").input_value() == "viewer"
    assert not form.locator("[name=username] option[value=owner]").count()
    assert not page.locator(".members-page input[name=slug]").count()
    assert page.locator(".member-revoke[popovertarget]").count() == 2
    trigger = page.locator(".member-revoke[popovertarget]").last
    trigger.press("Enter")
    dialog = page.locator(".member-confirm:visible")
    assert dialog.locator("button[type=button]").evaluate("e => e === document.activeElement")
    assert dialog.evaluate("e => e.scrollWidth <= e.clientWidth+1")
    remove = dialog.locator("form")
    assert remove.get_attribute("action") == form.get_attribute("action")
    assert remove.locator("[name=nonce]").input_value() == "B"*43
    assert remove.locator("[name=username]").input_value() == "member_with_a_long_handle.123456"
    assert remove.locator("[name=level]").input_value() == "none"
    page.keyboard.press("Escape")
    assert not dialog.count()
    assert trigger.evaluate("e => e === document.activeElement")


def check_review_dialog(page, lang, view, width):
    old = view == "pull-verdict-past"
    own = view == "pull-verdict-author"
    launch = page.locator(".pr-review-launch")
    request = page.locator(".pr-request-launch")
    assert launch.count() == request.count() == int(not old)
    assert page.locator(".pr-review-people .pr-verdict[data-verdict=changes]").count() == 1
    assert page.locator(".pr-review-event.is-previous").count() == (2 if old else 0)
    later = page.locator(".pr-after-review")
    assert later.count() == (2 if old else 0)
    if old:
        assert later.evaluate_all("aa => aa.every(a=>a.getAttribute('href')==='/r/field-work/pulls/42/revisions/1/since/original/source')")
        assert later.first.inner_text() == ("Изменения после отзыва" if lang == "ru" else "Changes since this review")
    assert page.locator("#pull-comment-2 .comment-markdown strong").inner_text() == "<revision>"
    assert "rv-thread:review-v1" not in page.locator("main").text_content()
    assert page.locator(".pr-review-pending form").count() == int(not old)
    for selector in (".pr-review-people", ".pr-review-pending"):
        toggle = page.locator(selector + " summary")
        toggle.press("Enter")
        assert page.locator(selector + " ul").is_visible()
        assert page.locator(selector + " li").evaluate_all("""nodes => nodes.every(e => {
            const b = e.getBoundingClientRect();
            return b.left >= 0 && b.right <= innerWidth+1 && e.scrollWidth <= e.clientWidth+1;
        })"""), (selector, width)
        toggle.press("Space")
    if old:
        assert page.locator(".pr-review-latest").get_attribute("href") == "/r/field-work/pulls/42/revisions/1"
        return
    request.press("Enter")
    assert page.locator("#pr-request-popup").is_visible()
    picker = page.locator("#pr-reviewer")
    assert not picker.evaluate("el => el.checkValidity()")
    assert picker.locator("option").evaluate_all("els => els.map(el => el.value)") == (
        ["", "writer", "reader", "contributor"] if own else ["", "reader", "contributor"])
    picker.select_option("reader")
    assert picker.evaluate("el => el.checkValidity()")
    assert ("повторно" if lang == "ru" else "again") in picker.locator("[value=reader]").inner_text()
    picker.select_option("")
    picker.press("Escape")
    assert not page.locator("#pr-request-popup").is_visible()
    assert request.evaluate("e => document.activeElement === e")
    launch.press("Enter")
    form = page.locator("#pr-review-form")
    assert form.is_visible() and form.get_attribute("action") == "/r/field-work/pulls/comment"
    assert form.get_attribute("method") == "post"
    assert page.locator("#pr-review-title").inner_text() == ("Проверка изменений" if lang == "ru" else "Review changes")
    assert form.evaluate("el => Object.fromEntries(new FormData(el))") == {
        "slug": "field-work", "csrf": "A" * 43, "id": "42", "seen": "3", "source_oid": "1"*40,
        "target_oid": "2"*40, "review_version": "0", "body": "", "verdict": "comment"}
    body = form.locator("textarea")
    assert body.evaluate("n => document.activeElement === n")
    assert page.locator(".pr-review-withdraw").count() == int(not own)
    submit = form.locator("button[type=submit]")
    assert not submit.is_visible() and form.locator(".pr-review-disabled").is_disabled()
    if own:
        assert form.locator("[type=radio]").count() == 0
        assert body.evaluate("n=>n.required")
    else:
        form.locator("[value=approve]").check()
        assert submit.is_visible()
        form.locator("[value=changes]").check()
        assert not submit.is_visible()
    body.fill("Проверить <файл> & сравнение")
    assert submit.is_visible()
    assert page.locator("#pr-review-popup, .pr-review-footer, .pr-review-footer button:visible").evaluate_all(
        """nodes => nodes.every(e => {
            const b = e.getBoundingClientRect();
            return b.left >= 0 && b.right <= innerWidth+1 && e.scrollWidth <= e.clientWidth+1 &&
                (e.tagName !== 'BUTTON' || b.height >= (innerWidth<=768 ? 43 : 31));
        })"""), width
    body.press("Escape")
    assert not form.is_visible() and launch.evaluate("e => document.activeElement === e")
    launch.press("Enter")
    assert body.input_value() == "Проверить <файл> & сравнение"
    body.fill("")
    if not own:
        form.locator("[value=comment]").check()
        toggle = page.locator(".pr-review-withdraw summary")
        toggle.press("Enter")
        assert page.locator(".pr-review-withdraw input[name=verdict]").input_value() == "withdraw"
        toggle.press("Space")
    form.locator(".pr-review-cancel").press("Enter")
    assert not form.is_visible()


def check_comment(page, view):
    section = view.split("-")[0] + "s"
    body = page.locator(".comment-markdown").first
    assert body.locator("a.comment-reference").get_attribute("href") == f"/r/field-work/{section}/41"
    assert body.locator(".task-checkbox").count() == 3 and body.locator(".task-checkbox.checked").count() == 2
    assert body.locator("strong").count() == 1
    reply = page.locator(".comment-list .comment-markdown").first
    assert reply.locator("blockquote a").get_attribute("href") == f"/r/field-work/{section}/42"
    alert = reply.locator(".markdown-alert-tip")
    assert alert.locator(".markdown-alert-title").inner_text() == (
        "Совет" if page.locator("html").get_attribute("lang") == "ru" else "Tip")
    assert alert.evaluate("e => parseFloat(getComputedStyle(e).borderInlineStartWidth) >= 3")
    assert "- [x] #9" in reply.locator("pre code").text_content()
    assert not reply.locator("pre a, unsafe, .task-checkbox").count()
    if section != "discussions":
        base = f"/r/field-work/{section}/42"
        ident = section[:-1] + "-comment-23"
        assert page.locator(f"#{ident} .comment-link").get_attribute("href") == base + "?after=22#" + ident
        assert page.locator(".earlier-comments").get_attribute("href") == base + "?after=2#" + section[:-1] + "-comments-title"


def check_branches(page, view):
    main = page.locator("main")
    status = {"branch-new": "ready", "branch-compare": "ready", "branch-tips": "ready",
              "branch-restored": "blocked", "branch-existing": "blocked", "branch-long": "limited"}.get(view)
    if status:
        assert main.locator(".compare-merge." + status).is_visible()
        assert main.locator(".compare-merge").count() == 1
        assert main.locator(".compare-alert:not(.compare-changed)").count() == 0
    assert "/pulls" in page.locator(".wb-tab-strip [aria-current]").get_attribute("href")
    if view in ("branch-new", "branch-restored"):
        form = main.locator("form.compare-new")
        assert form.get_attribute("action") == "/r/field-work/pulls/create"
        assert form.get_attribute("method") == "post"
        pin = main.locator(".compare-pin").get_attribute("href")
        assert form.locator(".compare-submit a").get_attribute("href") == pin
        assert page.locator('form[action="/locale"] input[name=return_to]').input_value() == pin + "&new=1"
        query = parse_qs(urlsplit(pin).query)
        for field, query_key in (("source", "head"), ("target", "base"),
                                 ("expected_source", "expected_head"), ("expected_target", "expected_base")):
            assert [form.locator(f"input[name={field}]").input_value()] == query[query_key]
        assert form.locator("input[name=csrf]").count() == 1
        if view == "branch-restored":
            assert form.locator("[role=alert]").is_visible()
            assert form.locator("#pr-title").input_value()
            assert form.locator("#pr-body").input_value() == "\n<details> & </textarea> review"
            assert "review" not in pin
            assert form.evaluate("el => el.checkValidity()")
        else:
            assert not form.locator("#pr-body").input_value()
            assert not form.evaluate("el => el.checkValidity()")
        form.locator("#pr-title").fill("First review")
        form.locator("#pr-body").fill("Пример\n- [ ] Сверить размеры")
        assert form.evaluate("el => el.checkValidity()")
        assert "#patch" in main.locator(".review-files [aria-current]").get_attribute("href")
        assert not main.locator(".compare-form,.compare-create").count()
        return
    assert not main.locator('form[method="post"]:not(.review-layout-switch[action="/diff-view"])').count()
    if view == "branch-draft":
        assert main.locator(".compare-draft [role=alert]").is_visible()
        assert main.locator("#pr-title[readonly]").input_value()
        assert main.locator("#pr-body[readonly]").input_value() == "<details> & </textarea> review"
        assert main.locator(".compare-draft a.btn").get_attribute("href").endswith("?base=main&head=feature%2Fwork")
        return
    if view == "branch-single":
        assert main.locator(".compare-single a.review-open").get_attribute("href").startswith("/r/field-work/commit/")
        summary = main.locator(".compare-single summary")
        summary.click()
        assert "git push -u origin feature/review" in main.locator(".compare-single pre").inner_text()
        summary.click()
        return
    if view == "branch-moved":
        assert main.locator(".compare-refresh").get_attribute("href") == "/r/field-work/compare"
        assert not main.locator("#patch, .compare-form").count()
        return
    form = main.locator(".compare-form")
    assert form.get_attribute("action") == "/r/field-work/compare"
    assert form.get_attribute("method") == "get"
    assert form.locator("select[name=base]").input_value() == "main"
    head = form.locator("select[name=head]").input_value()
    assert head.startswith("feature/")
    assert form.locator("button[name=swap]").get_attribute("aria-label")
    pin = main.locator(".compare-pin").get_attribute("href")
    assert page.locator('form[action="/locale"] input[name=return_to]').input_value() == pin
    query = parse_qs(urlsplit(pin).query)
    assert query["base"] == ["main"] and query["head"] == [head]
    assert query["mode"] == ["tips" if view == "branch-tips" else "changes"]
    assert all(len(query[key][0]) == 40 for key in ("expected_base", "expected_head"))
    assert page.locator(".compare-options [aria-current=page]").count() == 1
    if view in ("branch-equal", "branch-unrelated"):
        assert main.locator(".compare-note").is_visible()
        assert not main.locator(".compare-create").count()
        assert not main.locator("#patch, .review-files").count()
        assert (view == "branch-equal") == bool(main.locator(".compare-base").count())
        return
    if view == "branch-existing":
        assert main.locator(".compare-existing").get_attribute("href") == "/r/field-work/pulls/17"
        assert not main.locator(".compare-create").count()
    else:
        assert main.locator(".compare-create").get_attribute("href") == pin + "&new=1"
        assert not main.locator(".compare-run.btn-primary").count()
    log = main.locator(".compare-log summary")
    log.focus()
    page.keyboard.press("Enter")
    assert main.locator(".compare-log li a").first.is_visible()
    assert main.locator(".compare-log li").count() == 2
    assert "expected_tip=" + query["expected_head"][0] in main.locator(".compare-log li a").first.get_attribute("href")
    page.keyboard.press("Enter")
    assert not main.locator(".compare-log li a").first.is_visible()
    assert main.locator(".review-files [aria-current]").get_attribute("href") == pin + "#patch"
    for i, href in enumerate(main.locator(".review-files a").evaluate_all("aa => aa.map(a => a.href)"), 1):
        params = parse_qs(urlsplit(href).query)
        assert params == dict(query, file=[str(i)])
    if view == "branch-binary":
        assert not main.locator(".review-row").count()
        assert "assets/part.png" in main.locator("#patch-title").inner_text()
    else:
        assert main.locator(".review-row").count() and "src/report.rs" in main.locator("#patch-title").inner_text()
        assert "expected_tip=" + query["expected_head"][0] in main.locator(".review-open").get_attribute("href")


def check_branch_layout(page, width):
    if width < 400:
        assert page.locator(".compare-heading .compare-create").evaluate("""button => {
            const a = button.getBoundingClientRect();
            const b = document.querySelector('.compare-pin').getBoundingClientRect();
            return a.height >= 44 && b.height >= 44 && Math.abs(a.top - b.top) < 1 && a.left >= b.right;
        }""")
    assert page.locator(".compare-form").evaluate("""form => {
        const row = form.getBoundingClientRect();
        const fields = [...form.querySelectorAll('select, button')].map(e => e.getBoundingClientRect());
        const minimum = matchMedia('(max-width: 44rem)').matches ? 44 : 36;
        return fields.every((r, i) => r.width >= minimum && r.left >= row.left && r.right <= row.right + 1 &&
            fields.slice(i+1).every(s => r.right <= s.left || r.left >= s.right || r.bottom <= s.top || r.top >= s.bottom));
    }""")
    if width < 400:
        assert page.locator(".compare-form").bounding_box()["height"] < 200
        assert page.locator(".compare-form :is(button,select)").evaluate_all(
            "fields => fields.every(el => el.getBoundingClientRect().height >= 44)")
    form = page.locator(".compare-form")
    head = form.locator("select[name=head]")
    before = head.input_value()
    head.select_option("maintenance/rc2")
    assert head.input_value() == "maintenance/rc2"
    head.select_option(before)
    assert head.input_value() == before


def check_resolution(page, view):
    editor = page.locator("#pr-resolve")
    stage = view.removeprefix("resolve-")
    assert editor.get_attribute("data-stage") == stage
    assert editor.locator(".resolve-back").get_attribute("href") == "/r/field-work/pulls/42"
    assert editor.locator(".resolve-files a").evaluate_all(
        "aa => aa.map(a => a.hash)") == ["#resolve-file-1", "#resolve-file-2"]
    assert editor.locator(".resolve-file").count() == 2
    assert editor.locator('[role="alert"]').count() == int(stage in ("invalid", "stale"))
    draft = '\nvalue = "</textarea> & 5"\n'
    if stage == "stale":
        assert draft in editor.text_content()
        assert editor.locator("form, input, textarea, button").count() == 0
        return
    form = editor.locator("#pr-resolve-form")
    assert form.get_attribute("method") == "post"
    for name, digit in (("source", "1"), ("target", "2"), ("ancestor", "3")):
        assert form.locator(f"[name=expected_{name}]").input_value() == digit*40
    if stage == "preview":
        assert draft in form.locator(".resolve-result").first.text_content()
        assert form.locator(".resolve-no-newline").count() == 1
        assert form.locator("[name=text_1]").input_value() == draft
        assert form.locator("[name=expected_tree]").input_value() == "4"*40
        assert form.locator("button").evaluate_all("bs => bs.map(b => b.value)") == ["edit", "commit"]
        assert not form.locator("textarea").count()
        return
    assert form.locator("button").get_attribute("value") == "preview"
    assert form.locator("input[type=radio]").count() == 12
    assert not form.evaluate("e => e.checkValidity()")
    first = form.locator("#resolve-text-1")
    if stage == "invalid":
        assert first.is_visible() and first.input_value() == draft
        assert page.locator("#resolve-error a").get_attribute("href") == "#resolve-conflict-1"
        assert form.locator('[aria-invalid=true]').get_attribute("id") == "resolve-conflict-1"
        return
    assert not first.is_visible()
    for i, choice in enumerate(("manual", "target", "both"), 1):
        field = form.locator(f'input[name=choice_{i}][value={choice}]')
        field.focus()
        field.press("Space")
        assert field.is_checked()
    assert first.is_visible()
    first.fill(draft)
    for i in (1, 2):
        form.locator(f"input[name=done_{i}]").press("Space")
        assert form.locator(".resolve-file-check svg:visible").count() == i
    assert form.evaluate("e => e.checkValidity()")
    assert form.locator(".resolve-progress .resolve-complete").is_visible()
    assert not form.locator(".resolve-pending:visible").count()


def check_login_layout(page, lang, view):
    # Exercise the actual two-line rejection message, not just a short
    # renderer fixture. At 125% zoom a 1920-wide desktop can be 1534 x 712.
    if view == "login-error":
        page.locator("#signin-feedback .notice span").evaluate(
            "(span, msg) => span.textContent = msg", "Не удалось войти. Проверьте имя и пароль."
            if lang == "ru" else "Could not sign in. Check your username and password.")
    for width, height in ((1534, 712), (1366, 668), (1280, 600), (375, 667), (320, 568), (850, 390)):
        page.set_viewport_size({"width": width, "height": height})
        assert page.evaluate("""() => {
            const d = document.documentElement;
            const form = document.querySelector('.signin-form').getBoundingClientRect();
            const bottom = document.querySelector('.language-picker').getBoundingClientRect().bottom;
            return d.scrollWidth <= innerWidth && d.scrollHeight <= innerHeight &&
                form.top >= 0 && form.bottom <= innerHeight && bottom <= innerHeight &&
                [...document.querySelectorAll('.signin-field input, .signin-submit')].every(
                    e => e.getBoundingClientRect().height >= 44);
        }"""), (lang, view, width, height)
    # A very short on-screen keyboard must leave a reachable submit button.
    page.set_viewport_size({"width": 320, "height": 280})
    page.locator(".signin-submit").scroll_into_view_if_needed()
    assert page.locator(".signin-submit").evaluate(
        "e => e.getBoundingClientRect().top >= 0 && e.getBoundingClientRect().bottom <= innerHeight + 1")
    page.evaluate("window.scrollTo(0, 0)")


def check_reveal(page, lang):
    form = page.locator("#signin-form")
    field = form.locator("#signin-password")
    toggle = form.locator("#signin-reveal")
    show, hide = ("Показать пароль", "Скрыть пароль") if lang == "ru" else ("Show password", "Hide password")
    assert field.get_attribute("type") == "password"
    assert toggle.is_visible() and toggle.get_attribute("aria-label") == show
    assert toggle.get_attribute("type") == "button" and toggle.get_attribute("aria-controls") == "signin-password"
    assert not field.get_attribute("value")
    field.fill("Demo-123 / Ж!")
    field.evaluate("e => e.setSelectionRange(3, 5)")
    before = field.bounding_box()
    button = toggle.bounding_box()
    assert button["width"] >= 40 and button["height"] >= 40
    assert before["x"] < button["x"] and button["x"] + button["width"] <= before["x"] + before["width"] + 1
    toggle.click()
    assert field.get_attribute("type") == "text" and field.input_value() == "Demo-123 / Ж!"
    assert field.evaluate("e => e.selectionStart === 3 && e.selectionEnd === 5")
    assert field.bounding_box() == before and toggle.get_attribute("aria-label") == hide
    assert toggle.locator(".eye-off").is_visible() and not toggle.locator(".eye").is_visible()
    toggle.click()
    assert field.get_attribute("type") == "password" and toggle.get_attribute("aria-label") == show
    toggle.press("Enter")
    assert field.get_attribute("type") == "text"
    toggle.press("Escape")
    assert field.get_attribute("type") == "password" and field.input_value() == "Demo-123 / Ж!"
    toggle.press("Space")
    assert field.get_attribute("type") == "text"
    form.evaluate("f => f.reset()")
    assert field.get_attribute("type") == "password" and field.input_value() == ""
    assert toggle.locator(".eye").is_visible()
    keys = form.evaluate("f => Array.from(new FormData(f).keys()).join(',')")
    if form.get_attribute("action") == "/login?reset":
        assert keys == "username,csrf,password,repeat_password"
        assert form.locator('input[autocomplete="new-password"]').count() == 2
        second = form.locator("#repeat-password")
        second.fill("Another example")
        form.locator("#repeat-reveal").click()
        assert field.get_attribute("type") == "password" and second.get_attribute("type") == "text"
        toggle.click()
        assert field.get_attribute("type") == "text" and second.get_attribute("type") == "text"
        toggle.press("Escape")
        assert field.get_attribute("type") == second.get_attribute("type") == "password"
        form.evaluate("f => f.reset()")
    else:
        assert keys == "username,password"


def check_view(page, lang, view):
    assert page.locator("html").get_attribute("lang") == lang
    icon = page.locator('head link[rel="icon"][type="image/svg+xml"]')
    assert icon.get_attribute("href") == "/assets/forge-mark.svg"
    if view == "login":
        assert icon.evaluate("""async link => {
            const image = new Image();
            image.src = link.href;
            await image.decode();
            return image.naturalWidth === 36 && image.naturalHeight === 36;
        }""")
    assert page.locator("main#content h1").count() == 1
    assert page.locator("iframe, object, embed, script[src]").count() == 0
    assert page.locator("script").count() == int(view in AUTH_VIEWS)
    assert page.locator("[id]").evaluate_all("es => new Set(es.map(e => e.id)).size === es.length")
    assert page.locator("form").evaluate_all("fs => fs.every(f => new URL(f.action).origin === location.origin)")
    assert page.locator("select[name=locale]").input_value() == lang
    assert page.locator(".token-secret").count() == int(view == "tokens-issued")
    assert page.locator('form[action="/pulls/merge"]').count() == int(view == "pull-detail")
    assert page.locator('form[action="/r/field-work/pulls/merge"]').count() == int(view in ("pull-review", "pull-resolved", "pull-synced"))
    assert page.locator('form[action="/r/field-work/pulls/merge-commit"]').count() == int(
        view in ("pull-three-way", "pull-updated"))
    assert page.locator('form[action="/r/field-work/pulls/update-branch"]').count() == int(
        view in ("pull-three-way", "pull-updated"))
    assert page.locator('form[action="/r/field-work/pulls/squash"]').count() == int(
        view in ("pull-three-way", "pull-updated"))
    assert page.locator('form[action="/r/field-work/pulls/resolve"]').count() == int(
        view in ("resolve-edit", "resolve-invalid", "resolve-preview"))
    assert page.locator(".pr-open-resolver").count() == int(view == "pull-resolvable")
    if view.startswith("resolve-"):
        check_resolution(page, view)
    if view == "pull-draft-recovery":
        draft = page.locator("#pr-review-draft")
        assert draft.evaluate("el => el.readOnly && !el.form")
        assert draft.input_value() == "\nChange <code> & retest.\n</textarea> End."
        assert page.locator(".pr-draft-recovery .btn").get_attribute("href") == "/r/field-work/pulls/42/revisions/2"
        assert not page.locator(".pr-review-launch, #pr-review-form, .pr-draft-recovery form").count()
        assert page.locator("#pr-draft-heading").inner_text() == (
            "Отзыв не отправлен" if lang == "ru" else "Review not submitted")
    if view == "pull-resolvable":
        assert page.locator(".pr-open-resolver").get_attribute("href") == "/r/field-work/pulls/42/conflicts"
    if view in ("pull-since", "pull-range"):
        root = "/r/field-work/pulls/42/revisions/2"
        diff = root + "/since/original/source"
        shortcut = page.locator(".pr-since-review")
        if view == "pull-since":
            assert shortcut.get_attribute("href") == diff
            assert shortcut.inner_text() == ("Изменения после моего отзыва" if lang == "ru" else "Since my last review")
            assert page.locator(".pr-review-pending[data-mine=true]").is_visible()
            assert page.locator(".pr-review-launch").evaluate("""btn => {
                const r = document.createRange();
                r.selectNodeContents(btn);
                const labels = [...r.getClientRects()].filter(t => t.width > 25);
                return labels.length === 1 && btn.scrollWidth <= btn.clientWidth + 1;
            }""")
            assert page.locator("#pr-review-form [name=review_version]").input_value() == "2"
        else:
            assert not page.locator(".pr-since-review, .pr-inline, #pr-review-form, .review-viewed, .review-nums a").count()
            assert page.locator(".pr-range a").evaluate_all("aa => aa.map(a=>a.getAttribute('href'))") == [
                root + "/files", diff, root + "/since/original/target"]
            assert page.locator(".pr-range [aria-current]").get_attribute("href") == diff
            assert page.locator(".pr-range .compare-name").inner_text().startswith("feature/")
            assert page.locator(".pr-range code").all_inner_texts() == ["1b60d425", "dd62a9a3"]
            assert page.locator(".pr-version-item > a:first-child").evaluate_all("aa => aa.every(a=>a.href.endsWith('/files'))")
            assert page.locator('a[href="' + diff + '?file=2#patch"]').count() and page.locator(".review-row.plus").count()
        assert page.locator(".pr-since-review, .pr-range a, .pr-range .compare-name").evaluate_all(
            """nodes => nodes.every(n => {
                const b = n.getBoundingClientRect();
                return b.width > 0 && b.left >= 0 && b.right <= innerWidth && n.scrollWidth <= n.clientWidth + 1
                    && (n.tagName !== 'A' || b.height >= (innerWidth <= 768 ? 43 : 28))
                    && parseInt(getComputedStyle(n).fontWeight) <= 500;
            })"""), (view, lang)
    if view == "pull-incoming":
        root = "/r/field-work/pulls/42/revisions/1"
        incoming = page.locator(".pr-incoming")
        assert incoming.is_visible() and incoming.locator(".compare-name").first.inner_text() == "main"
        assert incoming.locator(".compare-name").last.inner_text().startswith("feature/")
        assert incoming.locator("a").get_attribute("href") == root + "#pull-update-branch"
        assert page.locator(".pr-tabs a[aria-current]").get_attribute("href") == root + "/files"
        assert not page.locator(".pr-inline, #pr-review-form, .review-nums a, .compare-create, .review-viewed").count()
        assert page.locator(".review-row.plus").count()
        assert page.locator('a[href="' + root + '/incoming?file=2#patch"]').count()
    if view == "pull-synced":
        assert page.locator(".pr-version-history small").text_content() == (
            "Ветка обновлена" if lang == "ru" else "Branch updated")
        assert page.locator("#pull-merge input[name=expected_source]").input_value() == "5"*40
        assert page.locator("#pull-merge input[name=revision]").input_value() == "1"
        assert not page.locator(".pr-resolution, #pull-update-branch, #pull-merge-commit").count()
    if view == "pull-resolved":
        assert "5"*40 in page.locator(".pr-resolution a").get_attribute("href")
        assert page.locator("#pull-merge input[name=expected_source]").input_value() == "5"*40
    if view in ("pull-refresh", "pull-updated", "pull-update"):
        root = "/r/field-work/pulls/42"
        latest = root + "/revisions/2"
        selected = root if view == "pull-refresh" else latest
        menu = page.locator(".pr-version-history")
        versions = menu.locator(".pr-version-item > a:first-child")
        assert versions.count() == 3 and menu.locator("a[aria-current]").count() == 1
        assert not menu.locator("a[aria-current] + .pr-version-compare").count()
        compare = menu.locator(".pr-version-compare")
        starts = ([latest + "/since/original/source", root + "/revisions/1/since/original/target"]
                  if view == "pull-refresh" else [latest + "/since/1/source", latest + "/since/original/source"])
        assert compare.evaluate_all("aa => aa.map(a=>a.getAttribute('href'))") == starts
        assert compare.evaluate_all("aa => aa.every(a=>a.getAttribute('aria-label').includes(' → '))")
        assert compare.first.text_content() == ("Сравнить" if lang == "ru" else "Compare")
        hashes = menu.locator("code").all_text_contents()
        assert hashes == (["dd62a9a3", "8cec33b6"] if view == "pull-update"
                          else ["11111111", "22222222"]), hashes
        assert page.locator(".pr-tabs a").evaluate_all("aa => aa.map(a => a.getAttribute('href'))") == [
            selected, selected + "/commits", selected + "/files"]
        if view == "pull-refresh":
            assert page.locator(".compare-open").get_attribute("href") == latest
        elif view == "pull-updated":
            assert page.locator("#pull-merge-commit input[name=revision]").input_value() == "2"
            assert page.locator("#pull-comment input[name=return_revision]").input_value() == "2"
        else:
            assert versions.last.get_attribute("href") == root + "/files"
            assert versions.nth(1).get_attribute("href") == root + "/revisions/1/updates"
            assert page.locator(".pr-scope-links a[aria-current]").get_attribute("href") == latest + "/updates"
            assert page.locator(".pr-scope-links a").first.get_attribute("href") == latest + "/files"
            assert page.locator(".review-row.plus").count() and not page.locator(".review-nums a, .pr-inline").count()
    content = page.locator("main").text_content()
    assert "must not leak" not in content
    if view in WORKLISTS:
        check_worklist(page, lang, view)
    if view.startswith("branch-"):
        check_branches(page, view)
    if view in ("code-tree", "pull-list"):
        assert page.locator(".compare-link").get_attribute("href").startswith("/r/field-work/compare")
    if view in ("issue-detail", "discussion-detail", "pull-detail"):
        check_comment(page, view)
    if view in ("pull-commits", "pull-files", "pull-files-old", *PR_LINE_VIEWS, "pull-lost",
                "pull-review", "pull-merged", "pull-moved", "pull-three-way", "pull-conflicts", "pull-merge-limited", "pull-commit-result"):
        root = "/r/field-work/pulls/42"
        selected = "/commits" if view == "pull-commits" else "/files" if view in ("pull-files", "pull-files-old", *PR_LINE_VIEWS, "pull-lost") else ""
        assert page.locator(".pr-tabs a").evaluate_all("aa => aa.map(a => a.getAttribute('href'))") == [
            root, root + "/commits", root + "/files"]
        assert page.locator('.pr-tabs [aria-current="page"]').get_attribute("href") == root + selected
        if selected:
            assert not page.locator("#pull-merge, #pull-close, #pull-comment").count()
        if view == "pull-commits":
            assert page.locator(".pr-commits li").count() == 2
            assert page.locator(".pr-commits li a").first.get_attribute("href").startswith("/r/field-work/commit/dd62a9a")
            assert not page.locator("#patch").count()
        elif view in ("pull-files", "pull-files-old"):
            old = view == "pull-files-old"
            n = 2 if old else 1
            assert page.locator(".review-files li").count() == 3
            assert page.locator('.review-files a[aria-current="page"]').get_attribute("href") == root + f"/files?file={n}#patch"
            assert page.locator('input[name=return_to]').first.input_value() == root + f"/files?file={n}"
            assert page.locator("#patch-title").inner_text() == ("assets/part.png" if old else "src/report.rs")
            assert page.locator(".review-open").count() == int(not old)
            assert page.locator(".review-history").count() == int(not old)
            assert page.locator("a.review-step").first.get_attribute("href") == root + f"/files?file={3-n}#patch"
        elif view in PR_LINE_VIEWS:
            active = view != "pull-line-merged"
            resolved = view == "pull-line-resolved"
            line = "L2" if view in ("pull-line-merged", "pull-line-starter") else "R3"
            query = f"file=1&line={line}"
            assert page.locator('input[name=return_to]').first.input_value() == root + "/files?" + query
            assert page.locator(".pr-file-notes").inner_text() == "2"
            assert page.locator(".pr-annotated").count() == 2
            assert page.locator(f"#{line} .pr-annotated").get_attribute("href") == f"?{query}#{line}"
            assert page.locator(".pr-inline-list li").count() == (2 if resolved else 1)
            assert page.locator(f'#{line}[aria-current=true]').count() == 1
            assert page.locator(".pr-inline").get_attribute("data-thread-state") == ("resolved" if resolved else "open")
            state = page.locator(".pr-thread-state")
            can_manage = active and view != "pull-line-reader"
            assert state.count() == int(can_manage)
            if can_manage:
                assert state.get_attribute("action") == root.rsplit("/", 1)[0] + "/comment"
                assert state.locator('[name=review]').input_value() == query
                assert state.locator('[name=last]').input_value() == ("24" if resolved else "2" if line=="L2" else "23")
                assert state.locator("button").get_attribute("value") == ("reopen" if resolved else "resolve")
            nav = page.locator(".pr-thread-nav")
            nav.locator("summary").press("Enter")
            assert nav.locator("li:visible").count() == 2
            assert nav.locator("li a[aria-current]").get_attribute("href") == f"?{query}#{line}"
            assert nav.locator(".pr-thread-excerpt").first.inner_text() == "Width only <old>"
            assert not nav.locator("old,script").count()
            next_line = "R3" if line=="L2" else "L2"
            assert nav.locator(".pr-thread-next").get_attribute("href") == f"?file=1&line={next_line}#{next_line}"
            assert nav.locator(".pr-thread-filter").count() == int(resolved)
            if resolved:
                assert page.locator("#R3 .pr-annotated.is-resolved").count() == 1
                assert page.locator("#pr-note-24 .pr-thread-change").inner_text() == (
                    "Обсуждение закрыто" if lang=="ru" else "Conversation resolved")
                assert "rv-thread:" not in page.locator("main").text_content()
                nav.locator("input").press("Space")
                assert nav.locator("li:visible").count() == 1 and not nav.locator("li.is-resolved").is_visible()
                nav.locator("input").press("Space")
                assert not page.locator("#pr-line-body").is_visible()
                page.locator(".pr-thread-reply summary").press("Enter")
            nav.locator("summary").press("Enter")
            assert page.locator(".pr-line-dismiss").get_attribute("href") == root + f"/files?file=1#{line}"
            assert page.locator("#pr-line-comment").count() == int(active)
            if line == "R3":
                assert page.locator("#pr-note-23 a").get_attribute("href") == root + "?after=22#pull-comment-23"
            else:
                assert "Width only <old>" in page.locator("#pr-note-2").inner_text()
                assert not page.locator("#pr-note-2 old").count()
            if active:
                assert page.locator("#pr-line-comment").get_attribute("action") == "/r/field-work/pulls/comment"
                assert page.locator("#pr-line-comment [name=review]").input_value() == query
                assert not page.locator("#pr-line-comment").evaluate("f => f.checkValidity()")
                page.locator("#pr-line-body").fill("Review <test>")
                page.keyboard.press("Tab")
                assert page.locator("#pr-line-comment button").evaluate("b => document.activeElement === b && b.form.checkValidity()")
        elif view == "pull-lost":
            assert page.locator('.pr-merge-alert a').get_attribute("href") == root
            assert not page.locator("#patch, .review-layout").count()
    if view == "login":
        form = page.locator("#signin-form")
        assert not form.evaluate("f => f.checkValidity()")
        form.locator("input[name=username]").fill("owner")
        form.locator("input[type=password]").fill("synthetic")
        assert form.evaluate("f => f.checkValidity()")
    elif view == "login-error":
        assert "Login <failed> & retry." in page.locator("#signin-feedback").text_content()
    elif view == "tokens-scoped":
        options = page.locator('form:has(input[value=write]) select[name=slug] option:enabled')
        assert options.evaluate_all("os => os.map(o => o.value)") == ["field-work"]
    elif view in ("pull-three-way", "pull-updated"):
        merge = page.locator("#pull-merge-commit")
        toggle = page.locator(".pr-create-merge summary")
        assert page.locator(".comparison-note.ready").is_visible()
        update = page.locator("#pull-update-branch")
        branch = page.locator(".pr-branch-update summary")
        assert not merge.is_visible() and toggle.is_visible()
        assert not update.is_visible() and branch.is_visible()
        branch.press("Enter")
        assert update.is_visible() and not toggle.is_visible()
        assert update.get_attribute("method") == "post"
        for field, digit in (("source", "1"), ("target", "2"), ("ancestor", "3"), ("tree", "4")):
            assert update.locator(f"input[name=expected_{field}]").input_value() == digit * 40
        assert not update.locator("input[name=subject], textarea").count()
        if view == "pull-updated":
            assert update.locator("input[name=revision]").input_value() == "2"
        else:
            assert not update.locator("input[name=revision]").count()
        prefix = "/r/field-work/pulls/42" + ("/revisions/2" if view == "pull-updated" else "")
        assert update.locator("a").get_attribute("href") == prefix + "/incoming"
        page.keyboard.press("Tab")
        assert update.locator("a:focus").count()
        page.keyboard.press("Tab")
        assert update.locator("button:focus").count()
        branch.press("Space")
        assert not update.is_visible() and toggle.is_visible()
        toggle.press("Enter")
        assert merge.is_visible() and merge.get_attribute("method") == "post"
        assert not branch.is_visible()
        for field, digit in (("source", "1"), ("target", "2"), ("ancestor", "3"), ("tree", "4")):
            assert merge.locator(f"input[name=expected_{field}]").input_value() == digit * 40
        expected = "Слияние запроса #42 из ветки feature/work" if lang == "ru" else "Merge pull request #42 from feature/work"
        assert merge.locator("#pr-subject").input_value() == expected
        assert merge.locator("#pr-description").input_value()
        page.keyboard.press("Tab")
        assert page.locator("#pr-subject:focus").count()
        for title in ("", "    "):
            page.locator("#pr-subject").fill(title)
            assert not merge.evaluate("f => f.checkValidity()")
        page.locator("#pr-subject").fill("Слияние" if lang == "ru" else "Merge")
        page.keyboard.press("Tab")
        assert page.locator("#pr-description:focus").count()
        page.keyboard.press("Tab")
        assert merge.locator("button:focus").count() and merge.evaluate("f => f.checkValidity()")
        toggle.press("Space")
        assert not merge.is_visible()
        squash_toggle = page.locator(".pr-squash summary")
        squash = page.locator("#pull-squash")
        assert squash_toggle.is_visible() and not squash.is_visible()
        squash_toggle.press("Enter")
        assert squash.is_visible() and not toggle.is_visible() and not branch.is_visible()
        assert squash.get_attribute("method") == "post"
        for field, digit in (("source", "1"), ("target", "2"), ("ancestor", "3"), ("tree", "4")):
            assert squash.locator(f"input[name=expected_{field}]").input_value() == digit * 40
        if view == "pull-updated":
            assert squash.locator("input[name=revision]").input_value() == "2"
        page.keyboard.press("Tab")
        assert squash.locator("input[name=subject]:focus").count()
        squash_toggle.press("Space")
        assert not squash.is_visible()
    elif view == "pull-conflicts":
        assert page.locator(".comparison-note.blocked").is_visible()
        assert page.locator(".conflict-list li").count() == 3
        paths = page.locator(".conflict-list code a")
        assert paths.count() == 3
        for anchor, number in zip(paths.all(), (2, 3, 1)):
            url = urlsplit(anchor.get_attribute("href"))
            assert url.path == "/r/field-work/compare" and url.fragment == "patch"
            assert parse_qs(url.query) == {"base": ["main"], "head": ["feature/work"], "mode": ["tips"],
                                           "expected_base": ["2"*40], "expected_head": ["1"*40], "file": [str(number)]}
        assert page.locator(".conflict-list code").nth(1).inner_text() == "tests/fixture <file> & data"
        assert not page.locator('#pull-merge, #pull-merge-commit').count()
        page.locator(".pr-resolve summary").press("Enter")
        assert "git switch feature/work" in page.locator(".pr-resolve pre").first.inner_text()
    elif view == "pull-merge-limited":
        assert page.locator(".comparison-note.blocked").is_visible()
        assert page.locator(".pr-limitation code").inner_text() == "config/<data> & options.ini"
        assert not page.locator("#pull-merge, #pull-merge-commit, .conflict-list").count()
        page.locator(".pr-resolve summary").press("Enter")
        assert "git merge --no-commit --no-ff" in page.locator(".pr-resolve pre").first.inner_text()
    elif view == "pull-commit-result":
        assert page.locator(".pull-merged-head a").get_attribute("href") == (
            "/r/field-work/commit/" + "5" * 40 + "?branch=main&expected_tip=" + "5" * 40)
        assert page.locator(".pr-merged-by bdi").inner_text() == "reviewer"
        assert not page.locator("#pull-merge, #pull-merge-commit, #pull-close, #pull-comment").count()
    elif view == "pull-merged":
        assert page.locator('#pull-state.merged').is_visible()
        assert page.locator('.pr-merged-by bdi').inner_text() == "reviewer"
        assert page.locator('.pull-merged-head code').inner_text() == "1" * 40
        assert page.locator('.compare-open').get_attribute('href') == '/r/field-work?branch=main'
        assert not page.locator('#pull-comment, #pull-close, #pull-merge').count()
    elif view == "pull-moved":
        assert page.locator(".pr-merge-alert[role=alert]").is_visible()
        assert page.locator(".pr-merge-alert a").get_attribute("href") == "/r/field-work/pulls/42"
        assert page.locator(".comparison-note.blocked").is_visible()
        assert not page.locator('#pull-merge').count()
    elif view in ("pull-detail", "pull-stale", "pull-review"):
        link = page.locator('.pull-section .panel-header .compare-open')
        assert link.count() == 1 and link.is_visible()
        url = urlsplit(link.get_attribute("href"))
        assert url.path == "/r/field-work/compare"
        assert parse_qs(url.query) == {
            "base": ["main"], "head": ["feature/work"], "mode": ["changes"],
            "expected_base": ["2" * 40], "expected_head": [("2" if view == "pull-stale" else "1") * 40],
        }
        assert "1" * 40 in page.locator(".pull-refs").inner_text()
        assert link.evaluate("""el => {
            const box = el.getBoundingClientRect(), header = el.parentElement.getBoundingClientRect();
            return box.left >= header.left && box.right <= header.right &&
                box.height >= (innerWidth <= 784 ? 44 : 32);
        }""")
        if view == "pull-detail":
            for branch, digit in (("source", "1"), ("target", "2")):
                assert page.locator(f"#pull-merge input[name=expected_{branch}]").input_value() == digit * 40
        elif view == "pull-review":
            message = "Возможен fast-forward" if lang == "ru" else "Fast-forward possible"
            assert page.locator("#pull-comparison-state").inner_text() == message
            assert page.locator(".pull-metrics dd").all_inner_texts() == ["1", "0"]
            comment = page.locator("#pull-comment")
            close = page.locator("#pull-close")
            merge = page.locator("#pull-merge")
            for form, action in ((comment, "comment"), (close, "close"), (merge, "merge")):
                assert form.get_attribute("action") == "/r/field-work/pulls/" + action
                assert form.get_attribute("method") == "post"
                assert form.locator("input[name=id]").input_value() == "42"
                assert form.locator("input[name=slug]").input_value() == "field-work"
                assert form.locator("input[name=csrf]").input_value()
            toggle = page.locator(".pr-fast-forward summary")
            confirm = merge.locator("button")
            assert toggle.is_visible() and not confirm.is_visible()
            toggle.press("Enter")
            assert confirm.is_visible() and confirm.inner_text() == ("Подтвердить слияние" if lang == "ru" else "Confirm merge")
            assert "feature/work" in merge.inner_text() and "main" in merge.inner_text()
            for branch, digit in (("source", "1"), ("target", "2")):
                assert merge.locator(f"input[name=expected_{branch}]").input_value() == digit * 40
            toggle.press("Tab")
            assert confirm.evaluate("b => document.activeElement === b && b.form === document.querySelector('#pull-merge')")
            toggle.press("Enter")
            assert not confirm.is_visible()
            assert comment.locator("input[name=seen]").input_value() == "0"
            assert not comment.evaluate("f => f.checkValidity()")
            reply = comment.locator("textarea")
            reply.fill("Сверить размеры" if lang == "ru" else "Verify dimensions")
            assert comment.evaluate("f => f.checkValidity()")
            reply.press("Tab")
            assert page.locator('button[form="pull-comment"]:focus').count() == 1
            assert page.locator('button[form="pull-comment"]').evaluate("b => b.form === document.querySelector('#pull-comment')")
            if page.viewport_size["width"] <= 784:
                assert page.locator(".pr-response button").evaluate_all(
                    "buttons => buttons.every(b => b.getBoundingClientRect().height >= 44)")
        else:
            assert page.locator(".comparison-note.blocked").count() == 1
    elif view == "discussion-hidden":
        assert "Use <parts> & tags" not in content and "<unsafe>" not in content
        assert not page.locator("main form").count()
    elif view in ("issue-detail", "discussion-detail"):
        assert "<unsafe> & details" in content and not page.locator("unsafe").count()
    elif view == "code-markdown":
        assert not page.locator('a[href*="bad.invalid"], img[src*="bad.invalid"]').count()
    elif view == "code-file":
        check_history_link(page.locator(".file-history-link"))
        check_history_link(page.locator(".blame-link"), "1", blame=1)
    elif view.startswith("file-blame"):
        check_blame(page, lang, view)
    elif view.startswith("file-compare"):
        check_comparison(page, lang, view)
    elif view.startswith("file-"):
        check_history(page, lang, view)
    elif view == "code-dense":
        pre = page.locator("pre.source.numbered")
        assert pre.locator(".source-lines a").count() == 4096
        assert pre.locator("code").text_content() == ("&" * 31 + "\n") * 4096
        last = pre.locator("#L4096 a")
        assert last.text_content() == "4096"
        assert last.evaluate("a => getComputedStyle(a,'::before').content") == "none"
        last.click()
        assert page.url.endswith("#L4096")
        assert pre.locator(".source-lines > :target").evaluate("""e => {
            const text = e.closest('pre').querySelector('code').firstChild;
            const r = new Range();
            r.setStart(text, 4095 * 32); r.setEnd(text, 4095 * 32 + 1);
            const t = r.getBoundingClientRect(), l = e.getBoundingClientRect();
            return Math.abs(l.top + l.height / 2 - t.top - t.height / 2) < 2;
        }""")
    elif view.startswith("search-"):
        check_search(page, view)
    elif view.startswith("commit-"):
        check_commit(page, lang, view)


def check_journey(page, pages, lang, width):
    """Follow actual links and keyboard actions, serving only preselected destinations."""
    root = f"{ORIGIN}/r/field-work"
    pin = "expected_tip=" + "1" * 40
    branch = "branch=feature%2Fwork"
    path = "path=" + quote_plus("src/часть.rs")
    # Search and commit links encode the same three fields in a different order.
    hit = f"{root}?{branch}&{pin}&{path}"
    file = f"{root}?{branch}&{path}&{pin}"
    history = f"{root}/history?{branch}&{path}&{pin}"
    older = history + "&rev=" + "2" * 40
    annotated = history + "&rev=" + "1" * 40 + "&blame=1"
    compare = history + "&base=" + "2" * 40 + "&rev=" + "1" * 40
    reverse = history + "&base=" + "1" * 40 + "&rev=" + "2" * 40
    old_patch = f"{root}/commit/{'2' * 40}?{branch}&{pin}&{path}"
    patch = f"{root}/commit/{'1' * 40}?{branch}&{pin}&{path}"
    routes = {
        hit: "code-file", file: "code-file", history: "file-history", older: "file-version",
        old_patch: "commit-root", patch: "commit-diff",
        compare: "file-compare", reverse: "file-compare-reverse", annotated: "file-blame",
    }

    def navigate(route):
        req = route.request
        if req.url not in routes or req.method != "GET" or req.resource_type != "document":
            return route.fallback()
        return route.fulfill(content_type="text/html; charset=utf-8",
                             body=pages[lang, routes[req.url]], headers={"Content-Security-Policy": CSP})

    page.set_viewport_size({"width": width, "height": 812})
    page.emulate_media(color_scheme="dark" if width == 390 else "light")
    page.route("**/*", navigate)
    try:
        page.goto(f"{ORIGIN}/{lang}/search-results")
        for selector, url in [
                ("#repo-search-results a", hit + "#L2"),
                (".file-history-link", history),
                (".version-picker button", compare),
                (".version-swap", reverse),
                (".review-row.plus .review-nums a", older + "#L2"),
                (".review-back", history),
                (".version-list li:nth-child(2) .version-open", older),
                (".version-caption a:not(.version-previous, .blame-link)", old_patch + "#patch"),
                (".review-open", older + "#L1"),
                (".review-back", history),
                (".version-list li:first-child .version-change", patch + "#patch"),
                (".review-open", file + "#L2"),
                (".blame-link", annotated),
                ("#L2 .blame-origin", older + "#L2")]:
            link = page.locator(selector).first
            if selector != ".version-picker button":
                assert link.evaluate("a => a.href") == url, (selector, link.get_attribute("href"))
            if width < 400:
                link.click()
            else:
                link.focus()
                page.keyboard.press("Enter")
            page.wait_for_url(url)
            fragment = urlsplit(url).fragment
            if fragment:
                assert page.locator("#" + fragment + ":target").count() == 1
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    finally:
        page.unroute("**/*", navigate)


def main():
    if not __debug__:
        raise SystemExit("Run without -O to enable assertions")
    with TemporaryDirectory(prefix="rv-ui-") as target:
        pages, css, mark, signin_policy = render_pages(target)
    assets = {ORIGIN + "/assets/forge.css": ("text/css", css),
              ORIGIN + "/assets/forge-mark.svg": ("image/svg+xml", mark)}
    for font in (ROOT / "browser/assets").glob("*.woff2"):
        assets[ORIGIN + "/assets/" + font.name] = ("font/woff2", font.read_bytes())
    errors = []
    seen = set()

    def serve(route):
        request = route.request
        if request.method == "GET" and request.url in assets:
            seen.add(request.url)
            content_type, body = assets[request.url]
            return route.fulfill(content_type=content_type, body=body)
        if request.method == "GET" and request.url == url and request.resource_type == "document":
            policy = CSP + "; " + signin_policy if view in AUTH_VIEWS else CSP
            return route.fulfill(content_type="text/html; charset=utf-8", body=html,
                                 headers={"Content-Security-Policy": policy})
        errors.append(f"Unexpected request to {request.url}")
        route.abort()

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        context = browser.new_context(service_workers="block",
                                      permissions=["clipboard-read", "clipboard-write"])
        context.route("**/*", serve)
        page = context.new_page()
        page.set_default_timeout(5000)
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
        for (lang, view), html in pages.items():
            url = f"{ORIGIN}/{lang}/{view}"
            try:
                page.goto(url)
                if view == "login":
                    # Platforms with Segoe UI can choose it before the bundled fallback.
                    assert page.evaluate("""async () => {
                        const fonts = [...document.fonts];
                        await Promise.all(fonts.map(f => f.load()));
                        return fonts.length === 3 && fonts.every(f => f.status === 'loaded');
                    }""")
                page.evaluate("document.fonts.ready")
                split = view.startswith("split-")
                check_view(page, lang, view.removeprefix("split-"))
                if view in AUTH_VIEWS:
                    check_login_layout(page, lang, view)
                check_diff_controls(page, lang, split)
                check_viewed_files(page, lang, view.removeprefix("split-"))
                for width in WIDTHS:
                    page.set_viewport_size({"width": width, "height": 812})
                    page.emulate_media(color_scheme="dark" if width in (390, 1024) else "light")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), width
                    check_typography(page, view)
                    if view in AUTH_VIEWS:
                        check_reveal(page, lang)
                    if split:
                        check_split_layout(page, width)
                    if page.locator(".review-viewed").count():
                        assert page.locator(".review-viewed button, .review-next-file").evaluate_all(
                            """items => items.every(e => {
                                const box = e.getBoundingClientRect();
                                return box.left >= 0 && box.right <= innerWidth && box.height >= 30 &&
                                    e.scrollWidth <= e.clientWidth+1 && parseInt(getComputedStyle(e).fontWeight) <= 500;
                            })"""), width
                    if view in ("commit-context", "split-commit-context"):
                        summary = page.locator(".review-context summary")
                        summary.press("Enter")
                        context_rows = page.locator(".review-context[open] .review-row")
                        assert context_rows.count() == (8 if split else 4)
                        assert context_rows.first.locator("code").inner_text() == " контекст <&>"
                        assert page.locator(".review-context i").all_inner_texts() == [
                            "5", "6", "6", "7", "7", "8", "8", "9"]
                        if split:
                            check_split_layout(page, width)
                        summary.press("Space")
                        assert not page.locator(".review-context[open]").count()
                    if view.startswith("resolve-"):
                        assert page.locator(".resolve-workspace, .resolve-file, .resolve-side, .resolve-actions").evaluate_all(
                            "es => es.every(e => e.scrollWidth <= e.clientWidth+1)")
                        if view == "resolve-edit":
                            assert page.locator(".resolve-choices label").evaluate_all(
                                "es => es.every(e => e.getBoundingClientRect().height >= (innerWidth <= 390 ? 43 : 35))")
                    if page.locator(".wb-tab-strip").count():
                        check_tabs(page, width)
                    if page.locator(".pr-tabs").count():
                        assert page.locator(".pr-tabs a").evaluate_all("""aa => aa.every(a => {
                            const r = a.getBoundingClientRect();
                            return r.left >= 0 && r.right <= innerWidth && r.height >= (innerWidth <= 784 ? 44 : 34) &&
                                parseInt(getComputedStyle(a).fontWeight) <= 500;
                        })"""), width
                    if view in ("pull-refresh", "pull-updated", "pull-update"):
                        if view != "pull-update":
                            hashes = page.locator(".pr-ref-hashes summary").first
                            assert hashes.locator("code").count() == (2 if view == "pull-refresh" else 1)
                            hashes.press("Enter")
                            assert page.locator("#pull-source-oid").is_visible()
                            assert len(page.locator("#pull-source-oid").inner_text()) == 40
                            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
                            hashes.press("Enter")
                        picker = page.locator(".pr-version-history summary")
                        picker.press("Enter")
                        assert page.locator(".pr-version-history ul").is_visible()
                        assert page.locator(".pr-version-item").evaluate_all("""rows => rows.every(row => {
                            const [pick,diff] = row.querySelectorAll("a");
                            return row.scrollWidth <= row.clientWidth + 1 &&
                                (!diff || (pick.getBoundingClientRect().right <= diff.getBoundingClientRect().left &&
                                    diff.scrollWidth <= diff.clientWidth+1 && diff.clientWidth>=44));
                        })"""), (view,width)
                        page.keyboard.press("Tab")
                        assert page.locator(".pr-version-item > a:first-child:focus").count()
                        page.keyboard.press("Tab")
                        if view != "pull-refresh":
                            page.keyboard.press("Tab")
                        assert page.locator(".pr-version-compare:focus").count()
                        assert page.locator(".pr-version-history :is(summary, a), .pr-scope-links a").evaluate_all(
                            """aa => aa.every(a => {
                                const r = a.getBoundingClientRect();
                                return r.left >= 0 && r.right <= innerWidth && r.height >= (innerWidth <= 784 ? 43 : 29)
                                    && parseInt(getComputedStyle(a).fontWeight) <= 500;
                            })"""), width
                        picker.press("Enter")
                        assert not page.locator(".pr-version-history ul").is_visible()
                    if view == "code-tree":
                        check_code_menu(page, width)
                    elif view == "code-file":
                        check_source(page, lang, width)
                    elif view.startswith("search-"):
                        check_search_layout(page, width)
                    elif view in ("branch-compare", "branch-long"):
                        check_branch_layout(page, width)
                    elif view in PR_LINE_VIEWS:
                        assert page.locator(".pr-inline").evaluate("""pane => {
                            const scroll = pane.closest('.review-scroll');
                            const ok = () => {
                                const p = pane.getBoundingClientRect(), s = scroll.getBoundingClientRect();
                                return Math.abs(p.left - s.left) < 2 && Math.abs(p.width - s.width) < 2 &&
                                    pane.scrollWidth <= pane.clientWidth + 1;
                            };
                            scroll.scrollLeft = scroll.scrollWidth;
                            const visible = ok();
                            scroll.scrollLeft = 0;
                            return visible && ok();
                        }"""), width
                    elif view.startswith("member-"):
                        check_members(page, view, width)
                    elif view in REVIEW_DIALOGS:
                        check_review_dialog(page, lang, view, width)
                    elif view in ("pull-review", "pull-synced", "pull-three-way", "pull-updated"):
                        toggle = page.locator(".pr-fast-forward summary, .pr-create-merge summary")
                        toggle.press("Enter")
                        assert toggle.evaluate("""el => {
                            const cancel = el.getBoundingClientRect();
                            const ok = document.querySelector('#pull-merge button, #pull-merge-commit button').getBoundingClientRect();
                            const h = innerWidth <= 784 ? 44 : 32;
                            return ok.height >= h && cancel.height >= h && ok.left >= 0 && cancel.right <= innerWidth &&
                                document.documentElement.scrollWidth <= innerWidth + 1 &&
                                (ok.right <= cancel.left || cancel.right <= ok.left ||
                                 ok.bottom <= cancel.top || cancel.bottom <= ok.top);
                        }"""), width
                        toggle.press("Enter")
                        if view in ("pull-three-way", "pull-updated"):
                            branch = page.locator(".pr-branch-update summary")
                            branch.press("Enter")
                            assert branch.evaluate("""el => {
                                const cancel = el.getBoundingClientRect();
                                const ok = document.querySelector('#pull-update-branch button').getBoundingClientRect();
                                const h = innerWidth <= 784 ? 44 : 32;
                                return ok.height >= h && cancel.height >= h && ok.left >= 0 && cancel.right <= innerWidth &&
                                    document.documentElement.scrollWidth <= innerWidth + 1 &&
                                    (ok.right <= cancel.left || cancel.right <= ok.left ||
                                     ok.bottom <= cancel.top || cancel.bottom <= ok.top);
                            }"""), width
                            branch.press("Enter")
                            squash = page.locator(".pr-squash summary")
                            squash.press("Enter")
                            assert squash.evaluate("""el => {
                                const cancel = el.getBoundingClientRect();
                                const ok = document.querySelector('#pull-squash button').getBoundingClientRect();
                                const h = innerWidth <= 784 ? 44 : 32;
                                return ok.height >= h && cancel.height >= h && ok.left >= 0 && cancel.right <= innerWidth &&
                                    document.documentElement.scrollWidth <= innerWidth + 1 &&
                                    (ok.right <= cancel.left || cancel.right <= ok.left ||
                                     ok.bottom <= cancel.top || cancel.bottom <= ok.top);
                            }"""), width
                            squash.press("Enter")
                    elif view == "commit-diff":
                        check_commit_layout(page, width)
                    elif view == "file-blame":
                        check_blame_layout(page, width)
                    elif view == "file-compare":
                        check_comparison_layout(page, width)
                    elif view in WORKLISTS:
                        check_worklist_layout(page, width)
                    elif view == "file-history":
                        button = page.locator(".version-open").first
                        assert button.is_visible()
                        button.focus()
                        assert button.evaluate("a => a === document.activeElement")
                        if width < 400:
                            assert button.bounding_box()["width"] >= 40
                            assert button.get_attribute("aria-label")
                    assert not errors, errors
            except Exception as exc:
                exc.add_note(f"Native UI fixture {lang}/{view}, viewport {page.viewport_size}")
                raise
        for lang in ("ru", "en"):
            url = f"{ORIGIN}/{lang}/search-results"
            html = pages[lang, "search-results"]
            for width in WIDTHS:
                check_journey(page, pages, lang, width)
                assert not errors, errors
        assert seen == assets.keys(), assets.keys() - seen
        # Compare independent builds without retaining generated pages.
        sums = [f"{hashlib.sha256(body).hexdigest()}  {lang}-{view}.html\n"
                for (lang, view), body in pages.items()]
        sums.append(f"{hashlib.sha256(css).hexdigest()}  forge.css\n")
        sums.append(f"{hashlib.sha256(mark).hexdigest()}  favicon.ico\n")
        print("Rendered SHA256SUMS digest:", hashlib.sha256("".join(sums).encode()).hexdigest())
        print(f"Chromium {browser.version}: {len(pages)} localized views, "
              f"{len(WIDTHS)} widths, 10 search, comparison and source journeys, all assets loaded. No live server tested.")
        browser.close()


if __name__ == "__main__":
    main()
