"""Offline v0.15 acceptance of commit-pinned browsing in Large Git.

python3 -B test_large_git015.py --nginx /path/to/nginx --work-root /disk/scratch
python3 -B test_large_git015.py --nginx /path/to/nginx --qemu /path/to/qemu-x86_64
Add --chromium /path/to/headless-shell [--screenshots /output] for desktop and
mobile. Everything uses temporary TLS, SQLite and Git repositories on 127.0.0.1.
"""

from argparse import ArgumentParser
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Redactor, StockGit, _assert_blob, _filesystem_type,
                               _qemu_checkout, _sha, certpair, make_blob, serve)
from test_source_archive_browser import _spki_pin


REPO = "cad-browse-fixture"
OTHER = "cad-private-sibling"
ROOT = "/r/" + REPO
DETAILS = "руководство"
SOURCE = DETAILS + "/оси & допуск.txt"
READ_PATH = "README.md"
BIG = "models/fixture.step"
BIN_SMALL = "models/token-sample.dat"
AT_PREVIEW_CAP = "limits/preview-16384.txt"
TOO_BIG_TEXT = "limits/text-16385.txt"
MANY = "catalogue"
ROW_CAP = 256
HISTORY_CAP = 20
# These are benign literal source tokens, not code executable in HTML.
READY = "Оси вращения\n<fixture-key name=\"axis\">A & B</fixture-key>\nЛимит: 42,5°\n"
BASE = "Оси вращения: исходное состояние.\n"
AFTER = READY + "Изменение: подача 105.\n"
README = "# Проверка оснастки\n\nТекст из настоящего README крупного репозитория.\n"
HIDDEN_PATH = "private-mark.txt"
HIDDEN_TEXT = "Fixed synthetic text unique to the inaccessible sibling.\n"
FULL_FILE_SIZE = 24 * MIB
HTML_BINARY_CAP = 32 * 1024
HTML_GENERAL_CAP = 256 * 1024
BINARY_DOM_CAP = 350
VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
                  "meta", "param", "source", "track", "wbr"})


def url(view, tip, *, slug=REPO, path=None):
    query = {"view": view, "tip": tip}
    if path is not None:
        query["path"] = path
    return "/r/" + slug + "/large?" + urlencode(query)


class Node:
    def __init__(self, tag, attrs):
        self.tag = tag
        self.attrs = dict(attrs)
        self.parts = []

    def walk(self, tag=None):
        for part in self.parts:
            if isinstance(part, Node):
                if tag is None or part.tag == tag:
                    yield part
                yield from part.walk(tag)

    def text(self):
        return "".join(part.text() if isinstance(part, Node) else part for part in self.parts)

    def find(self, id_value):
        nodes = [node for node in self.walk() if node.attrs.get("id") == id_value]
        require(len(nodes) <= 1, "Duplicate browsing landmark")
        return nodes[0] if nodes else None


class Markup(HTMLParser):
    def __init__(self, body):
        super().__init__(convert_charrefs=True)
        self.page = Node("page", ())
        self.stack = [self.page]
        self.feed(body.decode("utf-8", "strict"))
        self.close()

    def handle_starttag(self, tag, attrs):
        node = Node(tag, attrs)
        self.stack[-1].parts.append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.stack[-1].parts.append(Node(tag, attrs))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        self.stack[-1].parts.append(data)


def _node(page, name):
    node = page.find(name)
    require(node is not None, f"Missing browser section {name}")
    return node


def _meta(page, tip):
    source = _node(page, "stream-main-oid")
    require(source.attrs.get("title") == tip and source.text().strip() == tip[:12],
            "Rendered repository pin does not match the stock Git commit")


def _link(value, origin_path, mode, pin, path=None):
    parsed = urlsplit(value)
    query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
    require(not (parsed.scheme or parsed.netloc or parsed.fragment) and parsed.path == origin_path,
            "Repository browse link escaped its own canonical route")
    expected = {"view": [mode], "tip": [pin]}
    if path is not None:
        expected["path"] = [path]
    require(query == expected, "Repository link dropped a pinned tip or altered the path")


def ls_tree(client, src, treeish):
    stock = client.cmd(src, "ls-tree", "-z", treeish).stdout
    rows = {}
    for entry in stock.rstrip(b"\0").split(b"\0") if stock else ():
        meta, name = entry.split(b"\t", 1)
        _, kind, oid = meta.split(b" ")
        rows[name.decode("utf-8")] = (kind.decode("ascii"), oid.decode("ascii"))
    return rows


def _assert_tree(page, tree, tip, parent=None, *, truncated=False):
    panel = _node(page, "large-tree")
    anchors = [a for a in panel.walk("a") if "file-row" in a.attrs.get("class", "").split()]
    # The visible text of each navigation row and its decoded target are from
    # the independent stock-Git tree, not constructed from the expected page.
    names = {a.text().strip(): a.attrs["href"] for a in anchors}
    expected = list(tree)[:ROW_CAP] if truncated else list(tree)
    require(len(names) == len(anchors) and set(names) == set(expected),
            "Displayed rows differ from independent git ls-tree output")
    if truncated:
        require(len(tree) == ROW_CAP + 1 and len(anchors) == ROW_CAP and "Некоторые записи не показаны" in panel.text(),
                "Directory truncation not communicated at the published bound")
    for name, anchor in names.items():
        typ, _ = tree[name]
        path = (parent + "/" if parent else "") + name
        _link(anchor, ROOT + "/large", "tree" if typ == "tree" else "file", tip, path)
    if parent:
        crumbs = _node(page, "large-breadcrumbs")
        require(parent.rsplit("/", 1)[-1] in crumbs.text(), "Nested path missing from breadcrumbs")
        roots = [a for a in crumbs.walk("a") if a.text().strip() == "Корень"]
        require(len(roots) == 1, "Root breadcrumb missing or ambiguous")
        _link(roots[0].attrs["href"], ROOT + "/large", "tree", tip)


def _get(edge, resource, cookie, report, label, *, content_cap=HTML_GENERAL_CAP):
    start = time.monotonic()
    res = edge.call(resource, cookie=cookie)
    elapsed = time.monotonic() - start
    require(res.status == 200 and res.headers.get("Content-Type", "").startswith("text/html"),
            f"{label} did not return an authenticated HTML page (HTTP {res.status})")
    require(b"<fixture-key " not in res.body, "Literal source markup was not escaped")
    require(0 < len(res.body) <= content_cap, f"{label} response exceeded {content_cap} bytes")
    require("no-store" in res.headers.get("Cache-Control", "").lower(),
            "Private repository response was not marked no-store")
    page = Markup(res.body).page
    report[label] = {"elapsed_s": round(elapsed, 4), "html_bytes": len(res.body),
                     "elements": sum(1 for _ in page.walk())}
    return page


def _deny(edge, resource, cookie, statuses, *, no_data=()):
    reply = edge.call(resource, cookie=cookie)
    require(reply.status in statuses, f"Private/pinned browsing did not fail as expected: HTTP {reply.status}")
    require(all(item.encode("utf-8") not in reply.body for item in no_data),
            "Unavailable page exposed a private Git value")
    require(len(reply.body) < HTML_BINARY_CAP, "Failed request returned a disproportionate response")
    return reply


def _post(edge, endpoint, cookie, csrf, **fields):
    reply = edge.call(endpoint, cookie=cookie, form={"csrf": csrf, **fields})
    require(reply.status == 303, f"Synthetic Forge action {endpoint} failed: HTTP {reply.status}")


def _login(edge, redaction, account):
    reply = edge.call("/login", form={"username": account[0], "password": account[1]})
    require(reply.status == 303, "Genuine private web session login failed")
    cookie = reply.session_cookie()
    redaction.secret(cookie.partition("=")[2])
    csrf = edge.call("/tokens", cookie=cookie).csrf()
    redaction.secret(csrf)
    return cookie, csrf


def _write(source, path, text):
    file = source / path
    file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")


def _size(page, value):
    element = _node(page, "large-file-size")
    normalized = re.sub(r"[\s\u00a0\u202f]+", "", element.text())
    require(normalized == str(value) + "байт", "Displayed file size is not the exact Git size")
    return element


def _history(client, source, pin, page, *, truncated=False):
    ids = client.cmd(source, "rev-list", "--first-parent", pin).stdout.decode("ascii").splitlines()
    panel = _node(page, "large-history")
    timeline = [node for node in panel.walk() if "timeline" in node.attrs.get("class", "").split()]
    require(len(timeline) == 1, "Missing timeline element")
    got = [code.attrs["title"] for code in timeline[0].walk("code")
           if re.fullmatch(r"[a-f0-9]{40}", code.attrs.get("title", ""))]
    expected = ids[:HISTORY_CAP] if truncated else ids
    require(got == expected and len(ids) >= 2, "Web history OIDs are not stock git rev-list in order")
    if truncated:
        require(len(ids) > HISTORY_CAP and len(got) == HISTORY_CAP and "Показана часть истории" in panel.text(),
                "History truncation not communicated at the published bound")
    for oid in expected:
        subject = client.cmd(source, "show", "-s", "--format=%s", oid).stdout.decode("utf-8").strip()
        require(subject in panel.text(), "A real Git commit subject was missing from history")
    return ids


def _browser(edge, cert, chromium, screenshot_dir, reader, tip, report):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=str(chromium), args=[
            "--disable-dev-shm-usage", "--ignore-certificate-errors-spki-list=" + _spki_pin(cert),
        ])
        try:
            for label, width, height, theme in (("desktop", 1440, 900, "light"), ("mobile", 390, 844, "dark")):
                context = browser.new_context(viewport={"width": width, "height": height}, color_scheme=theme,
                                              is_mobile=label == "mobile", has_touch=label == "mobile")
                unexpected = []
                errors = []
                def local(route):
                    destination = urlsplit(route.request.url)
                    if destination.scheme + "://" + destination.netloc == edge.origin:
                        route.continue_()
                    else:
                        unexpected.append("blocked non-local request")
                        route.abort()
                context.route("**/*", local)
                page = context.new_page()
                page.on("pageerror", lambda _: errors.append("page error"))
                try:
                    page.goto(edge.origin + "/", wait_until="networkidle")
                    page.get_by_label("Имя пользователя").fill(reader[0])
                    page.get_by_label("Пароль").fill(reader[1])
                    page.get_by_role("button", name="Войти", exact=True).click()
                    page.get_by_role("link", name=REPO, exact=True).click()
                    page.locator("#large-tree").wait_for()
                    require(page.locator("#stream-main-oid").get_attribute("title") == tip,
                            "Actual browser displayed an unexpected commit")
                    if screenshot_dir:
                        page.screenshot(path=str(screenshot_dir / f"{label}-large-tree.png"), full_page=True)
                    page.locator("#large-tree").get_by_role("link", name=DETAILS, exact=True).click()
                    page.locator("#large-tree").get_by_role("link", name=SOURCE.split("/")[-1], exact=True).click()
                    require(page.locator("#large-file-preview").text_content() == READY,
                            "Actual browser could not read the literal Unicode source")
                    require(page.locator("fixture-key").count() == 0, "Source became DOM markup")
                    if screenshot_dir:
                        page.screenshot(path=str(screenshot_dir / f"{label}-large-source.png"), full_page=True)
                    page.goto(edge.origin + ROOT, wait_until="networkidle")
                    page.locator("#large-tree").get_by_role("link", name="models", exact=True).click()
                    page.locator("#large-tree").get_by_role("link", name=BIG.split("/")[-1], exact=True).click()
                    page.locator("#large-file").wait_for()
                    require(page.locator("#large-file-preview").count() == 0, "Binary file gained a browser preview")
                    counters = page.evaluate("""() => ({
                      nodes: document.querySelectorAll('*').length,
                      width: document.documentElement.scrollWidth,
                      viewport: innerWidth
                    })""")
                    require(counters["nodes"] < BINARY_DOM_CAP and counters["width"] == counters["viewport"] == width,
                            "Large binary browser layout or DOM exceeded the fixture bound")
                    if screenshot_dir:
                        page.screenshot(path=str(screenshot_dir / f"{label}-large-binary.png"), full_page=True)
                    page.goto(edge.origin + ROOT, wait_until="networkidle")
                    page.locator("#large-history-link").click()
                    page.locator("#large-history").wait_for()
                    if screenshot_dir:
                        page.screenshot(path=str(screenshot_dir / f"{label}-large-history.png"), full_page=True)
                    require(not unexpected and not errors, "Chromium UI used external resources or raised a page error")
                    report[label] = counters
                finally:
                    context.close()
        finally:
            browser.close()


def run(work, app, nginx, chromium=None, screenshot_dir=None):
    root, source, other = (work / name for name in ("forge", "source", "other"))
    for d in (root, source, other):
        d.mkdir(mode=0o700)
    owner = ("fixture-owner", secrets.token_urlsafe(27))
    reader = ("fixture-reader", secrets.token_urlsafe(27))
    redaction = Redactor()
    redaction.account(owner)
    redaction.account(reader)
    store = Store(root / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redaction)
    for folder in (source, other):
        client.cmd(folder, "init", "--object-format=sha1", "-b", "main", "-q")
        client.cmd(folder, "config", "gc.auto", "0")
    _write(source, READ_PATH, README)
    _write(source, SOURCE, BASE)
    old = client.commit(source, "Исходная сборка").decode("ascii")
    _write(other, HIDDEN_PATH, HIDDEN_TEXT)
    hidden = client.commit(other, "Private sibling baseline").decode("ascii")
    report = {"fixture_filesystem_type": _filesystem_type(work), "pages": {}, "browser": {}}
    with serve(work / "edge", root, app, nginx, cert, key, "branch") as edge:
        owner_cookie, owner_csrf = _login(edge, redaction, owner)
        _post(edge, "/users", owner_cookie, owner_csrf, username=reader[0], password=reader[1], role="reader")
        for slug in (REPO, OTHER):
            _post(edge, "/repos", owner_cookie, owner_csrf, slug=slug)
            _post(edge, "/stream/enable", owner_cookie, owner_csrf, slug=slug)
        _post(edge, "/access", owner_cookie, owner_csrf, slug=REPO, username=reader[0], level="viewer")
        client.push(source, edge, owner, slug=REPO)
        client.push(other, edge, owner, slug=OTHER)
        _write(source, SOURCE, READY)
        (source / "models").mkdir()
        binary_digest = make_blob(source / BIG, 24, "noise")
        (source / BIN_SMALL).write_bytes(b"synthetic-token\0\xff")
        limit_text = ("A|B & C\n" * 2048)[:16384]
        require(len(limit_text) == 16384, "Fixture is not exact preview bound")
        _write(source, AT_PREVIEW_CAP, limit_text)
        _write(source, TOO_BIG_TEXT, limit_text + "A")
        for idx in range(ROW_CAP + 1):
            _write(source, f"{MANY}/part-{idx:03d}.txt", "All 257 entries refer to one shared Git object.\n")
        pin = client.commit(source, "Добавлена оснастка и параметры").decode("ascii")
        client.push(source, edge, owner, slug=REPO, full=True)
        require(client.remote(work, edge, owner, REPO) == pin.encode("ascii"), "Git and web fixture pins disagree")
        readable, reader_csrf = _login(edge, redaction, reader)
        p = report["pages"]
        listing = _get(edge, ROOT, readable, p, "root")
        _meta(listing, pin)
        _assert_tree(listing, ls_tree(client, source, pin), pin)
        readme = listing.find("large-readme")
        report["inline_root_readme_rendered"] = readme is not None
        if readme:
            require("Текст из настоящего README" in readme.text(), "Inline README disagrees with stock Git")
        # Follow the real rendered file link for README. Inline README is
        # optional and is never substituted for checking its actual contents.
        readme_links = [a for a in _node(listing, "large-tree").walk("a") if a.text().strip() == READ_PATH]
        require(len(readme_links) == 1, "Actual root tree lacks a README link")
        readme_page = _get(edge, readme_links[0].attrs["href"], readable, p, "linked_readme")
        git_readme = client.cmd(source, "show", pin + ":" + READ_PATH).stdout.decode("utf-8")
        require(_node(readme_page, "large-file-preview").text() == git_readme == README,
                "Linked README preview disagrees with git show")
        history_link = _node(listing, "large-history-link")
        _link(history_link.attrs["href"], ROOT + "/large", "history", pin)
        explicit_tree = _get(edge, url("tree", pin), readable, p, "pinned_root")
        _assert_tree(explicit_tree, ls_tree(client, source, pin), pin)
        folder = _get(edge, url("tree", pin, path=DETAILS), readable, p, "nested_tree")
        _assert_tree(folder, ls_tree(client, source, pin + ":" + DETAILS), pin, DETAILS)
        capped_tree = _get(edge, url("tree", pin, path=MANY), readable, p, "directory_cap")
        stock_many = ls_tree(client, source, pin + ":" + MANY)
        require(len({oid for _, oid in stock_many.values()}) == 1, "Directory cap fixture should reuse one blob")
        _assert_tree(capped_tree, stock_many, pin, MANY, truncated=True)

        code = _get(edge, url("file", pin, path=SOURCE), readable, p, "small_utf8_source")
        git_source = client.cmd(source, "show", pin + ":" + SOURCE).stdout.decode("utf-8")
        require(_node(code, "large-file-preview").text() == git_source == READY, "Source preview disagrees with git show")
        _size(code, len(READY.encode("utf-8")))

        binary = _get(edge, url("file", pin, path=BIG), readable, p, "binary_24m", content_cap=HTML_BINARY_CAP)
        require(binary.find("large-file-preview") is None and p["binary_24m"]["elements"] < BINARY_DOM_CAP,
                "Large binary found a preview or excessive element count")
        git_size = int(client.cmd(source, "cat-file", "-s", pin + ":" + BIG).stdout)
        require(git_size == FULL_FILE_SIZE, "Large object is not committed as a 24 MiB Git blob")
        _size(binary, git_size)
        require("fixture.step" in _node(binary, "large-file").text(), "Big-file page omitted the real pathname")
        short_binary = _get(edge, url("file", pin, path=BIN_SMALL), readable, p, "short_binary")
        require(short_binary.find("large-file-preview") is None and "synthetic-token" not in short_binary.text(),
                "Non-UTF8 binary was rendered in a preview")
        _size(short_binary, (source / BIN_SMALL).stat().st_size)
        at_cap = _get(edge, url("file", pin, path=AT_PREVIEW_CAP), readable, p, "text_at_16384")
        require(_node(at_cap, "large-file-preview").text() == limit_text, "Exact 16,384-byte text was not fully readable")
        _size(at_cap, 16384)
        capped = _get(edge, url("file", pin, path=TOO_BIG_TEXT), readable, p, "text_over_16385")
        require(capped.find("large-file-preview") is None,
                "Large text file unexpectedly bypassed preview-size policy")
        _size(capped, (source / TOO_BIG_TEXT).stat().st_size)
        history = _get(edge, url("history", pin), readable, p, "history")
        ids = _history(client, source, pin, history)
        require(ids[-1] == old, "Baseline expected in the displayed first-parent history")

        # Ordinary authorization and scope checks using reachable stock tips
        # and canonical route shapes; no server root or internal files queried.
        hidden_data = (HIDDEN_PATH, HIDDEN_TEXT.strip(), hidden)
        _deny(edge, ROOT, None, (401, 403, 404), no_data=(READY.splitlines()[0], pin))
        _deny(edge, url("file", pin, path=SOURCE), None, (401, 403, 404), no_data=(READY.splitlines()[0], pin))
        _deny(edge, url("file", hidden, path=HIDDEN_PATH, slug=OTHER), readable, (403, 404), no_data=hidden_data)
        _deny(edge, url("tree", hidden), readable, (409, 404), no_data=hidden_data)
        _deny(edge, url("file", pin, path=HIDDEN_PATH), readable, (404,), no_data=hidden_data)
        blob_oid = client.cmd(source, "rev-parse", pin + ":" + SOURCE).stdout.decode("ascii").strip()
        _deny(edge, url("tree", blob_oid), readable, (409, 404), no_data=(blob_oid,))
        _deny(edge, url("file", pin, path=DETAILS), readable, (404,))
        _deny(edge, url("tree", pin, path=SOURCE), readable, (404,))
        _deny(edge, url("file", pin, path="a" * 256), readable, (400, 404))
        _deny(edge, url("file", pin, path="/".join(["a"] * 65)), readable, (400, 404))
        _deny(edge, url("file", pin, path="/".join(["a" * 255] * 16)), readable, (400, 404))
        _deny(edge, ROOT + "/large?view=tree", readable, (400, 404))
        _deny(edge, url("history", pin, path=SOURCE), readable, (400, 404))

        if chromium:
            _browser(edge, cert, chromium, screenshot_dir, reader, pin, report["browser"])

        # These ordinary empty commits reuse all tree and blob data, allowing
        # one stock-Git update to prove the 20-row first-parent bound cheaply.
        for idx in range(HISTORY_CAP):
            client.cmd(source, "-c", "user.name=Forge Bulk Fixture", "-c", "user.email=fixture@example.invalid",
                       "commit", "--allow-empty", "-qm", f"История {idx + 1:02d}")
        _write(source, SOURCE, AFTER)
        fresh = client.commit(source, "Поправлена подача").decode("ascii")
        client.push(source, edge, owner, slug=REPO, full=True)
        require(client.remote(work, edge, owner, REPO) == fresh.encode("ascii"), "Fixture cannot demonstrate tip change")
        for old_link in (url("tree", pin), url("tree", pin, path=DETAILS), url("file", pin, path=SOURCE), url("history", pin)):
            _deny(edge, old_link, readable, (409,), no_data=(READY.splitlines()[0], "Изменение: подача 105."))
        new_root = _get(edge, ROOT, readable, p, "new_root")
        _meta(new_root, fresh)
        updated = _get(edge, url("file", fresh, path=SOURCE), readable, p, "new_preview")
        require(_node(updated, "large-file-preview").text() == AFTER, "New pin did not return new stock Git source")
        new_history = _get(edge, url("history", fresh), readable, p, "new_history")
        _history(client, source, fresh, new_history, truncated=True)
        report["tested_path_caps"] = {"component_bytes": 255, "depth": 64, "total_bytes": 4094}

        _post(edge, "/access", owner_cookie, owner_csrf, slug=REPO, username=reader[0], level="none")
        _deny(edge, ROOT, readable, (403, 404), no_data=(fresh, READY.splitlines()[0]))
        _deny(edge, url("file", fresh, path=SOURCE), readable, (403, 404), no_data=(fresh, READY.splitlines()[0]))
        _post(edge, "/access", owner_cookie, owner_csrf, slug=REPO, username=reader[0], level="viewer")
        _get(edge, ROOT, readable, p, "restored_grant")
        _post(edge, "/logout", readable, reader_csrf)
        _deny(edge, ROOT, readable, (401, 403, 404), no_data=(fresh,))
        _deny(edge, url("history", fresh), readable, (401, 403, 404), no_data=(fresh,))

        client.cmd(work, "clone", "--branch", "main", edge.url(REPO), "verify-clone", account=owner)
        clone = work / "verify-clone"
        require(client.tip(clone).decode("ascii") == fresh, "Clone does not match latest rendered commit")
        _assert_blob(client, clone, BIG, FULL_FILE_SIZE, binary_digest)
        require((clone / SOURCE).read_text(encoding="utf-8") == AFTER, "Clone and web read path disagree")
        edge.assert_clean(redaction)
    print("PASS actual Nginx HTTPS private browsing: stock Git trees/history/README/UTF-8, binary cap, stale 409, revoked access, clone/fsck")
    return report


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--chromium", type=Path)
    parser.add_argument("--screenshots", type=Path)
    options = parser.parse_args()
    require(not options.screenshots or options.chromium, "--screenshots requires --chromium")
    screenshot_dir = options.screenshots.resolve() if options.screenshots else None
    if screenshot_dir:
        screenshot_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    assets = ("forge_server.py", "forge_large_ui.py", "forge_large_objects.py", "forge_large_graph.py",
              "forge_large_browse.py", "forge_large_browse_routes.py", "nginx-stream014.conf")
    measured_source = {asset: _sha(HERE / asset) for asset in assets if (HERE / asset).exists()}
    with tempfile.TemporaryDirectory(prefix="rv-large-git015-", dir=options.work_root) as tmp:
        # TemporaryDirectory accepts relative paths for explicitly provided
        # parents; nginx config, certificate paths and app root must be absolute.
        work = Path(tmp).resolve()
        app = _qemu_checkout(HERE, work / "app-guest", options.qemu.resolve(strict=True)) if options.qemu else HERE
        results = run(work, app, options.nginx.resolve(strict=True),
                      options.chromium.resolve(strict=True) if options.chromium else None, screenshot_dir)
    results["selected_source_sha256"] = measured_source
    results["execution"] = "x86-64 native guests via QEMU" if options.qemu else "native"
    if options.json:
        options.json.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
