#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify Forge-wide search against a fresh synthetic paired native application."""
import html
import ipaddress
from pathlib import Path
import re
import runpy
import sys
import tempfile
import time


ROOT = Path(__file__).parent
COLLAB = runpy.run_path(str(ROOT / "verify-native-collaboration.py"))
LIFE = runpy.run_path(str(ROOT / "verify-native-repository-lifecycle.py"))
ANCHOR = COLLAB["REPO"]
MEMBER = "/r/fresh-repo"
SEARCH = "/search"


def check(condition, name):
    COLLAB["check"](condition, name)


def fields(client, kind, query, repo="", page=None):
    csrf = LIFE["form_fields"](client.page(SEARCH), SEARCH, "csrf")
    data = dict(csrf, query=query, kind=kind, repository=repo)
    if page is not None:
        data["page"] = str(page)
    return data


def search(client, kind, query, repo="", page=None):
    # This is the same scan cooldown used by the single-repository browser.
    time.sleep(0.82)
    return client.page(SEARCH, fields(client, kind, query, repo, page))


def result_links(page):
    fragment = re.search(r'<ol id="forge-search-results".*?</ol>', page, re.S)
    if not fragment:
        return []
    return [html.unescape(url) for url in re.findall(r'<a [^>]*href="([^"]+)"', fragment[0])]


def file_and_branch(client, repo, member=False):
    name = repo.rsplit("/", 1)[1]
    browser = LIFE["Browser"]()
    browser.session = next(cookie for cookie in client.cookie.split("; ") if cookie.startswith("__Host-rvsession="))
    token = LIFE["pat"](browser, "write", name)
    with tempfile.TemporaryDirectory(prefix="search-git-") as raw:
        path = Path(raw)
        git = lambda *args: LIFE["git"](path, token, *args)
        git("clone", "-q", LIFE["remote"](name), ".")
        filename = f"globmark-{name}.txt"
        (path / filename).write_text(f"Found globmark in {name} <script>\n", encoding="utf-8")
        git("add", filename)
        git("commit", "-m", "Search fixture on main")
        git("push", "-q", "origin", "HEAD:refs/heads/main")
        if not member:
            git("switch", "-c", "feature/globmark")
            (path / filename).write_text("Branch content for globmark\n", encoding="utf-8")
            git("commit", "-am", "Cross-repository search review")
            git("push", "-q", "origin", "HEAD:refs/heads/feature/globmark")


def collaboration(owner):
    comparison = owner.page(ANCHOR + "/compare?base=main&head=feature%2Fglobmark")
    start = re.search(r'<a class="[^"]*compare-create" href="([^"]+)">', comparison)
    check(start, "create pull request link")
    compose = owner.page(html.unescape(start[1]))
    post = ANCHOR + "/pulls/create"
    draft = LIFE["form_fields"](compose, post, "csrf", "source", "target", "expected_source", "expected_target")
    pull = owner.page(post, dict(draft, title="Search fixture PR", body="Review globmark"), 303)
    issues = ANCHOR + "/issues"
    create = COLLAB["form"](owner.page(issues), issues + "/create")
    issue = owner.page(issues + "/create", dict(create, title="Anchor globmark task", description="Shared issue"), 303)
    member = MEMBER + "/issues"
    create_member = COLLAB["form"](owner.page(member), member + "/create")
    member_issue = owner.page(member + "/create", dict(create_member, title="Member globmark task",
                                                       description="Member-only description"), 303)
    for i in range(14):
        owner.page(issues + "/create", dict(create, title=f"pagination-marker {i}", description=""), 303)

    discussions = ANCHOR + "/discussions"
    category = COLLAB["form"](owner.page(discussions), discussions + "/category")
    owner.page(discussions + "/category", dict(category, name="Search QA", kind="discussion"), 303)
    compose = COLLAB["form"](owner.page(discussions), discussions + "/create")
    visible = owner.page(discussions + "/create", dict(compose, category="1", title="Visible conversation",
                                                      body="Description"), 303)
    reply = COLLAB["form"](owner.page(visible), discussions + "/reply", "id")
    visible_hit = owner.page(discussions + "/reply", dict(reply, body="find globmark here"), 303)
    hidden_hit = owner.page(discussions + "/reply", dict(reply, body="redacted-reply and secret text"), 303)
    hide = COLLAB["form"](owner.page(visible), discussions + "/hide-reply", "id", "reply",
                          for_reply=int(hidden_hit.rsplit("-", 1)[-1]))
    owner.page(discussions + "/hide-reply", dict(hide, reason="Private reply"), 303)
    hidden = owner.page(discussions + "/create", dict(compose, category="1", title="Sensitive old title",
                                                     body="redacted-topic and private contents"), 303)
    hide = COLLAB["form"](owner.page(hidden), discussions + "/hide-topic", "id")
    owner.page(discussions + "/hide-topic", dict(hide, reason="Private topic"), 303)
    return pull, issue, member_issue, visible_hit


def exercise(ip, password):
    owner = COLLAB["login"](ip, "owner", password)
    client = COLLAB["Client"](ip)
    client.page(SEARCH, status=404)
    owner.page(SEARCH + "?query=globmark", status=404)
    check('href="/search"' in owner.page("/"), "global search link on the catalogue")
    create = LIFE["form_fields"](owner.page("/"), "/repos", "csrf")
    check(owner.page("/repos", dict(create, slug="fresh-repo"), 303) == MEMBER, "created live member")
    file_and_branch(owner, ANCHOR)
    file_and_branch(owner, MEMBER, member=True)
    pull, issue, member_issue, visible_reply = collaboration(owner)

    page = search(owner, "all", "globmark")
    links = result_links(page)
    check(all(url in links for url in (pull, issue, member_issue, visible_reply)), "all three collaboration kinds")
    check(sum(url.startswith(ANCHOR + "?") for url in links) == 2, "anchor file path and source line")
    check(sum(url.startswith(MEMBER + "?") for url in links) == 2, "member file path and source line")
    check("&lt;script&gt;" in page and "<script>" not in page, "snippet HTML escaped")
    for url in links:
        path, _, fragment = url.partition("#")
        target = owner.page(path)
        check(not fragment or f'id="{fragment}"' in target, "result resolves to detail/fragment")

    page = search(owner, "files", "globmark", "fresh-repo")
    check(len(result_links(page)) == 1 and "globmark-sandbox" not in page, "kind and repository filters")
    page = search(owner, "issues", "pagination-marker")
    next_page = search(owner, "issues", "pagination-marker", page=2)
    first, second = result_links(page), result_links(next_page)
    check(len(first) == 12 and len(second) == 2 and not set(first) & set(second), "unique newest-first pagination")
    check('name="page" value="2"' in page and 'name="page" value="1"' in next_page,
          "previous and next controls keep filters via POST")
    for word in ("redacted-reply", "redacted-topic", "sensitive old title"):
        page = search(owner, "discussions", word)
        check(not result_links(page) and "Sensitive old title" not in page and "Visible conversation" not in page,
              "hidden names and bodies are excluded even for the owner")
    csrf = fields(owner, "all", "globmark")
    owner.page(SEARCH, dict(csrf, csrf="A" * 43), 403)
    owner.page(SEARCH, csrf, 403, site="cross-site")
    owner.page(SEARCH, dict(csrf, page="0"), 400)
    owner.page(SEARCH, dict(csrf, extra="1"), 400)

    viewer = COLLAB["account"](owner, "search-viewer", "reader", "viewer")
    check("fresh-repo" not in viewer.page(SEARCH), "member slug absent from initial scope")
    page = search(viewer, "all", "globmark")
    check("fresh-repo" not in page and "Member globmark task" not in page and issue in result_links(page),
          "member name, metadata, source and link stay hidden")
    viewer.page(SEARCH, fields(viewer, "all", "globmark", "fresh-repo"), 404)
    COLLAB["grant"](owner, "search-viewer", "viewer", MEMBER + "/settings")
    check(member_issue in result_links(search(viewer, "issues", "globmark")), "grant adds member immediately")
    COLLAB["grant"](owner, "search-viewer", "none", MEMBER + "/settings")
    check("fresh-repo" not in search(viewer, "all", "globmark"), "revocation removes member immediately")
    viewer.cookie = viewer.cookie.replace("__Host-rvlocale=en", "__Host-rvlocale=ru")
    check("Поиск по репозиториям" in viewer.page(SEARCH), "Russian search UI")

    legacy = ANCHOR + "/search"
    form = re.search(r'<form [^>]*id="repo-search-form"[^>]*>.*?</form>', owner.page(legacy), re.S)
    check(form, "legacy text search form")
    form = {key: COLLAB["value"](form[0], key) for key in ("csrf", "branch", "expected_tip")}
    time.sleep(0.82)
    page = owner.page(legacy, dict(form, path="", mode="content", query="globmark"))
    check('id="repo-search-results"' in page and "globmark-sandbox.txt" in page and "fresh-repo.txt" not in page,
          "existing single-repository search still works")


if __name__ == "__main__":
    if len(sys.argv) != 2 or ipaddress.ip_address(sys.argv[1]) != ipaddress.ip_address("127.0.0.1"):
        sys.exit("Usage: verify-native-search.py LOOPBACK_IP < disposable-owner-password")
    exercise(sys.argv[1], sys.stdin.readline().rstrip("\r\n"))
    print("Paired global search verified across two live repositories, scopes, filters, links and pages.")
