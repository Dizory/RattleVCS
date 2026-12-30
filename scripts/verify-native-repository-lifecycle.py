#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise live private repository creation on an isolated synthetic owner."""

import argparse
import base64
import hashlib
import html
import http.client
from http.cookies import SimpleCookie
import ipaddress
import json
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote, urlencode


HOST = "forge.example.org"
SLUG = "fresh-repo"
REPO = f"/r/{SLUG}"
FORK = "fresh-fork"
REVIEW_FORK = "review-fork"
REVIEW_TITLE = "Native fork contribution"
EDITOR = "editor-fixture"
EDIT_FILE = "notes/One file.txt"
EDIT_DRAFT = "My unpublished draft <script>alert(1)</script>\n"
TEMPLATE = "template-fixture"
ARCHIVE_TITLE = "Available after repository archiving"
ADDRESS = "127.0.0.1"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


class Browser:
    def __init__(self, locale="en"):
        self.locale = locale
        self.session = None

    def request(self, path, form=None, status=200, *, origin=f"https://{HOST}"):
        connection = http.client.HTTPConnection(ADDRESS, 18081, timeout=16)
        headers = {
            "Host": HOST, "X-Forwarded-Proto": "https", "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "same-origin",
            "Cookie": f"__Host-rvlocale={self.locale}", "Accept": "text/html",
        }
        if self.session:
            headers["Cookie"] += "; " + self.session
        if form is not None:
            headers.update({"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"})
        try:
            connection.request("GET" if form is None else "POST", path,
                               body=None if form is None else urlencode(form), headers=headers)
            response = connection.getresponse()
            body = response.read(2 << 20).decode("utf-8")
            require(response.status == status, f"{path} returned {response.status}, wanted {status}")
            if path == "/login" and status == 303:
                session = SimpleCookie(response.getheader("Set-Cookie"))["__Host-rvsession"]
                require(session["secure"] and session["httponly"], "secure sign-in cookie")
                self.session = "__Host-rvsession=" + session.value
            return response.getheader("Location") if status == 303 else body
        finally:
            connection.close()

    def login(self, password, user="owner"):
        require(self.request("/login", {"username": user, "password": password}, 303) == "/",
                "signed into synthetic account")


def form_fields(page, action, *names):
    form = re.search(r'<form [^>]*action="' + re.escape(action) + r'"[^>]*>.*?</form>', page, re.S)
    require(form, f"form for {action}")
    fields = {}
    for name in names:
        value = re.search(r'name="' + re.escape(name) + r'"\s[^>]*?\bvalue="([^"]*)"', form[0])
        require(value, f"field {name} in {action}")
        fields[name] = html.unescape(value[1])
    return fields


def pat(browser, scope="write", slug=SLUG):
    path = f"/r/{slug}/tokens"
    form = form_fields(browser.request(path), path + "/issue", "csrf", "nonce")
    receipt = browser.request(path + "/issue", dict(form, label="Lifecycle QA", scope=scope, days="1"))
    match = re.search(r'<code id="pat-secret">(rvp_[A-Za-z0-9_-]{43})</code>', receipt)
    require(match, "one-time PAT receipt")
    return match[1]


def git(folder, token, *args, user="owner", allowed=True):
    values = [
        ("protocol.version", "0"),
        ("http.extraHeader", "Authorization: Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()),
        ("http.extraHeader", "Host: " + HOST),
        ("http.extraHeader", "X-Forwarded-Proto: https"),
    ]
    env = {"HOME": str(folder), "PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": str(len(values))}
    for number, (key, value) in enumerate(values):
        env[f"GIT_CONFIG_KEY_{number}"] = key
        env[f"GIT_CONFIG_VALUE_{number}"] = value
    process = subprocess.run(["git", "-c", "user.name=Lifecycle QA", "-c", "user.email=qa@example.invalid", *args],
                             cwd=folder, env=env, capture_output=True, timeout=25)
    require((process.returncode == 0) == allowed, f"Git {args[0]} authorization or result")
    return process.stdout.decode("utf-8").strip()


def remote(slug=SLUG):
    return f"http://{ADDRESS}:18081/git/{slug}.git"


def initial(owner, scratch, password):
    form = form_fields(owner.request("/"), "/repos", "csrf")
    owner.request("/repos", dict(form, slug="../forbidden"), 400)
    owner.request("/repos", dict(form, slug=SLUG), 400, origin="https://other.example.org")
    owner.request("/repos", dict(form, csrf="Z" * 43, slug=SLUG), 403)
    owner.request("/repos", dict(form, slug="sandbox"), 409)
    require(owner.request("/repos", dict(form, slug=SLUG), 303) == REPO, "new repository redirect")
    empty = owner.request(REPO)
    require("Files appear after you push the first commit." in empty and f"/git/{SLUG}.git" in empty, "new empty Git code view")
    require(f'href="{REPO}"' in owner.request("/"), "new catalogue entry")
    require(f'href="{REPO}/tokens"' in owner.request("/tokens"), "discoverable repository PAT")
    owner.locale = "ru"
    require("Новый закрытый репозиторий" in owner.request("/repos/new"), "Russian create form")
    owner.locale = "en"

    token = pat(owner)
    require(not git(scratch, token, "ls-remote", remote()), "stock Git sees an unborn repository")
    git(scratch, token, "ls-remote", remote("sandbox"), allowed=False)
    git(scratch, token, "clone", "-q", remote(), ".")
    (scratch / "README.md").write_text("# Lifecycle fixture\n", encoding="utf-8")
    git(scratch, token, "add", "README.md")
    git(scratch, token, "commit", "-m", "Bootstrapped with stock Git")
    git(scratch, token, "push", "-q", "origin", "HEAD:refs/heads/main")
    (scratch / "NEXT.md").write_text("Second commit\n", encoding="utf-8")
    git(scratch, token, "add", "NEXT.md")
    git(scratch, token, "commit", "-m", "A second commit in the fork source")
    git(scratch, token, "push", "-q", "origin", "HEAD:refs/heads/main")
    verify_checkout(scratch, token)
    require("Lifecycle fixture" in owner.request(REPO), "new Git data in native code view")
    branch = form_fields(owner.request(REPO), "/branches", "csrf", "slug")
    fields = dict(branch, source="main", new="feature/browser")
    owner.request("/branches", dict(fields, csrf="Z" * 43), 403)
    owner.request("/branches", dict(fields, new=".."), 400)
    require(owner.request("/branches", fields, 303) == REPO + "?branch=feature%2Fbrowser",
            "browser branch creation redirect")
    owner.request("/branches", fields, 409)
    verify_branch(scratch, token)

    login = secrets.token_hex(24)
    user = "lifecycle-viewer"
    account = form_fields(owner.request("/settings"), "/users", "csrf", "nonce")
    owner.request("/users", dict(account, username=user, role="reader", password=login), 303)
    viewer = Browser()
    viewer.login(login, user)
    viewer.request(REPO, status=404)
    require('action="/repos"' not in viewer.request("/"), "viewer creation form hidden")
    viewer.request("/repos/new", status=403)
    grant = REPO + "/settings/set"
    fields = form_fields(owner.request(REPO + "/settings"), grant, "csrf", "nonce")
    owner.request(grant, dict(fields, username=user, level="viewer"), 303)
    viewer.request(REPO)
    viewer.request("/r/sandbox", status=404)
    require('action="/branches"' not in viewer.request(REPO), "viewer branch form hidden")
    require(f'href="{REPO}/tokens"' in viewer.request("/tokens"), "viewer can find read-only PAT")
    view_token = pat(viewer, "read")
    verify_checkout(scratch, view_token, user=user)
    write = form_fields(viewer.request(REPO + "/tokens"), REPO + "/tokens/issue", "csrf", "nonce")
    viewer.request(REPO + "/tokens/issue", dict(write, scope="write", label="denied", days="1"), 403)
    fields = form_fields(owner.request(REPO + "/settings"), grant, "csrf", "nonce")
    owner.request(grant, dict(fields, username=user, level="none"), 303)
    viewer.request(REPO, status=404)
    git(scratch, view_token, "ls-remote", remote(), user=user, allowed=False)
    revoke = form_fields(owner.request(REPO + "/tokens"), REPO + "/tokens/revoke", "csrf", "id")
    owner.request(REPO + "/tokens/revoke", revoke, 303)
    git(scratch, token, "ls-remote", remote(), allowed=False)
    print("Created a private repository, verified stock Git and fsck, and enforced scoped PAT revocation.")
    create_fork(owner, viewer, user, scratch)
    synchronize_fork(owner, viewer, scratch)
    pull = upstream_review(owner, viewer, user, scratch)
    browser_editor(owner, viewer, user, scratch, password)
    create_template(owner, viewer, scratch)
    archive_primary(owner, pull)
    archive_member(owner, scratch)


def verify_checkout(scratch, token, *, user="owner"):
    refs = git(scratch, token, "ls-remote", "--heads", remote(), "refs/heads/main", user=user)
    require(refs.endswith("\trefs/heads/main"), "advertised main ref")
    git(scratch, token, "fetch", "-q", remote(), "main", user=user)
    require(git(scratch, token, "show", "FETCH_HEAD:README.md") == "# Lifecycle fixture", "fetched content")
    git(scratch, token, "fsck", "--strict")


def verify_branch(scratch, token, source_ref="FETCH_HEAD"):
    expected = git(scratch, token, "rev-parse", source_ref)
    branch = git(scratch, token, "ls-remote", "--heads", remote(), "feature/browser")
    require(branch == expected + "\trefs/heads/feature/browser", "created branch starts at main tip")


def create_fork(owner, viewer, username, scratch):
    target = f"/r/{FORK}"
    creation = form_fields(owner.request("/"), "/repos", "csrf")
    owner.request("/repos", dict(creation, slug=FORK), 303)
    require(f'href="{REPO}/fork"' in owner.request(REPO), "find Fork from source code")
    path = REPO + "/fork"
    form = form_fields(owner.request(path), path, "csrf")
    fields = dict(form, target=FORK, branch="main")
    viewer.request(path, fields, 403)
    owner.request(path, dict(fields, csrf="Z" * 43), 403)
    owner.request(path, dict(fields, branch="missing"), 409)
    require(owner.request(path, fields, 303) == target, "fork publication redirect")
    owner.request(path, fields, 409)

    verified = scratch / "fork"
    verified.mkdir()
    verify_fork(owner, verified)
    grant = target + "/settings/set"
    fields = form_fields(owner.request(target + "/settings"), grant, "csrf", "nonce")
    owner.request(grant, dict(fields, username=username, level="viewer"), 303)
    require("Forked from" not in viewer.request(target), "fork destination does not expose a private source")
    print("Forked both source commits and verified provenance and destination authorization.")


def verify_fork(owner, scratch, *, commits=2):
    fork = owner.request(f"/r/{FORK}")
    require("Forked from" in fork and f'href="{REPO}"' in fork, "visible protected fork relationship")
    token = pat(owner, "read", FORK)
    source_token = pat(owner, "read")
    expected = git(scratch, source_token, "ls-remote", "--heads", remote(), "main")
    require(git(scratch, token, "ls-remote", "--heads", remote(FORK)) == expected, "fork copied exactly main")
    git(scratch, token, "clone", "-q", remote(FORK), ".")
    require(git(scratch, token, "rev-list", "--count", "HEAD") == str(commits), "fork preserved complete ancestry")
    require(git(scratch, token, "show", "HEAD^:README.md") == "# Lifecycle fixture", "fork preserved the initial tree")
    git(scratch, token, "fsck", "--strict")
    git(scratch, token, "ls-remote", remote(), allowed=False)


def synchronize_fork(owner, viewer, scratch):
    token = pat(owner)
    previous = git(scratch, token, "rev-parse", "HEAD")
    (scratch / "UPDATE.md").write_text("Upstream advanced\n", encoding="utf-8")
    git(scratch, token, "add", "UPDATE.md")
    git(scratch, token, "commit", "-m", "Advance upstream after the fork")
    git(scratch, token, "push", "-q", "origin", "HEAD:refs/heads/main")
    advanced = git(scratch, token, "rev-parse", "HEAD")
    path = f"/r/{FORK}/fork/sync"
    require(f'href="{path}"' in owner.request(f"/r/{FORK}"), "fork exposes synchronization")
    form = form_fields(owner.request(path), path, "csrf")
    fields = dict(form, fork_tip="main@" + previous, parent_tip="main@" + advanced)
    viewer.request(path, fields, 403)
    owner.request(path, dict(fields, parent_tip="main@" + "a" * 40), 409)
    rules = f"/r/{FORK}/rules"
    rule = form_fields(owner.request(rules), rules, "csrf")
    owner.request(rules, dict(rule, action="protect", branch="main", version="0", approvals="1", workflow="0"), 303)
    owner.request(path, fields, 403)
    fork_token = pat(owner, "read", FORK)
    require(git(scratch, fork_token, "ls-remote", "--heads", remote(FORK), "main").startswith(previous),
            "fork synchronization refused the protected main ref")
    owner.request(rules, dict(rule, action="unprotect", branch="main", version="1"), 303)
    require(owner.request(path, fields, 303) == f"/r/{FORK}", "fast-forward synchronized fork")
    owner.request(path, fields, 409)
    synchronized = scratch / "synced"
    synchronized.mkdir()
    verify_fork(owner, synchronized, commits=3)
    print("Synchronized the fork by fast-forward with both OIDs pinned and checked the stale request route.")


def upstream_review(owner, viewer, username, scratch):
    upstream = "/r/sandbox"
    fork = f"/r/{REVIEW_FORK}"
    create = form_fields(owner.request("/"), "/repos", "csrf")
    owner.request("/repos", dict(create, slug=REVIEW_FORK), 303)
    fork_path = upstream + "/fork"
    copying = form_fields(owner.request(fork_path), fork_path, "csrf")
    owner.request(fork_path, dict(copying, branch="main", target=REVIEW_FORK), 303)
    folder = scratch / "review"
    folder.mkdir()
    upstream_token = pat(owner, slug="sandbox")
    fork_token = pat(owner, slug=REVIEW_FORK)
    git(folder, fork_token, "clone", "-q", remote(REVIEW_FORK), ".")
    base = git(folder, fork_token, "rev-parse", "HEAD")
    git(folder, upstream_token, "push", "-q", remote("sandbox"), "HEAD:refs/heads/feature/fork-fixture")
    (folder / "proposed.txt").write_text("Contribution from a private fork\n", encoding="utf-8")
    git(folder, fork_token, "add", "proposed.txt")
    git(folder, fork_token, "commit", "-m", REVIEW_TITLE)
    git(folder, fork_token, "push", "-q", "origin", "HEAD:refs/heads/main")
    head = git(folder, fork_token, "rev-parse", "HEAD")

    route = fork + "/fork/review"
    require(f'href="{route}"' in owner.request(fork), "fork links to upstream PR workflow")
    preview = owner.request(route)
    require("readable by everyone with access to the upstream repository" in preview, "publication audience is explicit")
    transfer = dict(form_fields(preview, route, "csrf"), fork_tip="main@" + head, parent_tip="main@" + base)
    viewer.request(route, transfer, 403)
    owner.request(route, dict(transfer, fork_tip="main@" + "b" * 40), 409)
    comparison = owner.request(route, transfer, 303)
    require(comparison.startswith(upstream + "/compare?") and f"expected_base={base}" in comparison
            and f"expected_head={head}" in comparison, "pinned upstream comparison")
    require(owner.request(route, transfer, 303) == comparison, "confirmed import resumes without a duplicate branch")
    endpoint = upstream + "/pulls/create"
    fields = form_fields(owner.request(comparison), endpoint, "csrf", "source", "target", "expected_source", "expected_target")
    require(fields["source"].startswith("fork-incoming/") and fields["target"] == "main"
            and fields["expected_source"] == head and fields["expected_target"] == base, "PR form keeps both transfer pins")
    pull = owner.request(endpoint, dict(fields, title=REVIEW_TITLE, body="Review the copied contribution."), 303)
    require(pull.startswith(upstream + "/pulls/"), "opened a regular upstream PR")
    card = owner.request(pull)
    require(REVIEW_TITLE in card and f'Pull request from fork <a href="{fork}">' in card, "PR carries authorized fork provenance")
    actual = dict((ref, oid) for oid, ref in (line.split() for line in git(folder, upstream_token, "ls-remote", "--heads", remote("sandbox")).splitlines()))
    require(actual["refs/heads/main"] == base and actual["refs/heads/" + fields["source"]] == head, "PR publication only changed receiving refs")
    grant = upstream + "/settings/set"
    viewer_access = form_fields(owner.request(upstream + "/settings"), grant, "csrf", "nonce")
    owner.request(grant, dict(viewer_access, username=username, level="viewer"), 303)
    require("Pull request from fork" not in viewer.request(pull), "upstream-only reader cannot discover the private fork")
    print("Opened a pinned upstream PR from a private fork and enforced its provenance audience.")
    return pull


def browser_editor(owner, viewer, username, scratch, password):
    root = f"/r/{EDITOR}"
    action = root + "/edit"
    ref = "?branch=main"
    path = "&path=" + quote(EDIT_FILE, safe="")
    field_names = ("csrf", "mode", "branch", "expected", "shown", "path", "subject")
    access = form_fields(owner.request("/"), "/repos", "csrf")
    owner.request("/repos", dict(access, slug=EDITOR), 303)
    add = action + "?mode=add&branch=main"
    require("Create file</a>" in owner.request(root), "editor action on empty repository")
    first = form_fields(owner.request(add), action, *field_names)
    first = dict(first, path=EDIT_FILE, text="First version\n", subject="Add a file from the browser", act="commit")
    require(first["expected"] == "0" * 40, "initial web commit pins the unborn branch")
    owner.request(action, dict(first, csrf="Z" * 43), 403)
    require(owner.request(action, first, 303) == root + ref + path, "web-editor initial commit")
    require("First version" in owner.request(root + ref + path), "file content visible in repository")

    token = pat(owner, slug=EDITOR)
    folder = scratch / "editor"
    folder.mkdir()
    git(folder, token, "clone", "-q", remote(EDITOR), ".")
    require(git(folder, token, "show", "HEAD:" + EDIT_FILE) == "First version", "stock Git read initial browser commit")
    require(git(folder, token, "log", "-1", "--format=%s") == first["subject"], "stock Git commit message")
    git(folder, token, "fsck", "--strict")

    edit = action + "?mode=edit&branch=main" + path
    delete = action + "?mode=delete&branch=main" + path
    code = owner.request(root + ref + path)
    code_links = {html.unescape(link).replace("+", "%20") for link in re.findall(r'href="([^"]*)"', code)}
    require(edit in code_links and delete in code_links, "file view links to edit and delete")
    owner.locale = "ru"
    require("Редактировать файл" in owner.request(edit), "Russian text editor")
    owner.locale = "en"
    draft = dict(form_fields(owner.request(edit), action, *field_names),
                 text=EDIT_DRAFT, subject="Edit a file from the browser", act="save")
    require(owner.request(action, draft, 303) == edit, "saved private editor draft")
    owner = Browser()
    owner.login(password)
    saved = owner.request(edit)
    require("Saved draft restored." in saved and html.escape(EDIT_DRAFT.strip()) in saved
            and EDIT_DRAFT.strip() not in saved, "saved draft restored and escaped in a new session")
    grant = root + "/settings/set"
    form = form_fields(owner.request(root + "/settings"), grant, "csrf", "nonce")
    owner.request(grant, dict(form, username=username, level="viewer"), 303)
    require("Edit file</a>" not in viewer.request(root + ref + path), "reader sees files without editor controls")
    viewer.request(edit, status=403)
    viewer.request(action, draft, 403)

    # Move the branch in ordinary Git while a separate browser session owns a draft.
    (folder / EDIT_FILE).write_text("Concurrent version\n", encoding="utf-8")
    git(folder, token, "add", EDIT_FILE)
    git(folder, token, "commit", "-qm", "Move branch while editor draft is open")
    git(folder, token, "push", "-q", "origin", "HEAD:refs/heads/main")
    before = form_fields(saved, action, *field_names)
    rejected = owner.request(action, dict(before, text=EDIT_DRAFT, act="commit"), 409)
    require("The branch moved." in rejected and "Concurrent version" in rejected
            and html.escape(EDIT_DRAFT.strip()) in rejected, "stale draft stays intact with current source visible")
    review = form_fields(rejected, action, *field_names)
    require(review["expected"] == before["expected"] and review["shown"] != review["expected"], "review pins both versions")
    owner.request(action, dict(review, text=EDIT_DRAFT, act="review"), 303)
    updated = form_fields(owner.request(edit), action, *field_names)
    require(updated["expected"] == review["shown"], "explicit draft rebase pins the new commit")

    rules = root + "/rules"
    rule = form_fields(owner.request(rules), rules, "csrf")
    owner.request(rules, dict(rule, action="protect", branch="main", version="0", approvals="1", workflow="0"), 303)
    owner.request(action, dict(updated, text=EDIT_DRAFT, act="commit"), 403)
    owner.request(rules, dict(rule, action="unprotect", branch="main", version="1"), 303)
    owner.request(action, dict(updated, text=EDIT_DRAFT, act="commit"), 303)
    git(folder, token, "fetch", "-q", "origin", "main")
    require(git(folder, token, "show", "FETCH_HEAD:" + EDIT_FILE) == EDIT_DRAFT.strip(), "stock Git read modified file")
    remove = form_fields(owner.request(delete), action, *field_names)
    owner.request(action, dict(remove, text="", subject="Delete a file from the browser", act="commit"), 303)
    git(folder, token, "fetch", "-q", "origin", "main")
    require(git(folder, token, "ls-tree", "-r", "--name-only", "FETCH_HEAD") == "", "delete removed the file")
    require(git(folder, token, "show", "FETCH_HEAD^:" + EDIT_FILE) == EDIT_DRAFT.strip(), "delete preserved Git history")
    git(folder, token, "fsck", "--strict")
    print("Committed file creation, editing and deletion. Verified private drafts, stale reviews, branch protection and stock Git.")


def reopen_editor(owner, scratch):
    token = pat(owner, "read", slug=EDITOR)
    folder = scratch / "editor"
    folder.mkdir()
    git(folder, token, "clone", "-q", remote(EDITOR), ".")
    git(folder, token, "fsck", "--strict")
    require(git(folder, token, "show", "HEAD^:" + EDIT_FILE) == EDIT_DRAFT.strip(), "editor commits survived replacement")
    edit = f"/r/{EDITOR}/edit?mode=edit&branch=main&path=" + quote(EDIT_FILE, safe="")
    restored = owner.request(edit)
    require("Saved draft restored." in restored and html.escape(EDIT_DRAFT.strip()) in restored,
            "private draft available after restart and file deletion")


def create_template(owner, viewer, scratch):
    target = f"/r/{TEMPLATE}"
    action = REPO + "/template"
    form = form_fields(owner.request("/"), "/repos", "csrf")
    owner.request("/repos", dict(form, slug=TEMPLATE), 303)
    require(f'href="{action}"' in owner.request(REPO), "Code links to the template form")
    page = owner.request(action)
    source_branch = "feature/browser"
    pick = re.search(r'<option value="' + re.escape(source_branch) + r'@([0-9a-f]{40})">', page)
    require(pick and "first commit on main" in page, "template form pins the selected branch and describes the snapshot")
    pin = pick[1]
    fields = dict(form_fields(page, action, "csrf"), branch=source_branch + "@" + pin, target=TEMPLATE)
    viewer.request(action, fields, 403)
    owner.request(action, dict(fields, csrf="Z" * 43), 403)
    owner.request(action, dict(fields, branch=source_branch + "@" + "b" * 40), 409)
    require(owner.request(action, fields, 303) == target, "owner initialized the empty template destination")
    owner.request(action, fields, 409)
    require("Forked from" not in owner.request(target), "template repository has no fork relation")
    verify_template(owner, scratch, source_branch)
    print("Initialized a repository from a pinned template tree and verified its independent root in stock Git.")


def verify_template(owner, scratch, source_branch):
    source = scratch / "template-source"
    source.mkdir()
    source_token = pat(owner, "read")
    git(source, source_token, "clone", "-q", "--branch", source_branch, remote(), ".")
    source_tip = git(source, source_token, "rev-parse", "HEAD")
    source_tree = git(source, source_token, "rev-parse", "HEAD^{tree}")
    require(git(source, source_token, "rev-list", "--count", "HEAD") == "2", "source retained its history")

    target = scratch / "template-result"
    target.mkdir()
    token = pat(owner, "read", slug=TEMPLATE)
    git(target, token, "clone", "-q", remote(TEMPLATE), ".")
    require(git(target, token, "rev-parse", "HEAD^{tree}") == source_tree, "template copied exact tree")
    require(git(target, token, "rev-list", "--count", "--all") == "1", "template has exactly one independent commit")
    require(git(target, token, "rev-parse", "HEAD") != source_tip, "source and template commit IDs differ")
    git(target, token, "cat-file", "-e", source_tip, allowed=False)
    git(target, token, "fsck", "--strict")


def archive_form(owner, root, action):
    path = root + "/settings/archive"
    form = form_fields(owner.request(root + "/settings"), path, "csrf", "version", "action")
    require(form["action"] == action, "archive form reflects the current repository state")
    return path, form


def machine(path, token, status, data=None, *, mcp=False):
    connection = http.client.HTTPConnection(ADDRESS, 18081, timeout=16)
    headers = {"Host": HOST, "X-Forwarded-Proto": "https", "Authorization": "Bearer " + token}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
    try:
        connection.request("POST" if data is not None else "GET", path,
                           body=None if data is None else json.dumps(data), headers=headers)
        response = connection.getresponse()
        require(response.status == status, f"Machine route {path} returned {response.status}, wanted {status}")
        return json.loads(response.read(2 << 20))
    finally:
        connection.close()


def agent(owner, audience, scope):
    page = "/native/agents/sandbox"
    path = page + "/create"
    form = form_fields(owner.request(page), path, "csrf", "nonce")
    receipt = owner.request(path, dict(form, audience=audience, days="1", label="Archive QA", **{scope: "1"}), 201)
    match = re.search(r'<code id="pat-secret"[^>]*>(rva_(?:mcp|api)_[A-Za-z0-9_-]{43})</code>', receipt)
    require(match, "issued scoped synthetic agent key")
    return match[1]


def archive_primary(owner, pull):
    root = "/r/sandbox"
    write_api = agent(owner, "forge-api", "scope_issue_write")
    write_mcp = agent(owner, "forge-mcp", "scope_issue_write")
    read_mcp = agent(owner, "forge-mcp", "scope_repo_read")
    api = "/repos/sandbox/api/v1/issue_create"
    mcp = "/repos/sandbox/mcp"
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    body = {"title": "Archived API write", "body": "This request must be refused."}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "issue_create", "arguments": body}}
    require("issue_create" in json.dumps(machine(mcp, write_mcp, 200, listing, mcp=True)), "MCP writer was enabled")
    close = root + "/pulls/close"
    close_form = form_fields(owner.request(pull), close, "csrf", "slug", "id")
    action, archive = archive_form(owner, root, "archive")
    owner.request(action, archive, 303)
    owner.request(close, close_form, 403)
    archived_pull = owner.request(pull)
    require("Pull request from fork" in archived_pull and 'id="pull-close"' not in archived_pull,
            "archived pull request stays readable without edit controls")
    require(machine(api, write_api, 403, body)["error"] == "repository archived", "archived repository refused REST issue creation")
    require("issue_create" not in json.dumps(machine(mcp, write_mcp, 200, listing, mcp=True)), "archived MCP omitted the write tool")
    require(machine(mcp, write_mcp, 200, call, mcp=True)["result"]["isError"], "archived MCP refused the write")
    require("repo_info" in json.dumps(machine(mcp, read_mcp, 200, listing, mcp=True)), "archived MCP keeps read tools")
    action, restore = archive_form(owner, root, "restore")
    owner.request(action, restore, 303)
    require("issue_create" in json.dumps(machine(mcp, write_mcp, 200, listing, mcp=True)), "restore re-enabled the scoped writer")


def lfs(slug, token, payload, method, status):
    connection = http.client.HTTPConnection(ADDRESS, 18081, timeout=16)
    digest = hashlib.sha256(payload).hexdigest()
    path = f"/git/{slug}.git/info/lfs/objects/{digest}"
    credentials = base64.b64encode(f"owner:{token}".encode()).decode()
    headers = {"Host": HOST, "X-Forwarded-Proto": "https", "Authorization": "Basic " + credentials}
    if method == "PUT":
        headers["Content-Type"] = "application/octet-stream"
    try:
        connection.request(method, path, body=payload if method == "PUT" else None, headers=headers)
        response = connection.getresponse()
        require(response.status == status, f"LFS {method} returned {response.status}, wanted {status}")
        return response.read(4096)
    finally:
        connection.close()


def archive_member(owner, scratch):
    root = f"/r/{TEMPLATE}"
    action, archive = archive_form(owner, root, "archive")
    folder = scratch / "template-result"
    token = pat(owner, slug=TEMPLATE)
    issues = root + "/issues"
    issue = form_fields(owner.request(issues), issues + "/create", "csrf", "slug")
    detail = owner.request(issues + "/create", dict(issue, title=ARCHIVE_TITLE, description="Archive fixture."), 303)
    lfs(TEMPLATE, token, b"An archived LFS payload", "PUT", 200)
    owner.request(action, dict(archive, csrf="Z" * 43), 403)
    require(owner.request(action, archive, 303) == root + "/settings#repository-archive", "archived a registered member")
    owner.request(action, archive, 409)
    code = owner.request(root)
    require("archived and read-only" in code and "Create file</a>" not in code, "Code identifies the read-only member")
    require(ARCHIVE_TITLE in owner.request(detail), "an archived issue stays readable")
    owner.request(issues + "/create", dict(issue, title="Refused archived issue", description=""), 403)
    owner.request(root + "/projects", {"csrf": archive["csrf"], "action": "create"}, 403)
    owner.request(root + "/environments", {"csrf": archive["csrf"], "action": "create"}, 403)
    require(lfs(TEMPLATE, token, b"An archived LFS payload", "GET", 200) == b"An archived LFS payload", "archived LFS stays readable")
    lfs(TEMPLATE, token, b"A refused LFS payload", "PUT", 403)
    (folder / "archived.txt").write_text("Refused archival test push\n", encoding="utf-8")
    git(folder, token, "add", "archived.txt")
    git(folder, token, "commit", "-qm", "Attempt a push while archived")
    git(folder, token, "push", "-q", "origin", "HEAD:refs/heads/main", allowed=False)
    git(folder, token, "fetch", "-q", "origin", "main")
    require(git(folder, token, "rev-parse", "FETCH_HEAD") == git(folder, token, "rev-parse", "HEAD^"),
            "archived repository rejected the write and still serves stock Git reads")
    print("Archived repositories blocked Git, LFS, browser, REST and MCP writes while preserving reads.")


def restore_member(owner, scratch):
    root = f"/r/{TEMPLATE}"
    require("archived and read-only" in owner.request(root), "archival state survived replacement")
    require(ARCHIVE_TITLE in owner.request(root + "/issues"), "archived issue survived replacement")
    action, restore = archive_form(owner, root, "restore")
    owner.request(action, restore, 303)
    require("archived and read-only" not in owner.request(root), "restore re-enabled the member")
    token = pat(owner, slug=TEMPLATE)
    folder = scratch / "template-result"
    (folder / "restored.txt").write_text("Restored repository fixture\n", encoding="utf-8")
    git(folder, token, "add", "restored.txt")
    git(folder, token, "commit", "-qm", "Push after archive restoration")
    git(folder, token, "push", "-q", "origin", "HEAD:refs/heads/main")
    git(folder, token, "fsck", "--strict")
    print("The archived member stayed read-only through verified replacement and accepted writes after restoration.")


def main():
    global ADDRESS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", default=ADDRESS, nargs="?", type=ipaddress.IPv4Address)
    parser.add_argument("--reopen", action="store_true", help="verify the same store after full shutdown")
    args = parser.parse_args()
    require(args.address.is_loopback or args.address.is_private, "isolated synthetic network")
    ADDRESS = str(args.address)
    owner = Browser()
    password = sys.stdin.readline().rstrip("\n")
    owner.login(password)
    with tempfile.TemporaryDirectory(prefix="rv-repository-lifecycle-") as temp:
        scratch = Path(temp)
        if args.reopen:
            require("Lifecycle fixture" in owner.request(REPO), "code after replacement")
            token = pat(owner, "read")
            git(scratch, token, "clone", "-q", remote(), ".")
            verify_checkout(scratch, token)
            verify_branch(scratch, token, "FETCH_HEAD^")
            fork = scratch / "fork"
            fork.mkdir()
            verify_fork(owner, fork, commits=3)
            require(REVIEW_TITLE in owner.request("/r/sandbox/pulls"), "fork PR survived application replacement")
            reopen_editor(owner, scratch)
            verify_template(owner, scratch, "feature/browser")
            restore_member(owner, scratch)
            print("The repository, access settings, journal and Git commit survived verified replacement.")
        else:
            initial(owner, scratch, password)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"Repository lifecycle fixture failed ({type(error).__name__})", file=sys.stderr)
        if isinstance(error, RuntimeError):
            print(error, file=sys.stderr)
        sys.exit(1)
