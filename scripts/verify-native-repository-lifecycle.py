#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise live private repository creation on an isolated synthetic owner."""

import argparse
import base64
import html
import http.client
from http.cookies import SimpleCookie
import ipaddress
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlencode


HOST = "forge.example.org"
SLUG = "fresh-repo"
REPO = f"/r/{SLUG}"
FORK = "fresh-fork"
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
        value = re.search(r'name="' + re.escape(name) + r'" value="([^"]*)"', form[0])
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


def initial(owner, scratch):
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


def verify_checkout(scratch, token, *, user="owner"):
    refs = git(scratch, token, "ls-remote", "--heads", remote(), "refs/heads/main", user=user)
    require(refs.endswith("\trefs/heads/main"), "advertised main ref")
    git(scratch, token, "fetch", "-q", remote(), "main", user=user)
    require(git(scratch, token, "show", "FETCH_HEAD:README.md") == "# Lifecycle fixture", "fetched content")
    git(scratch, token, "fsck", "--strict")


def verify_branch(scratch, token):
    expected = git(scratch, token, "rev-parse", "FETCH_HEAD")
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


def verify_fork(owner, scratch):
    fork = owner.request(f"/r/{FORK}")
    require("Forked from" in fork and f'href="{REPO}"' in fork, "visible protected fork relationship")
    token = pat(owner, "read", FORK)
    source_token = pat(owner, "read")
    expected = git(scratch, source_token, "ls-remote", "--heads", remote(), "main")
    require(git(scratch, token, "ls-remote", "--heads", remote(FORK)) == expected, "fork copied exactly main")
    git(scratch, token, "clone", "-q", remote(FORK), ".")
    require(git(scratch, token, "rev-list", "--count", "HEAD") == "2", "fork preserved complete ancestry")
    require(git(scratch, token, "show", "HEAD^:README.md") == "# Lifecycle fixture", "fork preserved the initial tree")
    git(scratch, token, "fsck", "--strict")
    git(scratch, token, "ls-remote", remote(), allowed=False)


def main():
    global ADDRESS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", default=ADDRESS, nargs="?", type=ipaddress.IPv4Address)
    parser.add_argument("--reopen", action="store_true", help="verify the same store after full shutdown")
    args = parser.parse_args()
    require(args.address.is_loopback or args.address.is_private, "isolated synthetic network")
    ADDRESS = str(args.address)
    owner = Browser()
    owner.login(sys.stdin.readline().rstrip("\n"))
    with tempfile.TemporaryDirectory(prefix="rv-repository-lifecycle-") as temp:
        scratch = Path(temp)
        if args.reopen:
            require("Lifecycle fixture" in owner.request(REPO), "code after replacement")
            token = pat(owner, "read")
            git(scratch, token, "clone", "-q", remote(), ".")
            verify_checkout(scratch, token)
            verify_branch(scratch, token)
            fork = scratch / "fork"
            fork.mkdir()
            verify_fork(owner, fork)
            print("The repository, access settings, journal and Git commit survived verified replacement.")
        else:
            initial(owner, scratch)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"Repository lifecycle fixture failed ({type(error).__name__})", file=sys.stderr)
        if isinstance(error, RuntimeError):
            print(error, file=sys.stderr)
        sys.exit(1)
