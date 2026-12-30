#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Import a local RattleVCS HEAD bundle through a disposable native pair."""

import argparse
import base64
import html
from html.parser import HTMLParser
import ipaddress
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from urllib.parse import urlencode


account = runpy.run_path(str(Path(__file__).with_name("verify-native-account.py")))
Browser, form, require = (account[name] for name in ("Browser", "form", "require"))
SLUG = "rattlevcs-import-fixture"
REPO = "/r/" + SLUG
WIZARD = REPO + "/import"
CREATE = "/repos/new"
BEGIN = CREATE + "?import"
HOST = "forge.example.org"


def git(folder, *args, token=None, accepted=True):
    settings = [("protocol.version", "0")]
    if token:
        authorization = base64.b64encode(f"owner:{token}".encode()).decode()
        settings.extend([
            ("http.extraHeader", "Authorization: Basic " + authorization),
            ("http.extraHeader", "Host: " + HOST),
            ("http.extraHeader", "X-Forwarded-Proto: https"),
        ])
    env = {
        "HOME": str(folder), "PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": str(len(settings)),
    }
    for i, (key, value) in enumerate(settings):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    result = subprocess.run(["git", *args], cwd=folder, env=env, capture_output=True, timeout=100, text=True)
    if (result.returncode == 0) != accepted:
        diagnostic = result.stderr.strip()
        if token:
            diagnostic = diagnostic.replace(token, "[redacted]").replace(authorization, "[redacted]")
        raise RuntimeError(f"Git {args[0]} returned {result.returncode}\n{diagnostic[-1500:]}")
    return result.stdout.strip()


def issue_pat(owner, scope):
    path = REPO + "/tokens"
    data = form(owner.page(path), path + "/issue", "csrf", "nonce")
    page = owner.page(path + "/issue", dict(data, scope=scope, days="1", label="Native import fixture"))
    receipt = re.search(r'<code id="pat-secret">(rvp_[A-Za-z0-9_-]{43})</code>', page)
    require(receipt, "issued a scoped test Git token")
    return receipt[1]


class VisibleText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def browser_checks(owner, source, tip):
    wizard = owner.page(WIZARD)
    require('id="repository-import-result"' in wizard and tip in wizard
            and '"' + REPO + '?branch=main"' in wizard and "git push" not in wizard,
            "import wizard shows the published commit and links to main")
    source_subject = git(source, "log", "-1", "--format=%s")
    commits = git(source, "log", "-2", "--first-parent", "--format=%H").splitlines()
    code = owner.page(REPO + "?branch=main")
    require('id="readme"' in code and "README.md" in code, "native Code renders the imported README")
    require(source_subject in html.unescape(code) and all(oid in code for oid in commits),
            "native Code shows the source commit and its first parent")
    history_link = re.search(r'href="(' + re.escape(REPO + "/commit/" + tip) + r'\?[^"<>]+)"', code)
    require(history_link and source_subject in html.unescape(owner.page(html.unescape(history_link[1]))),
            "native commit history opens the imported revision")
    cargo = owner.page(REPO + "?" + urlencode({"branch": "main", "path": "rust/Cargo.toml"}))
    text = VisibleText()
    text.feed(cargo)
    require("Cargo.toml" in cargo and "[workspace]" in "".join(text.parts), "native file view opens imported Rust code")


def first_import(owner, source, tip, remote):
    require(f'href="{BEGIN}"' in owner.page("/") and f'href="{BEGIN}"' in owner.page(CREATE),
            "import is discoverable in the catalogue and creation wizard")
    owner.locale = "ru"
    require("Импорт репозитория" in owner.page(BEGIN), "Russian import wizard")
    owner.locale = "en"
    data = dict(form(owner.page(BEGIN), CREATE, "csrf", "nonce"), slug=SLUG)
    owner.page(CREATE, dict(data, slug="../forbidden"), 400)
    owner.page(CREATE, dict(data, csrf="Z" * 43), 403)
    data = dict(form(owner.page(BEGIN), CREATE, "csrf", "nonce"), slug=SLUG)
    require(owner.page(CREATE, data, 303) == WIZARD, "empty destination redirects to the import wizard")
    require(owner.page(CREATE, data, 409), "the form cannot create a second destination")
    Browser(owner.address).page(WIZARD, status=404)
    wizard = owner.page(WIZARD)
    require(f'href="{REPO}/tokens"' in wizard and f'https://{HOST}/git/{SLUG}.git' in wizard
            and "HEAD:refs/heads/main" in wizard and "git push --no-follow-tags" in wizard
            and "Check import status" in wizard and "Branch main is available" not in wizard,
            "empty destination provides token link, push command and status check")
    reader = issue_pat(owner, "read")
    require(not git(source, "ls-remote", remote, token=reader), "destination starts with no refs")
    git(source, "push", "--no-follow-tags", remote, "HEAD:refs/heads/main", token=reader, accepted=False)
    writer = issue_pat(owner, "write")
    git(source, "push", "--no-follow-tags", remote, "HEAD:refs/heads/main", token=writer)
    require(git(source, "ls-remote", "--heads", remote, token=reader) == f"{tip}\trefs/heads/main"
            and not git(source, "ls-remote", "--tags", remote, token=reader), "exactly the source HEAD is published as main")
    return reader


def verify(owner, area, bundle, reopen):
    source = area / "source"
    checkout = area / "by-git"
    git(area, "clone", "--quiet", "--no-tags", str(bundle), str(source))
    tip = git(source, "rev-parse", "HEAD")
    history = git(source, "rev-list", "--count", "HEAD")
    require(history.isdigit() and int(history) > 1, "bundle contains a history beyond the tip")
    remote = f"http://{owner.address}:18081/git/{SLUG}.git"
    token = issue_pat(owner, "read") if reopen else first_import(owner, source, tip, remote)
    git(area, "clone", "--quiet", "--no-tags", "--branch", "main", remote, str(checkout), token=token)
    git(checkout, "fsck", "--full", "--strict")
    require(git(checkout, "rev-parse", "HEAD") == tip and git(checkout, "rev-list", "--count", "HEAD") == history,
            "stock clone preserved the source HEAD and full reachable history")
    browser_checks(owner, source, tip)
    print(f"Verified {'reopened' if reopen else 'imported'} source {tip} with {history} reachable commits, stock clone/fsck, and native README, history and file.",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    require(args.address.is_private and args.bundle.is_file(), "use a private test address and a local bundle file")
    bootstrap = sys.stdin.readline().rstrip("\r\n")
    require(re.fullmatch(r"[a-f0-9]{64}", bootstrap), "synthetic bootstrap input")
    owner = Browser(str(args.address))
    owner.login("owner", bootstrap)
    with tempfile.TemporaryDirectory(prefix="rv-import-") as temp:
        verify(owner, Path(temp), args.bundle.resolve(), args.reopen)


if __name__ == "__main__":
    main()
