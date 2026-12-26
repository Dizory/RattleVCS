#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Disposable .29 data for the native browser tests. No deployed stores."""
import os
from pathlib import Path
import secrets
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forge_auth import Store
from forge_discussions import DiscussionStore
from forge_issues import IssueStore


def collaboration(root: Path) -> None:
    store = Store(root / "auth")
    password = secrets.token_urlsafe(32)
    store.bootstrap("owner", password)
    store.register_repo("sample")
    owner = store.login("owner", password)
    issues = IssueStore(store)
    issue = issues.create("sample", actor=owner, title="Rust <test>", body="safe issue")
    issues.comment("sample", issue["number"], "test comment", actor=owner)
    discussions = DiscussionStore(store)
    category = discussions.create_category("sample", actor=owner, name="Questions", kind="qa")
    args = {"actor": owner, "category_number": category["number"]}
    topic = discussions.create_topic("sample", title="Question", body="visible", **args)
    number = topic["number"]
    discussions.reply("sample", number, "visible answer", actor=owner)
    hidden = "private hidden payload"
    reply = discussions.reply("sample", number, hidden, actor=owner)
    discussions.hide_reply("sample", number, reply["number"], actor=owner, reason="test")
    topic = discussions.create_topic("sample", title=hidden, body=hidden, **args)
    discussions.hide_topic("sample", topic["number"], actor=owner, reason="test")


def repositories(root: Path) -> None:
    # Ignore ambient Git overrides, credentials, hooks and user configuration.
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
           "GIT_ALLOW_PROTOCOL": "file", "LC_ALL": "C.UTF-8"}

    def git(directory: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(directory), *args], env=env, check=True)

    init = ("init", "-q", "--template=", "--initial-branch=main", "--object-format=sha1")
    for name in ("unborn.git", "code.git"):
        bare = root / name
        bare.mkdir(mode=0o700)
        git(bare, *init, "--bare")
        # Exact registered layout expected by rv-git, independent of Git defaults.
        (bare / "config").write_bytes(
            b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"
        )
        (bare / ".rv-forge-registration").write_bytes(b"rv-native-browser-qa\n")
    source = root / "source"
    (source / "src").mkdir(parents=True)
    git(source, *init)
    (source / "src/деталь.rs").write_text("проверка <script>\n", encoding="utf-8")
    git(source, "add", "src")
    git(source, "-c", "user.name=Browser QA", "-c", "user.email=qa@example.invalid",
        "commit", "-qm", "test commit")
    git(source, "branch", "topic")
    git(source, "push", "-q", str(root / "code.git"), "main", "topic")


if __name__ == "__main__":
    root = Path(sys.argv[1]).absolute()
    root.mkdir(mode=0o700)  # Refuse to reuse any previous directory.
    collaboration(root)
    repositories(root)
