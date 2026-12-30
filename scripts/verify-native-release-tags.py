#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise virtual release tags against an isolated native forge fixture."""

import argparse
import ipaddress
from pathlib import Path
import re
import runpy
import sys


api = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
git_tools = runpy.run_path(str(Path(__file__).with_name("verify-native-git-scale.py")))
Client, check, pat, value, REPO = (api[k] for k in ("Client", "check", "pat", "value", "REPO"))
stock_git, clone, wire_post = (git_tools[k] for k in ("stock_git", "clone", "wire_post"))
BRANCH = "release/tag-qa"
STABLE = "qa-stable-tag"
PREVIEW = "qa-preview-tag"
DRAFT = "qa-draft-tag"


def tags(git, remote):
    return {name.removeprefix("refs/tags/"): oid
            for oid, name in (line.split() for line in git("ls-remote", "--tags", remote).splitlines())}


def setup(client, root, token, remote):
    repo = root / "working"
    git = clone(client.ip, repo, token)
    git("switch", "-qc", BRANCH)
    git("commit", "-qm", "Release candidate", "--allow-empty")
    pin = git("rev-parse", "HEAD")
    git("push", "-q", "origin", f"HEAD:refs/heads/{BRANCH}")
    endpoint = REPO + "/releases"
    csrf = value(client.page(endpoint + "?edit=0"), "csrf")
    for tag, channel in [(DRAFT, None), (STABLE, "stable"), (PREVIEW, "preview")]:
        fields = dict(action="draft", tag=tag, title=tag, notes="Transport acceptance",
                      pin=f"{pin}:{BRANCH}", csrf=csrf)
        edit = client.page(endpoint, fields, 303)
        number = int(edit.split("?edit=")[1])
        check(tag not in tags(git, remote), "draft tag is hidden from stock Git")
        if channel:
            publish = dict(action="publish", id=number, version=1, channel=channel, csrf=csrf)
            client.page(endpoint, publish, 303)
            client.page(endpoint, publish, 409)

    (repo / "after-release.txt").write_text("This belongs only to the new branch tip.\n")
    git("add", "after-release.txt")
    git("commit", "-qm", "Move branch after release publication")
    git("push", "-q", "origin", f"HEAD:refs/heads/{BRANCH}")
    head = git("rev-parse", "HEAD")
    check(head != pin, "branch moves after publication")

    rules = REPO + "/rules"
    rule_csrf = value(client.page(rules), "csrf")
    client.page(rules, dict(action="protect", csrf=rule_csrf, branch=BRANCH,
                            version=0, approvals=1, workflow=0), 303)
    git("commit", "-qm", "Refused protected update", "--allow-empty")
    git("push", "-q", "origin", f"HEAD:refs/heads/{BRANCH}", expected_failure=True)
    git("push", "-q", "--force", "origin", f"HEAD:refs/tags/{STABLE}", expected_failure=True)
    git("push", "-q", "origin", f":refs/tags/{PREVIEW}", expected_failure=True)
    git("push", "-q", "origin", "HEAD:refs/tags/unpublished", expected_failure=True)
    missing = git("rev-parse", "HEAD")
    request = f"0032want {missing}\n00000009done\n".encode("ascii")
    check(wire_post(client.ip, token, "upload", request)[0] != 200, "unadvertised commit cannot be wanted")
    (root / "expected").write_text(f"{pin}\n{head}\n")


def verify(client, root, token, remote, restart):
    pin, head = (root / "expected").read_text().splitlines()
    label = "reopened" if restart else "first"
    folder = root / f"tag-{label}"
    folder.mkdir()
    git = stock_git(folder, token)
    current = tags(git, remote)
    check(current.get(STABLE) == current.get(PREVIEW) == pin and DRAFT not in current
          and "unpublished" not in current, "only published tags keep the original pin")
    check(git("ls-remote", "--heads", remote, BRANCH).split()[0] == head, "protected branch retains its exact tip")
    check(all(line.split()[0] != pin for line in git("ls-remote", "--heads", remote).splitlines()),
          "release pin can only be wanted through its advertised tag")
    git("clone", "-q", "--branch", STABLE, "--single-branch", remote, ".")
    check(git("rev-parse", "HEAD") == pin and not (folder / "after-release.txt").exists(),
          "stock clone by tag checks out the pinned historical bytes")
    git("fsck", "--strict", "--full")

    fresh = root / f"fetch-{label}"
    fresh.mkdir()
    git = stock_git(fresh, token)
    git("init", "-q")
    git("fetch", "-q", "--no-tags", remote, f"refs/tags/{PREVIEW}:refs/tags/{PREVIEW}")
    check(git("rev-parse", f"refs/tags/{PREVIEW}") == pin, "stock fetch requests the preview pin")
    git("fsck", "--strict", "--full")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", type=ipaddress.IPv4Address)
    parser.add_argument("root", type=Path)
    parser.add_argument("--restart", action="store_true")
    args = parser.parse_args()
    check(args.ip.is_private and not args.ip.is_unspecified and not args.ip.is_link_local, "private fixture IP required")
    client = Client(str(args.ip))
    password = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", password), "fixture password shape")
    client.page("/login", {"username": "owner", "password": password}, 303)
    token = pat(client)
    remote = f"http://{args.ip}:18081/git/sandbox.git"
    if not args.restart:
        args.root.mkdir(mode=0o700)
        setup(client, args.root, token, remote)
    verify(client, args.root, token, remote, args.restart)
    print("Stock Git clone, fetch and strict fsck verified immutable release pins"
          + (" after restart." if args.restart else ", with draft visibility and write refusals checked."))


if __name__ == "__main__":
    main()
