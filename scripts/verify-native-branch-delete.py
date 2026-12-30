#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify native branch deletion, archived reviews and stock Git isolation."""

import argparse
import ipaddress
import json
from pathlib import Path
import re
import runpy
import sys


here = Path(__file__).parent
pull = runpy.run_path(str(here / "verify-native-pull-open.py"))
squash = runpy.run_path(str(here / "verify-native-squash.py"))
transport = runpy.run_path(str(here / "verify-native-git-scale.py"))
Client, check, pat, value, REPO = (pull[k] for k in ("Client", "check", "pat", "value", "REPO"))
open_pull, confirmation, heads = (squash[k] for k in ("open_pull", "confirmation", "remote_refs"))
clone, wire_post = (transport[k] for k in ("clone", "wire_post"))


def create_branch(git, repo, name, filename=None, start="origin/main"):
    git("switch", "-qc", name, start)
    if filename:
        (repo / filename).write_text(f"Content of {name}\n")
        git("add", filename)
    git("commit", "--allow-empty", "-qm", f"Fixture for {name}")
    git("push", "-q", "origin", f"HEAD:refs/heads/{name}")
    return git("rev-parse", "HEAD")


def removal_form(client, branch):
    page = client.page(REPO + "?branch=" + branch.replace("/", "%2F"))
    form = re.search(r'<form [^>]+ action="' + REPO + r'/branches/delete">.*?</form>', page, re.S)
    check(form, "live branch offers a separate pinned deletion form")
    return {name: value(form[0], name) for name in ("csrf", "branch", "expected")}


def inode(path):
    attrs = path.stat()
    return [attrs.st_dev, attrs.st_ino]


def verify_archive(repo, branch, tip, old):
    if repo is None:
        return
    check(not (repo / "refs" / "heads" / branch).exists(), "ordinary ref has no physical leaf")
    matches = [ref for ref in (repo / "refs/rattlevcs/archive").iterdir()
               if ref.read_text() == tip + "\n" and inode(ref) == old]
    check(len(matches) == 1, "single private retention ref holds the original physical inode")


def fixture(client, token, git, repo, physical):
    endpoint = REPO + "/branches/delete"
    web_branch = "delete/web"
    web_tip = create_branch(git, repo, web_branch, "web-unique.txt")
    web_inode = inode(physical / "refs/heads" / web_branch) if physical else None
    web = open_pull(client, "main", web_branch)
    form = removal_form(client, web_branch)
    check(form["branch"] == web_branch and form["expected"] == web_tip, "deletion confirms the old ref")
    client.page(endpoint, dict(form, csrf="x" * 43), 403)
    client.page(endpoint, form, 400, origin="https://other.example.org")
    client.page(endpoint, form, 409)
    git("push", "-q", "origin", "--delete", web_branch, expected_failure=True)
    check(heads(git)[web_branch] == web_tip, "cannot delete the source of an open pull request")
    old_oid = web_tip
    deletion = f"{old_oid} {'0' * 40} refs/heads/{web_branch}\0report-status\n"
    malformed = (f"{len(deletion) + 4:04x}{deletion}0000").encode("ascii") + b"PACK garbage"
    check(wire_post(client.ip, token, "receive", malformed)[0] != 200, "deletion rejects a trailing pack")
    fields = confirmation(client, web)
    client.page(REPO + "/pulls/squash", dict(fields, subject="Publish web review", description=""), 303)
    client.page(endpoint, dict(form, expected="9" * 40), 409)
    check(client.page(endpoint, form, 303) == REPO, "browser confirms durable deletion")
    verify_archive(physical, web_branch, web_tip, web_inode)

    target = "delete/closed-target"
    source = "delete/closed-source"
    target_tip = create_branch(git, repo, target, "closed-target.txt")
    source_tip = create_branch(git, repo, source, "closed-source.txt")
    target_inode = inode(physical / "refs/heads" / target) if physical else None
    source_inode = inode(physical / "refs/heads" / source) if physical else None
    closed = open_pull(client, target, source)
    git("push", "-q", "origin", "--delete", target, expected_failure=True)
    close, fields = pull["activity"](client.page(closed), "close", int(closed.rsplit("/", 1)[1]))
    client.page(close, fields, 303)
    git("push", "-q", "origin", "--delete", target)
    git("push", "-q", "origin", "--delete", source)
    verify_archive(physical, target, target_tip, target_inode)
    verify_archive(physical, source, source_tip, source_inode)
    git("push", "-q", "origin", f"{source_tip}:refs/heads/{source}", expected_failure=True)

    protect = "delete/protected"
    guarded = create_branch(git, repo, protect)
    rules = REPO + "/rules"
    client.page(rules, dict(action="protect", csrf=value(client.page(rules), "csrf"), branch=protect,
                            version=0, approvals=1, workflow=0), 303)
    main = heads(git)["main"]
    git("push", "-q", "origin", "--delete", "main", expected_failure=True)
    git("push", "-q", "origin", "--delete", protect, expected_failure=True)
    client.page(endpoint, removal_form(client, protect), 409)
    internal = "fork-incoming/import-check"
    internal_tip = create_branch(git, repo, internal)
    git("push", "-q", "origin", "--delete", internal, expected_failure=True)

    release = "delete/released"
    release_tip = create_branch(git, repo, release, "retained-release.txt")
    releases = REPO + "/releases"
    csrf = value(client.page(releases + "?edit=0"), "csrf")
    draft = client.page(releases, dict(csrf=csrf, action="draft", tag="deletion-proof", title="Deletion proof",
                                     notes="Published from a pinned branch", pin=f"{release_tip}:{release}"), 303)
    client.page(releases, dict(csrf=csrf, action="publish", id=draft.rsplit("=", 1)[1], version=1, channel="stable"), 303)
    git("push", "-q", "origin", "--delete", release, expected_failure=True)
    client.page(endpoint, removal_form(client, release), 409)
    check(git("ls-remote", "--tags", "origin", "deletion-proof").split()[0] == release_tip, "published tag is preserved")

    fixed = {"main": main, protect: guarded, internal: internal_tip, release: release_tip}
    if "packed-base" in heads(git):
        fixed["packed-base"] = heads(git)["packed-base"]
        fixed["packed-shadow"] = create_branch(git, repo, "packed-shadow", start="origin/packed-shadow")
        for branch in ("packed-base", "packed-shadow"):
            git("push", "-q", "origin", "--delete", branch, expected_failure=True)
            client.page(endpoint, removal_form(client, branch), 409)
    return dict(web=web, closed=closed, fixed=fixed, deleted={web_branch: [web_tip, web_inode],
                target: [target_tip, target_inode], source: [source_tip, source_inode]})


def verify(client, token, git, report, physical):
    refs = heads(git)
    check(all(refs.get(branch) == oid for branch, oid in report["fixed"].items()), "protected refs remain pinned")
    check("refs/rattlevcs/" not in git("ls-remote", "origin"), "retention refs are never advertised")
    for branch, (old, witness) in report["deleted"].items():
        check(branch not in refs, "deleted branch is absent from advertised heads")
        verify_archive(physical, branch, old, witness)
        request = f"0032want {old}\n00000009done\n".encode("ascii")
        check(wire_post(client.ip, token, "upload", request)[0] != 200, "even a known archived tip is not a public want")
    check("web-unique.txt" in client.page(report["web"] + "/files"), "squashed review reads its deleted source")
    check("closed-source.txt" in client.page(report["closed"] + "/files"), "closed review reads two deleted branches")
    check("Fixture for delete/closed-source" in client.page(report["closed"] + "/commits"), "closed commits remain readable")
    git("fsck", "--strict", "--full")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", type=ipaddress.IPv4Address)
    parser.add_argument("root", type=Path)
    parser.add_argument("--restart", action="store_true")
    parser.add_argument("--witness-dir", type=Path)
    args = parser.parse_args()
    check(args.ip.is_private and not args.ip.is_unspecified and not args.ip.is_link_local, "private fixture IP required")
    password = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", password), "fixture password shape")
    client = Client(str(args.ip))
    client.page("/login", {"username": "owner", "password": password}, 303)
    token = pat(client)
    report_file = args.root / "results.json"
    if args.restart:
        git = clone(client.ip, args.root / "reopened", token)
        report = json.loads(report_file.read_text())
    else:
        args.root.mkdir(mode=0o700)
        repo = args.root / "author"
        git = clone(client.ip, repo, token)
        report = fixture(client, token, git, repo, args.witness_dir)
        report_file.write_text(json.dumps(report))
    verify(client, token, git, report, args.witness_dir)
    print("Stock Git and browser deletion preserve archived reviews, guard refs and hide retention objects"
          + (" after restart." if args.restart else ", with strict fsck and inode witnesses."))


if __name__ == "__main__":
    main()
