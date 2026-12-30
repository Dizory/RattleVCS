#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify native squash receipts and stock Git commits in an isolated forge."""

import argparse
import html
import ipaddress
import json
from pathlib import Path
import re
import runpy
import secrets
import sys


here = Path(__file__).parent
pull = runpy.run_path(str(here / "verify-native-pull-open.py"))
transport = runpy.run_path(str(here / "verify-native-git-scale.py"))
lifecycle = runpy.run_path(str(here / "verify-native-repository-lifecycle.py"))
Client, check, pat, value, REPO = (pull[k] for k in ("Client", "check", "pat", "value", "REPO"))
clone = transport["clone"]


def open_pull(client, target, source):
    page = client.page(f"{REPO}/compare?base={target.replace('/', '%2F')}&head={source.replace('/', '%2F')}")
    link = re.search(r'<a class="[^"]*compare-create" href="([^"]+)">', page)
    check(link, "native pull request composer")
    form = client.page(html.unescape(link[1]))
    part = re.search(r'<form class="panel compare-new".*?</form>', form, re.S)
    check(part, "pull request is pinned")
    fields = {name: value(part[0], name)
              for name in ("csrf", "source", "target", "expected_source", "expected_target")}
    return client.page(REPO + "/pulls/create", dict(fields, title="Squash acceptance", body="Test exact pins."), 303)


def confirmation(client, location):
    page = client.page(location)
    form = re.search(r'<form id="pull-squash"[^>]+>.*?</form>', page, re.S)
    check(form, "explicit squash confirmation")
    values = {name: value(form[0], name) for name in (
        "csrf", "slug", "id", "expected_source", "expected_target", "expected_ancestor", "expected_tree",
    )}
    if 'name="revision"' in form[0]:
        values["revision"] = value(form[0], "revision")
    return values


def approval(owner, location):
    username = "squash-reviewer"
    password = secrets.token_hex(24)
    form_fields = lifecycle["form_fields"]
    account = form_fields(owner.page("/settings"), "/users", "csrf", "nonce")
    owner.page("/users", dict(account, username=username, role="writer", password=password), 303)
    grant = REPO + "/settings/set"
    fields = form_fields(owner.page(REPO + "/settings"), grant, "csrf", "nonce")
    owner.page(grant, dict(fields, username=username, level="contributor"), 303)
    reviewer = Client(owner.ip)
    reviewer.page("/login", dict(username=username, password=password), 303)
    markup = pull["ReviewMarkup"](reviewer.page(location + "/files"))
    check(markup.form and markup.form.get("action") == REPO + "/pulls/comment" and markup.body,
          "eligible independent reviewer receives the approval form")
    fields = {name: markup.fields[name] for name in (
        "csrf", "slug", "id", "seen", "review_version", "source_oid", "target_oid",
    )}
    reviewer.page(REPO + "/pulls/comment", dict(fields, verdict="approve", body=""), 303)


def create_case(client, git, repo, mode):
    target = f"squash/{mode}-target"
    source = f"squash/{mode}-source"
    git("switch", "-qc", target, "origin/main")
    if mode == "diverged":
        (repo / "target-side.txt").write_text("Target-only change\n")
        git("add", "target-side.txt")
        git("commit", "-qm", "Target-side change")
    git("push", "-q", "origin", f"HEAD:refs/heads/{target}")
    old = git("rev-parse", "HEAD")
    git("switch", "-qc", source, "origin/main")
    for i in [1, 2]:
        item = f"topic-{i}.txt"
        (repo / item).write_text(f"Source change {i}\n")
        git("add", item)
        git("commit", "-qm", f"Source change {i}")
    git("push", "-q", "origin", f"HEAD:refs/heads/{source}")
    location = open_pull(client, target, source)

    if mode == "diverged":
        (repo / "reviewed-later.txt").write_text("Published as a later review version\n")
        git("add", "reviewed-later.txt")
        git("commit", "-qm", "Later reviewed source")
        git("push", "-q", "origin", f"HEAD:refs/heads/{source}")
        review = location + "/revisions/1"
    else:
        review = location
    reviewed = git("rev-parse", "HEAD")
    ancestor = git("merge-base", old, reviewed)
    tree = (git("rev-parse", f"{reviewed}^{{tree}}") if mode == "ff"
            else git("merge-tree", "--write-tree", old, reviewed))
    fields = confirmation(client, review)
    check((fields["expected_source"], fields["expected_target"], fields["expected_ancestor"], fields["expected_tree"])
          == (reviewed, old, ancestor, tree), "exact reviewed inputs agree with stock Git")
    check(fields.get("revision") == ("1" if mode == "diverged" else None), "exact review revision")
    subject = f"Squash {mode} fixture"
    fields.update(subject=subject, description="Published from the exact reviewed pair.")
    endpoint = REPO + "/pulls/squash"

    if mode == "ff":
        client.page(REPO + "/pulls/merge-commit", fields, 400)
        rules = REPO + "/rules"
        csrf = value(client.page(rules), "csrf")
        client.page(rules, dict(action="protect", csrf=csrf, branch=target,
                                version=0, approvals=1, workflow=0), 303)
        blocked = client.page(review)
        check('id="pull-squash"' not in blocked and "Protected branch" in blocked,
              "unmet branch rules hide the squash choice")
        client.page(endpoint, fields, 403)
        approval(client, location)
        fresh = confirmation(client, review)
        check(fresh == {key: fields[key] for key in fresh}, "approval restores the same reviewed plan")

    before = remote_refs(git)
    client.page(endpoint, dict(fields, csrf="q" * 43), 403)
    client.page(endpoint, dict(fields, expected_tree="9" * 40), 409)
    check(remote_refs(git) == before, "invalid approvals have no ref effect")
    check(client.page(endpoint, fields, 303) == location, "native squash publication")
    result = remote_refs(git)[target]
    check(result not in (old, reviewed), "squash created a new commit")
    check(client.page(endpoint, fields, 303) == location and remote_refs(git)[target] == result,
          "exact replay preserves the result")
    report = dict(target=target, source=source, old=old, reviewed=reviewed, tree=tree,
                  result=result, subject=subject, location=location)
    verify_git(git, report)
    if mode == "diverged":
        (repo / "after-merge.txt").write_text("Outside the merged review\n")
        git("add", "after-merge.txt")
        git("commit", "-qm", "Later source work")
        git("push", "-q", "origin", f"HEAD:refs/heads/{source}")
        report["source_tip"] = git("rev-parse", "HEAD")
        check(client.page(endpoint, fields, 303) == location, "exact replay after the source moves")
        verify_git(git, report)
    verify_review(client, report)
    return report


def remote_refs(git):
    return {name.removeprefix("refs/heads/"): oid
            for oid, name in (line.split() for line in git("ls-remote", "--heads", "origin").splitlines())}


def verify_git(git, report):
    refs = remote_refs(git)
    check(refs[report["target"]] == report["result"]
          and refs[report["source"]] == report.get("source_tip", report["reviewed"]),
          "exact target result and source ref")
    git("fetch", "-q", "origin", report["target"])
    commit = git("rev-parse", "FETCH_HEAD")
    check(commit == report["result"], "Git fetch sees the recorded result")
    view = git("log", "-1", "--format=%P|%T|%s", commit).split("|", 2)
    check(view == [report["old"], report["tree"], report["subject"]],
          "single target parent, exact tree and approved subject")
    headers = git("cat-file", "-p", commit).split("\n\n", 1)[0].splitlines()
    check(f'rattlevcs-squash-source {report["reviewed"]}' in headers, "exact reviewed source in durable Git provenance")
    git("fsck", "--strict", "--full")


def verify_review(client, report):
    location = report["location"]
    check('id="pull-state">Merged' in client.page(location), "witnessed PR remains merged")
    if "source_tip" in report:
        files = client.page(location + "/revisions/1/files")
        check("reviewed-later.txt" in files and "after-merge.txt" not in files,
              "later source work does not enter the merged review")
        client.page(location + "/revisions/2/files", status=404)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", type=ipaddress.IPv4Address)
    parser.add_argument("root", type=Path)
    parser.add_argument("--restart", action="store_true")
    args = parser.parse_args()
    check(args.ip.is_private and not args.ip.is_unspecified and not args.ip.is_link_local, "private fixture IP required")
    password = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", password), "fixture password shape")
    client = Client(str(args.ip))
    client.page("/login", {"username": "owner", "password": password}, 303)
    token = pat(client)
    report_path = args.root / "results.json"
    if args.restart:
        git = clone(client.ip, args.root / "reopened", token)
        for case in json.loads(report_path.read_text()):
            verify_git(git, case)
            verify_review(client, case)
    else:
        args.root.mkdir(mode=0o700)
        repo = args.root / "stock"
        git = clone(client.ip, repo, token)
        git("switch", "-qc", "squash/journal-fixture", "origin/main")
        for i in range(33):
            git("commit", "--allow-empty", "-qm", f"Prior publication {i + 1}")
            git("push", "-q", "origin", "HEAD:refs/heads/squash/journal-fixture")
        report_path.write_text(json.dumps([create_case(client, git, repo, mode) for mode in ("ff", "diverged")]))
    print("Stock Git verified both squash modes, strict fsck and source provenance"
          + (" after restart." if args.restart else ", including protected and revised proposals."))


if __name__ == "__main__":
    main()
