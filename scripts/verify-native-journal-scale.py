#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise more than 512 actual stock Git publications in a native fixture."""

import argparse
import json
import os
from pathlib import Path
import runpy
import statistics
import sys
import time


here = Path(__file__).parent
pull = runpy.run_path(str(here / "verify-native-pull-open.py"))
transport = runpy.run_path(str(here / "verify-native-git-scale.py"))
lifecycle = runpy.run_path(str(here / "verify-native-repository-lifecycle.py"))
squash = runpy.run_path(str(here / "verify-native-squash.py"))
check, Client, pat, REPO = (pull[k] for k in ("check", "Client", "pat", "REPO"))
BRANCH = "ledger/late"
WRITES = 520


def browser(password):
    client = Client("127.0.0.1")
    client.page("/login", {"username": "owner", "password": password}, 303)
    return client


def fast_forward(client, location):
    number = int(location.rsplit("/", 1)[1])
    endpoint, fields = pull["activity"](client.page(location), "merge", number)
    check(client.page(endpoint, fields, 303) == location, "confirmed the earlier fork contribution")


def early_fork(password, work):
    Browser = lifecycle["Browser"]
    owner, viewer = Browser(), Browser()
    owner.login(password)
    viewer_name = "journal-viewer"
    payload = lifecycle["form_fields"](owner.request("/settings"), "/users", "csrf", "nonce")
    owner.request("/users", dict(payload, username=viewer_name, role="reader", password=password), 303)
    viewer.login(password, viewer_name)
    location = lifecycle["upstream_review"](owner, viewer, viewer_name, work)
    fast_forward(browser(password), location)
    return location


def remote_tip(git):
    return git("ls-remote", "--heads", "origin", "refs/heads/main").split()[0]


def push_exact(git, commit):
    try:
        git("push", "-q", "origin", commit + ":refs/heads/main")
        return
    except RuntimeError as first:
        # A stock client may connect between native epochs. Resolve the
        # actual ref first so an interrupted response cannot duplicate work.
        until = time.monotonic() + 12
        while time.monotonic() < until:
            time.sleep(.2)
            try:
                if remote_tip(git) != commit:
                    git("push", "-q", "origin", commit + ":refs/heads/main")
                return
            except RuntimeError:
                continue
        raise first


def verify_early(client, location):
    fork = lifecycle["REVIEW_FORK"]
    card = client.page(location)
    check('id="pull-state">Merged' in card and f'Pull request from fork <a href="/r/{fork}">' in card,
          "the earlier merged review still displays its authorized fork witness")
    check("proposed.txt" in client.page(location + "/files"), "the earlier PR keeps its pinned file diff")


def late_review(client, git, repo, physical):
    git("switch", "-qc", BRANCH, "origin/main")
    (repo / "after-five-hundred.txt").write_text("Review after the old journal boundary.\n")
    git("add", "after-five-hundred.txt")
    git("commit", "-qm", "Post-boundary review")
    git("push", "-q", "origin", "HEAD:refs/heads/" + BRANCH)
    source = git("rev-parse", "HEAD")
    inode = (physical / "refs" / "heads" / BRANCH).stat().st_ino
    location = squash["open_pull"](client, "main", BRANCH)
    fields = squash["confirmation"](client, location)
    check(client.page(REPO + "/pulls/squash", dict(fields, subject="Post-boundary merge", description=""), 303) == location,
          "native squash succeeds after the old boundary")
    check(squash["remote_refs"](git)[BRANCH] == source, "squash preserves the source before deletion")
    git("push", "-q", "origin", "--delete", BRANCH)
    retained = [p for p in (physical / "refs" / "rattlevcs" / "archive").iterdir() if p.stat().st_ino == inode]
    check(len(retained) == 1 and int(retained[0].name) > 512 and retained[0].read_text().strip() == source,
          "post-boundary archive preserves the exact source reference inode")
    git("push", "-q", "origin", source + ":refs/heads/" + BRANCH, expected_failure=True)
    return location, retained[0].name


def verify_late(client, git, report, physical):
    location = report["late"]
    check('id="pull-state">Merged' in client.page(location), "post-boundary squash stays merged")
    check("after-five-hundred.txt" in client.page(location + "/files"), "post-boundary archived source still opens its PR diff")
    check(BRANCH not in squash["remote_refs"](git), "deleted branch stays withdrawn")
    check((physical / "refs" / "rattlevcs" / "archive" / report["archive"]).is_file(), "archive ref remains physically present")
    check(remote_tip(git) == report["tip"], "stock Git sees the same main tip after the handoff")
    git("fetch", "-q", "origin", "main")
    git("fsck", "--strict", "--full")


def load(phase, password, work, physical):
    client = browser(password)
    token = pat(client)
    repo = work / "seed"
    report_file = work / "journal.json"
    legacy = work / "legacy-tip"
    if phase == "legacy":
        git = transport["clone"](client.ip, work / "legacy", token)
        for index in range(8):
            git("commit", "--allow-empty", "-qm", f"Publication from previous owner {index + 1}")
            git("push", "-q", "origin", "HEAD:main")
        legacy.write_text(git("rev-parse", "HEAD"))
        print("Previous owner recorded eight ordinary publications.", flush=True)
        return
    if phase == "restart":
        report = json.loads(report_file.read_text())
        git = transport["clone"](client.ip, work / "after-restart", token)
        verify_early(client, report["early"])
        verify_late(client, git, report, physical)
        if legacy.exists():
            git("merge-base", "--is-ancestor", legacy.read_text(), "HEAD")
        print("Verified restart retained the old fork, both PRs, the deleted source and the stock Git tip.", flush=True)
        return

    location = early_fork(password, work)
    git = transport["clone"](client.ip, repo, token)
    if legacy.exists():
        git("merge-base", "--is-ancestor", legacy.read_text(), "HEAD")
    push_seconds = []
    for index in range(1, WRITES + 1):
        git("commit", "--allow-empty", "-qm", f"Publication {index} of {WRITES}")
        commit = git("rev-parse", "HEAD")
        then = time.monotonic()
        push_exact(git, commit)
        push_seconds.append(time.monotonic() - then)
        if index % 100 == 0 or index == WRITES:
            batch_size = index % 100 or 100
            batch = push_seconds[-batch_size:]
            p95 = sorted(batch)[(len(batch) * 95 + 99) // 100 - 1]
            print(f"Stock Git published {index} updates. Batch median {statistics.median(batch):.3f}s and p95 {p95:.3f}s.", flush=True)
    check(remote_tip(git) == git("rev-parse", "HEAD"), "all 520 incrementally published refs form one linear history")
    verify_early(client, location)
    late, ordinal = late_review(client, git, repo, physical)
    report = {"early": location, "late": late, "archive": ordinal, "tip": remote_tip(git)}
    verify_late(client, git, report, physical)
    report_file.write_text(json.dumps(report))
    print(f"Earlier fork review and post-boundary squash verified. The exact deleted inode is retained at ordinal {ordinal}.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["legacy", "first", "restart"])
    parser.add_argument("work", type=Path)
    parser.add_argument("physical", type=Path)
    args = parser.parse_args()
    for kind, original in (("mnt", "PARENT_MNT"), ("net", "PARENT_NET")):
        prior = os.environ.get(original)
        check(prior and prior != os.readlink(f"/proc/self/ns/{kind}"), "private mount and network namespaces required")
    load(args.phase, sys.stdin.readline().rstrip("\n"), args.work, args.physical)
