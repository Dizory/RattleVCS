#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Synthetic paired instance only. Enforce workflow results and approvals on stock Git and web."""
from pathlib import Path
import ipaddress
import re
import runpy
import secrets
import sys
import tempfile

api = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
life = runpy.run_path(str(Path(__file__).with_name("verify-native-repository-lifecycle.py")))
download = runpy.run_path(str(Path(__file__).with_name("verify-native-release.py")))["download"]
Client, value, check, repo = (api[k] for k in ("Client", "value", "check", "REPO"))
actions, rules = repo + "/actions", repo + "/rules"


def run(client, reopen):
    history = client.page(actions)
    if reopen:
        check("Source gate" in history and "checks/base" in client.page(rules), "durable workflow and rule")
        check("Passed" in client.page(actions + "?run=5"), "success on protected publication retained")
        print("Workflow history and protected branch survived replacement.")
        return

    csrf = value(client.page(actions + "?edit=0"), "csrf")
    definition = dict(csrf=csrf, action="define", id=0, version=0, name="Source gate",
                      trigger="*", enabled=1, script="require ci.txt\ncontains ci.txt :: tested")
    client.page(actions, dict(definition, script="run exit 0"), 400)
    client.page(actions, dict(definition, csrf="q" * 43), 403)
    client.page(actions, definition, 303)
    client.page(actions, definition, 409)
    first = client.page(actions)
    main = re.search(r'<option value="([a-f0-9]{40}:main)"', first)[1]
    command = dict(csrf=csrf, action="run", id=1, version=1, pin=main)
    client.page(actions, dict(command, pin="f" * 40 + ":main"), 409)
    location = client.page(actions, command, 303)
    check("file is missing" in client.page(location), "manual failure reported")
    report = download(client, actions + "?download=1", "text/plain; charset=utf-8")
    check(b"FAIL" in report and b"failure" in report, "report export")

    token = api["pat"](client)
    with tempfile.TemporaryDirectory() as tmp:
        git = api["git_client"](client.ip, token, tmp)
        path = Path(tmp) / "ci.txt"
        path.write_text("pending\n", encoding="utf-8")
        git("add", "ci.txt")
        git("commit", "-m", "Prepare a check")
        git("push", "origin", "HEAD:refs/heads/checks/base")
        base = git("rev-parse", "HEAD")
        check("text assertion failed" in client.page(actions + "?run=2"), "push event tested pinned input")
        protect = dict(csrf=csrf, action="protect", branch="checks/base", version=0, approvals=1, workflow=1)
        client.page(rules, protect, 303)
        client.page(rules, protect, 409)
        path.write_text("tested\n", encoding="utf-8")
        git("commit", "-am", "Satisfy a check")
        tip = git("rev-parse", "HEAD")
        life["git"](tmp, token, "push", "origin", "HEAD:refs/heads/checks/base", allowed=False)
        check(git("ls-remote", "--heads", "origin", "checks/base").startswith(base), "protected tip intact")
        git("push", "origin", "HEAD:refs/heads/checks/change")
        check("Passed" in client.page(actions + "?run=3"), "successful push check")
        create = dict(csrf=csrf, source="checks/change", target="checks/base",
                      expected_source=tip, expected_target=base, title="Approved and checked", body="")
        pr = client.page(repo + "/pulls/create", create, 303)
        number = int(pr.split("/")[-1])
        card = client.page(pr)
        check("Review required" in card and 'id="pull-merge"' not in card, "unmet rule hides confirmation")
        endpoint = repo + "/pulls/merge"
        merge = dict(csrf=csrf, slug="sandbox", id=str(number), expected_source=tip, expected_target=base)
        client.page(endpoint, merge, 403)

        # A writer who did not author the pull is eligible. Stale reviews
        # and a failed check must each independently prevent publication.
        password = secrets.token_hex(24)
        reviewer = "checks-writer"
        account = life["form_fields"](client.page("/settings"), "/users", "csrf", "nonce")
        client.page("/users", dict(account, username=reviewer, role="writer", password=password), 303)
        grant = repo + "/settings/set"
        fields = life["form_fields"](client.page(repo + "/settings"), grant, "csrf", "nonce")
        client.page(grant, dict(fields, username=reviewer, level="contributor"), 303)
        other = Client(client.ip)
        other.page("/login", dict(username=reviewer, password=password), 303)
        fields = api["ReviewMarkup"](other.page(pr + "/files")).fields
        check("csrf" in fields, "eligible contributor can review after fork, editor and branch activity")
        other.page(actions, dict(definition, csrf=fields["csrf"]), 403)
        other.page(rules, dict(protect, csrf=fields["csrf"], version=1), 403)
        other.page(repo + "/pulls/comment", dict(fields, verdict="approve", body=""), 303)
        updated = dict(definition, script="require ci.txt\ntext ci.txt", id=1, version=1)
        client.page(actions, updated, 303)
        client.page(actions, dict(updated, enabled=0, version=2), 409)
        check("Waiting for a run" in client.page(pr), "previous workflow version cannot satisfy a requirement")
        client.page(endpoint, merge, 403)
        client.page(actions, dict(command, pin=tip + ":checks/change", version=2), 303)
        endpoint, merge = api["activity"](client.page(pr), "merge", number)
        client.page(endpoint, merge, 303)
        check(git("ls-remote", "--heads", "origin", "checks/base").startswith(tip), "only reviewed tip landed")
        check("Passed" in client.page(actions + "?run=5"), "post-merge trigger")
        retry = dict(csrf=csrf, action="retry", id=1, version=2, run=5)
        client.page(actions, dict(retry, run=3), 409)
        client.page(actions, retry, 303)
        check("Re-run" in client.page(actions + "?run=6"), "repeat with same definition and source")
    print("Push, manual and replay checks, change invalidation, review gate and protected merge passed.")


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(sys.argv[2:] in ([], ["--reopen"]), "unexpected test flags")
    pw = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", pw), "test password shape")
    client = Client(str(ip))
    client.page("/login", dict(username="owner", password=pw), 303)
    run(client, bool(sys.argv[2:]))
