#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Opt-in extensions applied to real issue events under the owner gate."""
import ipaddress
from pathlib import Path
import re
import runpy
import sys
import time

collab = runpy.run_path(str(Path(__file__).with_name("verify-native-collaboration.py")))
check, value, repo = (collab[x] for x in ("check", "value", "REPO"))
apps, board, issues = (repo + "/" + s for s in ["extensions", "projects", "issues"])


def create(client, subject):
    route = issues + "/create"
    form = collab["form"](client.page(issues), route)
    return client.page(route, dict(form, title=subject, description="Details stay private."), 303)


def capture(owner, project, issue, column):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        page = owner.page(board + "?project=" + project)
        item = re.search(r'<li id="card-' + issue.split("/")[-1] + r'".*?</li>', page, re.S)
        if item and f'value="{column}" selected' in item[0]:
            return item[0]
        time.sleep(.2)
    raise AssertionError("event did not produce the expected project column")


def run(owner, reopen):
    ui = owner.page(apps)
    check(all(x in ui for x in ["Auto-label", "Project intake", "Milestone planner"]), "extension catalogue")
    csrf = value(owner.page(board), "csrf")
    if not reopen:
        owner.page(board, dict(csrf=csrf, action="create-project", name="Routing project"), 303)
        owner.page(board, dict(csrf=csrf, action="create-label", name="AutoReview", color="blue"), 303)
        owner.page(board, dict(csrf=csrf, action="create-milestone", name="New cycle", due=""), 303)
        prior = create(owner, "Before installation")
        ui = owner.page(apps)

    def form(app, name, **extra):
        select = re.search(r'<option value="(\d+)"[^>]*>' + name + '</option>', ui)
        check(select, "scoped target for " + app)
        return dict(csrf=csrf, action="install", app=app, target=select[1], version=0,
                    read=1, write=app, keyword="", **extra)
    project = form("board", "Routing project", state=1)
    target = project["target"]
    if reopen:
        check("Actions completed 4" in ui and "Actions completed 2" in ui, "persistent app state")
        check(ui.count(">Installed<") == 2, "only active grants survived")
        issue = create(owner, "Reopened instance")
        row = capture(owner, target, issue, 1)
        check("New cycle" in row and "AutoReview" not in row, "removed app remains inactive after restart")
        for app in ("board", "milestones"):
            owner.page(apps, dict(csrf=csrf, action="remove", app=app, version=1), 303)
        check("Installed" not in owner.page(apps), "revoked all grants")
        print("Verified extension permissions, event cursors and uninstall across process replacement.")
        return
    labels = dict(form("labels", "AutoReview"), keyword="СРОЧНО")
    milestone = form("milestones", "New cycle")
    peer = collab["account"](owner, "extension-member", "writer", "contributor")
    check("Milestone planner" in peer.page(apps) and 'name="write"' not in peer.page(apps), "catalogue visible, admin controls private")
    peer.page(apps, dict(labels, csrf=value(peer.page(board), "csrf")), 403)
    owner.page(apps, dict(labels, csrf="q" * 43), 403)
    owner.page(apps, dict(labels, read=0), 403)
    owner.page(apps, dict(labels, write="board"), 403)
    owner.page(apps, dict(labels, state=1), 403)
    owner.page(apps, dict(labels, target=9999), 400)
    for install in [labels, project, milestone]:
        owner.page(apps, install, 303)
        owner.page(apps, install, 409)
    issue = create(peer, "Срочно проверить исходники")
    first = capture(owner, target, issue, 1)
    check("AutoReview" in first and "New cycle" in first, "scoped title match and milestone")
    check('id="card-' + prior.split("/")[-1] + '"' not in owner.page(board + "?project=" + target),
          "no history replay on installation")
    for action, column in [("close", 4), ("reopen", 1)]:
        endpoint = issues + "/" + action
        owner.page(endpoint, collab["form"](owner.page(issue), endpoint, "id"), 303)
        capture(owner, target, issue, column)
    owner.page(apps, dict(labels, action="update", version=1, keyword="different"), 303)
    other = create(owner, "Срочно посмотреть ещё раз")
    check("AutoReview" not in capture(owner, target, other, 1), "updated title filter")
    owner.page(apps, dict(csrf=csrf, action="remove", app="labels", version=2), 303)
    check("AutoReview" in capture(owner, target, issue, 1), "removal preserves existing issue metadata")
    print("Catalogue, installer ACL, scope validation, event routing, board movement and revocation passed.")


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(sys.argv[2:] in ([], ["--reopen"]), "unexpected test flags")
    pw = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", pw), "test password shape")
    run(collab["login"](str(ip), "owner", pw), bool(sys.argv[2:]))
