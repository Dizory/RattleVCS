#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise the actual private board, activity feed and chart in the paired fixture."""
import ipaddress
from pathlib import Path
import re
import runpy
import sys

shared = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
Client, value, check, repo = (shared[k] for k in ("Client", "value", "check", "REPO"))
board = f"{repo}/projects"
alerts = f"{repo}/notifications"
insights = f"{repo}/insights"
title = "Keep the palette <readable>"
name = "Tool path review"


def run(ip, password, reopen):
    client = Client(ip)
    client.page(board, status=404)
    client.page("/login", dict(username="owner", password=password), 303)
    page = client.page(board)
    csrf = value(page, "csrf")
    check("Issue board" in page and 'href="/r/sandbox/insights"' in page, "board navigation")
    client.page(board, status=403, site="cross-site")
    client.page(board + "?project=01", status=400)
    if not reopen:
        form = dict(action="create-project", name=name, csrf=csrf)
        client.page(board, dict(form, csrf="q" * 43), 403)
        client.page(board, dict(form, extra="1"), 400)
        check(client.page(board, form, 303) == board + "?project=1", "create new project")
        client.page(board, form, 409)
        dest = client.page(repo + "/issues/create", dict(
            slug="sandbox", csrf=csrf, title=title, description="Contrast on the printed circuit board."), 303)
        match = re.fullmatch(repo + r"/issues/([0-9]+)", dest)
        check(match, "issue created")
        number = match[1]
        check(board + "?issue=" + number in client.page(dest), "issue details link")
        client.page(board, dict(action="create-label", name="Design", color="blue", csrf=csrf), 303)
        client.page(board, dict(action="create-milestone", name="Beta", due="2032-03-21", csrf=csrf), 303)
        client.page(board, dict(action="tag", issue=number, label="1", version="0", csrf=csrf), 303)
        client.page(board, dict(action="ticket", issue=number, assignee="owner", priority="2",
                                milestone="1", version="1", csrf=csrf), 303)
        move = dict(action="move", project="1", issue=number, stage="2", version="0", csrf=csrf)
        client.page(board, dict(move, stage="8"), 400)
        check(client.page(board, move, 303).endswith(f"#card-{number}"), "card moved")
        client.page(board, move, 409)
        client.page(board, dict(action="rename-stage", project=1, stage=2, previous="@2",
                                name="Fabricating", csrf=csrf), 303)
        client.page(alerts, dict(action="watch", mode="participating", csrf=csrf), 303)
        all_events = client.page(alerts + "?tab=all")
        check("Issue moved" in all_events, "new activity recorded")
        client.page(alerts, dict(action="read-all", events=value(all_events, "events"),
                                 work=value(all_events, "work"), csrf=csrf), 303)
        project = next((row for row in re.findall(r'<article class="ws-item[^"]*">.*?</article>', all_events, re.S)
                        if "Project created" in row and name in row), "")
        check(project and value(project, "origin") == "work", "repository-scoped project event")
        client.page(alerts, dict(action="save", origin="work", seq=value(project, "seq"), csrf=csrf), 303)
    result = client.page(board + "?project=1&assignee=owner&label=1&milestone=1&q=palette")
    check(all(k in result for k in (name, "Design", "Fabricating", "Beta", "@owner", "P2",
          "Keep the palette &lt;readable&gt;")) and title not in result, "filtered board and escaping")
    check("No matching issues" in client.page(board + "?project=1&q=notapalette"),
          "empty board filter")
    check("Project created" in client.page(alerts + "?tab=saved"), "saved notification")
    check("Project created" in client.page(alerts + "?tab=saved&scope=all"), "global saved notification")
    check('value="participating" selected' in client.page(alerts), "saved subscription")
    for days in (7, 28, 90):
        chart = client.page(insights + f"?days={days}")
        figures = re.findall(r'<figure class="ws-chart">.*?</figure>', chart, re.S)
        check(len(figures) == 2 and all(fig.count("<meter ") == days for fig in figures),
              "Git and collaboration charts each cover the selected period")
        check(sum("Collaboration events" in fig for fig in figures) == 1 and
              sum('id="git-period-total"' in fig for fig in figures) == 1, "both chart sources present")
    client.page(insights + "?days=13", status=400)
    print("Workspace board, ACL boundary, assignment, labels, milestone, watch, saved event and activity passed"
          + (" after restart." if reopen else "."))


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(sys.argv[2:] in ([], ["--reopen"]), "unexpected test flags")
    pw = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", pw), "test password shape")
    run(str(ip), pw, bool(sys.argv[2:]))
