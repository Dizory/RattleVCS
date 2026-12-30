#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify the Projects controls embedded on Issues in a disposable paired owner."""
import argparse
from pathlib import Path
import re
import runpy
import sys


ROOT = Path(__file__).parent
COLLAB = runpy.run_path(str(ROOT / "verify-native-collaboration.py"))
LIFE = runpy.run_path(str(ROOT / "verify-native-repository-lifecycle.py"))
REPO = COLLAB["REPO"]
ISSUES = REPO + "/issues"
PROJECTS = REPO + "/projects"
IP = "127.0.0.1"
check = COLLAB["check"]


def project_form(page, action, *keys, board=None):
    forms = re.findall(r'<form [^>]*action="' + re.escape(PROJECTS) + r'"[^>]*>.*?</form>', page, re.S)
    selected = [f for f in forms if 'name="action" value="' + action + '"' in f]
    if board is not None:
        selected = [f for f in selected if f'name="project" value="{board}"' in f]
    check(len(selected) == 1, "unique Projects form for " + action)
    return {key: COLLAB["value"](selected[0], key) for key in ("csrf", "action", *keys)}


def create_issue(owner, title):
    path = ISSUES + "/create"
    fields = COLLAB["form"](owner.page(ISSUES), path)
    return owner.page(path, dict(fields, title=title, description="- [x] Plan\n- [ ] Verify"), 303)


def ticket(page):
    return project_form(page, "ticket", "project", "issue", "version", "from")


def assignment(client, issue, user, milestone="0", priority="2"):
    data = ticket(client.page(issue))
    result = client.page(PROJECTS, dict(data, assignee=user, milestone=milestone, priority=priority), 303)
    check(result == issue + "#issue-projects", "assignment returns directly to issue metadata")
    return data


def archive(owner, action):
    path = REPO + "/settings/archive"
    row = re.search(r'<form [^>]*action="' + re.escape(path) + r'"[^>]*>.*?</form>', owner.page(REPO + "/settings"), re.S)
    check(row, "repository archive controls")
    fields = {k: COLLAB["value"](row[0], k) for k in ("csrf", "version", "action")}
    check(fields["action"] == action, "repository archive state")
    owner.page(path, fields, 303)


def initial(owner, state):
    writer = COLLAB["account"](owner, "issue-board-writer", "writer", "contributor")
    reader = COLLAB["account"](owner, "issue-board-reader", "reader", "viewer")
    issue = create_issue(owner, "Fixture with project details")
    check("Unassigned" in owner.page(issue) and "Backlog" in owner.page(issue), "new issue defaults")
    original = assignment(writer, issue, "issue-board-writer")
    writer.page(PROJECTS, dict(original, assignee="", milestone="0", priority="4"), 409)

    proof = project_form(owner.page(PROJECTS), "create-project")
    created = owner.page(PROJECTS, dict(proof, name="Release board"), 303)
    board = re.search(r'project=(\d+)', created)[1]
    manage = owner.page(PROJECTS + "?manage=1")
    owner.page(PROJECTS, dict(project_form(manage, "create-label"), name="Inspection", color="green"), 303)
    owner.page(PROJECTS, dict(project_form(manage, "create-milestone"), name="Release window", due="2030-05-01"), 303)
    page = owner.page(issue)
    milestone = re.search(r'<option value="(\d+)">Release window</option>', page)[1]
    label = re.search(r'<option value="(\d+)">Inspection</option>', page)[1]
    assignment(writer, issue, "issue-board-writer", milestone, "3")
    tag = project_form(writer.page(issue), "tag", "issue", "project", "version", "from")
    check(writer.page(PROJECTS, dict(tag, label=label), 303) == issue + "#issue-projects", "tag returns to issue")
    for selected, stage in (("0", "2"), (board, "1")):
        if selected == "0":
            move = project_form(writer.page(issue), "move", "issue", "project", "version", "from", board="0")
        else:
            page = writer.page(issue)
            row = re.search(r'<form [^>]*action="' + re.escape(PROJECTS) + r'"[^>]*>[^<]*(?:<input[^>]*>)*<select name="project".*?</form>',
                            page, re.S)
            check(row, "add-to-board form")
            move = {k: COLLAB["value"](row[0], k) for k in ("csrf", "action", "issue", "version", "from")}
            move["project"] = selected
        check(writer.page(PROJECTS, dict(move, stage=stage), 303) == issue + "#issue-projects", "board mutation returns to issue")
    named = project_form(writer.page(issue), "move", "issue", "project", "version", "from", board=board)
    writer.page(PROJECTS, dict(named, stage="3"), 303)
    board_page = owner.page(PROJECTS + f"?project={board}")
    check("Fixture with project details" in board_page and "In review" in board_page,
          "the existing board sees the issue and column change")

    done = create_issue(owner, "Already inspected")
    assignment(owner, done, "owner", milestone)
    close = COLLAB["form"](owner.page(done), ISSUES + "/close", "id")
    owner.page(ISSUES + "/close", close, 303)
    page = reader.page(issue)
    for content in ("issue-board-writer", "Inspection", "Release window", "2030-05-01", "P3",
                    "Release board", "In review", "In progress", 'max="2" value="1"'):
        check(content in page, "viewer sees " + content)
    check('name="action" value="ticket"' not in page, "viewer sees no project mutation controls")
    proof = ticket(writer.page(issue))
    reader.page(PROJECTS, dict(proof, csrf=COLLAB["value"](page, "csrf"),
                              assignee="", milestone=milestone, priority="4"), 403)
    writer.page(PROJECTS, dict(proof, assignee="", milestone=milestone, priority="4",
                               **{"from": "https://invalid.example"}), 400)
    owner.cookie = owner.cookie.replace("__Host-rvlocale=en", "__Host-rvlocale=ru")
    check("Параметры задачи" in owner.page(issue), "local project details in Russian")
    owner.cookie = owner.cookie.replace("__Host-rvlocale=ru", "__Host-rvlocale=en")

    archive(owner, "archive")
    page = owner.page(issue)
    check("Inspection" in page and "Release board" in page and 'name="action" value="ticket"' not in page,
          "archived issue retains project details without write controls")
    writer.page(PROJECTS, dict(proof, assignee="", milestone=milestone, priority="4"), 403)
    COLLAB["grant"](owner, "issue-board-reader", "none")
    reader.page(issue, status=404)
    with state.open("x", encoding="utf-8") as file:
        file.write(issue)


def reopened(owner, state):
    issue = state.read_text()
    check(re.fullmatch(re.escape(ISSUES) + r"/[1-9][0-9]{0,9}", issue), "synthetic issue path")
    page = owner.page(issue)
    check(all(value in page for value in ("Release board", "In review", "Inspection", "issue-board-writer", "P3",
                                          'max="2" value="1"')),
          "assignments, tag, milestone progress and board membership survived restart")
    check('name="action" value="ticket"' not in page, "repository stays archived after restart")
    archive(owner, "restore")
    check(ticket(owner.page(issue))["from"] == "issue", "restore re-enables issue project actions")
    state.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    owner = COLLAB["login"](IP, "owner", sys.stdin.readline().rstrip("\r\n"))
    (reopened if args.reopen else initial)(owner, args.state)
    print("Paired Issue project details verified, including scope, state and archived read access.")
