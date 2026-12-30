#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify project filters and pagination on Issues in a disposable paired owner."""
import argparse
import html
from pathlib import Path
import re
import runpy
import sys
from urllib.parse import parse_qs, urlencode, urlsplit


FIXTURE = runpy.run_path(str(Path(__file__).with_name("verify-native-issue-projects.py")))
COLLAB = FIXTURE["COLLAB"]
LIFE = FIXTURE["LIFE"]
REPO = FIXTURE["REPO"]
ISSUES = FIXTURE["ISSUES"]
PROJECTS = FIXTURE["PROJECTS"]
check, archive = (FIXTURE[k] for k in ("check", "archive"))
IP = "127.0.0.1"


def create_label(owner, repo, name):
    projects = repo + "/projects"
    proof = LIFE["form_fields"](owner.page(projects + "?manage=1"), projects, "csrf")
    owner.page(projects, dict(proof, action="create-label", name=name, color="cyan"), 303)
    page = owner.page(repo + "/issues")
    found = re.search(r'<option value="(\d+)">' + re.escape(name) + r"</option>", page)
    check(found, "repository label available on Issues")
    return found[1]


def cohort(owner, writer, label):
    create = COLLAB["form"](owner.page(ISSUES), ISSUES + "/create")
    set_ticket = dict(csrf=create["csrf"], project="0", version="0", milestone="0", priority="2", action="ticket")
    tag = dict(csrf=create["csrf"], project="0", version="1", label=label, action="tag")
    for i in range(24):
        location = owner.page(ISSUES + "/create", dict(create, title=f"Meter cohort {i:02}", description=""), 303)
        number = location.rsplit("/", 1)[1]
        assignee = "owner" if i == 22 else writer
        owner.page(PROJECTS, dict(set_ticket, issue=number, assignee=assignee), 303)
        if i != 23:
            owner.page(PROJECTS, dict(tag, issue=number), 303)
    owner.page(ISSUES + "/create", dict(create, title="Meter unassigned", description=""), 303)


def query(label, assignee):
    return ISSUES + "?" + urlencode(dict(label=label, assignee=assignee, q="Meter", sort="oldest"))


def rows(page):
    return re.findall(r'<span class="pull-title" dir="auto">(Meter [^<]+)</span>', page)


def validate_page(viewer, selected, label, writer):
    first = viewer.page(selected)
    check(len(rows(first)) == 20 and "Meter cohort 00" in first, "matching rows selected and ordered before pagination")
    match = re.search(r'rel="next" href="([^"]+)"', first)
    check(match, "more matching issues")
    next_page = html.unescape(match[1])
    fields = parse_qs(urlsplit(next_page).query)
    check(all(fields[key] == [value] for key, value in {
        "label": label, "assignee": writer, "q": "Meter", "sort": "oldest"
    }.items()), "next cursor retains type, assignee and search")
    page = viewer.page(next_page)
    check(rows(page) == ["Meter cohort 20", "Meter cohort 21"] and 'rel="prev"' in page,
          "second page has the remaining matching issues only")
    check("Inspection filter" in first and writer in first and 'class="issue-list-meta"' in first,
          "assigned user and label displayed on list rows")
    open_link = re.search(r'<a href="([^"]+)" data-state="open"', first)
    check(open_link and parse_qs(urlsplit(html.unescape(open_link[1])).query)["label"] == [label],
          "status tabs keep project filters")


def initial(owner, state):
    username = "metadata-assignee"
    writer = COLLAB["account"](owner, username, "writer", "contributor")
    reader = COLLAB["account"](owner, "metadata-viewer", "reader", "viewer")
    label = create_label(owner, REPO, "Inspection filter")
    cohort(owner, username, label)
    selected = query(label, username)
    validate_page(reader, selected, label, username)
    check(rows(writer.page(query(label, "@me"))) == rows(reader.page(selected)), "@me refers to the current session")
    check(rows(reader.page(query("", "@none"))) == ["Meter unassigned"], "unassigned filter uses the current project snapshot")
    check(rows(reader.page(query(label, "owner"))) == ["Meter cohort 22"], "assignee and label intersect")
    reader.page(ISSUES + "?assignee=%00", status=404)
    reader.page(ISSUES + f"?label={label}&label={label}", status=404)

    hidden = "/r/private-issue-filters"
    proof = LIFE["form_fields"](owner.page("/"), "/repos", "csrf")
    owner.page("/repos", dict(proof, slug=hidden.rsplit("/", 1)[1]), 303)
    foreign = create_label(owner, hidden, "Private label title")
    page = reader.page(query(foreign, ""))
    check("Private label title" not in page and "private-issue-filters" not in page and not rows(page),
          "foreign labels never appear in the accessible repository")
    reader.page(hidden + "/issues?label=" + foreign, status=404)
    archive(owner, "archive")
    validate_page(reader, selected, label, username)
    COLLAB["grant"](owner, "metadata-viewer", "none")
    reader.page(selected, status=404)
    with state.open("x", encoding="utf-8") as file:
        file.write(label)


def reopened(owner, state):
    label = state.read_text()
    check(label.isdigit(), "fixture label ID")
    username = "metadata-assignee"
    selected = query(label, username)
    validate_page(owner, selected, label, username)
    archive(owner, "restore")
    validate_page(owner, selected, label, username)
    state.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    owner = COLLAB["login"](IP, "owner", sys.stdin.readline().rstrip("\r\n"))
    (reopened if args.reopen else initial)(owner, args.state)
    print("Paired Issue list metadata verified, including search, ACLs, archive and pagination.")
