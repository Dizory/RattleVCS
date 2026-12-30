#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify durable scoped reactions and Markdown links on the paired native service."""
import argparse
import html
from pathlib import Path
import re
import runpy
import sys


ROOT = Path(__file__).parent
COLLAB = runpy.run_path(str(ROOT / "verify-native-collaboration.py"))
PROJECTS = runpy.run_path(str(ROOT / "verify-native-issue-projects.py"))
SEARCH = runpy.run_path(str(ROOT / "verify-native-search.py"))
REPO = COLLAB["REPO"]
ISSUES, PULLS, REACTIONS = (REPO + "/" + name for name in ("issues", "pulls", "reactions"))
IP = "127.0.0.1"
check = COLLAB["check"]


def create_records(owner):
    create = ISSUES + "/create"
    proof = COLLAB["form"](owner.page(ISSUES), create)
    issue = owner.page(create, dict(proof, title="Reaction fixture Issue",
                       description="- [x] Setup\n- [ ] See PR #1\n\n<script>plain text</script>"), 303)
    SEARCH["file_and_branch"](owner, REPO)
    comparison = owner.page(REPO + "/compare?base=main&head=feature%2Fglobmark")
    link = re.search(r'<a class="[^"]*compare-create" href="([^"]+)">', comparison)
    check(link, "live branch comparison offers a pull request")
    create = PULLS + "/create"
    fields = SEARCH["LIFE"]["form_fields"](owner.page(html.unescape(link[1])), create,
                                           "csrf", "source", "target", "expected_source", "expected_target")
    pull = owner.page(create, dict(fields, title="Reaction fixture PR",
                     body=f"See Issue #{issue.rsplit('/', 1)[1]} for context."), 303)
    page = owner.page(issue)
    check('class="task-checkbox checked"' in page and 'class="task-checkbox"' in page and
          "&lt;script&gt;plain text&lt;/script&gt;" in page and "<script>" not in page,
          "safe Markdown checklist and escaped HTML")
    check(f'class="comment-reference" href="{pull}"' in page, "issue links to the real pull")
    check(f'class="comment-reference" href="{issue}"' in owner.page(pull), "pull links to the real issue")
    return issue, pull


def form(page, emoji, count, pressed):
    rows = re.findall(r'<form [^>]+action="' + re.escape(REACTIONS) + r'"[^>]*>.*?</form>', page, re.S)
    matching = [r for r in rows if f'name="emoji" value="{emoji}"' in r]
    check(len(matching) == 1, "unique reaction control")
    check(f'aria-pressed="{str(pressed).lower()}"' in matching[0] and f"<span>{count}</span>" in matching[0],
          f"{emoji} count and current viewer's toggle")
    return {k: COLLAB["value"](matching[0], k) for k in ("csrf", "action", "kind", "number", "emoji", "on")}


def initial(owner, state):
    reader = COLLAB["account"](owner, "reaction-reader", "reader", "viewer")
    issue, pull = create_records(owner)
    reader_mark = form(reader.page(issue), "heart", 0, False)
    owner_mark = form(owner.page(issue), "heart", 0, False)
    reload = issue + "#reactions"
    reader.page(REACTIONS, reader_mark, 403, site="cross-site")
    reader.page(REACTIONS, dict(reader_mark, csrf="A" * 43), 403)
    reader.page(REACTIONS, dict(reader_mark, emoji="arbitrary"), 400)
    reader.page(REACTIONS, dict(reader_mark, number="2147483647"), 404)
    reader.page(REACTIONS, status=404)
    for _ in range(2):
        check(reader.page(REACTIONS, reader_mark, 303) == reload, "reaction add and retry return to the issue")
    form(reader.page(issue), "heart", 1, True)
    form(owner.page(issue), "heart", 1, False)
    owner.page(REACTIONS, owner_mark, 303)
    remove = form(reader.page(issue), "heart", 2, True)
    reader.page(REACTIONS, remove, 303)
    reader.page(REACTIONS, remove, 303)
    form(reader.page(issue), "heart", 1, False)
    form(owner.page(issue), "heart", 1, True)
    form(owner.page(pull), "heart", 0, False)
    pull_mark = form(reader.page(pull), "eyes", 0, False)
    check(reader.page(REACTIONS, pull_mark, 303) == pull + "#reactions", "pull reaction returns to the pull")
    form(owner.page(pull), "eyes", 1, False)

    owner.cookie = owner.cookie.replace("__Host-rvlocale=en", "__Host-rvlocale=ru")
    check('aria-label="Реакции"' in owner.page(issue), "Russian reaction controls")
    owner.cookie = owner.cookie.replace("__Host-rvlocale=ru", "__Host-rvlocale=en")

    PROJECTS["archive"](owner, "archive")
    for record, label in ((issue, "Heart"), (pull, "Eyes")):
        page = reader.page(record)
        check(f'aria-label="{label} · 1"' in page and f'action="{REACTIONS}"' not in page,
              "archived records keep read-only tallies")
    reader.page(REACTIONS, remove, 403)
    COLLAB["grant"](owner, "reaction-reader", "none")
    reader.page(issue, status=404)
    reader.page(pull, status=404)
    reader.page(REACTIONS, remove, 404)
    with state.open("x", encoding="utf-8") as file:
        file.write(f"{issue}\n{pull}\n")


def reopened(owner, state):
    issue, pull = state.read_text(encoding="utf-8").splitlines()
    check(re.fullmatch(re.escape(ISSUES) + r"/[1-9][0-9]{0,9}", issue) and
          re.fullmatch(re.escape(PULLS) + r"/[1-9][0-9]{0,9}", pull), "synthetic record paths")
    for record, label in ((issue, "Heart"), (pull, "Eyes")):
        page = owner.page(record)
        check(f'aria-label="{label} · 1"' in page and f'action="{REACTIONS}"' not in page,
              "archived tallies survived the restart")
    PROJECTS["archive"](owner, "restore")
    remove = form(owner.page(issue), "heart", 1, True)
    owner.page(REACTIONS, remove, 303)
    form(owner.page(issue), "heart", 0, False)
    form(owner.page(pull), "eyes", 1, False)
    state.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    owner = COLLAB["login"](IP, "owner", sys.stdin.readline().rstrip("\r\n"))
    (reopened if args.reopen else initial)(owner, args.state)
    print("Paired Issue and PR reactions, safe Markdown and cross-links verified.")
