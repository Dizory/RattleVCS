#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify that witnessed PR merges close only eligible same-repository issues."""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

ROOT = Path(__file__).parent
DRAFTS = runpy.run_path(str(ROOT / "verify-native-pr-drafts.py"))
FORGE, LIFE, COLLAB, ISSUE = (DRAFTS[k] for k in ("FORGE", "LIFE", "COLLAB", "ISSUE"))
REPO, PULLS, READY, IP = (DRAFTS[k] for k in ("REPO", "PULLS", "READY", "IP"))
check = DRAFTS["check"]


def issue_state(owner, issue, title):
    check(f'id="issue-state">{title}' in owner.page(issue), f"issue should be {title.lower()}")


def initial(owner, browser, state, folder):
    events_path = FORGE["API"] + "/events"
    token = FORGE["issue"](browser, "PR close feed", "wake.consume", poll=True)
    cursor = FORGE["call"](IP, events_path, token)["next_after"]
    target, fenced, other = (ISSUE["create_issue"](owner, label) for label in
                             ("Close from main", "Mention inside a fence", "Other target branch"))
    number, ignored, non_main = (path.rsplit("/", 1)[1] for path in (target, fenced, other))
    git, base, oids = DRAFTS["git_fixture"](LIFE["pat"](browser, "write", "sandbox"), folder)
    body = f"Closes #{number}\ncloses #{number}.\n\n```text\nCloses #{ignored}\n```\nCloses another/repo#{non_main}"
    pull = DRAFTS["create"](owner, "draft/topic", "main", "Close a local issue", body=body)
    page = owner.page(pull)
    check(f'class="comment-reference" href="{target}"' in page, "merge description links to the issue")
    check(f'class="comment-reference" href="{fenced}"' not in page, "fenced sample stays plain text")
    fields = DRAFTS["pin"](owner, pull, oids["draft/topic"], base)
    owner.page(PULLS + "/merge", fields, 403)
    issue_state(owner, target, "Open")
    owner.page(READY, DRAFTS["activate"](owner, pull), 303)
    owner.page(PULLS + "/merge", fields, 303)
    issue_state(owner, target, "Closed")
    issue_state(owner, fenced, "Open")
    check(git("ls-remote", "origin", "refs/heads/main").startswith(oids["draft/topic"]), "stock Git sees the landed tip")

    non_default = DRAFTS["create"](owner, "draft/diverged-source", "draft/diverged-target",
                                   "Merge into a side branch", body=f"Closes #{non_main}", draft=False)
    divergent = DRAFTS["pin"](owner, non_default, oids["draft/diverged-source"], oids["draft/diverged-target"])
    tree = git("merge-tree", "--write-tree", oids["draft/diverged-target"], oids["draft/diverged-source"]).splitlines()[0]
    owner.page(PULLS + "/merge-commit", dict(divergent, expected_ancestor=base, expected_tree=tree,
                                           subject="Merge into the side branch", description=""), 303)
    issue_state(owner, other, "Open")

    reopen = REPO + "/issues/reopen"
    proof = COLLAB["form"](owner.page(target), reopen, "id")
    owner.page(reopen, proof, 303)
    owner.page(PULLS + "/merge", fields, 303)
    issue_state(owner, target, "Open")
    events = FORGE["call"](IP, events_path + f"?after={cursor}", token)["events"]
    closed = [item["entity"] for item in events if item["kind"] == "issue.closed"]
    check(closed == [f"issue:{number}"], "duplicate directives and exact replay publish a single closure event")
    FORGE["revoke"](browser, "PR close feed")
    state.write_text(json.dumps(dict(pull=pull, source=oids["draft/topic"], base=base, issue=target,
                                     fenced=fenced, other=other)), encoding="utf-8")


def reopened(owner, state):
    report = json.loads(state.read_text(encoding="utf-8"))
    pull = report["pull"]
    proof = DRAFTS["pin"](owner, pull, report["source"], report["base"])
    owner.page(PULLS + "/merge", proof, 303)
    for key in ("issue", "fenced", "other"):
        issue_state(owner, report[key], "Open")
    check('id="pull-state">Merged' in owner.page(pull), "the successful merge survives replacement")
    state.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    password = sys.stdin.readline().rstrip("\r\n")
    owner = COLLAB["login"](IP, "owner", password)
    if args.reopen:
        reopened(owner, args.state)
    else:
        with tempfile.TemporaryDirectory(prefix="pr-closes-") as raw:
            initial(owner, DRAFTS["publisher"](password), args.state, Path(raw))
    print("Paired PR issue closures, checked Git publication and replay verified.")
