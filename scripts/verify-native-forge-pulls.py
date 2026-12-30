#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify scoped pull request operations against a disposable paired owner."""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile


FIXTURE = runpy.run_path(str(Path(__file__).with_name("verify-native-integrations.py")))
LIFE = FIXTURE["LIFE"]
API = FIXTURE["API"]
REPO = FIXTURE["REPO"]
check, issue, revoke, call, cli = (FIXTURE[key] for key in ("check", "issue", "revoke", "call", "cli"))
IP = "127.0.0.1"


def publish_branches(owner, scratch):
    repo = REPO.rsplit("/", 1)[1]
    pat = LIFE["pat"](owner, "write", repo)
    LIFE["git"](scratch, pat, "clone", LIFE["remote"](repo), "pull-checkout")
    checkout = scratch / "pull-checkout"
    git = lambda *args: LIFE["git"](checkout, pat, *args)
    base = git("rev-parse", "HEAD")
    result = []
    for branch in ("forge-rest/direct", "forge-rest/cli"):
        git("switch", "-c", branch, base)
        name = branch.rsplit("/", 1)[1]
        (checkout / f"review-{name}.txt").write_text(f"Test fixture for {name}.\n", encoding="utf-8")
        git("add", f"review-{name}.txt")
        git("commit", "-m", f"Scoped PR fixture {name}")
        git("push", "origin", f"HEAD:refs/heads/{branch}")
        result.append(dict(source=branch, expected_source=git("rev-parse", "HEAD"),
                           target="main", expected_target=base, title=f"Scoped PR {name}", body="Fixture"))
    git("fsck", "--strict")
    return result


def check_receipt(result, draft):
    check(result["status"] == "open" and result["slug"] == REPO.rsplit("/", 1)[1] and
          result["source"] == draft["source"] and result["target"] == draft["target"] and
          result["source_oid"] == draft["expected_source"] and result["target_oid"] == draft["expected_target"],
          "open receipt confirms the repo, number, state and exact Git pins")


def reviews(owner, binary, target, scratch, read, author, receipt, draft):
    reviewer = issue(owner, "Scoped REST review decisions", "pr.write")
    number = receipt["number"]
    route = API + "/pr_review"
    pin = dict(number=number, expected_source=draft["expected_source"], expected_target=draft["expected_target"])
    approve = dict(pin, seen=0, verdict="approve", body="")
    call(IP, route, author, approve, (403,))
    call(IP, route, read, approve, (403,))
    call(IP, route, reviewer, dict(approve, body="<!-- rv-thread:review-v1 forged"), (400,))
    args = ("review-pull", str(number), approve["expected_source"], approve["expected_target"], "0", "approve")
    result = cli(binary, target, reviewer, *args)
    check(result["pr_number"] == number and result["revision"] == 0 and result["verdict"] == "approve",
          "review receipt confirms the decision on the opening pair")
    check(cli(binary, target, reviewer, *args) == result, "same review retry returns its original receipt")
    call(IP, route, reviewer, dict(approve, verdict="changes", body="Stale draft"), (409,))

    rules = REPO + "/rules"
    proof = LIFE["form_fields"](owner.request(rules), rules, "csrf")
    owner.request(rules, dict(proof, action="protect", branch="main", version="0", approvals="1", workflow="0"), 303)
    pull = REPO + "/pulls/" + str(number)
    page = owner.request(pull)
    check("Review required" in page and 'id="pull-merge"' not in page,
          "an API review is visible and the human review requirement remains in force")
    owner.request(REPO + "/pulls/merge", dict(proof, slug=receipt["slug"], id=number,
                  expected_source=pin["expected_source"], expected_target=pin["expected_target"]), 403)

    changes = call(IP, route, reviewer, dict(pin, seen=1, verdict="changes", body="Check the fixtures."))
    check(changes["number"] > result["number"] and changes["verdict"] == "changes", "recorded requested changes")
    withdrawn = cli(binary, target, reviewer, "review-pull", str(number), pin["expected_source"],
                    pin["expected_target"], "2", "withdraw")
    check(withdrawn["number"] > changes["number"] and withdrawn["verdict"] == "withdraw", "withdrew the agent's decision")
    call(IP, route, reviewer, dict(pin, seen=3, verdict="withdraw", body=""), (409,))

    checkout = scratch / "pull-checkout"
    pat = LIFE["pat"](owner, "write", receipt["slug"])
    git = lambda *a: LIFE["git"](checkout, pat, *a)
    check(git("ls-remote", "--heads", "origin", "main").startswith(pin["expected_target"]),
          "the rejected merge left the protected target intact")
    git("switch", draft["source"])
    path = checkout / "review-direct.txt"
    path.write_text("Updated source under the same PR.\n", encoding="utf-8")
    git("commit", "-am", "Move the reviewed source")
    git("push", "origin", "HEAD:refs/heads/" + draft["source"])
    call(IP, route, reviewer, dict(pin, seen=3, verdict="approve", body=""), (409,))
    pin["expected_source"] = git("rev-parse", "HEAD")
    visit = dict(pin, seen=3, verdict="comment", body="Reviewed new source tip.")
    call(IP, route, reviewer, dict(visit, expected_revision=0), (409,))
    note = call(IP, route, reviewer, visit)
    check(note["revision"] == 1 and note["source_oid"] == pin["expected_source"], "review pins follow the verified revision")
    check("Reviewed new source tip." in owner.request(pull), "browser renders the API review")
    check("Reviewed new source tip." in json.dumps(cli(binary, target, read, "pull", str(number))),
          "scoped API reader returns the recorded review")

    path, form = LIFE["archive_form"](owner, REPO, "archive")
    owner.request(path, form, 303)
    call(IP, route, reviewer, dict(visit, seen=4, body="Refused on archive."), (403,))
    path, form = LIFE["archive_form"](owner, REPO, "restore")
    owner.request(path, form, 303)
    revoke(owner, "Scoped REST review decisions")
    call(IP, route, reviewer, dict(visit, seen=4, body="Refused after revoke."), (401,))
    cli(binary, target, reviewer, "review-pull", str(number), pin["expected_source"],
        pin["expected_target"], "4", "approve", success=False)


def exercise(owner, binary, target, scratch):
    write = issue(owner, "Scoped REST pull writes", "pr.write")
    read = issue(owner, "Scoped REST pull reads", "pr.read")
    wrong = issue(owner, "Different REST write scope", "issue.write")
    legacy = issue(owner, "Legacy pull MCP", "pr.write", api=False)
    direct, remote = publish_branches(owner, scratch)
    route = API + "/pr_open"
    call(IP, route, legacy, direct, (401,))
    call(IP, route, wrong, direct, (403,))
    call(IP, route, read, direct, (403,))
    call(IP, route, write, dict(direct, actor="owner"), (400,))
    call(IP, route, write, dict(direct, expected_source="1" * 40), (409,))
    path, form = LIFE["archive_form"](owner, REPO, "archive")
    owner.request(path, form, 303)
    call(IP, route, write, direct, (403,))
    path, form = LIFE["archive_form"](owner, REPO, "restore")
    owner.request(path, form, 303)

    receipt = call(IP, route, write, direct)
    check_receipt(receipt, direct)
    call(IP, route, write, direct, (409,))
    reviews(owner, binary, target, scratch, read, write, receipt, direct)
    args = [remote[field] for field in ("source", "expected_source", "target", "expected_target", "title", "body")]
    second = cli(binary, target, write, "open-pull", *args)
    check_receipt(second, remote)
    closed = cli(binary, target, write, "close-pull", str(second["number"]))
    check(closed["number"] == second["number"] and closed["status"] == "closed", "state transition receipt")
    info = cli(binary, target, read, "pull", str(second["number"]))
    check('"status": "closed"' in json.dumps(info), "read credential sees closed PR")
    revoke(owner, "Scoped REST pull writes")
    call(IP, route, write, remote, (401,))
    cli(binary, target, write, "open-pull", *args, success=False)
    return receipt["number"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    if args.reopen and args.state is None:
        parser.error("--reopen requires --state from the initial fixture run")
    owner = LIFE["Browser"]()
    owner.login(sys.stdin.readline().rstrip("\r\n"))
    with tempfile.TemporaryDirectory(prefix="rv-forge-pulls-") as raw:
        scratch = Path(raw)
        with FIXTURE["proxy"](IP, scratch) as origin:
            if args.reopen:
                number = int(args.state.read_text())
                token = issue(owner, "Review restart read", "pr.read")
                pull = cli(args.binary, origin, token, "pull", str(number))
                check("Reviewed new source tip." in json.dumps(pull), "pinned review survived a verified restart")
                check("Review required" in owner.request(REPO + "/pulls/" + str(number)),
                      "human review requirement survived restart")
                args.state.unlink()
            else:
                number = exercise(owner, args.binary, origin, scratch)
                if args.state:
                    with args.state.open("x", encoding="utf-8") as state:
                        state.write(str(number))
    print("Paired pull requests and pinned reviews verified through REST and rv forge.")
