#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify scoped pull request operations against a disposable paired owner."""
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


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: verify-native-forge-pulls.py BUILT_RV < disposable-owner-password")
    owner = LIFE["Browser"]()
    owner.login(sys.stdin.readline().rstrip("\r\n"))
    with tempfile.TemporaryDirectory(prefix="rv-forge-pulls-") as raw:
        scratch = Path(raw)
        with FIXTURE["proxy"](IP, scratch) as origin:
            exercise(owner, Path(sys.argv[1]), origin, scratch)
    print("Paired pull requests verified through REST and rv forge, including scope, archive, conflict and revocation.")
