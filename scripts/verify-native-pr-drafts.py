#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify draft PR scope, native merge gates and restart on a disposable forge."""
import argparse
import html
import json
from pathlib import Path
import re
import runpy
import sys
import tempfile
from urllib.parse import urlencode

ROOT = Path(__file__).parent
COLLAB = runpy.run_path(str(ROOT / "verify-native-collaboration.py"))
FORGE = runpy.run_path(str(ROOT / "verify-native-integrations.py"))
ISSUE = runpy.run_path(str(ROOT / "verify-native-issue-projects.py"))
LIFE = FORGE["LIFE"]
REPO, API, MCP = (FORGE[k] for k in ("REPO", "API", "MCP"))
PULLS, READY = REPO + "/pulls", REPO + "/pull-ready"
IP = "127.0.0.1"
check = COLLAB["check"]


def create(client, source, target, title, *, body="Synthetic draft.", draft=True):
    page = client.page(REPO + "/compare?" + urlencode(dict(base=target, head=source)))
    link = re.search(r'<a class="[^"]*compare-create" href="([^"]+)">', page)
    check(link, "pull composer action")
    form = client.page(html.unescape(link[1]))
    check('name="draft" type="checkbox"' in form, "draft choice in composer")
    proof = LIFE["form_fields"](form, PULLS + "/create", "csrf", "source", "target",
                                "expected_source", "expected_target")
    return client.page(PULLS + "/create", dict(proof, draft="1" if draft else "0", title=title, body=body), 303)


def activate(client, path):
    return LIFE["form_fields"](client.page(path), READY, "csrf", "action", "number")


def pin(client, path, source, target):
    return dict(csrf=COLLAB["value"](client.page(path), "csrf"), slug="sandbox",
                id=path.rsplit("/", 1)[1], expected_source=source, expected_target=target)


def draft_card(client, path, editable):
    page = client.page(path)
    chip = re.search(r'<span class="state-chip[^"]*" id="pull-state">(.*?)</span>', page)
    check(chip and chip[1] == "Draft", f"draft state visible, found {chip[1] if chip else 'no chip'}")
    check(('id="pull-ready"' in page) == editable, "ready button follows live authorization")
    check(not re.search(r'id="pull-(?:merge|merge-commit|squash)"', page),
          "draft exposes no merge action")


def publisher(password):
    browser = LIFE["Browser"]()
    browser.login(password)
    return browser


def git_fixture(pat, scratch):
    git = lambda *a: LIFE["git"](scratch, pat, *a)
    git("clone", LIFE["remote"]("sandbox"), ".")
    base = git("rev-parse", "HEAD")
    keys = {}
    for branch in ("draft/topic", "draft/diverged-source", "draft/diverged-target", "draft/api"):
        git("switch", "-c", branch, base)
        name = branch.split("/")[-1] + ".txt"
        (scratch / name).write_text(f"Test fixture for {branch}.\n", encoding="utf-8")
        git("add", name)
        git("commit", "-m", f"Draft fixture {branch}")
        git("push", "origin", f"HEAD:refs/heads/{branch}")
        keys[branch] = git("rev-parse", "HEAD")
    return git, base, keys


def mcp_merge(browser, payload):
    page = FORGE["AGENTS"]
    endpoint = page + "/create"
    proof = LIFE["form_fields"](browser.request(page), endpoint, "csrf", "nonce")
    form = dict(proof, audience="forge-mcp", label="Draft merge test", days="1",
                scope_pr_merge="1", confirm_pr_merge="1")
    issued = browser.request(endpoint, form, 201)
    token = re.search(r'<code id="pat-secret"[^>]*>(rva_mcp_[A-Za-z0-9_-]{43})</code>', issued)
    check(token, "approved MCP merge grant")
    def call(method, params, n):
        return FORGE["call"](IP, MCP, token[1], dict(jsonrpc="2.0", id=n, method=method, params=params), mcp=True)
    check("pr_merge" in json.dumps(call("tools/list", {}, 1)), "real MCP merge tool available")
    result = call("tools/call", dict(name="pr_merge", arguments=payload), 2)
    check(result.get("result", {}).get("isError"), "MCP merge denied for draft")
    FORGE["revoke"](browser, "Draft merge test")


def initial(owner, browser, state, scratch):
    author = COLLAB["account"](owner, "draft-pr-author", "writer", "contributor")
    other = COLLAB["account"](owner, "draft-pr-other", "writer", "contributor")
    viewer = COLLAB["account"](owner, "draft-pr-reader", "reader", "viewer")
    git, base, oid = git_fixture(LIFE["pat"](browser, "write", "sandbox"), scratch)
    primary = create(author, "draft/topic", "main", "Browser draft fixture")
    draft_card(owner, primary, True)
    draft_card(author, primary, True)
    draft_card(other, primary, False)
    draft_card(viewer, primary, False)
    approve = activate(author, primary)
    author.page(READY, dict(approve, csrf="q" * 43), 403)
    author.page(READY, approve, 403, site="cross-site")
    other.page(READY, dict(approve, csrf=COLLAB["value"](other.page(primary), "csrf")), 403)
    viewer.page(READY, dict(approve, csrf=COLLAB["value"](viewer.page(primary), "csrf")), 403)
    merge = pin(owner, primary, oid["draft/topic"], base)
    owner.page(PULLS + "/merge", merge, 403)
    generated = dict(merge, expected_ancestor=base, expected_tree=git("rev-parse", "draft/topic^{tree}"),
                     subject="Fixture squash", description="")
    owner.page(PULLS + "/squash", generated, 403)
    payload = dict(number=int(merge["id"]), expected_source=merge["expected_source"],
                   expected_target=merge["expected_target"])
    mcp_merge(browser, payload)
    check(git("ls-remote", "origin", "refs/heads/main").startswith(base), "merge denials preserve the main tip")

    divergent = create(author, "draft/diverged-source", "draft/diverged-target", "Diverged draft fixture")
    generated = dict(pin(owner, divergent, oid["draft/diverged-source"], oid["draft/diverged-target"]),
                     expected_ancestor=base, expected_tree=git("merge-tree", "--write-tree",
                       oid["draft/diverged-target"], oid["draft/diverged-source"]).splitlines()[0],
                     subject="Divergent draft fixture merge", description="")
    owner.page(PULLS + "/merge-commit", generated, 403)
    check(author.page(READY, activate(author, divergent), 303) == divergent, "author marks own draft ready")
    check(owner.page(PULLS + "/merge-commit", generated, 303) == divergent,
          "same native three-way confirmation succeeds after ready")

    writer = FORGE["issue"](browser, "Draft PR creator", "pr.write")
    other_agent = FORGE["issue"](browser, "Draft PR bystander", "pr.write")
    draft = dict(source="draft/api", target="main", expected_source=oid["draft/api"], expected_target=base,
                 title="REST draft fixture", body="From the REST client.", draft=True)
    FORGE["call"](IP, API + "/pr_open", writer, dict(draft, draft=1), (400,))
    rest = FORGE["call"](IP, API + "/pr_open", writer, draft)
    check(rest["draft"] is True and rest["status"] == "open", "REST receipts a real draft")
    rest_location = PULLS + "/" + str(rest["number"])
    draft_card(owner, rest_location, True)
    drafts = owner.page(PULLS + "?q=is%3Adraft")
    check("Browser draft fixture" in drafts and "REST draft fixture" in drafts and
          "Diverged draft fixture" not in drafts, "draft filter excludes a completed ordinary PR")
    request = dict(number=rest["number"])
    FORGE["call"](IP, API + "/pr_ready", other_agent, request, (403,))
    ISSUE["archive"](owner, "archive")
    draft_card(owner, primary, False)
    author.page(READY, approve, 403)
    FORGE["call"](IP, API + "/pr_ready", writer, request, (403,))
    ISSUE["archive"](owner, "restore")
    changed = FORGE["call"](IP, API + "/pr_ready", writer, request)
    check(changed == FORGE["call"](IP, API + "/pr_ready", writer, request) and changed["draft"] is False,
          "REST author makes the draft ready with an idempotent receipt")
    FORGE["revoke"](browser, "Draft PR creator")
    FORGE["call"](IP, API + "/pr_ready", writer, request, (401,))
    COLLAB["grant"](owner, "draft-pr-author", "none")
    author.page(READY, approve, 404)
    state.write_text(json.dumps(dict(path=primary, source=oid["draft/topic"], base=base)), encoding="utf-8")


def reopened(owner, state):
    report = json.loads(state.read_text(encoding="utf-8"))
    path = report["path"]
    draft_card(owner, path, True)
    merge = pin(owner, path, report["source"], report["base"])
    owner.page(PULLS + "/merge", merge, 403)
    owner.cookie = owner.cookie.replace("__Host-rvlocale=en", "__Host-rvlocale=ru")
    page = owner.page(path)
    check("Черновик" in page and "Готов к ревью" in page, "Russian draft view")
    owner.cookie = owner.cookie.replace("__Host-rvlocale=ru", "__Host-rvlocale=en")
    rules = REPO + "/rules"
    csrf = LIFE["form_fields"](owner.page(rules), rules, "csrf")
    owner.page(rules, dict(csrf, action="protect", branch="main", version="0", approvals="1", workflow="0"), 303)
    check(owner.page(READY, activate(owner, path), 303) == path, "owner can ready another author's draft")
    owner.page(PULLS + "/merge", merge, 403)
    squash = runpy.run_path(str(ROOT / "verify-native-squash.py"))
    squash["approval"](owner, path)
    check(owner.page(PULLS + "/merge", merge, 303) == path, "native gate keeps the required human approval")
    check(owner.page(PULLS + "/merge", merge, 303) == path, "exact merge replay")
    check('id="pull-state">Merged' in owner.page(path), "finished pull state")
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
        with tempfile.TemporaryDirectory(prefix="draft-fixture-") as directory:
            initial(owner, publisher(password), args.state, Path(directory))
    print("Paired draft PRs, review readiness, ACL and native merge gates verified.")
