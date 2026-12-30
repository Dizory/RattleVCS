#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Use only the disposable paired native service with an enrolled fresh-repo fixture."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import sys
import tempfile


SCRIPTS = Path(__file__).resolve().parent
COLLAB = runpy.run_path(str(SCRIPTS / "verify-native-collaboration.py"))
LIFECYCLE = runpy.run_path(str(SCRIPTS / "verify-native-repository-lifecycle.py"))
check = COLLAB["check"]
login = COLLAB["login"]
owner_post = COLLAB["owner_post"]
grant = COLLAB["grant"]
value = COLLAB["value"]
git = LIFECYCLE["git"]
remote = LIFECYCLE["remote"]
ANCHOR = "/r/sandbox"
MEMBER = "/r/fresh-repo"
ORGS = ANCHOR + "/organizations"
MEMBER_ORGS = MEMBER + "/organizations"
WRITER = "org-writer"
DELEGATE = "org-delegate"


def action(page, verb, select_key=None, **match):
    rows = re.findall(r"<form\b[^>]*>.*?</form>", page, re.S)
    rows = [row for row in rows if f'name="action" value="{verb}"' in row and
            all(f'name="{key}" value="{val}"' in row for key, val in match.items())]
    if select_key is not None:
        rows = [row for row in rows if f'<select name="{select_key}"' in row]
    check(len(rows) == 1, "unique organization form for " + verb)
    return {key: value(rows[0], key) for key in ("csrf", "action", *match)}


def post(client, route, verb, status=303, **fields):
    match = {key: fields[key] for key in ("org", "team") if key in fields}
    if verb == "team_grant":
        match["repository"] = fields["repository"]
    return client.page(route, dict(action(client.page(route + query(fields)), verb, **match), **fields), status)


def query(fields):
    ids = [f"{key}={fields[key]}" for key in ("org", "team") if key in fields]
    return "?" + "&".join(ids) if ids else ""


def account(owner, name, role):
    password = secrets.token_hex(24)
    check(owner_post(owner, "/settings", "/users", dict(username=name, password=password, role=role))
          == "/settings", "created fixture account")
    grant(owner, name, "viewer", MEMBER + "/settings")
    return password


def token(client, scope):
    browser = LIFECYCLE["Browser"]()
    browser.session = next(cookie for cookie in client.cookie.split("; ") if cookie.startswith("__Host-rvsession="))
    return LIFECYCLE["pat"](browser, scope)


def initial(owner, scratch):
    password = account(owner, WRITER, "writer")
    writer = login(owner.ip, WRITER, password)
    delegate = login(owner.ip, DELEGATE, account(owner, DELEGATE, "reader"))
    check("No visible organizations." in writer.page(MEMBER_ORGS), "organizations require membership")
    created = post(owner, ORGS, "create_organization", name="Fixture organization")
    path = re.fullmatch(re.escape(ORGS) + r"\?org=([1-9][0-9]*)", created)
    check(path, "organization creation redirect")
    org = path[1]
    post(owner, ORGS, "attach_repository", org=org, repository="fresh-repo")
    member = action(owner.page(created), "organization_member", select_key="user", org=org)
    owner.page(ORGS, dict(member, user=WRITER, role="member"), 403, site="cross-site")
    owner.page(ORGS, dict(member, csrf="A" * 43, user=WRITER, role="member"), 403)
    check(owner.page(ORGS, dict(member, user=WRITER, role="member"), 303) == created, "writer becomes a member")
    check(owner.page(ORGS, dict(member, user=DELEGATE, role="owner"), 303) == created, "delegated organization owner")
    post(delegate, MEMBER_ORGS, "rename_organization", org=org, name="Fixture division")
    check("Fixture division" in writer.page(MEMBER_ORGS), "organization member can browse")
    team_path = post(delegate, MEMBER_ORGS, "create_team", org=org, name="Machining team")
    match = re.fullmatch(re.escape(MEMBER_ORGS) + rf"\?org={org}&team=([1-9][0-9]*)", team_path)
    check(match, "delegated owner can create a team")
    team = match[1]
    owner_view = owner.page(ORGS + query(dict(org=org, team=team)))
    add = action(owner_view, "add_team_member", org=org, team=team)
    delegate_csrf = action(delegate.page(team_path), "rename_team", org=org, team=team)["csrf"]
    delegate.page(MEMBER_ORGS, dict(add, csrf=delegate_csrf, user=WRITER), 403)
    owner.page(ORGS, dict(add, user=WRITER), 303)
    acl = dict(action(owner_view, "team_grant", org=org, team=team, repository="fresh-repo"), level="contributor")
    delegate.page(MEMBER_ORGS, dict(acl, csrf=delegate_csrf), 403)
    owner.page(ORGS, dict(acl, repository="sandbox"), 404)
    owner.page(ORGS, dict(acl, extra="reject and roll back"), 400)
    check("Access through teams" not in owner.page(MEMBER + "/settings"), "invalid form rolls back effective access")
    owner.page(ORGS, acl, 303)
    check("Access through teams" in owner.page(MEMBER + "/settings"), "repository shows inherited access")
    writer.page(ANCHOR, status=404)
    grant(owner, WRITER, "none", MEMBER + "/settings")
    check('href="/r/fresh-repo/tokens"' in writer.page("/tokens"), "removing direct access preserves the team grant")
    grant(owner, WRITER, "viewer", MEMBER + "/settings")

    read_pat = token(writer, "read")
    write_pat = token(writer, "write")
    git(scratch, read_pat, "ls-remote", remote(), user=WRITER)
    git(scratch, write_pat, "ls-remote", remote("sandbox"), user=WRITER, allowed=False)
    git(scratch, write_pat, "clone", remote(), "team-clone", user=WRITER)
    clone = scratch / "team-clone"
    git(clone, write_pat, "checkout", "-b", "team-fixture", user=WRITER)
    (clone / "team.txt").write_text("Verified contributor access.\n", encoding="utf-8")
    git(clone, write_pat, "add", "team.txt", user=WRITER)
    git(clone, write_pat, "commit", "-m", "Team fixture", user=WRITER)
    git(clone, write_pat, "push", "origin", "HEAD:refs/heads/team-fixture", user=WRITER)
    git(clone, write_pat, "fsck", "--strict", user=WRITER)
    git(scratch, read_pat, "ls-remote", remote(), "refs/heads/team-fixture", user=WRITER)
    check("Fixture division" in owner.page(created), "organization rename persisted")
    owner.cookie = owner.cookie.replace("__Host-rvlocale=en", "__Host-rvlocale=ru")
    russian = owner.page(ORGS + query(dict(org=org, team=team)))
    check("Участники организации" in russian and "Доступ команды к репозиториям" in russian,
          "Russian organization controls")
    return dict(password=password, read_pat=read_pat, write_pat=write_pat, org=org, team=team)


def reopened(owner, scratch, state):
    org, team = state["org"], state["team"]
    writer = login(owner.ip, WRITER, state["password"])
    html = owner.page(ORGS + query(dict(org=org, team=team)))
    check("Machining team" in html and WRITER in html and "Contributor" in html,
          "team and inherited ACL survived restart")
    git(scratch, state["write_pat"], "ls-remote", remote(), "refs/heads/team-fixture", user=WRITER)
    post(owner, ORGS, "remove_team_member", org=org, team=team, user=WRITER)
    git(scratch, state["write_pat"], "ls-remote", remote(), user=WRITER, allowed=False)
    git(scratch, state["read_pat"], "ls-remote", remote(), user=WRITER)
    check("Access through teams" not in owner.page(MEMBER + "/settings"), "direct viewer is restored")
    check('href="/r/fresh-repo/tokens"' in writer.page("/tokens"), "viewer can still use the repository")
    grant(owner, WRITER, "none", MEMBER + "/settings")
    writer.page(MEMBER, status=404)
    git(scratch, state["read_pat"], "ls-remote", remote(), user=WRITER, allowed=False)
    post(owner, ORGS, "remove_organization", org=org)
    check("Fixture division" not in owner.page(ORGS), "organization and its ACL removed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", type=ipaddress.IPv4Address)
    parser.add_argument("scratch_state", type=Path)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    check(args.ip.is_private, "isolated fixture address")
    ip = str(args.ip)
    remote.__globals__["ADDRESS"] = ip
    owner = login(ip, "owner", sys.stdin.readline().rstrip("\r\n"))
    with tempfile.TemporaryDirectory(prefix="rv-native-org-") as root:
        if args.reopen:
            reopened(owner, Path(root), json.loads(args.scratch_state.read_text()))
            args.scratch_state.unlink()
        else:
            state = initial(owner, Path(root))
            fd = os.open(args.scratch_state, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(state, file)
    print("Verified native organization roles, scoped team grants and Git authorization.")
