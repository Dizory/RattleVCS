#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise catalogue forms through two epochs of a disposable paired service."""

import argparse
import hashlib
import html
import ipaddress
from pathlib import Path
import re
import runpy
import sys
from urllib.parse import urlencode


account = runpy.run_path(str(Path(__file__).with_name("verify-native-account.py")))
Browser, form, forms, fields, grant, new_user, require = (
    account[name] for name in ("Browser", "form", "forms", "fields", "grant", "new_user", "require")
)
READER = "catalogue-reader"
VISIBLE = "/r/fresh-fork"
HIDDEN = "/r/review-fork"
ARCHIVE = "/r/template-fixture"
DESCRIPTION = "Catalogue visibility Пример <script>fixture</script>"
PRIVATE = "Restricted catalogue description"


def details(browser, repo):
    return form(browser.page(repo + "/settings"), repo + "/settings/details", "csrf", "version", "description", "topics")


def edit(browser, repo, description, topics):
    data = dict(details(browser, repo), description=description, topics=topics)
    require(browser.page(repo + "/settings/details", data, 303) == repo + "/settings#repository-details", "settings redirect")
    return data


def preference(browser, repo, action, pressed, count=None):
    path = repo + "/preferences"
    expected = f'name="action" value="{action}" aria-pressed="{str(pressed).lower()}"'
    rows = [row for row in forms(browser.page(repo), path) if expected in row]
    require(len(rows) == 1, "visible form for " + action)
    if count is not None:
        require(f'<span class="count">{count}</span>' in rows[0], "stars from currently authorized users")
    return dict(fields(rows[0], "csrf"), action=action)


def submit(browser, repo, data):
    require(browser.page(repo + "/preferences", data, 303) == repo + "#repository-about", "personal preferences redirect")


def listing(page):
    return set(re.findall(r'<a class="repo-row" href="(/r/[^"/]+)"><span class="repo-icon">', page))


def first_epoch(owner, reader, password):
    new_user(owner, READER, "reader", password)
    reader.login(READER, password)
    grant(owner, VISIBLE, READER, "viewer")
    saved = edit(owner, VISIBLE, DESCRIPTION, "Inventory, rust, Rust, qa-fixture")
    edit(owner, HIDDEN, PRIVATE, "hidden-fixture")
    latest = details(owner, VISIBLE)
    require(latest["description"] == DESCRIPTION and latest["topics"] == "inventory, qa-fixture, rust", "normalized topics")
    owner.page(VISIBLE + "/settings/details", saved, 409)
    owner.page(VISIBLE + "/settings/details", dict(latest, topics="not_a_topic"), 400)
    owner.page(VISIBLE + "/settings/details", dict(latest, csrf="Z" * 43), 403)
    owner.page(VISIBLE + "/settings/details", latest, 403, site="cross-site")

    code = reader.page(VISIBLE)
    require(html.escape(DESCRIPTION) in code and "<script>fixture</script>" not in code, "escaped repository description")
    require('href="/?topic=inventory"' in code and "Edit repository details" not in code, "topic link and owner-scoped settings")
    star = preference(reader, VISIBLE, "star", False, 0)
    reader.page(VISIBLE + "/settings/details", dict(latest, csrf=star["csrf"]), 403)
    reader.page(VISIBLE + "/preferences", dict(star, csrf="Z" * 43), 403)
    reader.page(VISIBLE + "/preferences", dict(star, username="another-user"), 400)
    reader.page(HIDDEN + "/preferences", star, 403)
    reader.page(HIDDEN, status=404)
    submit(reader, VISIBLE, star)
    submit(reader, VISIBLE, star)
    preference(owner, VISIBLE, "star", False, 1)
    preference(owner, VISIBLE, "pin", False)
    submit(reader, VISIBLE, preference(reader, VISIBLE, "pin", False))
    require(listing(reader.page("/?filter=starred")) == {VISIBLE}, "starred filter uses the current user's stars")
    query = urlencode({"filter": "pinned", "q": "ПРИМЕР", "topic": "rust"})
    require(listing(reader.page("/?" + query)) == {VISIBLE},
            "description query, topic and pin filters combine")
    require(not listing(owner.page("/?filter=pinned")), "reader's pin is private")
    index = reader.page("/")
    require('value="inventory"' in index and "hidden-fixture" not in index and PRIVATE not in index and HIDDEN not in index,
            "catalogue topics, results and switcher all follow ACL")
    require(not listing(reader.page("/?topic=hidden-fixture")), "unavailable topic returns no results")
    require(listing(owner.page("/?topic=hidden-fixture")) == {HIDDEN}, "owner can filter their authorized repository")
    own = reader.page("/account")
    require('href="/?filter=pinned"' in own and 'href="/?filter=starred"' in own, "personal catalogue links in settings")
    require('href="/?filter=pinned"' not in owner.page("/u/" + READER), "public profile omits personal pins")

    grant(owner, VISIBLE, READER, "none")
    require(not listing(reader.page("/?filter=pinned")) and "inventory" not in reader.page("/"), "revoking access removes catalogue data")
    reader.page(VISIBLE + "/preferences", star, 403)
    preference(owner, VISIBLE, "star", False, 0)
    grant(owner, VISIBLE, READER, "viewer")
    preference(reader, VISIBLE, "unstar", True, 1)

    archived = owner.page(ARCHIVE + "/settings")
    require("Restore the repository to edit its details." in archived and not forms(archived, ARCHIVE + "/settings/details"),
            "archive disables the shared details form")
    owner.page(ARCHIVE + "/settings/details", dict(latest, version="0"), 403)
    require(ARCHIVE in listing(owner.page("/?filter=archived")) and ARCHIVE not in listing(owner.page("/?filter=active")),
            "archive filters consult canonical state")
    submit(owner, ARCHIVE, preference(owner, ARCHIVE, "pin", False))
    reader.locale = "ru"
    require("Закреплённые" in reader.page("/?filter=pinned") and "Фильтровать" in reader.page("/"), "localized catalogue and filters")
    print("Verified live catalogue forms, personal preferences, archive and repository ACL.", flush=True)


def second_epoch(owner, reader):
    require(details(owner, VISIBLE)["description"] == DESCRIPTION, "description persisted through replacement")
    require(listing(reader.page("/?filter=pinned&topic=inventory")) == {VISIBLE}, "topics and reader pin persisted")
    preference(reader, VISIBLE, "unstar", True, 1)
    require(ARCHIVE in listing(owner.page("/?filter=pinned")) and ARCHIVE in listing(owner.page("/?filter=active")),
            "owner's archived pin persisted and repository was restored")
    edit(owner, ARCHIVE, "Restored repository fixture", "restored")
    submit(reader, VISIBLE, preference(reader, VISIBLE, "unstar", True, 1))
    require(not listing(reader.page("/?filter=starred")) and listing(reader.page("/?filter=pinned")) == {VISIBLE},
            "clearing a star leaves the user's pin")
    submit(reader, VISIBLE, preference(reader, VISIBLE, "unpin", True))
    require(not listing(reader.page("/?filter=pinned")) and listing(owner.page("/?filter=pinned")) == {ARCHIVE},
            "clearing a pin leaves another account's preference")
    print("Verified persisted catalogue state after replacement, repository restoration and scoped preference removal.", flush=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("address", type=ipaddress.IPv4Address)
    cli.add_argument("--reopen", action="store_true")
    args = cli.parse_args()
    require(args.address.is_private, "use only the isolated test network")
    owner_password = sys.stdin.readline().rstrip("\r\n")
    require(re.fullmatch(r"[a-f0-9]{64}", owner_password), "synthetic bootstrap input")
    password = "catalogue-fixture-" + hashlib.sha256(owner_password.encode()).hexdigest()
    owner, reader = Browser(str(args.address)), Browser(str(args.address))
    owner.login("owner", owner_password)
    if args.reopen:
        reader.login(READER, password)
        second_epoch(owner, reader)
    else:
        first_epoch(owner, reader, password)


if __name__ == "__main__":
    main()
