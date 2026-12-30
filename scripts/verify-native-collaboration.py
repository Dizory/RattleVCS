#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify human Issue and Discussion workflows on the disposable paired native service."""
import ipaddress
from pathlib import Path
import re
import runpy
import secrets
import sqlite3
import sys


_pr = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
Client = _pr["Client"]
check = _pr["check"]
value = _pr["value"]
owner_form = _pr["owner_form"]
ExpiredOwnerForm = _pr["ExpiredOwnerForm"]
REPO = _pr["REPO"]
ISSUES = REPO + "/issues"
DISCUSSIONS = REPO + "/discussions"
SETTINGS = REPO + "/settings"


def form(page, route, *keys, for_reply=None):
    rows = re.findall(r'<form [^>]*action="' + re.escape(route) + r'"[^>]*>.*?</form>', page, re.S)
    if for_reply is not None:
        rows = [row for row in rows if f'name="reply" value="{for_reply}"' in row]
    check(len(rows) == 1, "expected exactly one form for " + route)
    return {key: value(rows[0], key) for key in ("csrf", "slug", *keys)}


def login(ip, name, password):
    client = Client(ip)
    client.page("/login", dict(username=name, password=password), 303)
    return client


def owner_post(owner, page, action, values):
    fields = dict(owner_form(owner.page(page), action), **values)
    try:
        return owner.page(action, fields, 303)
    except ExpiredOwnerForm as expired:
        return owner.page(action, dict(fields, **expired.renewed), 303)


def account(owner, name, role, access, settings=SETTINGS):
    password = secrets.token_hex(24)
    check(owner_post(owner, "/settings", "/users", dict(username=name, password=password, role=role))
          == "/settings", "created fixture account")
    grant(owner, name, access, settings)
    return login(owner.ip, name, password)


def grant(owner, name, access, settings=SETTINGS):
    check(owner_post(owner, settings, settings + "/set", dict(username=name, level=access)) == settings,
          "updated repository grant")


def exercise(owner):
    viewer = account(owner, "issue-viewer", "reader", "viewer")
    writer = account(owner, "issue-writer", "writer", "contributor")
    issue = ISSUES + "/1"
    create = form(owner.page(ISSUES), ISSUES + "/create")
    draft = dict(create, title="Original bore notes", description="**Check the bore.** <script>")
    check("issue-create" not in viewer.page(ISSUES), "viewer cannot create an issue")
    owner.page(ISSUES + "/create", draft, 403, site="cross-site")
    owner.page(ISSUES + "/create", dict(draft, csrf="A" * 43), 403)
    owner.page(ISSUES + "/create", dict(draft, slug="unrelated"), 400)
    owner.page(ISSUES + "/create", dict(draft, reply="1"), 400)
    owner.page(ISSUES + "/create", status=404)
    owner.page("/r/unrelated/issues/create", draft, 404)
    check(owner.page(ISSUES + "/create", draft, 303) == issue, "issue goes to its canonical detail")
    html = owner.page(issue)
    check("<strong>Check the bore.</strong>" in html and "&lt;script&gt;" in html and "<script>" not in html,
          "safe Markdown is rendered in the real issue")
    edit = form(html, ISSUES + "/edit", "id", "version")
    check(owner.page(ISSUES + "/edit", dict(edit, title="Updated bore notes", description="Bore check remains."),
                     303) == issue, "issue edit")
    owner.page(ISSUES + "/edit", dict(edit, title="Stale title", description=""), 409)
    check("Updated bore notes" in owner.page(ISSUES + "?q=Updated"), "search sees updated issue title")
    html = viewer.page(issue)
    comment = form(html, ISSUES + "/comment", "id")
    check(ISSUES + "/edit" not in html and ISSUES + "/close" not in html, "viewer sees only permitted controls")
    viewer.page(ISSUES + "/close", comment, 403)
    viewer.page(ISSUES + "/edit", dict(edit, csrf=comment["csrf"], title="Refused title", description=""), 403)
    check(viewer.page(ISSUES + "/comment", dict(comment, body="Measured bore."), 303)
          == issue + "#issue-comment-1", "viewer can comment")
    edit_comment = form(viewer.page(issue), ISSUES + "/edit-comment", "id", "reply", "version")
    check(viewer.page(ISSUES + "/edit-comment", dict(edit_comment, body="Measured both bores."), 303)
          == issue + "#issue-comment-1", "author can edit their comment")
    close = form(writer.page(issue), ISSUES + "/close", "id")
    check(writer.page(ISSUES + "/close", close, 303) == issue, "contributor can close")
    writer.page(ISSUES + "/close", close, 409)
    viewer.page(ISSUES + "/comment", dict(comment, body="Refused after close."), 409)
    reopen = form(writer.page(issue), ISSUES + "/reopen", "id")
    check(writer.page(ISSUES + "/reopen", reopen, 303) == issue, "contributor can reopen")
    owner.cookie = owner.cookie.replace("__Host-rvlocale=en", "__Host-rvlocale=ru")
    html = owner.page(issue)
    check('lang="ru"' in html and "Изменить задачу" in html and "Добавить комментарий" in html,
          "native issue forms available in Russian")
    owner.cookie = owner.cookie.replace("__Host-rvlocale=ru", "__Host-rvlocale=en")

    topic = DISCUSSIONS + "/1"
    category = form(owner.page(DISCUSSIONS), DISCUSSIONS + "/category")
    check(owner.page(DISCUSSIONS + "/category", dict(category, name="Вопросы", kind="qa"), 303)
          == DISCUSSIONS + "?category=1", "owner can add a Q&A category")
    owner.page(DISCUSSIONS + "/category", dict(category, name="вопросы", kind="qa"), 409)
    viewer.page(DISCUSSIONS + "/category", dict(category, csrf=comment["csrf"], name="Refused", kind="qa"), 403)
    create = form(writer.page(DISCUSSIONS), DISCUSSIONS + "/create")
    topic_draft = dict(create, category="1", title="Bore question", body="Which tool?")
    writer.page(DISCUSSIONS + "/create", dict(topic_draft, category="99"), 404)
    check(writer.page(DISCUSSIONS + "/create", topic_draft, 303) == topic, "writer can post a discussion")
    reply = form(viewer.page(topic), DISCUSSIONS + "/reply", "id")
    check(viewer.page(DISCUSSIONS + "/reply", dict(reply, body="Use the roughing tool first."), 303)
          == topic + "#discussion-reply-1", "viewer reply address")
    check(writer.page(DISCUSSIONS + "/reply", dict(create, id="1", parent="1", body="Which insert?"), 303)
          == topic + "#discussion-reply-2", "nested reply address")
    html = writer.page(topic)
    check('href="' + topic + '#discussion-reply-1"' in html, "nested reply links to its parent")
    topic_edit = form(html, DISCUSSIONS + "/edit", "id", "version")
    edit_reply = form(html, DISCUSSIONS + "/edit-reply", "id", "reply", "version")
    check(writer.page(DISCUSSIONS + "/edit", dict(topic_edit, title="Updated bore question", body="Which insert?"),
                      303) == topic, "topic author edits the topic")
    check(writer.page(DISCUSSIONS + "/edit-reply", dict(edit_reply, body="Use a round insert."), 303)
          == topic + "#discussion-reply-2", "reply author edits their reply")
    answer = form(html, DISCUSSIONS + "/answer", "id", "reply", for_reply=2)
    viewer.page(DISCUSSIONS + "/answer", dict(answer, csrf=reply["csrf"]), 403)
    check(writer.page(DISCUSSIONS + "/answer", answer, 303) == topic + "#discussion-reply-2",
          "topic author selects an answer")
    check("Accepted answer" in owner.page(topic), "accepted answer is visible")
    lock = form(owner.page(topic), DISCUSSIONS + "/lock", "id")
    check(owner.page(DISCUSSIONS + "/lock", dict(lock, reason="Review in progress"), 303) == topic, "lock topic")
    viewer.page(DISCUSSIONS + "/reply", dict(reply, body="Refused while locked."), 409)
    html = writer.page(topic)
    check(DISCUSSIONS + "/reply" not in html and DISCUSSIONS + "/edit" not in html,
          "locked topic suppresses writer replies and edits")
    unlock = form(owner.page(topic), DISCUSSIONS + "/unlock", "id")
    check(owner.page(DISCUSSIONS + "/unlock", dict(unlock, reason="Review complete"), 303) == topic, "unlock topic")
    hide = form(owner.page(topic), DISCUSSIONS + "/hide-reply", "id", "reply", for_reply=2)
    check(owner.page(DISCUSSIONS + "/hide-reply", dict(hide, reason="Sensitive fixture"), 303)
          == topic + "#discussion-reply-2", "hide selected answer atomically")
    html = viewer.page(topic)
    check("Use a round insert" not in html and "Accepted answer" not in html and "Use the roughing tool first" in html,
          "hidden content and selected answer both disappear")
    writer.page(DISCUSSIONS + "/answer", answer, 409)
    check(writer.page(DISCUSSIONS + "/create", dict(topic_draft, title="Hidden draft",
                                                   body="This hidden fixture must not reappear."), 303)
          == DISCUSSIONS + "/2", "separate topic to moderate")
    hide_topic = form(owner.page(DISCUSSIONS + "/2"), DISCUSSIONS + "/hide-topic", "id")
    owner.page(DISCUSSIONS + "/hide-topic", dict(hide_topic, reason="Duplicate content"), 303)
    hidden = owner.page(DISCUSSIONS + "/2")
    check("This hidden fixture must not reappear." not in hidden and "Hidden draft" not in hidden,
          "hidden topic text and title are withheld")
    audit = owner.page(DISCUSSIONS + "/audit")
    check(all(reason in audit for reason in ("Review in progress", "Review complete", "Sensitive fixture", "Duplicate content")),
          "moderation audit records persisted reasons")
    viewer.page(DISCUSSIONS + "/audit", status=404)
    grant(owner, "issue-viewer", "none")
    viewer.page(issue, status=404)
    viewer.page(ISSUES + "/comment", dict(comment, body="Refused after revocation."), 403)
    viewer.page(DISCUSSIONS + "/reply", dict(reply, body="Refused after revocation."), 403)


def reopened(owner):
    html = owner.page(ISSUES + "/1")
    check(all(s in html for s in ("Updated bore notes", "Bore check remains.", "Measured both bores.", "Close issue")),
          "restarted service retained issue, comment edit and reopen")
    html = owner.page(DISCUSSIONS + "/1")
    check(all(s in html for s in ("Updated bore question", "Use the roughing tool first.", "Lock replies"))
          and "Use a round insert" not in html and "Accepted answer" not in html,
          "restarted service retained discussion edits, moderation and visible reply")
    check("Duplicate content" in owner.page(DISCUSSIONS + "/audit"), "audit survived restart")


def member(owner, slug, reopen):
    check(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", slug) and not slug.endswith("-") and slug != REPO.rsplit("/", 1)[1],
          "disposable registered member slug")
    root = "/r/" + slug
    issues = root + "/issues"
    discussions = root + "/discussions"
    issue = issues + "/1"
    topic = discussions + "/1"
    if reopen:
        page = owner.page(issue)
        check("Member bore issue" in page and "Member confirmation." in page and "Reopen issue" in page,
              "member issue and comment survived owner restart")
        page = owner.page(topic)
        check("Member bore question" in page and "Mount the fixture first." in page and "Accepted answer" in page,
              "member discussion and accepted reply survived owner restart")
        return

    writer = account(owner, "member-collaborator", "writer", "contributor", root + "/settings")
    writer.page(ISSUES, status=404)
    create = form(writer.page(issues), issues + "/create")
    draft = dict(create, title="Member bore issue", description="Verify member scope.")
    writer.page(ISSUES + "/create", dict(draft, slug="sandbox"), 403)
    writer.page(issues + "/create", dict(draft, slug="sandbox"), 400)
    check(writer.page(issues + "/create", draft, 303) == issue, "contributor creates an issue in member")
    comment = form(writer.page(issue), issues + "/comment", "id")
    check(writer.page(issues + "/comment", dict(comment, body="Member confirmation."), 303)
          == issue + "#issue-comment-1", "comment stays in member")
    close = form(writer.page(issue), issues + "/close", "id")
    check(writer.page(issues + "/close", close, 303) == issue, "contributor closes member issue")
    category = form(owner.page(discussions), discussions + "/category")
    check(owner.page(discussions + "/category", dict(category, name="Member Q&A", kind="qa"), 303)
          == discussions + "?category=1", "owner creates member category")
    create = form(writer.page(discussions), discussions + "/create")
    check(writer.page(discussions + "/create", dict(create, category="1", title="Member bore question",
                                                    body="Which setup first?"), 303)
          == topic, "topic stays in member")
    reply = form(writer.page(topic), discussions + "/reply", "id")
    check(writer.page(discussions + "/reply", dict(reply, body="Mount the fixture first."), 303)
          == topic + "#discussion-reply-1", "reply stays in member")
    answer = form(writer.page(topic), discussions + "/answer", "id", "reply", for_reply=1)
    check(writer.page(discussions + "/answer", answer, 303) == topic + "#discussion-reply-1",
          "topic author accepts the member reply")
    check("Member bore issue" not in owner.page(ISSUES) and "Member bore question" not in owner.page(DISCUSSIONS),
          "member rows are absent from anchor lists")
    grant(owner, "member-collaborator", "none", root + "/settings")
    writer.page(issue, status=404)
    writer.page(discussions + "/reply", dict(reply, body="Refused after member revoke."), 403)


def stored(path):
    expected = [
        "issue.opened", "issue.reply.created", "issue.closed", "issue.reopened",
        "discussion.category.created", "discussion.topic.created", "discussion.reply.created",
        "discussion.reply.created", "discussion.answer.changed", "discussion.lock.changed",
        "discussion.lock.changed", "discussion.content.hidden", "discussion.topic.created",
        "discussion.content.hidden",
    ]
    with sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True) as db:
        events = db.execute(
            "SELECT kind,actor,entity,payload,hop FROM forge_events WHERE slug='sandbox' AND "
            "((kind LIKE 'issue.%' AND entity='issue:1') OR "
            "(kind LIKE 'discussion.%' AND entity IN ('category:1','topic:1','topic:2','reply:1:1','reply:1:2'))) "
            "ORDER BY sequence"
        ).fetchall()
        check([kind for kind, *_ in events] == expected, "only successful state changes emitted root events")
        check(events[1][1:3] == ("issue-viewer", "issue:1") and events[2][1] == "issue-writer",
              "events retain authenticated actors and exact issue scope")
        check(events[7][2:4] == ("reply:1:2", '{"parent":1,"reply":2,"topic":1}'), "nested reply event identifies its parent")
        check(events[11][3] == '{"audit":3,"cleared_answer":true,"reply":2,"topic":1}',
              "hide event records atomic answer clearance")
        check(all(hop == 0 for *_, hop in events), "human events are roots")
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "collaboration database integrity")
        check(db.execute("PRAGMA foreign_key_check").fetchall() == [], "collaboration foreign keys")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--stored":
        stored(sys.argv[2])
    else:
        check(len(sys.argv) == 2 or (len(sys.argv) == 3 and sys.argv[2] == "--reopen")
              or (len(sys.argv) == 4 and sys.argv[2] in ("--member", "--member-reopen")),
              "usage: verify-native-collaboration.py IP [--reopen | --member SLUG | --member-reopen SLUG]")
        ip = ipaddress.IPv4Address(sys.argv[1])
        check(ip.is_private, "isolated fixture address")
        password = sys.stdin.readline().rstrip("\r\n")
        owner = login(str(ip), "owner", password)
        if len(sys.argv) == 4:
            member(owner, sys.argv[3], sys.argv[2] == "--member-reopen")
        elif len(sys.argv) == 3:
            reopened(owner)
        else:
            exercise(owner)
    print("Verified isolated paired native Issue and Discussion workflow.")
