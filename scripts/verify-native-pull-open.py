#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Open, discuss, re-review, close and merge PRs on a fresh native browser store.
Run only in the isolated Docker test proxy namespace. The single-use login
is read from stdin. Never print HTTP content, tokens or Git diagnostics.
"""
import base64
import hashlib
import html
from html.parser import HTMLParser
import http.client
from http.cookies import SimpleCookie
import ipaddress
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from urllib.parse import urlencode

HOST = "forge.example.org"
REPO = "/r/sandbox"
ORIGINAL_REVIEW_BODY = "Original caliperfeedback <checked>"


def check(ok, label):
    if not ok:
        raise RuntimeError(label)


class ExpiredOwnerForm(RuntimeError):
    """The owner saw a replacement form after the previous nonce expired."""

    def __init__(self, renewed):
        super().__init__("Owner form expired")
        self.renewed = renewed


class Client:
    def __init__(self, ip):
        self.ip = ip
        self.cookie = "__Host-rvlocale=en"

    def page(self, path, form=None, status=200, *, origin="https://" + HOST, site="same-origin"):
        check(path.startswith("/") and not path.startswith("//"), "relative path")
        headers = {
            "Host": HOST, "X-Forwarded-Proto": "https", "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": site, "Sec-Fetch-Dest": "document",
            "Accept": "text/html,application/xhtml+xml", "Cookie": self.cookie,
        }
        if site is None:
            for name in ("Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"):
                del headers[name]
        body = None
        if form is not None:
            headers.update({"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"})
            body = urlencode(form).encode("ascii")
        conn = http.client.HTTPConnection(self.ip, 18081, timeout=16)
        try:
            conn.request("GET" if body is None else "POST", path, body=body, headers=headers)
            r = conn.getresponse()
            text = r.read(2 << 20).decode("utf-8")
            if (r.status == 409 and status != 409 and form and "nonce" in form
                    and "This form has expired." in text):
                check("password" not in form or form["password"] not in text, "no password in a replacement form")
                raise ExpiredOwnerForm(owner_form(text, path))
            check(r.status == status, f"{path.split('?')[0]} returned {r.status} (expected {status})")
            policy = r.getheader("Content-Security-Policy", "")
            if 'id="signin-form"' in text:
                scripts = re.findall(r"<script>(.*?)</script>", text, re.S)
                check(len(scripts) == 1 and 'id="signin-reveal"' in text, "one static password control")
                digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
                check(policy.endswith(f"; script-src 'sha256-{digest}'") and "unsafe-inline" not in policy,
                      "sign-in CSP matches the static password control")
                check(not r.getheader("Set-Cookie") and 'name="csrf"' not in text, "public form only")
            elif path == REPO + "/tokens/issue" and 'id="pat-secret"' in text:
                # The one-time token receipt has its own replay guard.
                scripts = re.findall(r"<script>(.*?)</script>", text, re.S)
                check(len(scripts) == 1 and "signin-reveal" not in text, "isolated receipt script")
                digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
                check(re.findall(r"script-src [^;]*", policy) == [f"script-src 'sha256-{digest}'"],
                      "only the receipt script is allowed")
            else:
                check("script-src" not in policy, "no scripts on regular pages")
            if path == "/login" and body is not None and status == 303:
                m = re.search(r"__Host-rvsession=[A-Za-z0-9_-]{43}(?=;)", r.getheader("Set-Cookie", ""))
                check(m and r.getheader("Location") == "/", "session missing")
                self.cookie += "; " + m[0]
            if path in ("/diff-view", "/reviewed-file") and body is not None:
                cookie_name = "__Host-rvdiff" if path == "/diff-view" else "__Host-rvreview"
                cookies = [header for key, header in r.getheaders() if key.lower() == "set-cookie"]
                if status == 303:
                    check(len(cookies) == 1, "preference only sets its own cookie")
                    parsed = SimpleCookie(cookies[0])
                    check(list(parsed) == [cookie_name], "preference cookie name")
                    preference = parsed[cookie_name]
                    check(preference["secure"] and preference["httponly"] and
                          preference["samesite"].lower() in ("lax", "strict") and
                          preference["path"] == "/" and not preference["domain"], "preference cookie scope")
                    if path == "/diff-view":
                        check(preference.value == form["view"], "layout cookie value")
                    if path == "/reviewed-file" and form["viewed"] == "1":
                        check(preference.value, "viewed cookie value")
                    retained = [cookie for cookie in self.cookie.split("; ")
                                if not cookie.startswith(cookie_name + "=")]
                    if preference["max-age"] != "0":
                        retained.append(f"{cookie_name}={preference.value}")
                    self.cookie = "; ".join(retained)
                else:
                    check(not cookies and r.getheader("Location") is None,
                          "refused preference form cannot set cookies or redirect")
            return r.getheader("Location") if status == 303 else text
        finally:
            conn.close()


def value(text, key):
    m = re.search(r'name="' + key + r'" value="([^"]*)"', text)
    check(m, "missing " + key)
    return html.unescape(m[1])


def diff_view(page, target, active):
    switch = re.search(r'<form class="review-layout-switch"[^>]*>.*?</form>', page, re.S)
    check(switch, "text patch layout form")
    start = switch[0].split(">", 1)[0]
    check('action="/diff-view"' in start and 'method="post"' in start, "layout action and method")
    form = {key: value(switch[0], key) for key in ("csrf", "return_to")}
    check(form["csrf"] and form["return_to"] == target and "#" not in target, "exact layout return target")
    buttons = [tag for tag in re.findall(r"<button\b[^>]*>", switch[0]) if 'name="view"' in tag]
    check(len(buttons) == 2, "two layout buttons")
    for mode in ("unified", "split"):
        matching = [tag for tag in buttons if f'value="{mode}"' in tag]
        check(len(matching) == 1 and ('aria-pressed="true"' in matching[0]) == (mode == active),
              "selected layout button")
    check(('class="review-code review-split"' in page) == (active == "split"), "rendered layout")
    if active == "unified":
        check('class="review-code"' in page and 'class="review-pair"' not in page, "one-column text patch")
    else:
        check('class="review-pair"' in page, "side-by-side text rows")
    return form


def choose_diff_view(client, fields, view, anchor="patch", *, viewed=None):
    target = fields["return_to"]
    check(client.page("/diff-view", dict(fields, view=view), 303) == target + "#" + anchor,
          "layout change retains the selected patch or line")
    page = client.page(target)
    if viewed is not None:
        viewed_form(page, target, *viewed)
    return diff_view(page, target, view)


def viewed_form(page, target, total, count, marked, next_file=None):
    switch = re.search(r'<form class="review-viewed"[^>]*>.*?</form>', page, re.S)
    check(switch, "pull file viewed form")
    start = switch[0].split(">", 1)[0]
    check('method="post"' in start and 'action="/reviewed-file"' in start, "viewed action and method")
    fields = {key: value(switch[0], key) for key in ("csrf", "return_to")}
    check(fields["csrf"] and fields["return_to"] == target and "#" not in target, "exact viewed return target")
    pressed, selected = ("true", "0") if marked else ("false", "1")
    button = re.search(r'<button\b[^>]*name="viewed"[^>]*>', switch[0])
    check(button and f'aria-pressed="{pressed}"' in button[0] and f'value="{selected}"' in button[0],
          "viewed toggle matches the file status")
    progress = re.search(r'<progress class="review-progress"[^>]*>', page)
    check(progress and f'max="{total}"' in progress[0] and f'value="{count}"' in progress[0],
          "viewed progress matches the full file list")
    link = re.search(r'<a class="review-next-file"[^>]*>', page)
    if next_file is None:
        check(link is None, "no other unread file to open")
    else:
        check(link and f'href="{html.escape(next_file)}"' in link[0], "next unread file link")
    return dict(fields, viewed=selected)


def submit_viewed(client, fields, anchor="patch"):
    check(client.page("/reviewed-file", fields, 303) == fields["return_to"] + "#" + anchor,
          "viewed change retains the selected file or line")


def check_diff_views(client, location, comparison, base, first, second):
    tab = location + "/files?file=1"
    fields = diff_view(client.page(location + "/files"), tab, "unified")
    original_cookie = client.cookie
    separate = Client(client.ip)
    separate.cookie = original_cookie
    choose_diff_view(client, fields, "split")
    check(client.cookie == original_cookie + "; __Host-rvdiff=split", "session and locale retained")
    diff_view(separate.page(tab), tab, "unified")

    fields = dict(fields, view="unified")
    client.page("/diff-view", dict(fields, csrf="t" * 43), 403)
    client.page("/diff-view", fields, 400, origin="https://other.example.org")
    Client(client.ip).page("/diff-view", fields, 403)
    for changes in ({"view": "Split"}, {"return_to": "//other.example.org/"},
                    {"return_to": tab + "#patch"}, {"return_to": "/login"}):
        client.page("/diff-view", dict(fields, **changes), 400)
    client.page("/diff-view", [*fields.items(), ("view", "split")], 400)
    check(client.cookie == original_cookie + "; __Host-rvdiff=split", "refused forms retain cookies")
    check(diff_view(client.page(tab), tab, "split")["csrf"] == fields["csrf"], "same authenticated session")

    check('class="review-layout-switch"' not in client.page(location + "/commits"),
          "commit list has no layout control")

    pinned = comparison + f"&mode=changes&expected_base={base}&expected_head={second}&file=1"
    diff_view(client.page(pinned), pinned, "split")
    commit = f"{REPO}/commit/{second}?branch=feature%2Freview&expected_tip={second}&file=1"
    diff_view(client.page(commit), commit, "split")
    history = (f"{REPO}/history?branch=feature%2Freview&path=test.txt&expected_tip={second}"
               f"&base={first}&rev={second}")
    fields = diff_view(client.page(history), history, "split")
    fields = choose_diff_view(client, fields, "unified", "comparison-title")
    choose_diff_view(client, fields, "split", "comparison-title")


def activity(card, action, number=1):
    match = re.search(r'<form id="pull-' + action + r'" action="([^"]+)" method="post">.*?</form>', card, re.S)
    check(match and match[1] == REPO + "/pulls/" + action, "repository action")
    data = {k: value(match[0], k) for k in ("csrf", "slug", "id")}
    check(data["slug"] == "sandbox" and data["id"] == str(number), "repository and pull number")
    if action == "comment":
        data["seen"] = value(match[0], "seen")
        if 'name="return_revision"' in match[0]:
            data["return_revision"] = value(match[0], "return_revision")
    if action in ("merge", "update-branch"):
        for key in ("expected_source", "expected_target"):
            data[key] = value(match[0], key)
    if action == "update-branch":
        for key in ("expected_ancestor", "expected_tree"):
            data[key] = value(match[0], key)
    if 'name="revision"' in match[0]:
        data["revision"] = value(match[0], "revision")
    return match[1], data


class ReviewMarkup(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.form = None
        self.fields = {}
        self.body = False
        self.events = []
        self.inside_form = False
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "pr-review-event" in attrs.get("class", "").split():
            self.events.append(attrs.get("data-verdict"))
        if tag == "form" and attrs.get("id") == "pr-review-form":
            check(self.form is None, "one final review form")
            self.form = attrs
            self.inside_form = True
        if self.inside_form and tag == "input" and attrs.get("type") == "hidden":
            self.fields[attrs["name"]] = attrs.get("value", "")
        if self.inside_form and tag == "textarea" and attrs.get("name") == "body":
            self.body = True

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside_form = False


def final_review_form(page, number, version, source, target):
    markup = ReviewMarkup(page)
    endpoint = REPO + "/pulls/comment"
    check(markup.form and markup.form.get("action") == endpoint and markup.form.get("method") == "post"
          and markup.body, "final review form submits a review body")
    fields = markup.fields
    expected = dict(slug="sandbox", id=str(number), review_version=str(version),
                    source_oid=source, target_oid=target, verdict="comment")
    check(all(fields.get(key) == val for key, val in expected.items()) and
          fields.get("csrf") and fields.get("seen", "").isdecimal(),
          "author review form pins the comparison and allows a comment")
    return endpoint, {key: fields[key] for key in (*expected, "csrf", "seen")}


def check_final_review(page, number, body, *, form=True, team=False):
    markup = ReviewMarkup(page)
    events = ["comment", "changes", "approve", "withdraw", "approve"] if team else ["comment"]
    check(markup.events == events and page.count(f'id="pull-comment-{number}"') == 1
          and html.escape(body) in page and "rv-thread:review-v1" not in page,
          "one final review event displays the comment without its stored marker")
    if not form:
        check(markup.form is None, "completed PR has no final review form")


def check_review_draft(page, body, latest):
    draft = re.search(r'<textarea id="pr-review-draft" [^>]*readonly[^>]*>\n(.*?)</textarea>', page, re.S)
    check(draft and html.unescape(draft[1]) == body, "failed review preserves the original plain text")
    check(f'href="{latest}"' in page and 'class="pr-draft-recovery"' in page and
          ReviewMarkup(page).form is None and "rv-thread:review-v1" not in page,
          "review recovery only links back, without silently posting the stale review")


def check_review_search(client, location, query, present):
    page = client.page(REPO + "/pulls?" + urlencode({"q": query}))
    check((f'href="{location}"' in page) == present, f"pull search matches review filter {query}")


def check_unavailable_review_requests(client, location, card):
    check('id="pr-request-form"' not in card, "no review request form without eligible reviewers")
    endpoint, fields = activity(card, "comment", 2)
    request = dict(fields, reviewer="owner", request="ask")
    client.page(endpoint, request, 403)
    client.page(endpoint, dict(request, reviewer="missing-reviewer"), 403)
    for invalid in ({"reviewer": "@owner"}, {"request": "add"}, {"body": "unexpected"},
                    {"review": "file=1&line=R2"}, {"verdict": "comment"}):
        client.page(endpoint, dict(request, **invalid), 400)
    check_review_search(client, location, "#2 review-requested:@me", False)


def owner_form(page, action):
    match = re.search(r'<form [^>]*action="' + re.escape(action) + r'"[^>]*>.*?</form>', page, re.S)
    check(match, "missing owner form")
    return {key: value(match[0], key) for key in ("csrf", "nonce")}


def check_reviewer_access(owner, location, number, source, target, first_reply):
    """Use only the disposable instance's normal owner and reviewer forms."""
    name = "reviewer"
    initial = secrets.token_hex(24)
    def send_form(action, fields, status):
        # A supervised worker can finish its request budget between the GET
        # and the POST. Exercise its explicit 409 recovery exactly once.
        try:
            return owner.page(action, fields, status)
        except ExpiredOwnerForm as expired:
            updated = expired.renewed
            check(updated["nonce"] != fields["nonce"], "fresh owner form after rotation")
            print("Owner form explicitly refreshed after worker rotation.")
            return owner.page(action, dict(fields, **updated), status)

    accounts = owner.page("/settings")
    create = dict(owner_form(accounts, "/users"), username=name, password=initial, role="reader")
    owner.page("/users", dict(create, role="owner"), 400)
    check('action="/roles"' not in accounts, "owner does not have a role edit control")
    short = send_form("/users", dict(create, password="too-short"), 400)
    check("too-short" not in short and "12 characters" in short, "invalid password never appears in the response")
    create.update(owner_form(short, "/users"))
    check(send_form("/users", create, 303) == "/settings", "new account created")
    expired = owner.page("/users", create, 409)
    check("expired" in expired and initial not in expired, "expired form returns a fresh roster without the password")
    duplicate = owner.page("/users", dict(create, **owner_form(expired, "/users")), 409)
    check("already in use" in duplicate and initial not in duplicate, "duplicate username reported without credentials")
    settings = REPO + "/settings"
    assignment = settings + "/set"
    pending = owner.page(location)
    check('id="pr-request-form"' not in pending and 'id="pr-request-popup"' in pending and
          f'href="{settings}"' in pending, "new account needs an explicit repository grant before assignment")
    check("server-release-check" in owner.page(settings), "repository settings keep the local release report")
    grant = dict(owner_form(owner.page(settings), assignment), username=name, level="viewer")
    check(send_form(assignment, grant, 303) == settings, "owner granted viewer access")
    stale_grant = owner.page(assignment, grant, 409)
    check(owner_form(stale_grant, assignment)["nonce"] != grant["nonce"], "refresh the one-use access form")
    reviewer = Client(owner.ip)
    reviewer.page("/login", dict(username=name, password=initial), 303)
    reviewer.page("/settings", status=403)
    reviewer.page(settings, status=403)
    check('href="/settings"' not in reviewer.page(location), "owner tools are hidden from viewers")
    check('id="pr-request-form"' not in reviewer.page(location), "viewer does not assign other reviewers")
    endpoint = REPO + "/pulls/comment"

    def ask_fields():
        form = re.search(r'<form [^>]*id="pr-request-form"[^>]*>.*?</form>', owner.page(location), re.S)
        check(form and f'<option value="{name}">' in form[0], "only a repository member is offered for review")
        return dict({key: value(form[0], key) for key in ("csrf", "slug", "id", "seen", "request")},
                    reviewer=name)

    def submit(client, fields, offset):
        expected = f"{location}#pull-comment-{first_reply+offset}"
        for _ in range(2):
            check(client.page(endpoint, fields, 303) == expected, "one review event per action, including retry")

    def decide(verdict, body=""):
        page = reviewer.page(location + "/files")
        markup = ReviewMarkup(page)
        check(markup.form and markup.form.get("action") == endpoint and markup.body,
              "viewer has a review form on the files tab")
        fields = markup.fields
        check(fields["id"] == str(number) and fields["source_oid"] == source and fields["target_oid"] == target,
              "decision names both reviewed commits")
        return dict(fields, verdict=verdict, body=body)

    ask = ask_fields()
    denied = dict(ask, csrf=decide("approve")["csrf"])
    reviewer.page(endpoint, denied, 403)
    submit(owner, ask, 0)
    inbox = 'id="incoming-reviews"'
    home = reviewer.page("/")
    queue = REPO + "/pulls?q=review-requested%3A%40me"
    check(inbox in home and f'href="{location}"' in home and f'href="{queue}"' in home,
          "reviewer can open the incoming pull or the filtered worklist directly from the catalogue")
    check(inbox not in owner.page("/") and inbox not in reviewer.page("/?q=sandbox"),
          "assignment stays private to the reviewer and out of catalogue search")
    decline = dict(ask, request="cancel", csrf=denied["csrf"], seen=str(first_reply))
    submit(reviewer, decline, 1)
    check(inbox not in reviewer.page("/"), "declining removes the incoming request")
    check_review_search(reviewer, location, f"#{number} review-requested:@me", False)
    submit(owner, ask_fields(), 2)
    check_review_search(reviewer, location, f"#{number} review-requested:@me", True)
    revision = decide("changes", "Please update the assembly notes.")
    submit(reviewer, revision, 3)
    check(inbox not in reviewer.page("/"), "requesting changes completes a review request")
    check_review_search(reviewer, location, f"#{number} review-requested:@me", False)
    check_review_search(owner, location, f"#{number} review:changes_requested reviewed-by:{name}", True)
    owner.page(endpoint, ask, 409)
    submit(owner, ask_fields(), 4)
    submit(reviewer, decide("approve"), 5)
    check_review_search(reviewer, location, f"#{number} review:approved reviewed-by:@me", True)
    reviewer.page(endpoint, revision, 409)
    submit(reviewer, decide("withdraw"), 6)
    check_review_search(reviewer, location, f"#{number} review:approved", False)
    submit(reviewer, decide("approve", "Dimensions checked."), 7)
    check_review_search(owner, location, f"#{number} review:approved", True)
    users = owner.page("/settings")
    roles = dict(owner_form(users, "/roles"), username=name, role="writer")
    check(initial not in users and name in users, "owner page shows the account without the credential")
    check(send_form("/roles", roles, 303) == "/settings", "role update from the owner console")
    owner.page("/roles", roles, 409)
    send_form("/roles", dict(owner_form(owner.page("/settings"), "/roles"), username="owner", role="reader"), 403)
    changed = Client(owner.ip)
    changed.page("/login", dict(username=name, password=initial), 303)
    check('id="pr-request-form"' not in changed.page(location), "writer still needs a contributor grant")
    submit(owner, ask_fields(), 8)
    check(inbox in changed.page("/"), "a new review request appears on the home page")
    drop = dict(owner_form(owner.page(settings), assignment), username=name, level="none")
    check(send_form(assignment, drop, 303) == settings, "removed the exercise viewer grant")
    changed.page(location, status=404)
    denied_home = changed.page("/")
    check(inbox not in denied_home and location not in denied_home, "revocation removes incoming review links")
    check('id="pr-request-form"' not in owner.page(location), "former viewer no longer appears as a candidate")
    check_review_search(owner, location, f"#{number} review:approved reviewed-by:{name}", True)
    print("Owner created a viewer, granted access and exercised the assignment, decline, re-review and withdrawal flow.")


def check_review(client, card, location, tip, *, current=True):
    for sub in ("/commits", "/files"):
        check('href="' + location + sub + '"' in card, "review tab " + sub)
    commits = client.page(location + "/commits")
    check('aria-current="page"' in commits and 'id="pr-commits-title"' in commits and
          "Measure part width" in commits and "Measure part height" in commits and
          tip[:10] in commits, "both reviewed commits")
    files = client.page(location + "/files?file=1")
    check('id="patch-title"' in files and "test.txt" in files and "Review 1" in files and
          "Review 2" in files and 'href="' + location + '/files?file=1#patch"' in files,
          "reviewed file and patch")
    check('name="return_to" value="' + location + '/files?file=1"' in files, "locale retains selected file")
    check(('class="review-open"' in files) == current, "source link matches reviewed head")
    for page in (commits, files):
        check("Post-review change" not in page and 'id="pull-merge"' not in page and 'id="pull-close"' not in page and
              'href="' + location + '"' in page, "read-only review with conversation link")


def check_right_diff_column(client, location):
    tab = location + "/files?file=1"
    focus = tab + "&line=R2"
    patch = client.page(tab)
    diff_view(patch, tab, "split")
    check(re.search(r'<div class="review-row plus"[^>]*id="R2"', patch), "right column changed line")
    layout = diff_view(client.page(focus), focus, "split")
    layout = choose_diff_view(client, layout, "unified", "R2")
    choose_diff_view(client, layout, "split", "R2")


def line_note(client, location):
    tab = location + "/files?file=1"
    focus = tab + "&line=R2"
    patch = client.page(tab)
    check('href="?file=1&amp;line=R2#R2"' in patch, "changed line link")
    page = client.page(focus)
    m = re.search(r'<form [^>]*id="pr-line-comment"[^>]*>.*?</form>', page, re.S)
    check(m and 'action="' + REPO + '/pulls/comment"' in m[0], "scoped review reply form")
    fields = {k: value(m[0], k) for k in ("slug", "csrf", "id", "seen", "review")}
    check(fields["review"] == "file=1&line=R2" and fields["id"] == "2" and fields["seen"] == "0",
          "bound position and count")
    comment = REPO + "/pulls/comment"
    fields["body"] = "Height <tag> **checked**"
    client.page(comment, dict(fields, csrf="t" * 43), 403)
    client.page(comment, dict(fields, body="x" * 1000), 400)
    client.page(comment, dict(fields, body=" "), 400)
    client.page(comment, dict(fields, path="test.txt"), 400)
    client.page(comment, dict(fields, review="file=1&line=R3"), 400)
    client.page(comment, dict(fields, review="file=1&line=R02"), 400)
    client.page(comment, dict(fields, review="file=1&line=R2&file=2"), 400)
    client.page(tab + "&line=R3", status=400)
    anchor = client.page(comment, fields, 303)
    check(anchor == focus + "#pr-note-1", "return to submitted review comment")
    check(client.page(comment, fields, 303) == anchor, "idempotent line comment")
    thread = client.page(focus)
    check(thread.count('id="pr-note-1"') == 1 and 'id="pr-note-2"' not in thread and
          'href="' + location + '#pull-comment-1"' in thread and "Height &lt;tag&gt;" in thread,
          "one thread, escaped contents, link to discussion")
    check('class="pr-annotated"' in thread and 'class="pr-file-notes"' in thread,
          "line and file markers")
    check('id="pr-note-1"' not in client.page(tab + "&line=R1"), "different line has no comment")
    return comment, fields


def check_viewed_file(client, location, focus, page, layout, comparison):
    previous = location + "/files?file=1"
    fields = viewed_form(page, focus, 2, 0, False, previous + "#patch")
    separate = Client(client.ip)
    separate.cookie = client.cookie
    before = client.cookie
    client.page("/reviewed-file", dict(fields, csrf="t" * 43), 403)
    for target in (comparison, location + "/files?file=0"):
        client.page("/reviewed-file", dict(fields, return_to=target), 400)
    check(client.cookie == before, "refused viewed forms retain cookies")
    submit_viewed(client, fields, "L1")
    check(client.cookie.startswith(before + "; __Host-rvreview="), "viewed retains layout, locale and session")
    viewed_form(separate.page(focus), focus, 2, 0, False, previous + "#patch")
    viewed_form(client.page(previous), previous, 2, 1, False)

    layout = choose_diff_view(client, layout, "unified", "L1", viewed=(2, 1, True, previous + "#patch"))
    choose_diff_view(client, layout, "split", "L1", viewed=(2, 1, True, previous + "#patch"))
    page = client.page(focus)
    submit_viewed(client, viewed_form(page, focus, 2, 1, True, previous + "#patch"), "L1")
    viewed_form(client.page(focus), focus, 2, 0, False, previous + "#patch")


def deleted_line_note(client, location, comparison):
    tab = location + "/files?file=2"
    patch = client.page(tab)
    diff_view(patch, tab, "split")
    left = re.search(r'<div class="review-row minus"[^>]*id="L1"', patch)
    right = re.search(r'<div class="review-row plus"[^>]*id="R1"', patch)
    check(left and right and patch.rfind('class="review-pair"', 0, left.start()) ==
          patch.rfind('class="review-pair"', 0, right.start()), "removed line shares a pair with its replacement")
    check('href="?file=2&amp;line=L1#L1"' in patch and 'href="?file=2&amp;line=R1#R1"' in patch,
          "both columns retain their own line links")
    focus = tab + "&line=L1"
    page = client.page(focus)
    layout = diff_view(page, focus, "split")
    check_viewed_file(client, location, focus, page, layout, comparison)
    form = re.search(r'<form [^>]*id="pr-line-comment"[^>]*>.*?</form>', page, re.S)
    check(form, "deleted line comment form")
    fields = {key: value(form[0], key) for key in ("slug", "csrf", "id", "seen", "review")}
    check(fields["review"] == "file=2&line=L1", "comment targets the deleted line")
    fields["body"] = "Review the previous width"
    check(client.page(REPO + "/pulls/comment", fields, 303) == focus + "#pr-note-1",
          "deleted line comment returns to its thread")
    previous = client.page(focus)
    added = client.page(tab + "&line=R1")
    # The navigator previews this comment above both sides of the patch.
    # Its actual reply and state controls belong to the deleted line alone.
    check(fields["body"] in previous and 'id="pr-note-1"' in previous and
          line_thread(previous, "open", action="resolve")["review"] == "file=2&line=L1" and
          fields["body"] not in line_thread(added, "new") and 'id="pr-note-1"' not in added,
          "deleted and added lines have separate threads")
    check('class="pr-thread-excerpt" dir="auto">' + fields["body"] + '</span>' in added and
          'class="pr-thread-next" href="?file=2&amp;line=L1#L1"' in added,
          "a different line can jump to the previewed conversation")


def check_line_history(client, location):
    focus = location + "/files?file=1&line=R2"
    card = client.page(location)
    check('class="pr-diff-link" href="' + html.escape(focus) + '#R2"' in card and
          "test.txt:+2" in card and "Height &lt;tag&gt;" in card, "review link in the conversation")
    thread = client.page(focus)
    check('id="pr-note-1"' in thread and 'id="pr-line-comment"' not in thread and
          "Post-review change" not in thread, "preserved read-only thread on the original line")


def line_thread(page, state, *, action=None):
    match = re.search(r'<section class="pr-inline"[^>]*>.*?</section>', page, re.S)
    check(match and f'data-thread-state="{state}"' in match[0].split(">", 1)[0],
          f"line conversation is {state}")
    section = match[0]
    controls = re.findall(r'<form class="pr-thread-state"[^>]*>.*?</form>', section, re.S)
    if action is None:
        check(not controls, "line conversation has no state controls")
        return section
    check(len(controls) == 1, "line conversation has one state control")
    form = controls[0]
    check(f'action="{REPO}/pulls/comment"' in form and 'method="post"' in form and
          re.search(rf'<button (?=[^>]*type="submit")(?=[^>]*name="thread")(?=[^>]*value="{action}")', form),
          f"line conversation offers {action}")
    keys = ["slug", "csrf", "id", "seen", "review", "last"]
    if 'name="revision"' in form:
        keys.append("revision")
    return {**{key: value(form, key) for key in keys}, "thread": action}


def transition(client, focus, fields, number):
    endpoint = REPO + "/pulls/comment"
    anchor = f"{focus}#pr-note-{number}"
    for _ in range(2):
        check(client.page(endpoint, fields, 303) == anchor, "state change and retry keep the selected line")


def check_thread_lifecycle(client, location, original_note):
    focus = location + "/files?file=1&line=R2"
    endpoint = REPO + "/pulls/comment"
    resolve = line_thread(client.page(focus), "open", action="resolve")
    check(resolve["last"] == "1" and resolve["review"] == "file=1&line=R2" and
          "revision" not in resolve, "original discussion control binds to its latest reply")
    empty = location + "/files?file=1&line=R1"
    line_thread(client.page(empty), "new")
    client.page(endpoint, dict(resolve, review="file=1&line=R1"), 409)
    client.page(endpoint, dict(resolve, csrf="t" * 43), 403)
    client.page(endpoint, resolve, 400, origin="https://other.example.org")
    for invalid in ({"last": "0"}, {"last": "01"}, {"thread": "close"}, {"body": "extra"}):
        client.page(endpoint, dict(resolve, **invalid), 400)
    client.page(endpoint, dict(original_note, body="<!-- rv-thread:resolve -->"), 400)
    general_path, general = activity(client.page(location), "comment", 2)
    client.page(general_path, dict(general, body="<!-- rv-thread:resolve -->"), 400)

    transition(client, focus, resolve, 2)
    reopen = line_thread(client.page(focus), "resolved", action="reopen")
    check(reopen["last"] == "2" and reopen["seen"] == "2", "an idempotent resolve stores one reply")
    transition(client, focus, reopen, 3)
    resolve_again = line_thread(client.page(focus), "open", action="resolve")
    check(resolve_again["last"] == "3" and resolve_again["seen"] == "3", "reopen stores one reply")
    client.page(endpoint, dict(resolve_again, last="2"), 409)
    transition(client, focus, resolve_again, 4)

    page = client.page(focus)
    line_thread(page, "resolved", action="reopen")
    form = re.search(r'<form [^>]*id="pr-line-comment"[^>]*>.*?</form>', page, re.S)
    check(form, "a resolved conversation accepts a new reply")
    reply = {key: value(form[0], key) for key in ("slug", "csrf", "id", "seen", "review")}
    reply["body"] = "One more measurement"
    check(client.page(endpoint, reply, 303) == focus + "#pr-note-5", "new reply returns to its line")
    last = line_thread(client.page(focus), "open", action="resolve")
    check(last["last"] == "5" and last["seen"] == "5", "a new reply reopens the discussion")
    transition(client, focus, last, 6)
    return line_thread(client.page(focus), "resolved", action="reopen")


def check_merged_thread(client, location):
    focus = location + "/files?file=1&line=R2"
    section = line_thread(client.page(focus), "resolved")
    check("Height &lt;tag&gt;" in section and "One more measurement" in section and
          section.count('id="pr-note-6"') == 1, "merged discussion preserves replies and final state")
    check("rv-thread:" not in section and "rv-thread:" not in client.page(location),
          "stored state markers are not exposed in either discussion view")


def merged_card(client, location, tip):
    card = client.page(location)
    check('id="pull-state">Merged' in card and 'Merged by <bdi>owner</bdi>' in card,
          "recorded merge and actor")
    check('class="pull-merged-head"' in card and tip in card and 'expected_base=' not in card,
          "recorded tip without an obsolete comparison")
    check(not re.search(r'<form id="pull-(?:comment|merge|close)"', card), "merged actions hidden")
    check_review(client, card, location, tip)
    result = REPO + "?branch=stable"
    check('href="' + result + '"' in card and 'test.txt' in client.page(result),
          "working link to the merged tree")


def verify_refs(git, base, tip):
    actual = {ref: oid for oid, ref in (line.split() for line in git("ls-remote", "--heads", "origin").splitlines())}
    check(actual.get("refs/heads/main") == base and actual.get("refs/heads/feature/review") == tip and
          actual.get("refs/heads/stable") == tip, "Git advertises exactly the reviewed target update")
    git("fetch", "-q", "origin", "stable")
    check(git("rev-parse", "FETCH_HEAD") == tip and git("show", "FETCH_HEAD:test.txt") == "Review 1\nReview 2",
          "fetch returns the reviewed contents")


def pat(client):
    path = REPO + "/tokens"
    match = re.search(r'<form id="pat-issue".*?</form>', client.page(path), re.S)
    check(match, "token form")
    data = {n: value(match[0], n) for n in ("nonce", "csrf")}
    data.update(scope="write", label="Local branch review", days="1")
    text = client.page(path + "/issue", data)
    m = re.search(r'<code id="pat-secret"[^>]*>(rvp_[A-Za-z0-9_-]{43})</code>', text)
    check(m, "test PAT receipt")
    return m[1]


def git_client(ip, token, folder):
    auth = base64.b64encode(("owner:" + token).encode()).decode("ascii")
    env = {"HOME": str(folder), "PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "4",
           "GIT_CONFIG_KEY_0": "protocol.version", "GIT_CONFIG_VALUE_0": "0",
           "GIT_CONFIG_KEY_1": "http.extraHeader", "GIT_CONFIG_VALUE_1": "Authorization: Basic " + auth,
           "GIT_CONFIG_KEY_2": "http.extraHeader", "GIT_CONFIG_VALUE_2": "Host: " + HOST,
           "GIT_CONFIG_KEY_3": "http.extraHeader", "GIT_CONFIG_VALUE_3": "X-Forwarded-Proto: https"}

    def git(*args):
        p = subprocess.run(["git", "-c", "user.name=Review QA", "-c", "user.email=qa@example.invalid",
                            *args], cwd=folder, env=env, capture_output=True, timeout=25)
        check(p.returncode == 0, "test Git " + args[0])
        return p.stdout.decode("utf-8").strip()

    git("clone", "-q", f"http://{ip}:18081/git/sandbox.git", ".")
    return git


def compose(client, source, target, number):
    path = REPO + "/compare?" + urlencode({"base": target, "head": source})
    comparison = client.page(path)
    start = re.search(r'<a class="[^"]*compare-create" href="([^"]+)">', comparison)
    check(start, "divergent PR compose link")
    page = client.page(html.unescape(start[1]))
    form = re.search(r'<form class="panel compare-new".*?</form>', page, re.S)
    check(form, "divergent PR form")
    status = "blocked" if source in ("feature/conflict", "feature/resolve") else "ready"
    for content in (comparison, form[0]):
        check(f'class="compare-merge {status}"' in content and "fast-forward" not in content,
              "pre-PR merge check agrees with the live PR")
    fields = {k: value(form[0], k) for k in ("csrf", "source", "target", "expected_source", "expected_target")}
    fields.update(title="Согласовать размеры <партия 2>", body="Проверить правки в обеих ветках.")
    location = client.page(REPO + "/pulls/create", fields, 303)
    check(location == REPO + "/pulls/" + str(number), "divergent PR number")
    return location, client.page(location)


def confirmation(card, number):
    path, fields = activity(card, "merge-commit", number)
    for key in ("expected_source", "expected_target", "expected_tree", "expected_ancestor"):
        fields[key] = value(card, key)
    title = re.search(r'<input [^>]*name="subject"[^>]*value="([^"]+)"', card)
    note = re.search(r'<textarea name="description"[^>]*>(.*?)</textarea>', card, re.S)
    check(title and note and html.unescape(note[1]) == "Согласовать размеры <партия 2>", "editable message")
    check(f"Merge pull request #{number}" in title[1], "default subject")
    fields.update(subject="Слияние чертежей", description="Проверили допуски\r\nОба изменения сохранены")
    return path, fields


def merge_fixture(git, folder):
    git("switch", "-q", "-c", "integration", "main")
    spec = folder / "spec.txt"
    spec.write_bytes("width = 1\r\n# размеры\r\nheight = 2".encode())
    git("add", "spec.txt")
    git("commit", "-qm", "Common dimensions")
    base = git("rev-parse", "HEAD")
    git("branch", "feature/height")
    spec.write_bytes("width = 3\r\n# размеры\r\nheight = 2".encode())
    (folder / "target-only.txt").write_text("target\n")
    git("add", "-A")
    git("commit", "-qm", "Base width")
    target = git("rev-parse", "HEAD")
    git("push", "-q", "origin", "HEAD:refs/heads/integration")
    git("switch", "-q", "feature/height")
    spec.write_bytes("width = 1\r\n# размеры\r\nheight = 4".encode())
    (folder / "source-only.txt").write_text("source\n")
    git("add", "-A")
    git("commit", "-qm", "Proposed height")
    source = git("rev-parse", "HEAD")
    git("push", "-q", "origin", "HEAD:refs/heads/feature/height")
    tree = git("merge-tree", "--write-tree", target, source)
    return base, target, source, tree


def heads(git):
    return {ref.removeprefix("refs/heads/"): oid for oid, ref in
            (line.split() for line in git("ls-remote", "--heads", "origin").splitlines())}


def verify_merge_commit(client, git, location, result, target, source, tree):
    git("fetch", "-q", "origin", "integration")
    check(git("rev-parse", "FETCH_HEAD") == result, "merge commit fetch")
    check(git("show", "-s", "--format=%P", result) == target + " " + source, "ordered merge parents")
    check(git("show", "-s", "--format=%T", result) == tree, "stock Git merge-tree parity")
    check(git("show", "-s", "--format=%an %cn", result) == "owner owner", "server identities")
    check(git("show", "-s", "--format=%B", result) ==
          "Слияние чертежей\n\nПроверили допуски\nОба изменения сохранены", "commit message")
    git("fsck", "--strict", "--full")
    card = client.page(location)
    check('id="pull-state">Merged' in card and 'Merged by <bdi>owner</bdi>' in card and
          'id="pull-merge' not in card, "two-parent merged state")
    link = re.search(r'<a href="([^"]+/commit/' + result + r'\?[^"]+)">', card)
    check(link, "result commit link")
    detail = client.page(html.unescape(link[1]))
    check("Слияние чертежей" in detail and "Проверили допуски\nОба изменения сохранены" in detail and
          "First parent" in detail and "Second parent" in detail and
          f"/commit/{source}?branch=feature%2Fheight&amp;expected_tip={source}" in detail, "result details and parent links")
    check("Proposed height" in client.page(location + "/commits"), "historical source commit")
    files = client.page(location + "/files")
    check("source-only.txt" in files and "target-only.txt" not in files, "historical source diff")


def divergent(client, git, folder):
    base, target, source, tree = merge_fixture(git, folder)
    before = heads(git)
    location, card = compose(client, "feature/height", "integration", 3)
    check("No merge conflicts" in card and 'id="pull-merge"' not in card, "clean divergent preview")
    path, fields = confirmation(card, 3)
    check([fields[k] for k in ("expected_ancestor", "expected_target", "expected_source", "expected_tree")]
          == [base, target, source, tree], "preview matches stock Git")
    legacy = {key: fields[key] for key in ("csrf", "slug", "id", "expected_source", "expected_target")}
    client.page(REPO + "/pulls/merge", legacy, 409)
    client.page(path, legacy, 400)
    client.page(path, dict(fields, csrf="Z"*43), 403)
    client.page(path, fields, 400, origin="https://other.example.org")
    for extra in ({"subject": "new\nheader"}, {"description": "x"*257}, {"force": "1"}, {"id": "03"}):
        client.page(path, dict(fields, **extra), 400)
    for key in ("expected_tree", "expected_source", "expected_target", "expected_ancestor"):
        changed = client.page(path, dict(fields, **{key: "9"*40}), 409)
        check('class="pr-merge-alert"' in changed and 'id="pull-merge-commit"' not in changed, "changed plan")
    check(heads(git) == before, "preview and refused requests must not move any refs")
    check(client.page(path, fields, 303) == location, "merge commit redirect")
    result = heads(git)["integration"]
    check(result not in (target, source) and heads(git) == dict(before, integration=result), "target only")
    check(client.page(path, fields, 303) == location, "exact duplicate")
    for key, changed in (("subject", "Other title"), ("description", "Second tab"),
                         ("expected_ancestor", "7"*40), ("expected_tree", "8"*40)):
        duplicate = client.page(path, dict(fields, **{key: changed}), 409)
        check("already merged" in duplicate and 'id="pull-merge-commit"' not in duplicate,
              "an edited confirmation does not claim success")
    client.page(REPO + "/pulls/merge", legacy, 409)
    check(heads(git) == dict(before, integration=result), "no second publication")
    verify_merge_commit(client, git, location, result, target, source, tree)
    print("Two-parent browser merge matches stock Git. Verified the message, parents, tree, history and exact retry.")

    git("switch", "-q", "-c", "feature/conflict", base)
    (folder / "spec.txt").write_bytes("different dimensions\r\n# размеры\r\nheight = 6".encode())
    (folder / "source-only.txt").write_text("selected\n")
    git("add", "source-only.txt")
    git("commit", "-qam", "Competing width")
    git("push", "-q", "origin", "HEAD:refs/heads/feature/conflict")
    location, card = compose(client, "feature/conflict", "integration", 4)
    check('id="pull-update-branch"' not in card, "conflicts require a separate resolution")
    check('class="conflict-list"' in card and "spec.txt" in card and 'id="pull-merge' not in card
          and "git switch feature/conflict" in card, "conflict path and local instructions")
    client.page(path, dict(fields, id="4", expected_source=git("rev-parse", "HEAD"), expected_target=result), 409)
    check(heads(git)["integration"] == result, "conflict blocks publication")
    link = re.search(r'<a href="([^"]+)"[^>]*>spec\.txt</a>', card)
    check(link and "mode=tips" in link[1] and "expected_base=" + result in link[1] and
          "expected_head=" + git("rev-parse", "HEAD") in link[1], "conflict points to the exact pair")
    direct = client.page(html.unescape(link[1]).split("#")[0])
    check("height = <mark>4</mark>" in direct and "height = <mark>6</mark>" in direct,
          "the edited values are highlighted on both sides")
    direct = direct.replace("<mark>", "").replace("</mark>", "")
    check("different dimensions" in direct and "width = 3" in direct and "height = 4" in direct,
          "conflict link shows both tips at the selected file")
    check('class="review-viewed"' not in direct and 'class="review-progress"' not in direct,
          "branch comparison has no viewed controls")
    deleted_line_note(client, location, html.unescape(link[1]).split("#")[0])

    git("switch", "-q", "-c", "feature/later", base)
    (folder / "later").write_text("one\n")
    git("add", "later")
    git("commit", "-qm", "A later change")
    git("push", "-q", "origin", "HEAD:refs/heads/feature/later")
    location, card = compose(client, "feature/later", "integration", 5)
    path, fields = confirmation(card, 5)
    review_note(client, location, None, "Original dimensions", 1)
    (folder / "later").write_text("two\n")
    git("commit", "-qam", "Another push")
    git("push", "-q", "origin", "HEAD:refs/heads/feature/later")
    before = heads(git)
    card = client.page(path, fields, 409)
    check('class="pr-merge-alert"' in card and 'id="pull-merge' not in card and heads(git) == before,
          "source moved after preview")
    first = location + "/revisions/1"
    check(f'href="{first}"' in card and "Review updates" in card, "same PR offers an explicit review")
    changed = client.page(first)
    check(f'href="{first}/commits"' in changed and f'href="{first}/files"' in changed,
          "updated review tabs retain their version")
    _, latest = confirmation(changed, 5)
    check(latest.get("revision") == "1" and latest["expected_source"] == before["feature/later"],
          "first review names the pushed tip")
    client.page(path, {k: v for k, v in latest.items() if k != "revision"}, 409)
    client.page(path, dict(latest, revision="01"), 400)
    client.page(path, dict(latest, revision="2"), 409)
    review_note(client, first, "1", "Updated dimensions", 2)
    reply, common = activity(client.page(first), "comment", 5)
    check(common.get("return_revision") == "1" and "revision" not in common, "shared discussion in a version")
    for _ in range(2):
        check(client.page(reply, dict(common, body="Checked the drawing"), 303) == first + "#pull-comment-3",
              "posting and retrying a conversation reply keeps the selected version")
    continued = client.page(first + "?after=1")
    check("Original dimensions" not in continued and "Updated dimensions" in continued and
          "Checked the drawing" in continued and f'name="return_to" value="{first}?after=1"' in continued,
          "versioned conversation supports pagination and language changes")
    check_revisions(client, location)
    check_version_diff_views(client, location)
    print("Conflict and changed tips refused. Both refs remained unchanged.")


def review_note(client, location, revision, body, number, *, line="R1"):
    focus = f"{location}/files?file=1&line={line}"
    form = re.search(r'<form [^>]*id="pr-line-comment"[^>]*>.*?</form>', client.page(focus), re.S)
    check(form, "review line form")
    fields = {k: value(form[0], k) for k in ("slug", "csrf", "id", "seen", "review")}
    fields["body"] = body
    path = REPO + "/pulls/comment"
    if revision:
        fields["revision"] = value(form[0], "revision")
        check(fields["revision"] == revision, "comment pinned to selected version")
        client.page(path, dict(fields, revision="32"), 409)
    for _ in range(2):
        check(client.page(path, fields, 303) == f"{focus}#pr-note-{number}", "stable review thread link")


def check_revisions(client, location):
    suffix = "/files?file=1&line=R1"
    first = location + "/revisions/1"
    old, new = client.page(location + suffix), client.page(first + suffix)
    check("Original dimensions" in old and "Updated dimensions" not in old and
          "Updated dimensions" in new and "Original dimensions" not in new, "line threads never migrate")
    check("Another push" not in client.page(location + "/commits") and
          "Another push" in client.page(first + "/commits"), "each comparison keeps its own commits")
    check('name="return_to" value="' + html.escape(first + suffix) + '"' in new, "locale keeps review and line")
    delta = client.page(first + "/updates?file=1")
    check(f'href="{first}/updates"' in new and f'href="{first}/files"' in delta and
          "<code>-one</code>" in delta and "<code>+two</code>" in delta and 'name="review"' not in delta and
          "Updated dimensions" not in delta and "&amp;line=" not in delta,
          "one source push shows its own before and after without full-review threads")
    check(f'href="{location}/files"' in delta and f'href="{location}/updates"' not in delta,
          "original comparison has no previous push")
    card = client.page(location)
    check("Checked the drawing" in card, "general comments stay visible on the PR")
    for base in (location, first):
        check('href="' + html.escape(base + suffix) + '#R1"' in card, "permanent discussion link")


def check_versioned_thread(client, location):
    suffix = "/files?file=1&line=R1"
    focus = location + "/revisions/1" + suffix
    endpoint = REPO + "/pulls/comment"
    resolve = line_thread(client.page(focus), "open", action="resolve")
    check(resolve.get("revision") == "1" and resolve["last"] == "2" and resolve["seen"] == "4",
          "versioned thread binds its own last reply independently of the PR-wide reply count")
    client.page(endpoint, {key: val for key, val in resolve.items() if key != "revision"}, 409)
    transition(client, focus, resolve, 5)
    reopen = line_thread(client.page(focus), "resolved", action="reopen")
    check(reopen.get("revision") == "1" and reopen["last"] == "5", "reopen stays bound to its version")
    transition(client, focus, reopen, 6)
    resolve = line_thread(client.page(focus), "open", action="resolve")
    transition(client, focus, resolve, 7)
    original = line_thread(client.page(location + suffix), "open", action="resolve")
    check("revision" not in original and original["last"] == "1", "versioned actions leave the original thread open")


def check_version_diff_views(client, location):
    first = location + "/revisions/1"
    path = location + "/files?file=1"
    page = client.page(path)
    diff_view(page, path, "split")
    fields = viewed_form(page, path, 1, 0, False)
    submit_viewed(client, fields)
    viewed_form(client.page(path), path, 1, 1, True)
    version = first + "/files?file=1"
    page = client.page(version)
    diff_view(page, version, "split")
    viewed_form(page, version, 1, 0, False)
    update = first + "/updates?file=1"
    page = client.page(first + "/updates")
    client.page("/reviewed-file", dict(fields, return_to=update), 400)
    check('class="review-viewed"' not in page and 'class="review-progress"' not in page,
          "update patch has no viewed controls")
    fields = diff_view(page, update, "split")
    choose_diff_view(client, fields, "unified")
    page = client.page(path)
    diff_view(page, path, "unified")
    viewed_form(page, path, 1, 1, True)


def editor_form(client, location):
    card = client.page(location)
    link = location + "/conflicts"
    check('pr-open-resolver"' in card and f'href="{link}"' in card, "conflict editor entry")
    page = client.page(link)
    check('data-stage="edit"' in page and 'name="expected_tree"' not in page and
          page.count('class="resolve-conflict"') == 3 and page.count('class="resolve-file"') == 2,
          "three conflict regions across two files")
    check('name="return_to" value="' + link + '"' in page, "locale returns to editor")
    fields = {k: value(page, k) for k in ("csrf", "slug", "id", "expected_source", "expected_target",
                                         "expected_ancestor")}
    if 'name="revision"' in page:
        fields["revision"] = value(page, "revision")
    fields.update(step="preview", choice_1="both", text_1="", choice_2="manual",
                  text_2="width = 5  <&>", choice_3="source", text_3="", done_1="1", done_2="1")
    return fields


def editor_history(client, location):
    tab = location + "/files?file=2&line=R1"
    old = client.page(tab)
    check("different dimensions" in old and "width = 5" not in old and "Discuss original width" in old,
          "resolution preserves the original review and line thread")
    check("Resolve conflicts in pull request" not in client.page(location + "/commits"),
          "original commits remain distinct from the generated resolution")


def verify_resolution(git, commit, source, target, tree):
    git("fetch", "-q", "origin", "feature/resolve")
    check(git("rev-parse", "FETCH_HEAD") == commit, "fetch resolution commit")
    check(git("show", "-s", "--format=%P", commit) == source + " " + target, "resolution parent order")
    check(git("show", "-s", "--format=%T", commit) == tree, "resolved tree matches preview")
    check(git("show", "-s", "--format=%an %cn", commit) == "owner owner" and
          git("show", "-s", "--format=%s", commit) == "Resolve conflicts in pull request #6",
          "authenticated resolution identity")
    for path, content in [("spec.txt", "width = 5  <&>\r\n# размеры\r\nheight = 6"),
                          ("source-only.txt", "selected\nsource\n"), ("target-only.txt", "target\n")]:
        obj = commit + ":" + path
        check(git("show", obj) == content.strip() and
              git("cat-file", "-s", obj) == str(len(content.encode())), "exact resolved bytes " + path)
    git("fsck", "--strict", "--full")


def resolution_journey(client, git):
    originals = heads(git)
    source, target = originals["feature/conflict"], originals["integration"]
    git("push", "-q", "origin", source + ":refs/heads/feature/resolve")
    git("push", "-q", "origin", target + ":refs/heads/reviewed")
    location, _ = compose(client, "feature/resolve", "reviewed", 6)
    other, _ = compose(client, "feature/resolve", "integration", 7)
    before = heads(git)
    endpoint = REPO + "/pulls/resolve"
    draft = editor_form(client, location)
    old_tab = editor_form(client, other)
    check(draft["expected_source"] == source and draft["expected_target"] == target,
          "resolution pins the original pair")
    note_page = client.page(location + "/files?file=2&line=R1")
    form = re.search(r'<form [^>]*id="pr-line-comment"[^>]*>.*?</form>', note_page, re.S)
    check(form, "conflicting line can be discussed")
    note = {k: value(form[0], k) for k in ("slug", "csrf", "id", "seen", "review")}
    client.page(REPO + "/pulls/comment", dict(note, body="Discuss original width"), 303)
    client.page(endpoint, dict(draft, csrf="q"*43), 403)
    client.page(endpoint, draft, 400, origin="https://invalid.example.org")
    Client(client.ip).page(endpoint, draft, 404)
    for extra in [{"choice_1": "ours"}, {"done_1": "0"}, {"path": "spec.txt"},
                  {"step": "commit"}, {"text_4": ""}, {"force": "1"}]:
        client.page(endpoint, dict(draft, **extra), 400)
    client.page(endpoint, {k: v for k, v in draft.items() if k != "done_2"}, 400)
    unmarked = "<<<<<<< mine\r\n</textarea><b>другой</b>\r\n=======\r\n>>>>>>> theirs"
    refused = client.page(endpoint, dict(draft, text_2=unmarked), 400)
    check('data-stage="invalid"' in refused and "&lt;/textarea&gt;&lt;b&gt;" in refused and
          'href="#resolve-conflict-2"' in refused and 'value="commit"' not in refused,
          "conflict markers point to exact block, draft preserved")
    blank = dict(draft, choice_1="manual", text_1="\r\n"*8192, text_2="", choice_3="manual")
    check('data-stage="preview"' in client.page(endpoint, blank), "8 KiB even with form CRLF expansion")
    overflow = client.page(endpoint, dict(blank, text_2="x"), 400)
    check('data-stage="invalid"' in overflow and "8194" in overflow and 'value="commit"' not in overflow,
          "aggregate limit returns to the editor")
    alt = client.page(endpoint, dict(draft, choice_1="target", choice_2="source", choice_3="target"))
    check("height = 4" in alt and "different dimensions" in alt, "side choices")
    deleted = client.page(endpoint, dict(draft, choice_3="manual", text_3=""))
    check('data-stage="preview"' in deleted and "height = 4" not in deleted and "height = 6" not in deleted,
          "manual empty region deletes the selected lines")
    preview = client.page(endpoint, draft)
    check('data-stage="preview"' in preview and "width = 5  &lt;&amp;&gt;" in preview and
          "height = 6" in preview and "selected\nsource\n" in preview, "preview full file contents")
    fields = dict(draft, step="commit", expected_tree=value(preview, "expected_tree"))
    restored = client.page(endpoint, dict(fields, step="edit"))
    check('data-stage="edit"' in restored and "width = 5  &lt;&amp;&gt;" in restored, "return to editor")
    for key in ["expected_source", "expected_target", "expected_ancestor", "expected_tree"]:
        stale = client.page(endpoint, dict(fields, **{key: "9"*40}), 409)
        check('data-stage="stale"' in stale and 'id="pr-resolve-form"' not in stale, "changed pin")
    client.page(endpoint, dict(fields, text_2="unreviewed"), 409)
    check(heads(git) == before, "all previews and refusals read-only")
    check(client.page(endpoint, fields, 303) == location, "resolve to the source branch")
    after = heads(git)
    result = after["feature/resolve"]
    check(result not in (source, target) and after == {**before, "feature/resolve": result},
          "only the source branch moved")
    verify_resolution(git, result, source, target, fields["expected_tree"])
    check(client.page(endpoint, fields, 303) == location, "repeat exact resolution")
    client.page(endpoint, dict(fields, text_2="changed after submission"), 409)
    stale = client.page(endpoint, old_tab, 409)
    check('data-stage="stale"' in stale and "width = 5  &lt;&amp;&gt;" in stale and
          'id="pr-resolve-form"' not in stale, "concurrent push preserves a read-only draft")
    client.page(location + "/conflicts", status=409)
    card = client.page(location)
    check('class="pr-resolution"' in card and 'pr-open-resolver' not in card and
          'id="pull-state">Open' in card, "request stays open after resolving")
    merge, final = activity(card, "merge", 6)
    check(final["expected_source"] == result and final["expected_target"] == target, "separate FF confirmation")
    other_card = client.page(other)
    check('id="pull-merge"' not in other_card and 'pr-open-resolver' not in other_card,
          "same pair on another PR has no resolution")
    client.page(merge, dict(final, id="7"), 409)
    client.page(merge, dict(final, expected_source=source), 409)
    check(heads(git) == after, "no implicit target update")
    editor_history(client, location)
    print("Web editor resolved three regions across two files. Git verified the source commit and untouched target.")


def finish_resolution(client, git):
    location = REPO + "/pulls/6"
    before = heads(git)
    result, target = before["feature/resolve"], before["reviewed"]
    source = before["feature/conflict"]
    tree = git("rev-parse", result + "^{tree}")
    verify_resolution(git, result, source, target, tree)
    card = client.page(location)
    path, fields = activity(card, "merge", 6)
    check(fields["expected_source"] == result and fields["expected_target"] == target,
          "exact resolution survived replacement")
    check(client.page(path, fields, 303) == location, "separate merge after resolution")
    check(client.page(path, fields, 303) == location, "idempotent final merge")
    check(heads(git) == dict(before, reviewed=result), "only target advances to the resolution")
    card = client.page(location)
    check('id="pull-state">Merged' in card and 'id="pull-merge"' not in card and result in card,
          "resolved and merged")
    editor_history(client, location)
    print("Verified the independent final merge after restart, original review and immutable line thread.")


def reopened_commit(client, git, folder):
    location = REPO + "/pulls/3"
    result = git("rev-parse", "origin/integration")
    target, source = git("show", "-s", "--format=%P", result).split()
    tree = git("merge-tree", "--write-tree", target, source)
    check(git("rev-parse", "origin/feature/height") == source, "unchanged source after restart")
    verify_merge_commit(client, git, location, result, target, source, tree)
    check('class="conflict-list"' in client.page(REPO + "/pulls/4"), "conflict after restart")
    git("switch", "-q", "-c", "follow-up", source)
    (folder / "follow-up").write_text("Follow-up\n")
    git("add", "follow-up")
    git("commit", "-qm", "Later source push")
    git("push", "-q", "origin", "HEAD:refs/heads/feature/height")
    card = client.page(location)
    fields = dict(csrf=value(card, "csrf"), slug="sandbox", id="3", expected_target=target, expected_source=source,
                  expected_ancestor=git("merge-base", target, source), expected_tree=tree, subject="Слияние чертежей",
                  description="Проверили допуски\r\nОба изменения сохранены")
    refs = heads(git)
    check(client.page(REPO + "/pulls/merge-commit", fields, 303) == location and heads(git) == refs, "no rewind")
    files = client.page(location + "/files")
    check("source-only.txt" in files and "follow-up" not in files and
          "Later source push" not in client.page(location + "/commits"), "review after source advance")
    old_pr = REPO + "/pulls/4"
    updated = REPO + "/pulls/5"
    check_revisions(client, updated)
    endpoint, first = confirmation(client.page(updated + "/revisions/1"), 5)
    post, reply = activity(client.page(updated + "/revisions/1"), "comment", 5)
    resolve = REPO + "/pulls/resolve"
    draft = editor_form(client, old_pr)
    preview = client.page(resolve, draft)
    commit = dict(draft, step="commit", expected_tree=value(preview, "expected_tree"))
    git("switch", "-q", "-c", "later-integration", result)
    (folder / "target-only.txt").write_text("New integration work\n")
    git("commit", "-qam", "Later target push")
    latest = git("rev-parse", "HEAD")
    git("push", "-q", "origin", "HEAD:refs/heads/integration")
    check(client.page(post, dict(reply, body="The target has moved"), 303) == updated + "#pull-comment-4",
          "a push while composing keeps the comment and returns to the current PR")
    check_versioned_thread(client, updated)
    refs = heads(git)
    for submitted in (draft, commit):
        stale = client.page(resolve, submitted, 409)
        check('data-stage="stale"' in stale and "width = 5  &lt;&amp;&gt;" in stale and
              'id="pr-resolve-form"' not in stale, "changed target preserves a read-only draft")
    check('pr-open-resolver' not in client.page(old_pr) and heads(git) == refs, "changed target blocks writes")
    card = client.page(location)
    link = f"{REPO}/commit/{result}?branch=integration&expected_tip={latest}"
    check(html.escape(link) in card and "Слияние чертежей" in client.page(link), "older result remains navigable")
    check(client.page(REPO + "/pulls/merge-commit", fields, 303) == location and heads(git) == refs,
          "exact repeat after both tips have moved cannot rewind target")
    refreshed_merge(client, git, updated, endpoint, first, refs)
    print("Merge, Git fetch, conflict paths and reviewed revisions persisted across a verified restart.")


def refreshed_merge(client, git, updated, endpoint, first, refs):
    # The source moved before replacement. The target moved after it.
    for page in [client.page(endpoint, first, 409), client.page(updated + "/revisions/1", status=409)]:
        check('id="pull-merge-' not in page and updated + "/revisions/2" in page, "old confirmation stays stale")
    current = updated + "/revisions/2"
    check("The target has moved" in client.page(current), "later reviews share the conversation")
    delta = client.page(current + "/updates")
    check("target-only.txt" in delta and "New integration work" in delta and "<code>+two</code>" not in delta,
          "a target update shows only changes on the target branch")
    _, second = confirmation(client.page(current), 5)
    target, source = refs["integration"], refs["feature/later"]
    check(second.get("revision") == "2" and second["expected_source"] == source and
          second["expected_target"] == target, "both branches re-reviewed")
    check(second["expected_tree"] == git("merge-tree", "--write-tree", target, source), "updated merge tree")
    client.page(endpoint, dict(second, revision="1"), 409)
    client.page(endpoint, dict(second, expected_target=first["expected_target"]), 409)
    check(heads(git) == refs, "mismatched version and pins do not change Git")
    review_endpoint, review_fields = final_review_form(client.page(current), 5, 2, source, target)
    _, files_fields = final_review_form(client.page(current + "/files"), 5, 2, source, target)
    check(review_fields == files_fields and review_fields["seen"] == "7", "both review forms share the current pair")
    old_files = client.page(updated + "/revisions/1/files")
    check(ReviewMarkup(old_files).form is None, "historical files do not offer final review")
    feedback = "Versioned tolerance feedback"
    draft = "\nDraft <tag> & details\n</textarea> after two pushes"
    failed = client.page(review_endpoint, dict(review_fields, review_version="1", source_oid=first["expected_source"],
                                              target_oid=first["expected_target"], body=draft), 409)
    check_review_draft(failed, draft, current)
    check("after two pushes" not in client.page(current), "stale text has not been published")
    check_review_search(client, current, "#5 review:none", True)
    for _ in range(2):
        check(client.page(review_endpoint, dict(files_fields, body=feedback), 303) == current + "#pull-comment-8",
              "versioned review and retry return to the reviewed comparison")
    check_final_review(client.page(current), 8, feedback)
    check_review_search(client, current, "#5 review:commented", True)
    check_review_search(client, current, "#5 review:none", False)
    for _ in range(2):
        check(client.page(endpoint, second, 303) == updated, "merge within the same pull request")
    git("fetch", "-q", "origin", "integration")
    merged = git("rev-parse", "FETCH_HEAD")
    check(git("show", "-s", "--format=%P", merged) == target + " " + source and
          git("show", "-s", "--format=%T", merged) == second["expected_tree"], "reviewed parent order and tree")
    check(heads(git) == dict(refs, integration=merged), "only the target advanced")
    check_revisions(client, updated)
    check_final_review(client.page(current), 8, feedback, form=False)
    versioned = updated + "/revisions/1/files?file=1&line=R1"
    section = line_thread(client.page(versioned), "resolved")
    check("Updated dimensions" in section and 'id="pr-note-7"' in section,
          "merged versioned thread remains resolved and readable")
    check("Updated dimensions" not in client.page(current + "/files?file=1&line=R1"),
          "a target update creates a separate review")

    # The same target also moved twice for a different PR with conflicts.
    location = REPO + "/pulls/4"
    draft = editor_form(client, location + "/revisions/2")
    check(draft.get("revision") == "2" and draft["expected_target"] == merged, "current editor pair")
    resolve = REPO + "/pulls/resolve"
    preview = client.page(resolve, draft)
    check(value(preview, "revision") == "2", "preview retains the review version")
    submit = dict(draft, step="commit", expected_tree=value(preview, "expected_tree"))
    client.page(resolve, dict(submit, revision="1"), 409)
    for _ in range(2):
        check(client.page(resolve, submit, 303) == location, "versioned source resolution")
    git("fetch", "-q", "origin", "feature/conflict")
    result = git("rev-parse", "FETCH_HEAD")
    check(git("show", "-s", "--format=%P", result) == refs["feature/conflict"] + " " + merged and
          git("show", "-s", "--format=%T", result) == submit["expected_tree"], "reviewed resolution commit")
    check(heads(git) == {**refs, "integration": merged, "feature/conflict": result}, "PR remains open")
    card = client.page(location)
    merge, fields = activity(card, "merge", 4)
    check(fields.get("revision") == "3" and fields["expected_source"] == result and
          fields["expected_target"] == merged, "separate confirmation of the reviewed result")
    client.page(merge, dict(fields, revision="2"), 409)
    for _ in range(2):
        check(client.page(merge, fields, 303) == location, "versioned fast-forward")
    check(client.page(endpoint, second, 303) == updated, "prior receipt remains idempotent")
    check(heads(git) == {**refs, "integration": result, "feature/conflict": result}, "repeat cannot rewind target")
    check(current + "/files" in client.page(updated), "later pushes cannot change the merged review")
    check("New integration work" in client.page(current + "/updates"),
          "the reviewed target push survives merge and further target advances")
    check("target-only.txt" in client.page(location + "/revisions/3/updates"),
          "a resolution also has its own source update")
    client.page(updated + "/revisions/3/files", status=404)
    git("fsck", "--strict", "--full")
    print("Re-reviewed both branches on the same PR. Git verified the updated merge, resolution and fast-forward.")


def verify_branch_update(git, commit, source, target):
    git("fetch", "-q", "origin", "feature/sync")
    check(git("rev-parse", "FETCH_HEAD") == commit, "updated source can be fetched")
    check(git("show", "-s", "--format=%P", commit) == source + " " + target, "update parent order")
    check(git("show", "-s", "--format=%T", commit) == git("merge-tree", "--write-tree", source, target),
          "updated source has stock Git's clean merge tree")
    check(git("show", "-s", "--format=%s", commit) == "Update branch for pull request #8" and
          git("show", "-s", "--format=%an %cn", commit) == "owner owner", "update author and subject")
    check(git("show", commit + ":spec.txt") == "width = 3\r\n# размеры\r\nheight = 4",
          "both independent edits and CRLF preserved")
    git("fsck", "--strict", "--full")


def branch_update_journey(client, git, folder):
    # Reuse the two parents of the earlier Git-verified merge on fresh refs.
    target, source = git("show", "-s", "--format=%P", heads(git)["integration"]).split()
    git("push", "-q", "origin", source + ":refs/heads/feature/sync")
    git("push", "-q", "origin", target + ":refs/heads/sync-base")
    location, card = compose(client, "feature/sync", "sync-base", 8)
    endpoint, review = final_review_form(card, 8, 0, source, target)
    check(client.page(endpoint, dict(review, body="Measurement pass"), 303) == location + "#pull-comment-1"
          and 'class="pr-since-review"' not in client.page(location), "the opening review starts at this exact pair")
    path, fields = activity(card, "update-branch", 8)
    incoming = client.page(location + "/incoming")
    check("Incoming changes" in incoming and "target-only.txt" in incoming and "source-only.txt" not in incoming
          and "width = <mark>3</mark>" in incoming and "height = 2" in incoming
          and f'href="{location}#pull-update-branch"' in incoming, "incoming diff is the target since the fork")
    check("target-only.txt" in client.page(location + "/incoming?file=2")
          and not any(mark in incoming for mark in ("pr-review-form", "compare-create", "review-viewed",
                                                    'id="pull-update-branch"', 'id="pull-merge-commit"', "pr-line-form")),
          "preview has its own file selection and no writes")
    for suffix in ("?file=3", "?file=1&line=R1"):
        client.page(location + "/incoming" + suffix, status=400)
    check("revision" not in fields and fields["expected_source"] == source and fields["expected_target"] == target
          and fields["expected_tree"] == git("merge-tree", "--write-tree", source, target)
          and fields["expected_ancestor"] == git("merge-base", source, target), "exact clean plan")
    before = heads(git)
    client.page(path, fields, 400, origin="https://other.example.org")
    client.page(path, dict(fields, csrf="q"*43), 403)
    client.page(path, dict(fields, subject="Other operation"), 400)
    client.page(REPO + "/pulls/merge-commit", fields, 400)
    for key in ("expected_source", "expected_target", "expected_ancestor", "expected_tree"):
        refused = client.page(path, dict(fields, **{key: "9"*40}), 409)
        check("Branch update stopped." in refused and 'id="pull-update-branch"' not in refused
              and 'id="pull-merge-commit"' not in refused, "stale update form has no active confirmation")
    check(heads(git) == before, "invalid updates never move either branch")
    first = location + "/revisions/1"
    for _ in range(2):
        check(client.page(path, fields, 303) == first, "first update and exact retry")
    updated = heads(git)["feature/sync"]
    check(heads(git) == {**before, "feature/sync": updated}, "only the source moved")
    verify_branch_update(git, updated, source, target)
    first_card = client.page(first)
    check("Branch updated" in first_card and 'id="pull-state">Open' in first_card
          and 'id="pull-update-branch"' not in first_card and "target-only.txt" in client.page(first + "/updates")
          and "source-only.txt" in client.page(first + "/files"), "fresh version with incoming changes")
    first_diff = first + "/since/original/source"
    check(f'class="pr-since-review" href="{first_diff}"' in first_card
          and f'class="pr-after-review" href="{first_diff}"' in first_card
          and f'class="pr-version-compare" href="{first_diff}"' in first_card
          and "target-only.txt" in client.page(first_diff), "the menu, review and personal shortcut agree")
    client.page(first + "/since/original/target", status=404)
    merge, pinned = activity(first_card, "merge", 8)
    client.page(merge, {k: v for k, v in pinned.items() if k != "revision"}, 409)
    git("switch", "-q", "-c", "sync-base", target)
    (folder / "sync.txt").write_text("New base note\n")
    git("add", "sync.txt")
    git("commit", "-qm", "Second target update")
    git("push", "-q", "origin", "HEAD:refs/heads/sync-base")
    second = location + "/revisions/2"
    before = heads(git)
    client.page(path, fields, 409)
    client.page(merge, pinned, 409)
    target_delta = second + "/since/1/target"
    check(f'class="pr-version-compare" href="{target_delta}"' in client.page(first + "/files")
          and f'class="pr-version-compare" href="{target_delta}"' in client.page(second)
          and "sync.txt" in client.page(target_delta), "either end opens the same target-only comparison")
    pinned_incoming = client.page(location + "/incoming")
    next_incoming = client.page(second + "/incoming")
    check("target-only.txt" in pinned_incoming and "sync.txt" not in pinned_incoming
          and "#pull-update-branch" not in pinned_incoming and "sync.txt" in next_incoming
          and "target-only.txt" not in next_incoming and f'href="{second}#pull-update-branch"' in next_incoming,
          "incoming preview is pinned to each review, with a confirmation link only on the latest")
    _, revised = activity(client.page(second), "update-branch", 8)
    check(revised["revision"] == "2" and revised["expected_source"] == updated and
          revised["expected_target"] == before["sync-base"], "new approval targets the reviewed revision")
    client.page(path, dict(revised, revision="1"), 409)
    check(heads(git) == before, "a stale retry cannot rewind the source or merge the PR")
    for _ in range(2):
        check(client.page(path, revised, 303) == location + "/revisions/3", "versioned source update")
    last = heads(git)["feature/sync"]
    check(heads(git) == {**before, "feature/sync": last}, "target unchanged by repeated source update")
    verify_branch_update(git, last, updated, before["sync-base"])
    third = location + "/revisions/3"
    since = third + "/since/original/"
    for suffix in ("", "/commits", "/files"):
        check(f'class="pr-since-review" href="{since}source"' in client.page(third + suffix),
              "a single personal shortcut opens all source pushes since the last formal review")
    other = client.page(first + "/files")
    check(f'class="pr-version-compare" href="{third}/since/1/source"' in other
          and f'class="pr-version-compare" href="{first_diff}"' in other
          and 'class="pr-since-review"' not in other, "history allows earlier and later versions")
    proposed = client.page(since + "source")
    base = client.page(since + "target")
    check("target-only.txt" in proposed and "sync.txt" in proposed and "source-only.txt" not in proposed
          and f'href="{since}target"' in proposed and f'href="{third}/files"' in proposed
          and f'href="{since}source?file=2#patch"' in proposed, "source range spans two updates and file navigation")
    check("sync.txt" in base and "target-only.txt" not in base and f'href="{since}source"' in base,
          "target range contains only target publications")
    check("New base note" in client.page(since + "source?file=2")
          and "sync.txt" not in client.page(first_diff), "earlier links stay pinned after later pushes")
    for restricted in ("pr-review-form", "review-viewed", "compare-create", "pr-line-form", "&amp;line="):
        check(restricted not in proposed and restricted not in base, "range is a read-only comparison")
    check("target-only.txt" not in client.page(third + "/since/1/source") and
          "sync.txt" in client.page(third + "/since/1/source"), "a later start omits the first push")
    client.page(third + "/since/2/target", status=404)
    client.page(since + "source?file=4", status=400)
    check(heads(git) == {**before, "feature/sync": last}, "range views do not move refs")
    print("Updated the source twice and verified the reviewer's combined and per-branch diffs against Git.")


def finish_branch_update(client, git):
    location = REPO + "/pulls/8"
    version = location + "/revisions/3"
    before = heads(git)
    source, target = before["feature/sync"], before["sync-base"]
    previous = git("rev-parse", source + "^1")
    verify_branch_update(git, source, previous, target)
    check("sync.txt" in client.page(version + "/updates") and "sync.txt" not in client.page(version + "/files")
          and "source-only.txt" in client.page(location + "/files"), "review history survives replacement")
    card = client.page(version)
    since = version + "/since/original/source"
    check(f'href="{since}"' in card and "target-only.txt" in client.page(since),
          "personal review range survives replacement")
    endpoint, feedback = final_review_form(client.page(version + "/files"), 8, 3, source, target)
    check(client.page(endpoint, dict(feedback, body="Second pass"), 303) == version + "#pull-comment-2"
          and 'class="pr-since-review"' not in client.page(version), "reviewing this revision retires the shortcut")
    merge, fields = activity(client.page(version), "merge", 8)
    check(fields["expected_source"] == source and fields["expected_target"] == target and fields["revision"] == "3",
          "final confirmation binds the post-update pair")
    for _ in range(2):
        check(client.page(merge, fields, 303) == location, "separate confirmed merge after source updates")
    check(heads(git) == {**before, "sync-base": source} and 'id="pull-state">Merged' in client.page(location),
          "only explicit merge advances the target and closes the PR")
    check(f'class="pr-after-review" href="{since}"' in client.page(location)
          and 'class="pr-since-review"' not in client.page(location), "older reviews still link to the final changes")
    check("target-only.txt" in client.page(since) and "sync.txt" in client.page(since)
          and "sync.txt" in client.page(version + "/since/original/target"),
          "shared range links survive the independent merge")
    history = client.page(location + "/revisions/2/incoming")
    check("target-only.txt" in client.page(location + "/incoming") and "sync.txt" in history
          and "#pull-update-branch" not in history and f'href="{location}/revisions/2"' in history,
          "the merged target still witnesses the pinned incoming history")
    print("Confirmed the updated pull request after replacement. Stock Git verified both refs.")


def run(ip, password, folder):
    client = Client(ip)
    client.page("/login", {"username": "owner", "password": password}, 303)
    print("Synthetic owner signed in", flush=True)
    # Even with an existing browser session, external links may only open
    # the public form. Subsequent local navigation retains the session.
    for site in ("same-site", "cross-site", None):
        for path in ("/", "/login"):
            page = client.page(path, site=site)
            check('id="signin-form"' in page and REPO not in page, "public entry from another site")
    check(REPO in client.page("/"), "ordinary navigation keeps the owner session")
    print("Verified external entry, login CSP and local session.", flush=True)
    git = git_client(ip, pat(client), folder)
    base = git("rev-parse", "HEAD")
    git("switch", "-c", "feature/review")
    (folder / "test.txt").write_text("Review 1\n")
    git("add", "test.txt")
    git("commit", "-qm", "Measure part width")
    first = git("rev-parse", "HEAD")
    git("push", "-q", "origin", "HEAD:feature/review")
    print("Stock Git pushed a feature branch", flush=True)
    path = REPO + "/compare?base=main&head=feature%2Freview"
    post = REPO + "/pulls/create"


    def review(tip, subject, target="main"):
        page = client.page(REPO + "/compare?base=" + target + "&head=feature%2Freview")
        a = re.search(r'<a class="[^"]*compare-create" href="([^"]+)">', page)
        check(a, "open request link")
        url = html.unescape(a[1])
        check(url.startswith(REPO + "/compare?") and "&new=1" in url, "compose URL")
        page = client.page(url)
        m = re.search(r'<form class="panel compare-new" action="/r/sandbox/pulls/create" method="post">.*?</form>', page, re.S)
        check(m, "create form")
        data = {n: value(m[0], n) for n in ("csrf", "source", "target", "expected_source", "expected_target", "title")}
        check(data["source"] == "feature/review" and data["target"] == target, "source and target")
        check(data["expected_source"] == tip and data["expected_target"] == base, "pinned versions")
        check(data["title"] == subject, "single commit autofill")
        data.update(title="Размер детали <test>", body="Результат\r\n\r\n- [x] Width\r\n- [ ] Height")
        return data

    data = review(first, "Measure part width")
    client.page(post, dict(data, csrf="t" * 43), 403)
    client.page(post, data, 400, origin="https://other.example.org")
    client.page(post, dict(data, source="main"), 400)
    client.page(post, dict(data, extra="1"), 400)
    client.page(post, dict(data, title="   "), 400)
    print("Invalid and cross-origin forms rejected", flush=True)
    (folder / "test.txt").write_text("Review 1\nReview 2\n")
    git("commit", "-qam", "Measure part height")
    git("push", "-q", "origin", "HEAD:feature/review")
    second = git("rev-parse", "HEAD")
    draft = client.page(post, dict(data, body="</textarea><b>Original</b>"), 409)
    check('class="compare-alert compare-changed" role="alert"' in draft and
          "Размер детали &lt;test&gt;" in draft and "&lt;/textarea&gt;&lt;b&gt;Original&lt;/b&gt;" in draft,
          "stale submission preserved escaped draft")
    check(value(draft, "expected_source") == second and value(draft, "expected_target") == base,
          "current revisions on restored form")
    print("Stale submission refused with draft", flush=True)
    data = review(second, "")
    # Submit the restored draft explicitly, after confirming the new diff.
    fields = ("source", "target", "expected_source", "expected_target", "csrf", "title")
    check(all(value(draft, key) == data[key] for key in fields), "restored form matches new comparison")
    location = client.page(post, data, 303)
    check(location == REPO + "/pulls/1", "first PR redirect")
    check(client.page(post, data, 303) == location, "double submission opens existing PR")
    card = client.page(location)
    check("Fast-forward possible" in card and "Merge base:" in card and 'action="/pulls/merge"' not in card,
          "fast-forward ancestry without a global merge action")
    check("Размер детали &lt;test&gt;" in card and "Результат" in card and "owner" in card and
          "expected_head=" + second in card and "expected_base=" + base in card, "rendered PR card")
    listing = client.page(REPO + "/pulls")
    check_review(client, card, location, second)
    for bad in ("/commits?file=1", "/files?file=2", "/files?file=0", "/files?file=1&file=1", "/files?oid=" + second):
        client.page(location + bad, status=400)
    check("Размер детали &lt;test&gt;" in listing and REPO + "/pulls/2" not in listing, "one PR in list")
    page = client.page(path)
    check('class="btn compare-existing"' in page and 'href="' + location + '"' in page
          and "compare-create" not in page, "duplicate prevented in comparison")
    comment, reply = activity(card, "comment")
    check(reply["seen"] == "0", "empty thread")
    reply["body"] = "Review <tag>\r\n\r\n- [x] Width\r\n- [ ] Height"
    client.page(comment, dict(reply, csrf="t" * 43), 403)
    client.page(comment, reply, 400, origin="https://other.example.org")
    client.page(comment, dict(reply, slug="other"), 400)
    client.page(comment, dict(reply, body="  \r\n   "), 400)
    anchor = client.page(comment, reply, 303)
    check(anchor == location + "#pull-comment-1", "comment link")
    check(client.page(comment, reply, 303) == anchor, "duplicate comment submission")
    thread = client.page(location)
    check('id="pull-comment-1"' in thread and 'id="pull-comment-2"' not in thread and
          "Review &lt;tag&gt;" in thread and "task-checkbox" in thread, "one rendered reply with tasks")
    check(activity(thread, "comment")[1]["seen"] == "1", "one saved reply")
    check(git("ls-remote", "origin", "refs/heads/main").split()[0] == base, "target unchanged")
    check(git("ls-remote", "origin", "refs/heads/feature/review").split()[0] == second, "source unchanged")
    print("Browser opened one human PR, duplicate submission returned the same card and both tips stayed unchanged")

    # Keep the first PR open for the independent close test across replacement.
    git("push", "-q", "origin", base + ":refs/heads/stable")
    other = review(second, "", "stable")
    other["title"] = "Release reviewed changes"
    location = client.page(post, other, 303)
    check(location == REPO + "/pulls/2", "second PR redirect")
    card = client.page(location)
    check_diff_views(client, REPO + "/pulls/1", path, base, first, second)
    check_right_diff_column(client, location)
    comment, note = line_note(client, location)
    saved_reopen = check_thread_lifecycle(client, location, note)
    review_card = client.page(location)
    check_unavailable_review_requests(client, location, review_card)
    review_endpoint, review_fields = final_review_form(review_card, 2, 0, second, base)
    check(review_fields["seen"] == "6", "overall review shares the reply sequence")
    feedback = ORIGINAL_REVIEW_BODY
    for verdict in ("approve", "changes"):
        client.page(review_endpoint, dict(review_fields, verdict=verdict, body=feedback), 403)
    client.page(review_endpoint, dict(review_fields, body=" "), 400)
    for body in ("x" * 801, "\u20ac" * 601):
        failed = client.page(review_endpoint, dict(review_fields, body=body), 400)
        check_review_draft(failed, body, location)
    client.page(review_endpoint, dict(review_fields, verdict="changes", body=""), 400)
    stale = dict(review_fields, source_oid=first, body=feedback)
    check_review_draft(client.page(review_endpoint, stale, 409), feedback, location)
    denied = client.page(review_endpoint, dict(stale, csrf="t"*43), 403)
    check("pr-draft-recovery" not in denied and "caliperfeedback" not in denied,
          "an unauthorized submission cannot open review recovery")
    for _ in range(2):
        check(client.page(review_endpoint, dict(review_fields, body=feedback), 303) == location + "#pull-comment-7",
              "original review and retry return to one conversation event")
    check_final_review(client.page(location), 7, feedback)
    check_review_search(client, location, "#2 reviewed-by:@me review:commented", True)
    check_review_search(client, location, "#2 in:comments caliperfeedback", True)
    check_reviewer_access(client, location, 2, second, base, 8)
    merge, fields = activity(card, "merge", 2)
    check('class="pr-fast-forward"' in card and fields["expected_source"] == second
          and fields["expected_target"] == base, "pinned merge confirmation")
    client.page(merge, dict(fields, csrf="t" * 43), 403)
    client.page(merge, fields, 400, origin="https://other.example.org")
    for extra in ({"slug": "other"}, {"target": "main"}, {"expected_target": second}, {"id": "02"}):
        client.page(merge, dict(fields, **extra), 400)
    for key in ("expected_source", "expected_target"):
        changed = client.page(merge, dict(fields, **{key: first}), 409)
        check('class="pr-merge-alert" role="alert"' in changed and 'id="pull-merge"' not in changed,
              "mismatched confirmation refused")
    check(git("ls-remote", "origin", "refs/heads/stable").split()[0] == base, "rejected forms left stable unchanged")
    check(client.page(merge, fields, 303) == location, "merge redirect")
    verify_refs(git, base, second)
    check(client.page(merge, fields, 303) == location, "repeat confirmation returns existing merge")
    merged_card(client, location, second)
    client.page(comment, dict(note, body="late reply"), 409)
    client.page(comment, saved_reopen, 409)
    client.page(review_endpoint, dict(review_fields, body="Late overall review"), 409)
    check_final_review(client.page(location), 7, feedback, form=False, team=True)
    check_line_history(client, location)
    check_merged_thread(client, location)
    print("Resolved and reopened a line discussion, then verified its resolved state and permalink after merge.")
    print("Confirmed a browser fast-forward. Stock Git fetched the reviewed commit and the source branch stayed intact.")
    divergent(client, git, folder)
    resolution_journey(client, git)
    branch_update_journey(client, git, folder)


def after_restart(ip, password):
    client = Client(ip)
    client.page("/login", {"username": "owner", "password": password}, 303)
    card = client.page(REPO + "/pulls/1")
    merge, confirmation = activity(card, "merge")
    merged_card(client, REPO + "/pulls/2", confirmation["expected_source"])
    check_merged_thread(client, REPO + "/pulls/2")
    check_final_review(client.page(REPO + "/pulls/2"), 7, ORIGINAL_REVIEW_BODY, form=False, team=True)
    check_review_search(client, REPO + "/pulls/2", "#2 review:approved reviewed-by:reviewer", True)
    with tempfile.TemporaryDirectory(prefix="rv-pr-fetch-") as directory:
        folder = Path(directory)
        git = git_client(ip, pat(client), folder)
        verify_refs(git, confirmation["expected_target"], confirmation["expected_source"])
        finish_resolution(client, git)
        finish_branch_update(client, git)
        reopened_commit(client, git, folder)
        # A later push must neither rewrite the historical review nor
        # allow a repeat of the original confirmation to rewind the branch.
        git("switch", "-q", "-c", "next-release", confirmation["expected_source"])
        (folder / "test.txt").write_text("Review 1\nReview 2\nPost-review change\n")
        git("commit", "-qam", "Post-review change")
        later = git("rev-parse", "HEAD")
        git("push", "-q", "origin", "HEAD:refs/heads/stable")
        merged = REPO + "/pulls/2"
        check_review(client, client.page(merged), merged, confirmation["expected_source"], current=False)
        check_line_history(client, merged)
        check(client.page(merge, dict(confirmation, id="2"), 303) == merged, "reopen completed merge")
        check(git("ls-remote", "origin", "refs/heads/stable").split()[0] == later, "retry cannot rewind target")
        print("Review still shows its original changes after a later push, with no rewind on retry.")
    print("Merged card, actor, tree and stock Git fetch verified after replacement.")
    comparison = client.page(REPO + "/compare?base=main&head=feature%2Freview")
    check("Размер детали &lt;test&gt;" in card and "Результат" in card, "persisted PR")
    check("Fast-forward possible" in card, "live PR ancestry after restart")
    check('class="btn compare-existing"' in comparison and "compare-create" not in comparison,
          "existing PR after restart")
    for key in ("expected_base", "expected_head"):
        m = re.search(key + r"=[a-f0-9]{40}", card)
        check(m and m[0] in comparison, "same branch tip after restart")
    comment, reply = activity(card, "comment")
    check('id="pull-comment-1"' in card and reply["seen"] == "1", "reply persisted across restart")
    focus = REPO + "/pulls/1/files?file=1&line=R2"
    review_note(client, REPO + "/pulls/1", None, "Keep this measurement", 2, line="R2")
    resolve = line_thread(client.page(focus), "open", action="resolve")
    # Replies in the general timeline do not supersede the latest line note.
    # The state change is on page two and must also update page one's overview.
    # Render a full discussion bigger than the ordinary 128 KiB page budget.
    for number in range(3, 21):
        references = "#1 " * (310 if number == 3 else 140)
        body = dict(reply, seen=str(number - 1), body=f"General feedback {number} {references}<end>")
        check(client.page(comment, body, 303).endswith(f"#pull-comment-{number}"),
              "conversation pagination setup")
    transition(client, focus, resolve, 21)
    first_page = client.page(REPO + "/pulls/1")
    last_page = client.page(REPO + "/pulls/1?after=20")
    check(128 * 1024 < len(first_page.encode()) <= 512 * 1024 and
          "General feedback 3 " + "#1 " * 310 + "&lt;end&gt;" in first_page and
          'class="comment-reference"' in first_page and "<end>" not in first_page,
          "a large review keeps ordinary links and the full text of unusually dense replies")
    check('id="pull-comment-20"' in first_page and 'id="pull-comment-21"' not in first_page and
          'id="pull-comment-20"' not in last_page and 'id="pull-comment-21"' in last_page,
          "the paginated timeline keeps its comment boundaries")
    for page in (first_page, last_page):
        check('class="pr-thread-overview"' in page and "0 of 1 open" in page and
              f'href="{html.escape(focus)}#R2"' in page and "rv-thread:" not in page,
              "every page reflects the state of the complete conversation")
    print("Both timeline pages show the resolution after intervening general replies.")
    reopen = line_thread(client.page(focus), "resolved", action="reopen")
    close, fields = activity(card, "close")
    review_endpoint, review_fields = final_review_form(client.page(REPO + "/pulls/1"), 1, 0,
                                                      confirmation["expected_source"], confirmation["expected_target"])
    client.page(close, dict(fields, csrf="t" * 43), 403)
    client.page(close, dict(fields, body="wrong form"), 400)
    location = client.page(close, fields, 303)
    check(location == REPO + "/pulls/1", "close redirect")
    client.page(close, fields, 409)
    stale = client.page(merge, confirmation, 409)
    check(len(stale.encode()) > 128 * 1024 and "General feedback 20" in stale and
          'id="pull-merge"' not in stale, "stale confirmation preserves a large read-only discussion")
    client.page(comment, dict(reply, body="late reply"), 409)
    client.page(comment, reopen, 409)
    client.page(review_endpoint, dict(review_fields, body="Late overall review"), 409)
    section = line_thread(client.page(focus), "resolved")
    check("Keep this measurement" in section and 'id="pr-line-comment"' not in section,
          "closed PR preserves the conversation without forms")
    closed = client.page(location)
    check(ReviewMarkup(closed).form is None, "closed PR has no final review form")
    check('id="pull-comment-1"' in closed and "Review &lt;tag&gt;" in closed and "Pull request closed" in closed,
          "history visible after closing")
    check('id="pull-comment"' not in closed and 'id="pull-close"' not in closed, "closed actions hidden")
    check_review(client, closed, location, confirmation["expected_source"])
    next_page = client.page(REPO + "/compare?base=main&head=feature%2Freview")
    check("compare-existing" not in next_page and "compare-create" in next_page, "new review possible after close")
    for key in ("expected_base", "expected_head"):
        check(re.search(key + r"=[a-f0-9]{40}", card)[0] in next_page, "closing leaves the Git tips unchanged")
    print("PR, reply and both tips persisted across replacement. Closing preserved the discussion and both branches.")


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    password = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", password), "test password shape")
    if sys.argv[2:] == ["--reopen"]:
        after_restart(str(ip), password)
    elif not sys.argv[2:]:
        with tempfile.TemporaryDirectory(prefix="rv-pr-test-") as directory:
            run(str(ip), password, Path(directory))
    else:
        raise SystemExit("Unexpected test arguments")
