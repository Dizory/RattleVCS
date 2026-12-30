#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise human profiles on the disposable paired native service."""

import argparse
import base64
import hashlib
import html
import http.client
from http.cookies import SimpleCookie
import ipaddress
import re
import sys
from urllib.parse import urlencode


HOST = "forge.example.org"
WRITER = "profile-writer"
READER = "profile-reader"
PUBLIC = "/u/" + WRITER
VISIBLE = "/r/fresh-fork"
PRIVATE = "/r/review-fork"
SECURITY = "/account/security"
CHANGE = SECURITY + "/password"
SESSIONS = SECURITY + "/sessions"
VISIBLE_TITLE = "Public profile activity in the visible fixture"
PRIVATE_TITLE = "Private profile activity in the restricted fixture"
DISPLAY = "Профиль <fixture>"
BIO = "Profile fixture\n</textarea><script>hidden test content</script>"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


class Browser:
    def __init__(self, address, locale="en"):
        self.address = address
        self.locale = locale
        self.session = None

    def page(self, path, form=None, status=200, *, site="same-origin"):
        headers = {
            "Host": HOST, "X-Forwarded-Proto": "https", "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": site, "Sec-Fetch-Dest": "document", "Accept": "text/html",
            "Cookie": "__Host-rvlocale=" + self.locale + ("; " + self.session if self.session else ""),
        }
        if form is not None:
            headers.update({"Origin": "https://" + HOST, "Content-Type": "application/x-www-form-urlencoded"})
        conn = http.client.HTTPConnection(self.address, 18081, timeout=16)
        try:
            conn.request("GET" if form is None else "POST", path,
                         body=None if form is None else urlencode(form), headers=headers)
            reply = conn.getresponse()
            body = reply.read(2 << 20).decode("utf-8")
            require(reply.status == status, f"{path.split('?')[0]} returned {reply.status}, wanted {status}")
            require(reply.getheader("Cache-Control") == "no-store", "private account response")
            if path == "/account/two-factor" and 'id="one-time-content"' in body:
                scripts = re.findall(r"<script>(.*?)</script>", body, re.S)
                require(len(scripts) == 1 and "pagehide" in scripts[0], "single one-time receipt guard")
                digest = base64.b64encode(hashlib.sha256(scripts[0].encode("ascii")).digest()).decode("ascii")
                policy = reply.getheader("Content-Security-Policy", "")
                require(f"script-src 'sha256-{digest}';" in policy and "unsafe-inline" not in policy,
                        "one pinned receipt guard")
                require(reply.getheader("Referrer-Policy") == "same-origin", "private receipt permits same-site form")
            elif path.startswith(("/account", "/u/")):
                require("script-src" not in reply.getheader("Content-Security-Policy", ""), "account page does not grant scripts")
            if form is not None:
                for key in ("current", "replacement", "confirmation"):
                    if key in form:
                        require(form[key] not in body, "password was never reflected")
            cookies = [value for key, value in reply.getheaders() if key.lower() == "set-cookie"]
            require(len(cookies) <= 1 and (not cookies or status == 303), "session cookie changes only on a redirect")
            if cookies:
                parsed = SimpleCookie(cookies[0])
                require(list(parsed) == ["__Host-rvsession"], "only the regular session changed")
                cookie = parsed["__Host-rvsession"]
                require(cookie["secure"] and cookie["httponly"] and cookie["samesite"].lower() == "strict"
                        and cookie["path"] == "/" and not cookie["domain"], "session cookie stays host-bound and secure")
                if cookie.value:
                    self.session = "__Host-rvsession=" + cookie.value
                else:
                    require(cookie["max-age"] == "0", "session cookie cleared")
                    self.session = None
            return reply.getheader("Location") if status == 303 else body
        finally:
            conn.close()

    def login(self, username, password):
        require(self.page("/login", {"username": username, "password": password}, 303) == "/" and self.session,
                "signed into a synthetic fixture account")


def forms(html_text, route):
    return re.findall(r'<form [^>]*action="' + re.escape(route) + r'"[^>]*>.*?</form>', html_text, re.S)


def fields(form, *names):
    values = {}
    for name in names:
        value = re.search(r'name="' + re.escape(name) + r'"\s[^>]*?\bvalue="([^"]*)"', form)
        require(value, "form field " + name)
        values[name] = html.unescape(value[1])
    return values


def form(page, route, *names):
    rows = forms(page, route)
    require(len(rows) == 1, "one form for " + route)
    return fields(rows[0], *names)


def current_form(browser):
    rows = re.findall(r'<li><div><strong>This browser</strong>.*?</li>', browser.page(SECURITY), re.S)
    require(len(rows) == 1, "current browser is uniquely marked")
    return form(rows[0], SESSIONS, "csrf", "action", "id", "ref")


def grant(owner, root, user, level):
    path = root + "/settings/set"
    access = [row for row in forms(owner.page(root + "/settings"), path) if '<select name="username"' in row]
    require(len(access) == 1, "repository access assignment form")
    data = fields(access[0], "csrf", "nonce")
    owner.page(path, dict(data, username=user, level=level), 303)


def new_user(owner, username, role, password):
    data = form(owner.page("/settings"), "/users", "csrf", "nonce")
    owner.page("/users", dict(data, username=username, role=role, password=password), 303)


def create_issue(browser, repo, title):
    path = repo + "/issues/create"
    data = form(browser.page(repo + "/issues"), path, "csrf", "slug")
    return browser.page(path, dict(data, title=title, description="Profile fixture"), 303)


def profile_fixture(owner, writer, reader):
    settings = form(writer.page("/account"), "/account/profile", "csrf", "version")
    data = dict(settings, display_name=DISPLAY, bio=BIO)
    writer.page("/account/profile", dict(data, csrf="Z" * 43), 403)
    writer.page("/account/profile", dict(data, username=READER), 400)
    writer.page("/account/profile", dict(data, display_name="wrong\u202eorder"), 400)
    require(writer.page("/account/profile", data, 303) == "/account?changed=profile", "saved the writer's own profile")
    writer.page("/account/profile", data, 409)
    issue = create_issue(writer, VISIBLE, VISIBLE_TITLE)
    create_issue(writer, PRIVATE, PRIVATE_TITLE)
    require(f'href="{PUBLIC}"' in writer.page(issue), "issue author links to the public profile")
    card = reader.page(PUBLIC)
    require(html.escape(DISPLAY) in card and html.escape(BIO) in card and "<script>" not in card, "escaped public profile")
    require(VISIBLE_TITLE in card and PRIVATE_TITLE not in card and f'href="{PRIVATE}' not in card, "activity filtered by viewer ACL")
    require(f'href="{issue}"' in card, "public activity links to the visible issue")
    grant(owner, VISIBLE, READER, "none")
    require(VISIBLE_TITLE not in reader.page(PUBLIC), "grant revocation immediately hides activity")
    grant(owner, VISIBLE, READER, "viewer")
    require(PRIVATE_TITLE in owner.page(PUBLIC), "authorized owner sees the other repository's activity")
    moderated_activity(owner, writer, reader)
    Browser(owner.address).page(PUBLIC, status=404)
    reader.page("/u/missing-profile", status=404)
    reader.locale = "ru"
    require("Последняя активность" in reader.page(PUBLIC), "Russian profile localization")
    reader.locale = "en"


def moderated_activity(owner, writer, reader):
    root = VISIBLE + "/discussions"
    title = "Discussion visibility in profile activity"
    category = form(owner.page(root), root + "/category", "csrf", "slug")
    selected = owner.page(root + "/category", dict(category, name="Profile visibility fixture", kind="qa"), 303)
    create = form(writer.page(root), root + "/create", "csrf", "slug")
    topic = writer.page(root + "/create", dict(create, category=selected.split("=")[-1], title=title, body="Fixture"), 303)
    reply = form(writer.page(topic), root + "/reply", "csrf", "slug", "id")
    writer.page(root + "/reply", dict(reply, body="Fixture reply"), 303)
    card = reader.page(PUBLIC)
    require(title in card and "Replied in a discussion" in card, "profile includes currently visible discussion activity")
    hide_reply = form(owner.page(topic), root + "/hide-reply", "csrf", "slug", "id", "reply")
    owner.page(root + "/hide-reply", dict(hide_reply, reason="Profile visibility fixture"), 303)
    card = reader.page(PUBLIC)
    require(title in card and "Replied in a discussion" not in card, "hidden reply was removed from profile activity")
    hide_topic = form(owner.page(topic), root + "/hide-topic", "csrf", "slug", "id")
    owner.page(root + "/hide-topic", dict(hide_topic, reason="Profile visibility fixture"), 303)
    require(title not in reader.page(PUBLIC), "hidden topic was removed from profile activity")


def security_fixture(writer, reader, old, new):
    other, third = Browser(writer.address), Browser(writer.address)
    other.login(WRITER, old)
    third.login(WRITER, old)
    current = current_form(writer)
    foreign = current_form(reader)
    writer.page(SESSIONS, dict(foreign, csrf=current["csrf"]), 409)
    require("This browser" in reader.page(SECURITY), "another user's session was not affected")
    other_id = current_form(other)["id"]
    rows = [fields(row, "csrf", "action", "id", "ref") for row in forms(writer.page(SECURITY), SESSIONS)
            if 'name="action" value="one"' in row]
    revoke = next(row for row in rows if row["id"] == other_id)
    writer.page(SESSIONS, dict(revoke, ref=current["ref"]), 409)
    writer.page(SESSIONS, dict(revoke, csrf="Z" * 43), 403)
    writer.page(SESSIONS, revoke, 303)
    require(other.page(SECURITY, status=303) == "/login", "selected session revoked")
    require("This browser" in third.page(SECURITY), "a different session was kept")
    writer.page(SESSIONS, revoke, 409)
    writer.page(SESSIONS, {"csrf": current["csrf"], "action": "others"}, 303)
    require(third.page(SECURITY, status=303) == "/login", "other sessions revoked in one action")

    old_browser = Browser(writer.address)
    old_browser.login(WRITER, old)
    previous_cookie = writer.session
    form_data = form(writer.page(SECURITY), CHANGE, "csrf")
    form_data.update(current=old, replacement=new, confirmation=new)
    writer.page(CHANGE, form_data, 403, site="cross-site")
    writer.page(CHANGE, dict(form_data, csrf="Z" * 43), 403)
    writer.page(CHANGE, dict(form_data, current="deliberately-incorrect-password"), 403)
    writer.page(CHANGE, dict(form_data, confirmation=old), 400)
    writer.page(CHANGE, dict(form_data, replacement="short", confirmation="short"), 400)
    writer.page(CHANGE, dict(form_data, username=READER), 400)
    require(writer.page(CHANGE, form_data, 303) == SECURITY + "?changed=password", "confirmed password rotation")
    require(writer.session and writer.session != previous_cookie and current_form(writer)["csrf"] != form_data["csrf"],
            "current sign-in cookie and CSRF secret were rotated")
    expired = Browser(writer.address)
    expired.session = previous_cookie
    require(expired.page(SECURITY, status=303) == old_browser.page(SECURITY, status=303) == "/login", "prior sessions lost access")
    expired.page("/login", {"username": WRITER, "password": old}, 401)
    scratch = Browser(writer.address)
    scratch.login(WRITER, new)
    require(scratch.page(SESSIONS, current_form(scratch), 303) == "/login" and scratch.session is None,
            "revoking the current session clears its cookie")
    require("This browser" in writer.page(SECURITY), "password change left the initiating browser signed in")
    require('/issues/create"' in writer.page(VISIBLE + "/issues"), "password change preserved contributor access")
    writer.page("/settings", status=403)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    require(args.address.is_loopback or args.address.is_private, "isolated synthetic network")
    bootstrap = sys.stdin.readline().rstrip("\n")
    require(re.fullmatch(r"[a-f0-9]{64}", bootstrap), "synthetic bootstrap input")
    old, new, reader_password = [hashlib.sha256((label + bootstrap).encode()).hexdigest()
                                 for label in ("qa-profile-old", "qa-profile-current", "qa-profile-reader")]
    owner = Browser(str(args.address))
    owner.login("owner", bootstrap)
    writer, reader = Browser(owner.address), Browser(owner.address)
    if not args.reopen:
        new_user(owner, WRITER, "writer", old)
        new_user(owner, READER, "reader", reader_password)
        grant(owner, VISIBLE, WRITER, "contributor")
        grant(owner, PRIVATE, WRITER, "contributor")
        grant(owner, VISIBLE, READER, "viewer")
        writer.login(WRITER, old)
        reader.login(READER, reader_password)
        profile_fixture(owner, writer, reader)
        security_fixture(writer, reader, old, new)
        print("Verified profile editing, ACL activity, password rotation and individual and bulk session revocation.")
    else:
        writer.page("/login", {"username": WRITER, "password": old}, 401)
        writer.login(WRITER, new)
        reader.login(READER, reader_password)
        require(html.escape(DISPLAY) in writer.page("/account"), "profile fields survived restart")
        card = reader.page(PUBLIC)
        require(VISIBLE_TITLE in card and PRIVATE_TITLE not in card, "restarted application still enforces profile ACL")
        print("Verified profile persistence, password credentials and ACL after replacement.")


if __name__ == "__main__":
    main()
