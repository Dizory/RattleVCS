#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Open, discuss and close a PR on a fresh native browser store.
Run only in the isolated Docker test proxy namespace. The single-use login
is read from stdin. Never print HTTP content, tokens or Git diagnostics.
"""
import base64
import html
import http.client
import ipaddress
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlencode

HOST = "forge.example.org"
REPO = "/r/sandbox"


def check(ok, label):
    if not ok:
        raise RuntimeError(label)


class Client:
    def __init__(self, ip):
        self.ip = ip
        self.cookie = "__Host-rvlocale=en"

    def page(self, path, form=None, status=200, *, origin="https://" + HOST):
        check(path.startswith("/") and not path.startswith("//"), "relative path")
        headers = {
            "Host": HOST, "X-Forwarded-Proto": "https", "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "document",
            "Accept": "text/html,application/xhtml+xml", "Cookie": self.cookie,
        }
        body = None
        if form is not None:
            headers.update({"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"})
            body = urlencode(form).encode("ascii")
        conn = http.client.HTTPConnection(self.ip, 18081, timeout=16)
        try:
            conn.request("GET" if body is None else "POST", path, body=body, headers=headers)
            r = conn.getresponse()
            text = r.read(2 << 20).decode("utf-8")
            check(r.status == status, f"{path.split('?')[0]} returned {r.status} (expected {status})")
            if path == "/login" and body is not None:
                m = re.search(r"__Host-rvsession=[A-Za-z0-9_-]{43}(?=;)", r.getheader("Set-Cookie", ""))
                check(m and r.getheader("Location") == "/", "session missing")
                self.cookie += "; " + m[0]
            return r.getheader("Location") if status == 303 else text
        finally:
            conn.close()


def value(text, key):
    m = re.search(r'name="' + key + r'" value="([^"]*)"', text)
    check(m, "missing " + key)
    return html.unescape(m[1])


def activity(card, action):
    match = re.search(r'<form id="pull-' + action + r'" action="([^"]+)" method="post">.*?</form>', card, re.S)
    check(match and match[1] == REPO + "/pulls/" + action, "repository action")
    data = {k: value(match[0], k) for k in ("csrf", "slug", "id")}
    check(data["slug"] == "sandbox" and data["id"] == "1", "repository and pull number")
    if action == "comment":
        data["seen"] = value(match[0], "seen")
    return match[1], data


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


def run(ip, password, folder):
    client = Client(ip)
    client.page("/login", {"username": "owner", "password": password}, 303)
    print("Synthetic owner signed in", flush=True)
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


    def review(tip, subject):
        page = client.page(path)
        a = re.search(r'<a class="[^"]*compare-create" href="([^"]+)">', page)
        check(a, "open request link")
        url = html.unescape(a[1])
        check(url.startswith(REPO + "/compare?") and "&new=1" in url, "compose URL")
        page = client.page(url)
        m = re.search(r'<form class="panel compare-new" action="/r/sandbox/pulls/create" method="post">.*?</form>', page, re.S)
        check(m, "create form")
        data = {n: value(m[0], n) for n in ("csrf", "source", "target", "expected_source", "expected_target", "title")}
        check(data["source"] == "feature/review" and data["target"] == "main", "source and target")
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
          "fast-forward ancestry without a browser merge action")
    check("Размер детали &lt;test&gt;" in card and "Результат" in card and "owner" in card and
          "expected_head=" + second in card and "expected_base=" + base in card, "rendered PR card")
    listing = client.page(REPO + "/pulls")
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


def after_restart(ip, password):
    client = Client(ip)
    client.page("/login", {"username": "owner", "password": password}, 303)
    card = client.page(REPO + "/pulls/1")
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
    close, fields = activity(card, "close")
    client.page(close, dict(fields, csrf="t" * 43), 403)
    client.page(close, dict(fields, body="wrong form"), 400)
    location = client.page(close, fields, 303)
    check(location == REPO + "/pulls/1", "close redirect")
    client.page(close, fields, 409)
    client.page(comment, dict(reply, body="late reply"), 409)
    closed = client.page(location)
    check('id="pull-comment-1"' in closed and "Review &lt;tag&gt;" in closed and "Pull request closed" in closed,
          "history visible after closing")
    check('id="pull-comment"' not in closed and 'id="pull-close"' not in closed, "closed actions hidden")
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
