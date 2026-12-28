#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Open, discuss, close and fast-forward PRs on a fresh native browser store.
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


def activity(card, action, number=1):
    match = re.search(r'<form id="pull-' + action + r'" action="([^"]+)" method="post">.*?</form>', card, re.S)
    check(match and match[1] == REPO + "/pulls/" + action, "repository action")
    data = {k: value(match[0], k) for k in ("csrf", "slug", "id")}
    check(data["slug"] == "sandbox" and data["id"] == str(number), "repository and pull number")
    if action == "comment":
        data["seen"] = value(match[0], "seen")
    if action == "merge":
        for key in ("expected_source", "expected_target"):
            data[key] = value(match[0], key)
    return match[1], data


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


def check_line_history(client, location):
    focus = location + "/files?file=1&line=R2"
    card = client.page(location)
    check('class="pr-diff-link" href="' + html.escape(focus) + '#R2"' in card and
          "test.txt:+2" in card and "Height &lt;tag&gt;" in card, "review link in the conversation")
    thread = client.page(focus)
    check('id="pr-note-1"' in thread and 'id="pr-line-comment"' not in thread and
          "Post-review change" not in thread, "preserved read-only thread on the original line")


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
    comment, note = line_note(client, location)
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
    check_line_history(client, location)
    print("Line comment returned to the reviewed patch. Its permalink survived the merge.")
    print("Confirmed a browser fast-forward. Stock Git fetched the reviewed commit and the source branch stayed intact.")


def after_restart(ip, password):
    client = Client(ip)
    client.page("/login", {"username": "owner", "password": password}, 303)
    card = client.page(REPO + "/pulls/1")
    merge, confirmation = activity(card, "merge")
    merged_card(client, REPO + "/pulls/2", confirmation["expected_source"])
    with tempfile.TemporaryDirectory(prefix="rv-pr-fetch-") as directory:
        folder = Path(directory)
        git = git_client(ip, pat(client), folder)
        verify_refs(git, confirmation["expected_target"], confirmation["expected_source"])
        # A later push must neither rewrite the historical review nor
        # allow a repeat of the original confirmation to rewind the branch.
        git("switch", "-q", "-c", "next-release", "FETCH_HEAD")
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
    close, fields = activity(card, "close")
    client.page(close, dict(fields, csrf="t" * 43), 403)
    client.page(close, dict(fields, body="wrong form"), 400)
    location = client.page(close, fields, 303)
    check(location == REPO + "/pulls/1", "close redirect")
    client.page(close, fields, 409)
    client.page(merge, confirmation, 409)
    client.page(comment, dict(reply, body="late reply"), 409)
    closed = client.page(location)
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
