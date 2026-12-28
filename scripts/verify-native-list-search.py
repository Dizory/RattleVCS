#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise list search through rv-browser on a disposable Linux loopback instance.

Run as a non-root user with local user/mount namespaces, passing an already
built rv-browser. The fixture uses the ordinary enrolled maintenance route.
When system SQLite is older than 3.46.1, point LD_LIBRARY_PATH at a verified
private libsqlite3.so.0 directory for this command.
"""
from html.parser import HTMLParser
import http.client
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import forge_git
from forge_auth import Store


SLUG = "sample"
HOST = "list.example.invalid"
PREFIX = "rv-newrepo-list-search-"


def identity(path, separator=" "):
    info = path.stat()
    return f"{info.st_dev}{separator}{info.st_ino}"


def record(path, *lines):
    path.write_text("\n".join(map(str, lines)) + "\n", encoding="ascii")


def mount(directory, target, *, readonly=False):
    subprocess.run(["mount", "--bind", directory, target], check=True)
    if readonly:
        subprocess.run(["mount", "-o", "remount,bind,ro", target], check=True)
    rows = (line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines())
    return next(row[0] for row in rows if row[4] == str(target))


def branch_fixture(repo):
    """Two tips sharing a parent, with different changes on each side."""
    env = {"PATH": os.environ["PATH"], "HOME": str(repo.parent), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
           "GIT_ALLOW_PROTOCOL": "file", "LC_ALL": "C.UTF-8"}

    def git(*args, data=b""):
        return subprocess.check_output(
            ["git", "-C", str(repo), "-c", "user.name=Review QA",
             "-c", "user.email=qa@example.invalid", *args], input=data, env=env,
        ).decode("ascii").strip()

    def commit(files, label, parent=None):
        rows = []
        for name, body in sorted(files.items()):
            oid = git("hash-object", "-w", "--stdin", data=body)
            rows.append(f"100644 blob {oid}\t{name}\n")
        tree = git("mktree", data="".join(rows).encode("utf-8"))
        return git("commit-tree", tree, *(["-p", parent] if parent else []), "-m", label)

    base = commit({"report.txt": b"initial\n"}, "Initial version")
    target = commit({"report.txt": b"initial\n", "target.txt": b"base only\n"}, "Only in base", base)
    source = commit({"report.txt": b"head <script>\n", "sample.bin": b"\x00\x01"}, "Review <tag>", base)
    for name, oid in (("main", target), ("Feature/R2", source), ("Feature/R3", target), ("same", target)):
        git("update-ref", f"refs/heads/{name}", oid)
    return source, target


def fixture(root):
    root.mkdir(mode=0o700)
    repo = forge_git.create(root, SLUG)
    registration = f"{SLUG}:{secrets.token_hex(32)}"
    (repo / ".rv-forge-registration").write_text(registration, encoding="ascii")
    store = Store(root / "auth")
    password = secrets.token_urlsafe(32)
    store.bootstrap("owner", password)
    store.register_repo(SLUG)
    session, _ = store.login("owner", password)
    now = int(time.time())
    source_oid, target_oid = branch_fixture(repo)
    with store._connection(write=True) as db:
        for i in range(1, 46):
            closed = i % 3 == 0
            db.execute("INSERT INTO main.issues VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (SLUG, i, f"Fixture issue {i:02}", "Красная сталь", "owner",
                        "closed" if closed else "open", now, now,
                        "owner" if closed else None, now if closed else None))
        for i in range(1, 26):
            db.executemany("INSERT INTO main.issue_comments VALUES(?,?,?,?,?,?)", [
                (SLUG, i, 1 if i != 25 else 23, "other", "только здесь", now),
                (SLUG, i, 22, "owner", "ФРЕЗА " + "Я" * 170 + " unshown tail", now),
            ])
        for i in range(1, 26):
            status = ("merged", "closed", "open", "open")[i % 4]
            db.execute("INSERT INTO main.pull_requests(slug,number,title,body,author,source,target,"
                       "source_oid,target_oid,status,created_at,updated_at,merged_oid,merged_by,closed_by)"
                       " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (SLUG, i, f"Fixture pull {i:02}", "searchable pull", "owner",
                        f"Feature/R{i}", "Main" if i == 25 else "main", source_oid, target_oid,
                        status, now, now, source_oid if status == "merged" else None,
                        "owner" if status == "merged" else None,
                        "owner" if status == "closed" else None))
            db.executemany("INSERT INTO main.pull_request_comments VALUES(?,?,?,?,?,?)",
                           [(SLUG, i, n, "owner", "fixture", now) for n in range(1, i % 3 + 1)])
        db.executemany("INSERT INTO main.discussion_categories VALUES(?,?,?,?,?,?,?)", [
            (SLUG, 1, "Questions", "questions", "qa", "owner", now),
            (SLUG, 2, "General", "general", "discussion", "owner", now),
        ])
        for i in range(1, 31):
            db.execute("INSERT INTO main.discussion_topics VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
                       (SLUG, i, 1 if i <= 25 else 2, f"Fixture topic {i:02}",
                        "private-hidden" if i == 25 else "searchable topic", "owner", now, now,
                        int(i in (1, 3, 25)), int(i == 25)))
        for i, count in [(1, 1), (2, 2), (25, 8)]:
            db.executemany("INSERT INTO main.discussion_replies VALUES(?,?,?,NULL,0,?,?,?,0)",
                           [(SLUG, i, n, "private-hidden" if i == 25 else "visible answer",
                             "owner", now) for n in range(1, count + 1)])
        db.execute("INSERT INTO main.discussion_replies VALUES(?,3,1,NULL,0,'hidden reply text','owner',?,1)",
                   (SLUG, now))
        db.execute("UPDATE main.discussion_topics SET accepted_reply=1 WHERE slug=? AND number=1", (SLUG,))
    pairing = secrets.token_hex(32)
    record(root / ".rv-forge-v1", "RattleVCS Forge v1", secrets.token_hex(32))
    record(root / ".rv-forge-schema6", "RattleVCS Forge: witnessed PR merge outbox v6")
    record(root / ".rv-v011-source", "fresh-v027")
    record(root / ".rv-v027-copy-receipt", "RattleVCS Forge 0.27 fresh; no rollback source")
    record(root / "auth/.rv-lfs-instance-v1", pairing)
    (root / ".rv-forge.lock").touch()
    return registration, pairing, session


def enroll(lab):
    origin, copy = lab / "fixture/original", lab / "fixture/copy"
    origin.parent.mkdir()
    registration, pairing, session = fixture(origin)
    shutil.copytree(origin, copy)
    assert identity(origin) != identity(copy)
    ro, rw, control = (lab / part for part in ("ro", "rw", "control"))
    for directory in (ro, rw, control, control / "native-enrolled-v2"):
        directory.mkdir(mode=0o700)
    mount(origin, origin, readonly=True)
    mount(copy, copy)
    ro_id = mount(copy, ro, readonly=True)
    rw_id = mount(copy / "auth", rw)
    db = copy / "auth/auth.sqlite3"
    repo = copy / "repos" / f"{SLUG}.git"
    source_lock, dest_lock = (root / ".rv-forge.lock" for root in (origin, copy))
    record(control / ".rv-collab-rw-enrollment", "RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1",
           SLUG, ro, rw, ro_id, rw_id,
           *(identity(path, ":") for path in (copy, copy / "auth", copy / "repos", repo, db,
                                               repo / ".rv-forge-registration")),
           registration)
    record(control / ".rv-native-catalogue-plan", "RATTLE-LOCAL-CATALOGUE-PLAN-V1",
           origin, copy, SLUG, "owner-catalogue-v2",
           *(identity(path) for path in (origin, copy, db, source_lock, dest_lock)))
    record(control / ".rv-native-registered-binding", "RattleVCS Registered isolated cutover v1",
           SLUG, *(identity(path) for path in (origin, copy, repo, db)), registration,
           pairing, secrets.token_hex(32))
    key = secrets.token_hex(32)
    record(control / ".rv-edge-key", key)
    return control, key, session


class Rows(HTMLParser):
    def __init__(self, path, body):
        super().__init__(convert_charrefs=True)
        self.path = path
        self.ids = []
        self.fields = {}
        self.pages = {}
        self.statuses = {}
        self.active_states = []
        self.mine = None
        self.mine_active = False
        self.hits = []
        self.query_form = False
        self.feed(body)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.query_form = "record-query" in attrs.get("class", "").split()
        if tag == "input" and self.query_form and "name" in attrs:
            self.fields[attrs["name"]] = attrs.get("value", "")
        if tag != "a":
            return
        href = urlsplit(attrs.get("href", ""))
        path = href.path
        classes = attrs.get("class", "").split()
        if "record-hit" in classes:
            self.hits.append(href)
        if not href.scheme and not href.netloc and path == self.path:
            if attrs.get("rel") in ("next", "prev"):
                self.pages[attrs["rel"]] = parse_qs(href.query)
            if "data-state" in attrs:
                self.statuses[attrs["data-state"]] = parse_qs(href.query)
                if attrs.get("aria-current") == "page":
                    self.active_states.append(attrs["data-state"])
            if "record-mine" in classes:
                self.mine = parse_qs(href.query)
                self.mine_active = attrs.get("aria-current") == "page"
        if not href.scheme and not href.netloc and path.startswith(self.path + "/"):
            number = path.removeprefix(self.path + "/")
            if number.isascii() and number.isdigit() and int(number) not in self.ids:
                self.ids.append(int(number))

    def handle_endtag(self, tag):
        if tag == "form":
            self.query_form = False


class Client:
    def __init__(self, port, key, session):
        self.port = port
        self.headers = {"Host": HOST, "X-Rattle-Edge-Key": key, "Sec-Fetch-Site": "same-origin",
                        "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
                        "Cookie": f"__Host-rvsession={session}; __Host-rvlocale=en"}

    def fetch(self, section, *, status=200, **args):
        path = f"/r/{SLUG}/{section}"
        url = path + ("?" + urlencode(args) if args else "")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", url, headers=self.headers)
            response = conn.getresponse()
            assert response.status == status, (url, response.status, status)
            assert response.getheader("Cache-Control") == "no-store"
            body = response.read(512 * 1024).decode("utf-8")
            self.last = Rows(path, body)
            return self.last.ids, body
        finally:
            conn.close()


def check(client):
    q = '  "красная сталь" author:@me is:open  '
    issues = [i for i in range(1, 46) if i % 3 != 0]
    assert client.fetch("issues", q=q, sort="oldest")[0] == issues[:20]
    issue_page = {"q": [q.strip()], "sort": ["oldest"]}
    assert client.last.fields == {"q": q.strip(), "sort": "oldest"}
    assert client.last.pages == {"next": {**issue_page, "before": [str(issues[19])]}}
    assert client.last.statuses["closed"] == {"q": ['"красная сталь" author:@me is:closed'], "sort": ["oldest"]}
    assert client.fetch("issues", q=q, sort="oldest", before=issues[19])[0] == issues[20:]
    assert client.last.pages == {"prev": issue_page}
    assert client.fetch("issues", q=q, sort="oldest", before=3)[0] == []
    assert client.last.pages == {"prev": issue_page}
    assert client.fetch("issues", q=q, sort="newest", before=42)[0] == issues[:-2][::-1][:20]
    assert client.fetch("issues", q="", sort="")[0] == list(range(45, 25, -1))
    client.fetch("issues/1", status=404, q="unsupported")

    pulls = sorted(range(1, 25), key=lambda i: (i % 3, i), reverse=True)
    assert client.fetch("pulls", q="base:main", sort="comments")[0] == pulls[:20]
    assert client.last.pages == {"next": {"q": ["base:main"], "sort": ["comments"], "before": [str(pulls[19])]}}
    assert client.fetch("pulls", q="base:main", sort="comments", before=pulls[19])[0] == pulls[20:]
    assert client.fetch("pulls", q="head:Feature/R9 is:closed")[0] == [9]
    assert client.fetch("pulls", q="head:feature/R9")[0] == []
    assert client.fetch("pulls", q="base:main is:closed")[0] == list(range(21, 0, -4))

    # Topic 25 has eight stored replies; the ordinary list gives its
    # placeholder the lowest comment count and hides its text.
    ids, html = client.fetch("discussions", sort="comments")
    assert ids[:4] == [2, 3, 1, 30], ids
    assert "private-hidden" not in html and "Fixture topic 25" not in html
    topics = list(range(24, 3, -1)) + [3, 1, 2]
    assert client.fetch("discussions", q="author:@me", category=1, sort="fewest")[0] == topics[:20]
    topic_page = {"q": ["author:@me"], "sort": ["fewest"], "category": ["1"]}
    assert client.last.fields == {"q": "author:@me", "sort": "fewest", "category": "1"}
    assert client.last.pages == {"next": {**topic_page, "before": [str(topics[19])]}}
    assert client.fetch("discussions", q="author:@me", category=1, sort="fewest", before=topics[19])[0] == topics[20:]
    assert client.last.pages == {"prev": topic_page}
    assert client.fetch("discussions", q="is:answered", category=1)[0] == [1]
    assert client.fetch("discussions", q="is:locked", category=1)[0] == [3, 1]
    assert client.fetch("discussions", q="author:@me", category=2)[0] == list(range(30, 25, -1))
    client.fetch("discussions/audit", status=404, sort="comments")

    issue_comments = "in:comments commenter:@me фреза"
    ids, html = client.fetch("issues", q=issue_comments)
    assert ids == list(range(25, 5, -1))
    assert len(client.last.hits) == 20
    assert {hit.path for hit in client.last.hits} == {f"/r/{SLUG}/issues/{i}" for i in ids}
    assert all(parse_qs(hit.query) == {"after": ["21"]} and hit.fragment == "issue-comment-22"
               for hit in client.last.hits)
    assert "<mark>ФРЕЗА</mark>" in html
    assert "Я" * 154 + "…" in html and "unshown tail" not in html
    ids, _ = client.fetch("issues", q=issue_comments, before=6)
    assert ids == [5, 4, 3, 2, 1] and len(client.last.hits) == 5
    assert client.fetch("issues", q="in:comments commenter:@me фреза здесь")[0] == []
    assert client.fetch("issues", q="comments:>1", sort="oldest")[0] == list(range(1, 21))
    assert not client.last.hits

    assert client.fetch("pulls", q="in:comments commenter:@me fixture #2")[0] == [2]
    hit, = client.last.hits
    assert hit.path == f"/r/{SLUG}/pulls/2" and hit.fragment == "pull-comment-1"
    assert client.fetch("pulls", q="in:comments searchable")[0] == []

    assert client.fetch("discussions", q="in:comments author:@me visible", category=1)[0] == [2, 1]
    assert all(hit.fragment == "discussion-reply-1" for hit in client.last.hits)
    assert client.fetch("discussions", q="in:comments hidden")[0] == []
    assert client.fetch("discussions", q="#3 commenter:@me")[0] == []
    assert client.fetch("discussions", q="#3 comments:1")[0] == [3]
    assert not client.last.hits

    exclusions = "is:open -is:closed author:@me -author:other -#1"
    assert client.fetch("issues", q=exclusions, sort="oldest")[0] == issues[1:21]
    assert client.last.active_states == []
    assert client.last.statuses["all"] == {
        "q": ["author:@me -author:other -#1"], "sort": ["oldest"],
    }
    assert client.last.statuses["closed"] == {
        "q": ["author:@me -author:other -#1 is:closed"], "sort": ["oldest"],
    }
    assert not client.last.mine_active
    assert client.last.mine == {
        "q": ["is:open -is:closed -#1 author:@me"], "sort": ["oldest"],
    }
    assert client.last.pages == {
        "next": {"q": [exclusions], "sort": ["oldest"], "before": [str(issues[20])]},
    }
    assert client.fetch("issues", q=exclusions, sort="oldest", before=issues[20])[0] == issues[21:]
    assert client.fetch("issues", q="#25 " + issue_comments + " -commenter:OTHER")[0] == []
    assert client.fetch("issues", q="-commenter:@me -#26")[0] == list(range(45, 26, -1))
    assert not client.last.hits
    assert client.fetch("issues", q="-comments:>=2")[0] == list(range(45, 25, -1))
    assert not client.last.hits

    assert client.fetch("pulls", q="-head:Feature/R9 -base:Main is:closed")[0] == [21, 17, 13, 5, 1]
    assert client.last.active_states == ["closed"]
    assert client.fetch("pulls", q="-head:feature/R9 -base:Main is:closed")[0] == list(range(21, 0, -4))
    assert client.fetch("pulls", q="is:merged -is:merged")[0] == []
    assert client.last.active_states == []

    assert client.fetch("discussions", q="#3 -commenter:@me", category=1)[0] == [3]
    assert not client.last.hits
    assert client.fetch("discussions", q="-is:locked -is:answered", category=1, before=5)[0] == [4, 2]
    assert client.last.active_states == []
    assert client.last.statuses["unanswered"] == {"q": ["is:unanswered"], "category": ["1"]}


def check_comparison(client):
    _, listing = client.fetch("pulls")
    assert f'href="/r/{SLUG}/compare"' in listing
    _, pull = client.fetch("pulls/2")
    assert "Branches have diverged" in pull and 'class="merge-evidence"' in pull
    assert "Fast-forward possible" not in pull and 'action="/pulls/merge"' not in pull
    url = re.search(r'class="btn compare-open" href="([^"]+)"', pull)[1].replace("&amp;", "&")
    assert url.startswith(f"/r/{SLUG}/compare?")
    pins = dict(parse_qsl(urlsplit(url).query, strict_parsing=True))
    assert pins["base"] == "main" and pins["head"] == "Feature/R2" and pins["mode"] == "changes"
    _, moved = client.fetch("pulls/3")
    assert "Comparison out of date" in moved and "Current:" in moved
    new_url = re.search(r'class="btn compare-open" href="([^"]+)"', moved)[1].replace("&amp;", "&")
    new_pair = dict(parse_qsl(urlsplit(new_url).query, strict_parsing=True))
    assert new_pair["head"] == "Feature/R3" and new_pair["expected_head"] == pins["expected_base"]
    assert "same commit" in client.fetch("compare", **new_pair)[1]
    _, missing = client.fetch("pulls/6")
    assert "Comparison out of date" in missing and f'class="btn compare-open" href="/r/{SLUG}/compare"' in missing
    assert "Fast-forward possible" not in missing and 'action="/pulls/merge"' not in missing
    _, page = client.fetch("compare", **pins)
    assert 'class="branch-compare"' in page and "Review &lt;tag&gt;" in page
    assert "report.txt" in page and "sample.bin" in page and "target.txt" not in page
    assert "head &lt;script&gt;" in page and "<script>" not in page
    assert f'expected_head={pins["expected_head"]}&amp;file=2#patch' in page
    assert "Binary file." in client.fetch("compare", **pins, file=2)[1]
    assert "target.txt" in client.fetch("compare", **dict(pins, mode="tips"))[1]
    _, swapped = client.fetch("compare", base="main", head="Feature/R2", swap=1)
    assert "target.txt" in swapped and "sample.bin" not in swapped
    assert "same commit" in client.fetch("compare", base="main", head="same")[1]
    assert "report.txt" in client.fetch("compare", head="Feature/R2")[1]
    assert "report.txt" in client.fetch("compare")[1]
    for key in ("expected_base", "expected_head"):
        _, stale = client.fetch("compare", **dict(pins, **{key: "f"*40}), status=409)
        assert "Refresh comparison" in stale and "report.txt" not in stale
    client.fetch("compare", file=1, status=400)
    client.fetch("compare", base="missing", status=404)
    client.fetch("compare", **pins, file=3, status=404)
    client.fetch("compare", **dict(pins, head="deleted"), status=409)
    cookie = client.headers.pop("Cookie")
    try:
        _, hidden = client.fetch("compare", **pins, status=404)
        assert "report.txt" not in hidden and "Review &lt;tag&gt;" not in hidden
    finally:
        client.headers["Cookie"] = cookie


def serve(binary, lab):
    control, key, session = enroll(lab)
    cmd = ["setpriv", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs",
           str(binary), "--serve-repo-maintenance", SLUG, HOST, "0"]
    with subprocess.Popen(cmd, cwd=control, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as browser:
        try:
            assert select.select([browser.stdout], [], [], 10)[0], "browser did not start"
            line = browser.stdout.readline().strip()
            port = re.fullmatch(r"LISTEN 127\.0\.0\.1:([1-9][0-9]{0,4})", line)
            assert port, f"browser did not admit its synthetic fixture (status {browser.poll()})"
            client = Client(int(port[1]), key, session)
            check(client)
            check_comparison(client)
        finally:
            browser.terminate()
            try:
                browser.wait(timeout=5)
            except subprocess.TimeoutExpired:
                browser.kill()
                browser.wait(timeout=5)


def main(args):
    os.umask(0o077)
    assert os.geteuid() != 0 and sys.platform == "linux", "run as a non-root Linux user"
    if len(args) == 4 and args[0] == "--private":
        binary, lab = (Path(arg).resolve(strict=True) for arg in args[1:3])
        assert os.readlink("/proc/self/ns/mnt") != args[3], "a private mount namespace is required"
        assert lab.parent == Path("/tmp") and lab.name.startswith(PREFIX)
        assert not any(lab.iterdir()) and lab.stat().st_uid == os.geteuid()
        serve(binary, lab)
        return
    if len(args) != 1:
        raise SystemExit("usage: verify-native-list-search.py PATH_TO_RV_BROWSER")
    binary = Path(args[0]).resolve(strict=True)
    assert binary.is_file() and binary.name == "rv-browser", "pass the native rv-browser executable"
    with tempfile.TemporaryDirectory(prefix=PREFIX, dir="/tmp") as lab:
        argv = ["unshare", "--user", "--map-current-user", "--keep-caps", "--mount",
                "--propagation", "private", sys.executable, "-IB", str(Path(__file__).resolve()),
                "--private", str(binary), lab, os.readlink("/proc/self/ns/mnt")]
        subprocess.run(argv, check=True, timeout=90)
    print("Native loopback list search and pinned branch comparisons passed.")


if __name__ == "__main__":
    main(sys.argv[1:])
