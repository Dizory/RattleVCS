#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Use stock git-lfs and the paired release owner in a disposable namespace."""
import argparse
import base64
from contextlib import contextmanager
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import runpy
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from urllib.parse import urlencode

ROOT = Path(__file__).parent
COLLAB = runpy.run_path(str(ROOT / "verify-native-collaboration.py"))
ISSUE = runpy.run_path(str(ROOT / "verify-native-issue-projects.py"))
LIFE = runpy.run_path(str(ROOT / "verify-native-repository-lifecycle.py"))
LFS = runpy.run_path(str(ROOT / "verify-native-lfs.py"))
HOST, DEV = LFS["host"], "127.0.0.1"
WEB = "/r/sandbox/lfs-locks"
BASE = "/git/sandbox.git/info/lfs/locks"
MEMBER = "lock-fixture-member"
FILE = "assembly 1.step"
BACKUP = "backup.step"
MIME = "application/vnd.git-lfs+json"
check = COLLAB["check"]


@contextmanager
def proxy(directory):
    check({s[4][0] for s in socket.getaddrinfo(HOST, 443)} == {"127.0.0.1"}, "isolated name required")
    cert, key = directory / "test.crt", directory / "test.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST,
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with http.server.ThreadingHTTPServer((DEV, 443), LFS["Proxy"]) as server:
        server.operations = []
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield cert, server
        finally:
            server.shutdown()
            thread.join()


def pat(client, scope="write", slug="sandbox"):
    browser = LIFE["Browser"]()
    browser.session = next(cookie for cookie in client.cookie.split("; ") if cookie.startswith("__Host-rvsession="))
    return LIFE["pat"](browser, scope, slug)


def git(work, cert, name, token, *args, status=0):
    env = dict(PATH=os.environ["PATH"], HOME=str(work), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https", LC_ALL="C", SSL_CERT_FILE=str(cert),
               GIT_SSL_CAINFO=str(cert), QA_LOGIN=name, QA_PAT=token, NO_PROXY="*", no_proxy="*")
    helper = '!f() { if test "$1" = get; then printf "username=%s\npassword=%s\n" "$QA_LOGIN" "$QA_PAT"; fi; }; f'
    result = subprocess.run(["git", "-c", "credential.helper=" + helper, "-c", "protocol.version=0",
                             "-c", "user.name=Lock fixture", "-c", "user.email=fixture@example.invalid",
                             "-c", "lfs.concurrenttransfers=1", "-c", "lfs.transfer.maxretries=1",
                             "-c", "filter.lfs.process=git-lfs filter-process", "-c", "filter.lfs.required=true",
                             *args], cwd=work, env=env, capture_output=True, timeout=90)
    check((result.returncode == 0) == (status == 0), f"Git {args[0]} returned {result.returncode}, expected {status}")
    return result.stdout.decode("utf-8"), result.stderr.decode("utf-8")


def request_lock(path, username, token, *, data=None, status=200):
    headers = {"Host": HOST, "X-Forwarded-Proto": "https", "Accept": MIME}
    if token is not None:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{username}:{token}".encode()).decode()
    if data is not None:
        headers["Content-Type"] = MIME
    backend = http.client.HTTPConnection(DEV, 18081, timeout=22)
    try:
        backend.request("GET" if data is None else "POST", path,
                        None if data is None else json.dumps(data).encode(), headers)
        reply = backend.getresponse()
        raw = reply.read()
        check(reply.status == status, f"locking endpoint returned {reply.status}, expected {status}")
        if status == 401:
            check(reply.getheader("WWW-Authenticate", "").startswith("Basic "), "LFS credential challenge")
        return json.loads(raw) if status in (200, 201, 409) else None
    finally:
        backend.close()


def forms(page):
    for form in re.findall(r'<form [^>]+action="' + re.escape(WEB) + r'"[^>]*>.*?</form>', page, re.S):
        yield {key: COLLAB["value"](form, key) for key in ("csrf", "action", "id", "force")}


def prepare(directory, cert, owner_token, author_token, other_token):
    destination = "https://" + HOST + "/git/sandbox.git"
    git(directory, cert, "owner", owner_token, "clone", "-q", destination, "seed")
    seed = directory / "seed"
    owner = lambda *a: git(seed, cert, "owner", owner_token, *a)
    owner("lfs", "install", "--local")
    owner("lfs", "track", "--lockable", "*.step")
    for path in (FILE, BACKUP):
        (seed / path).write_text("Synthetic STEP content\n", encoding="utf-8")
    owner("add", ".gitattributes", FILE, BACKUP)
    owner("commit", "-qm", "LFS lock fixtures")
    owner("push", "origin", "HEAD:refs/heads/main")
    git(directory, cert, "lock-author", author_token, "clone", "-q", destination, "author")
    git(directory, cert, "lock-other", other_token, "clone", "-q", destination, "other")
    return directory / "author", directory / "other"


def initial(owner, state, directory, cert, server):
    create = LIFE["form_fields"](owner.page("/"), "/repos", "csrf")
    check(owner.page("/repos", dict(create, slug=MEMBER), 303) == f"/r/{MEMBER}", "second native repository")
    member_token = pat(owner, slug=MEMBER)
    owner_token = pat(owner)
    author = COLLAB["account"](owner, "lock-author", "writer", "contributor")
    other = COLLAB["account"](owner, "lock-other", "writer", "contributor")
    reader = COLLAB["account"](owner, "lock-reader", "reader", "viewer")
    author_token, other_token, reader_token = (pat(author), pat(other), pat(reader, "read"))
    check(request_lock(BASE, "owner", owner_token)["locks"] == [], "first read returns an empty catalogue")
    check("No active locks" in reader.page(WEB), "empty browser list")
    a, b = prepare(directory, cert, owner_token, author_token, other_token)
    cli_a = lambda *args: git(a, cert, "lock-author", author_token, *args)
    cli_a("lfs", "lock", FILE)
    cli_a("lfs", "lock", BACKUP)
    rows = json.loads(cli_a("lfs", "locks", "--json")[0])
    check({r["path"] for r in rows} == {FILE, BACKUP}, "real git-lfs lists both locks")
    by_path = {r["path"]: r for r in rows}
    primary = by_path[FILE]["id"]
    secondary = by_path[BACKUP]["id"]
    check(all(r["owner"]["name"] == "lock-author" for r in rows), "authenticated lock owner")
    check(request_lock(BASE + "?" + urlencode(dict(path=FILE)), "lock-reader", reader_token)["locks"][0]["id"] == primary,
          "path filter and read PAT")
    first = request_lock(BASE + "?limit=1", "lock-reader", reader_token)
    second = request_lock(BASE + "?limit=1&cursor=" + first["next_cursor"], "lock-reader", reader_token)
    check(first["locks"][0]["id"] == primary and second["locks"][0]["id"] == secondary,
          "ordered cursor follows committed locks")

    check(len(request_lock(BASE + "/verify", "lock-author", author_token, data={})["ours"]) == 2, "own lock partition")
    check(len(request_lock(BASE + "/verify", "lock-other", other_token, data={})["theirs"]) == 2, "other lock partition")
    request_lock(BASE + "/verify", "lock-reader", reader_token, data={}, status=403)
    request_lock(BASE, "lock-reader", reader_token, data=dict(path="read-only.step"), status=403)
    check(request_lock(BASE, "lock-other", other_token, data=dict(path=FILE), status=409)["lock"]["id"] == primary,
          "exclusive lock and matching conflict")
    request_lock(BASE, "lock-other", other_token, data=dict(path="../outside.step"), status=400)
    request_lock(BASE + f"/{primary}/unlock", "lock-other", other_token, data={"force": True}, status=403)
    request_lock(BASE + f"/{primary}/unlock", "owner", owner_token, data={}, status=403)
    request_lock(BASE, "", None, status=401)

    scoped = f"/git/{MEMBER}.git/info/lfs/locks"
    check(request_lock(scoped, "owner", member_token, data=dict(path=FILE), status=201)["lock"]["id"] != primary,
          "separate repository can lock its own copy of the path")
    request_lock(scoped, "owner", owner_token, status=401)
    check({r["id"] for r in request_lock(BASE, "owner", owner_token)["locks"]} == {primary, secondary},
          "member locks are excluded from the anchor catalogue")
    check(FILE in reader.page(WEB) and not list(forms(reader.page(WEB))), "web lock visibility follows read ACL")
    check(not list(forms(other.page(WEB))), "bystander gets no release form")
    primary_web = next(f for f in forms(owner.page(WEB)) if f["id"] == primary)
    check(primary_web["force"] == "1", "owner action explicitly forces another user's unlock")
    owner.page(WEB, dict(primary_web, csrf="q" * 43), 403)
    cli_a("lfs", "unlock", BACKUP)
    check(request_lock(BASE, "owner", owner_token)["locks"][0]["id"] == primary, "lock holder can release")
    cli_a("lfs", "lock", BACKUP)
    backup_web = next(f for f in forms(owner.page(WEB)) if f["id"] != primary)
    check(owner.page(WEB, backup_web, 303) == WEB and BACKUP not in reader.page(WEB),
          "browser force unlock changes the same catalogue")

    (b / FILE).chmod(0o644)
    (b / FILE).write_text("Synthetic changed STEP content\n", encoding="utf-8")
    cli_b = lambda *args, **kw: git(b, cert, "lock-other", other_token, *args, **kw)
    cli_b("add", FILE)
    cli_b("commit", "-qm", "Modify locked fixture")
    denied = cli_b("push", "--no-verify", "origin", "HEAD:refs/heads/main", status=1)[1]
    check("file locked by another account" in denied, "owner rejects push even without the local pre-push check")
    tip = cli_b("ls-remote", "origin", "refs/heads/main")[0]
    check(tip.startswith(cli_b("rev-parse", "HEAD^")[0].strip()), "rejected push keeps the branch tip")
    cli_b("reset", "--hard", "HEAD^")
    (b / "unlocked.txt").write_text("Independent change\n", encoding="utf-8")
    cli_b("add", "unlocked.txt")
    cli_b("commit", "-qm", "Independent fixture edit")
    cli_b("push", "--no-verify", "origin", "HEAD:refs/heads/main")
    check(("POST", 201) in server.operations, "real git-lfs used the lock endpoint")
    ISSUE["archive"](owner, "archive")
    check(len(request_lock(BASE,"lock-reader",reader_token)["locks"]) == 1, "archive keeps lock list")
    check(not list(forms(owner.page(WEB))), "archive hides web mutations")
    request_lock(BASE + f"/{primary}/unlock", "owner", owner_token, data={"force": True}, status=403)
    COLLAB["grant"](owner,"lock-reader","none")
    request_lock(BASE,"lock-reader",reader_token,status=401)
    reader.page(WEB, status=404)
    state.write_text(primary, encoding="utf-8")


def reopened(owner,state,directory,cert):
    lock=state.read_text(encoding="utf-8")
    page=owner.page(WEB)
    check(FILE in page and "lock-author" in page and not list(forms(page)), "archived lock survives verified replacement")
    ISSUE["archive"](owner,"restore")
    token=pat(owner)
    check(request_lock(BASE,"owner",token)["locks"][0]["id"] == lock, "same lock ID after replacement")
    git(directory,cert,"owner",token,"clone","-q","https://"+HOST+"/git/sandbox.git","recovered")
    work=directory/"recovered"
    git(work,cert,"owner",token,"lfs","unlock","--force",FILE)
    check(request_lock(BASE,"owner",token)["locks"] == [], "explicit owner force unlock from stock git-lfs")
    request_lock(BASE + f"/{lock}/unlock","owner",token,data={"force":True},status=404)
    state.unlink()


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state",type=Path)
    parser.add_argument("--reopen",action="store_true")
    args=parser.parse_args()
    owner=COLLAB["login"](DEV,"owner",sys.stdin.readline().rstrip("\r\n"))
    with tempfile.TemporaryDirectory(prefix="lfs-locks-") as raw:
        directory=Path(raw)
        with proxy(directory) as (cert,server):
            if args.reopen:
                reopened(owner,args.state,directory,cert)
            else:
                initial(owner,args.state,directory,cert,server)
    print("Stock Git LFS locks, verification, native receive, scoped ACL and replacement verified.")
