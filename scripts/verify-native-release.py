#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Draft, package, pin and download an immutable native release in a synthetic store."""
import hashlib
import html
import http.client
from io import BytesIO
import ipaddress
from pathlib import Path
import re
import runpy
import sys
import zipfile

api = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
Client, value, check, repo, host = (api[k] for k in ("Client", "value", "check", "REPO", "HOST"))
releases, packages = repo + "/releases", repo + "/packages"


def download(client, route, kind):
    headers = {"Host": host, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin",
               "Sec-Fetch-Dest": "document", "Cookie": client.cookie, "X-Forwarded-Proto": "https"}
    conn = http.client.HTTPConnection(client.ip, 18081, timeout=16)
    try:
        conn.request("GET", route, headers=headers)
        res = conn.getresponse()
        check(res.status == 200 and res.getheader("Content-Type") == kind, "download response type")
        check(res.getheader("Content-Disposition", "").startswith("attachment; filename="), "attachment only")
        check(res.getheader("X-Content-Type-Options") == "nosniff", "download sandbox")
        data = res.read(70 << 20)
        check(len(data) == int(res.getheader("Content-Length")), "complete download")
        return data
    finally:
        conn.close()


def run(client, reopen):
    edit = client.page(releases + "?edit=0")
    csrf = value(edit, "csrf")
    pin = re.search(r'<option value="([a-f0-9]{40}:main)"', edit)
    check(pin, "live main branch")
    oid = pin[1].split(":")[0]
    archive = download(client, repo + "/archive.zip?branch=main&oid=" + oid, "application/zip")
    with zipfile.ZipFile(BytesIO(archive)) as source:
        check(source.testzip() is None and source.namelist(), "valid source ZIP")
        check(all(p.startswith("sandbox-" + oid[:12] + "/") and ".." not in p.split("/")
                  and ".git" not in p.split("/") for p in source.namelist()), "only scoped source files")
        path = source.namelist()[0]
        data = source.read(path)
    digest = hashlib.sha256(data).hexdigest()
    if not reopen:
        pkg = dict(action="publish-package", name="firmware", version="1.0", path=path.split("/", 1)[1],
                   csrf=csrf, pin=pin[1])
        client.page(packages, dict(pkg, path="../another.git/config"), 400)
        client.page(packages, dict(pkg, csrf="y" * 43), 403)
        check(client.page(packages, pkg, 303) == packages + "#package-1", "registry publication")
        client.page(packages, pkg, 409)
        draft = dict(action="draft", tag="v1.0", title="First native release", notes="Tests <passed>",
                     pin=pin[1], csrf=csrf)
        client.page(releases, dict(draft, pin=("b" * 40 + ":main")), 409)
        check(client.page(releases, draft, 303) == releases + "?edit=1", "draft creation")
        check("Tests &lt;passed&gt;" in client.page(releases + "?edit=1"), "escaped notes")
        attach = dict(action="attach", id=1, package=1, version=1, csrf=csrf)
        client.page(releases, attach, 303)
        client.page(releases, attach, 409)
        publish = dict(action="publish", id=1, version=2, channel="stable", csrf=csrf)
        check(client.page(releases, publish, 303) == releases + "?id=1", "release publication")
        client.page(releases, publish, 409)
        client.page(packages, dict(action="withdraw", package=1, digest=digest, csrf=csrf), 409)
        candidate = dict(pkg, version="1.1")
        check(client.page(packages, candidate, 303) == packages + "#package-2", "additional package version")
        remove = dict(action="withdraw", package=2, digest=digest, csrf=csrf)
        client.page(packages, dict(remove, digest="0"*64), 409)
        check(download(client, packages+"?download=2","application/octet-stream") == data, "stale withdrawal kept bytes")
        client.page(packages, remove, 303)
        client.page(packages, remove, 409)
        client.page(packages, candidate, 409)
    client.page(packages + "?download=2", status=404)
    page = client.page(releases + "?id=1")
    check("Stable" in page and "First native release" in page, "published details")
    check(f'{packages}?download=1' in html.unescape(page), "assets available on release")
    check(digest in client.page(packages), "published SHA-256")
    check(download(client, packages + "?download=1", "application/octet-stream") == data, "exact asset bytes")
    check(download(client, releases + "?download=1", "application/zip") == archive, "reproducible archive")
    client.page("/r/fresh-repo/releases?download=1", status=404)
    client.page("/r/fresh-repo/packages?download=1", status=404)
    print("Release pin, reproducible ZIP, package checksum, isolation and immutable publication passed"
          + (" after restart." if reopen else "."))


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(sys.argv[2:] in ([], ["--reopen"]), "unexpected test flags")
    pw = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", pw), "test password shape")
    client = Client(str(ip))
    client.page("/login", dict(username="owner", password=pw), 303)
    run(client, bool(sys.argv[2:]))
