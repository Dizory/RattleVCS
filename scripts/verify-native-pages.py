#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compile and roll a private, multi-document site between pinned revisions."""
from io import BytesIO
from pathlib import Path
import ipaddress
import re
import runpy
import sys
import tempfile
import zipfile

api = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
download = runpy.run_path(str(Path(__file__).with_name("verify-native-release.py")))["download"]
Client, value, check, repo = (api[k] for k in ("Client", "value", "check", "REPO"))
base = repo + "/pages"


def run(client, reopen):
    if not reopen:
        csrf = value(client.page(base + "?manage=1"), "csrf")
        with tempfile.TemporaryDirectory() as working:
            git = api["git_client"](client.ip, api["pat"](client), working)
            folder = Path(working) / "docs"
            folder.mkdir()
            (folder / "start.md").write_text("# Details\n\n<script>throw 1</script>\n", encoding="utf-8")
            for n in range(1, 3):
                (folder / "index.md").write_text(f"# Home {n}\n\nWelcome to our site.", encoding="utf-8")
                git("add", "docs")
                git("commit", "-m", f"Documentation {n}")
                git("push", "origin", "HEAD:refs/heads/doc/site")
                pin = git("rev-parse", "HEAD") + ":doc/site"
                data = dict(csrf=csrf, action="build", title="Team guide", path="docs", pin=pin)
                client.page(base, dict(data, path="../docs"), 400)
                client.page(base, dict(data, csrf="q" * 43), 403)
                preview = client.page(base, data, 303)
                client.page(base, data, 409)
                check(preview == f"{base}?preview={n}" and f"Home {n}" in client.page(preview), "preview")
                if n == 2:
                    check("Home 1" in client.page(base), "building never changes the deployment")
                deploy = dict(csrf=csrf, action="deploy", version=n - 1, build=n)
                client.page(base, deploy, 303)
                client.page(base, deploy, 409)
                check(f"Home {n}" in client.page(base), "deployment")
                client.page(base, dict(csrf=csrf, action="delete-build", build=n), 409)
            client.page(base, dict(csrf=csrf, action="deploy", version=2, build=1), 303)
    page = client.page(base)
    check("Home 1" in page and "Home 2" not in page, "old revision selected explicitly")
    more = client.page(base + "?doc=1")
    check("&lt;script&gt;" in more and "<script>" not in more, "escaped Markdown")
    client.page(base + "?doc=42", status=404)
    Client(client.ip).page(base, status=404)
    Client(client.ip).page(base + "?download=1", status=404)
    with zipfile.ZipFile(BytesIO(download(client, base + "?download=1", "application/zip"))) as archive:
        check(archive.testzip() is None and len(archive.namelist()) == 3, "portable ZIP")
        root = "sandbox-site-1/"
        check(b"Home 1" in archive.read(root + "index.html"), "pinned HTML")
        check(b"<script>" not in archive.read(root + "page-2.html"), "no embedded scripts")
        check(b"index.html" in archive.read(root + "page-2.html") and archive.read(root + "site.css"),
              "portable index and styles")
    print("Private Pages build, preview, publication, ZIP, rollback and visibility passed" +
          (" after restart." if reopen else "."))


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(sys.argv[2:] in ([], ["--reopen"]), "unexpected test flags")
    pw = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", pw), "test password shape")
    client = Client(str(ip))
    client.page("/login", dict(username="owner", password=pw), 303)
    run(client, bool(sys.argv[2:]))
