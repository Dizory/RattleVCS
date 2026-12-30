#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end virtual workspaces on an isolated paired Forge fixture."""
from io import BytesIO
from pathlib import Path
import ipaddress
import re
import runpy
import sys
import tempfile
import zipfile

load = lambda name: runpy.run_path(str(Path(__file__).with_name("verify-native-" + name + ".py")))
api, collab = load("pull-open"), load("collaboration")
value, check, repo = (api[k] for k in ("value", "check", "REPO"))
download = load("release")["download"]
route = repo + "/environments"
details = route + "?id=1"
docs = "docs/index.md"
article = "# Пример\n\nPrivate build <script>oops</script>\n"
readme = "# Prepared in my workspace\n\nUnpublished change"


def run(owner, reopen, extended):
    home = owner.page(route)
    csrf = value(home, "csrf")
    state = dict(id=1, csrf=csrf)

    def send(action, version, status=303, **fields):
        return owner.page(route, dict(state, action=action, version=version, **fields), status)

    def file(kind, version):
        return route + f"?download=1&version={version}&format={kind}"

    if reopen:
        check("Workspace sample" in home and "Stopped" in home, "private copy survived stop")
        state["id"] = 1
        stopped = owner.page(details)
        version = int(value(stopped, "version"))
        check("Your changes are saved" in stopped, "inactive working copy")
        send("start", version)
        check("Private build" in owner.page(details + "&file=docs%2Findex.md"), "persisted file body")
        check("PASS" in owner.page(details), "persisted build output")
        send("stop", version + 1)
        send("remove", version + 2)
        owner.page(details, status=404)
        check("Workspace sample" not in owner.page(route), "deleted workspace")
        print("Verified working tree recovery after restart and explicit removal.")
        return

    pin = re.search(r'<option value="([a-f0-9]{40}:main)"', home)[1]
    create = dict(action="create", csrf=csrf, name="Workspace sample", pin=pin)
    owner.page(route, dict(create, csrf="q" * 43), 403)
    owner.page(route, dict(create, pin="2" * 40 + ":main"), 409)
    check(owner.page(route, create, 303) == details, "private checkout")
    owner.page(route, create, 409)
    check("README.md" in owner.page(details), "checkout shows pinned source")
    peer = collab["account"](owner, "space-editor", "writer", "contributor")
    peer_csrf = value(peer.page(route), "csrf")
    check("Workspace sample" not in peer.page(route), "workspace unseen by other writers")
    peer.page(details, status=404)
    peer.page(file("source", 1), status=404)
    peer.page(route, dict(state, csrf=peer_csrf, action="stop", version=1), 404)
    send("remove", 1, 409)
    send("add", 1, 400, path="../outside.md", contents=article)
    send("add", 1, 409, path="README.md/child", contents=article)
    send("add", 1, path=docs, contents=article)
    send("add", 1, 409, path="late.md", contents="conflicting save")
    send("add", 2, path="отчёт 1.txt", contents="ok\n")
    send("add", 3, path="empty.txt", contents="")
    send("save", 4, path="README.md", contents=readme)
    page = owner.page(details + "&file=README.md")
    check("Review for commit" in page and "Unpublished change" in page, "Git editor handoff")
    check("Private build &lt;script&gt;" in owner.page(details + "&file=docs%2Findex.md"), "safe text editor")
    send("delete", 5, path="README.md")
    check("Removed in this workspace" in owner.page(details + "&file=README.md"), "remove and restore")
    send("restore", 6, path="README.md")
    send("save", 7, path="README.md", contents=readme)
    send("check", 8, 400, script="run echo")
    send("check", 8, script="require absent.md")
    check("FAIL" in owner.page(details), "isolated failed check")
    command = "require docs/index.md\ncontains README.md :: Unpublished change"
    send("check", 9, script=command)
    check("PASS" in owner.page(details), "checks saw staged files")
    send("build", 10, source="docs")
    with zipfile.ZipFile(BytesIO(download(owner, file("site", 11), "application/zip"))) as archive:
        page = archive.read("sandbox-site-1/index.html")
        check(b"Private build" in page and b"<script>" not in page, "safe Markdown build")
    with zipfile.ZipFile(BytesIO(download(owner, file("source", 11), "application/zip"))) as archive:
        check(archive.read("sandbox-work-1/docs/index.md").decode() == article, "private tree export")
    patch = download(owner, file("patch", 11), "text/plain; charset=utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        git = api["git_client"](owner.ip, api["pat"](owner), tmp)
        Path(tmp, "env.patch").write_bytes(patch)
        git("switch", "--detach", pin[:40])
        git("apply", "--check", "env.patch")
        git("apply", "--index", "env.patch")
        check(Path(tmp, docs).read_text(encoding="utf-8") == article and
              Path(tmp, "отчёт 1.txt").read_bytes() == b"ok\n" and
              Path(tmp, "empty.txt").read_bytes() == b"" and
              Path(tmp, "README.md").read_text(encoding="utf-8") == readme, "stock Git patch round trip")
        check(git("ls-remote", "--heads", "origin", "main").startswith(pin[:40]), "private contents do not move refs")
        if extended:
            git("restore", "--staged", "--worktree", ".")
            Path(tmp, "upstream").write_text("first\n", encoding="utf-8")
            git("add", "upstream")
            git("commit", "-m", "Unrelated upstream change")
            git("push", "origin", "HEAD:main")
            send("sync", 11, pin=git("rev-parse", "HEAD") + ":main")
            check("upstream" in owner.page(details) and "PASS" not in owner.page(details), "sync invalidated previous checks")
            owner.page(file("site", 12), status=404)
            Path(tmp, "README.md").write_text("Conflict with draft\n", encoding="utf-8")
            git("commit", "-am", "Same file")
            git("push", "origin", "HEAD:main")
            send("sync", 12, 409, pin=git("rev-parse", "HEAD") + ":main")
            check("Unpublished change" in owner.page(details + "&file=README.md"), "overlapping update preserved draft")
            send("check", 12, script=command)
    v = 13 if extended else 11
    send("stop", v)
    send("save", v + 1, 409, path="README.md", contents="too late")
    owner.page(file("patch", v + 1), status=409)
    check("Private build" not in owner.page(details + "&file=docs%2Findex.md"), "stopped editor unavailable")
    print("Private workspace, edit and restore, isolated checks and site, stock Git patch, stale edits and stop passed.")


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(set(sys.argv[2:]) <= {"--sync", "--reopen"}, "unexpected options")
    pw = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", pw), "test password shape")
    run(collab["login"](str(ip), "owner", pw), "--reopen" in sys.argv, "--sync" in sys.argv)
