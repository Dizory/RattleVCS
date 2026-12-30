#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Native push checks and controlled Pages and Packages delivery."""
import ipaddress
from pathlib import Path
import re
import runpy
import sys
import tempfile

load = lambda name: runpy.run_path(str(Path(__file__).with_name("verify-native-" + name + ".py")))
api, collab = load("pull-open"), load("collaboration")
value, check, repo = (api[k] for k in ("value", "check", "REPO"))
download = load("release")["download"]
actions, pages, packages = (repo + "/" + key for key in ("actions","pages","packages"))
delivery = actions + "?delivery=1"


def run(owner, reopen):
    csrf = value(owner.page(actions + "?edit=0"), "csrf")
    if reopen:
        check("Second stable documentation" in owner.page(pages), "published site after restart")
        check("Deployment failed" in owner.page(actions+"?run=5"), "failure log retained")
        check(download(owner, packages + "?download=2", "application/octet-stream") == b"artifact-2\n",
              "exact package bytes after restart")
        check("Paused" in owner.page(delivery), "workflow edit requires reauthorization after restart")
        owner.page(actions, dict(action="stop-delivery", csrf=csrf, kind="pages", target=3), 303)
        owner.page(actions, dict(action="stop-delivery", csrf=csrf, kind="pages", target=3), 409)
        print("Verified site pointer, failures, immutable package bytes and disabling after restart.")
        return

    definition = dict(action="define", csrf=csrf, id=0, version=0, trigger="*", enabled=1, name="Documentation CI",
                      script="require check.txt\ncontains check.txt :: approved")
    owner.page(actions, definition, 303)
    initial = re.search(r'<option value="([a-f0-9]{40}:main)"', owner.page(delivery))[1]
    site = dict(csrf=csrf, action="delivery", kind="pages", title="Team manual", path="docs", target=0,
                workflow="1:1", preview=1, pin=initial)
    package = dict(site, kind="package", title="product-cli", path="dist/artifact.txt", preview=0)
    writer = collab["account"](owner, "release-engineer", "writer", "contributor")
    reader = collab["account"](owner, "release-guest", "reader", "viewer")
    for actor in (reader, writer):
        check("Confirm rule" not in actor.page(delivery), "restricted delivery forms")
        actor.page(actions, dict(site, csrf=value(actor.page(actions),"csrf")), 403)
    owner.page(actions,dict(site, csrf="q"*43),403)
    owner.page(actions,dict(site, path="../docs"),400)
    owner.page(actions,dict(site, workflow="1:2"),409)
    owner.page(actions,dict(package, preview=1),400)
    owner.page(actions,site,303)
    owner.page(actions,site,409)
    owner.page(actions,package,303)
    with tempfile.TemporaryDirectory() as work:
        git=api["git_client"](owner.ip,api["pat"](owner),work)
        root=Path(work)
        (root/"docs").mkdir()
        (root/"dist").mkdir()

        def push(title, text, n):
            (root/"check.txt").write_text(text)
            (root/"docs"/"index.md").write_text("# " + title + "\n")
            (root/"dist"/"artifact.txt").write_text(f"artifact-{n}\n")
            git("add", "check.txt", "docs", "dist")
            git("commit", "-m", title)
            git("push","origin","HEAD:main")
            return git("rev-parse","HEAD")

        push("Unapproved", "disabled\n",0)
        check("Failed" in owner.page(actions+"?run=1") and "No packages" in owner.page(packages), "failed check blocks delivery")
        oid1=push("Initial preview", "approved\n",1)
        check("Initial preview" in writer.page(pages+"?preview=1"), "preview built automatically")
        reader.page(pages+"?preview=1", status=404)
        check("not been published" in reader.page(pages), "approval required before publication")
        check("git-"+oid1 in reader.page(packages), "immutable package version uses commit ID")
        check("Preview built" in owner.page(actions+"?run=2"), "artifact receipt linked")
        check(download(reader, packages+"?download=1", "application/octet-stream")==b"artifact-1\n", "package bytes")
        owner.page(actions, dict(site,target=1,preview=0),409)
        owner.page(actions, dict(site,target=1,preview=0,pin=oid1+":main"),303)
        check("Auto-publish enabled" in owner.page(delivery), "owner enables deployment")
        oid2=push("Second stable documentation", "approved\n",2)
        check("Second stable documentation" in reader.page(pages), "live site moved")
        check("git-"+oid2 in reader.page(packages), "second automatic version")
        check(download(reader, packages+"?download=1", "application/octet-stream")==b"artifact-1\n", "old artifact pinned")
        retry=owner.page(actions, dict(action="retry",csrf=csrf,id=1,version=1,run=2),303)
        check("Deployment results" not in owner.page(retry) and "Second stable documentation" in reader.page(pages),
              "manual retry of older successful commit never rolls back the site")
        git("rm", "docs/index.md")
        git("commit", "-m", "This push lacks documentation")
        git("push","origin","HEAD:main")
        failed=owner.page(actions+"?run=5")
        check("Passed" in failed and "Deployment failed" in failed and "Download package" in failed, "isolated post-check failures")
        check("Second stable documentation" in reader.page(pages), "failed build did not advance published pointer")
        owner.page(actions, dict(definition, id=1,version=1,script="text check.txt"),303)
        check("Paused" in owner.page(delivery), "changed workflow paused delivery")
        (root/"docs").mkdir(exist_ok=True)
        oid3=push("Unconfirmed revision", "approved\n",3)
        check("Passed" in owner.page(actions+"?run=6") and "git-"+oid3 not in reader.page(packages),
              "policy pinned to workflow version")
        check("Second stable documentation" in reader.page(pages), "old rule cannot deploy a new workflow")
        git("fetch","origin")
        git("fsck","--strict")
    print("Push CI, preview, publication, retained packages, failed deployment, ACL, replay and policy invalidation passed.")


if __name__=="__main__":
    ip=ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(sys.argv[2:] in ([],["--reopen"]), "unexpected arguments")
    password=sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}",password), "test password shape")
    run(collab["login"](str(ip),"owner",password), "--reopen" in sys.argv)
