#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Inventory → approved target → private review → commit, on a disposable paired owner."""
from pathlib import Path
import ipaddress
import re
import runpy
import sys
import tempfile

load = lambda name: runpy.run_path(str(Path(__file__).with_name("verify-native-" + name + ".py")))
api, collab = load("pull-open"), load("collaboration")
value, check, repo = (api[k] for k in ("value", "check", "REPO"))
base = repo + "/dependencies"
manage = base + "?manage=1"
branch = "refresh-libs"
inventory = base + "?branch=" + branch
edit = repo + "/edit"

files = {
    "Cargo.toml": '[package]\nname = "hello"\nversion = "1.9.9"\n[dependencies]\nmetal = "=1.9.9"  # not 1.10.0\n',
    "web/package.json": '{"name":"metal","version":"1.0.0","dependencies":{"@dev/parser":"1.0.0","noop":"^1.0.0"}}\n',
    "requirements.txt": "# tools\npinned == 1.2.0\nstable==4.0.1\nlegacy>=1.2.0\n",
}
updated = files["Cargo.toml"].replace("=1.9.9", "=1.10.0")


def run(owner, tmp, reopen):
    git = api["git_client"](owner.ip, api["pat"](owner), tmp)
    csrf = value(owner.page(manage), "csrf")

    def send(action, status=303, **fields):
        return owner.page(base, dict(action=action, csrf=csrf, **fields), status)

    if reopen:
        check("1.10.0" in owner.page(manage) and "1.10.0" in owner.page(inventory), "persisted recommendations")
        check(git("show", "origin/" + branch + ":Cargo.toml") == updated.strip(), "persisted edit")
        check("1.0.2" in owner.page(repo + "/environments?id=2&file=web%2Fpackage.json"), "persisted npm update")
        send("remove", id=4, tool="pip", name="stable")
        send("remove", 409, id=4, tool="pip", name="stable")
        check("stable" not in owner.page(manage), "owner withdrew recommendation")
        print("Verified dependency recommendations, committed and uncommitted changes after restart.")
        return

    git("switch", "-c", branch)
    for path, body in files.items():
        dest = Path(tmp, path)
        dest.parent.mkdir(exist_ok=True)
        dest.write_text(body, encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "Three private manifests")
    git("push", "origin", "HEAD:refs/heads/" + branch)
    oid = git("rev-parse", "HEAD")
    pin = oid + ":" + branch
    page = owner.page(inventory)
    check("Dependencies 4" in page and "Available updates 0" in page and
          all(name in page for name in ("metal", "@dev/parser", "pinned", "stable")), "derived manifest inventory")
    check("noop" not in page and ">legacy<" not in page, "skip ranges")
    owner.page(base, dict(action="approve", csrf="X" * 43, id=0, tool="cargo", name="metal", target="9.0.0"), 403)
    writer = collab["account"](owner, "deps-writer", "writer", "contributor")
    reader = collab["account"](owner, "deps-reader", "reader", "viewer")
    for actor in (reader, writer):
        actor.page(base, dict(action="approve", csrf=value(actor.page(base), "csrf"),
                              id=0, tool="cargo", name="metal", target="9.0.0"), 403)
    send("approve", 400, id=0, tool="cargo", name="metal", target="latest")
    send("approve", 400, id=0, tool="pip", name="bad/name", target="1.0.0")
    for tool, name, target in [("cargo","metal","1.9.10"), ("npm","@dev/parser","1.0.2"),
                               ("pip","pinned","1.2.4"), ("pip","stable","4.0.0")]:
        check(send("approve", id=0, tool=tool, name=name, target=target) == manage, "approve target")
    send("approve", 409, id=0, tool="cargo", name="metal", target="1.10.0")
    send("approve", id=1, tool="cargo", name="metal", target="1.10.0")
    check("Available updates 3" in owner.page(inventory), "numeric comparison, no downgrades")
    check("Prepare update" not in reader.page(inventory), "inventory read only")
    reader.page(base, dict(action="prepare", csrf=value(reader.page(base),"csrf"),
                           id=5, path="Cargo.toml", pin=pin), 403)
    send("prepare", 409, id=1, path="Cargo.toml", pin=pin)
    send("prepare", 409, id=4, path="requirements.txt", pin=pin)
    send("prepare", 400, id=2, path="Cargo.toml", pin=pin)
    send("prepare", 400, id=5, path="Cargo.toml", pin="0"*40 + ":" + branch)
    send("prepare", 409, id=5, path="Cargo.toml", pin="2"*40 + ":" + branch)
    location = send("prepare", id=5, path="Cargo.toml", pin=pin)
    check(location == repo + "/environments?id=1&file=Cargo.toml", "prepare private preview")
    writer.page(location, status=404)
    send("prepare", 409, id=5, path="Cargo.toml", pin=pin)
    npm = send("prepare", id=2, path="web/package.json", pin=pin)
    pip = send("prepare", id=3, path="requirements.txt", pin=pin)
    check("1.0.2" in owner.page(npm) and "pinned == 1.2.4" in owner.page(pip), "npm and pip private updates")
    check(git("ls-remote", "--heads", "origin", branch).startswith(oid), "preview keeps live branch intact")
    page = owner.page(location)
    handoff = re.search(r'<form [^>]*action="' + edit + r'".*?</form>', page, re.S)[0]
    form = {k: value(handoff, k) for k in ["csrf", "mode", "path", "branch", "expected", "shown", "text", "act", "subject"]}
    check(form["act"] == "review" and form["text"] == updated, "exact bytes except the target token")
    preview = owner.page(owner.page(edit, form, 303))
    check("1.10.0" in preview and "file-editor" in preview, "review the replacement")
    owner.page(edit, dict(form, act="commit", subject="Update metal to 1.10.0"), 303)
    send("prepare", 409, id=3, path="requirements.txt", pin=pin)
    git("fetch", "origin")
    git("fsck", "--strict")
    check(git("show", "origin/" + branch + ":Cargo.toml") == updated.strip(), "stock Git verification")
    check("Available updates 2" in owner.page(inventory), "updated inventory on fresh tip")
    print("Dependency inventory, approved targets, stale and ACL checks, private previews and exact Git commit passed.")


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(sys.argv[2:] in ([],["--reopen"]), "unexpected arguments")
    password = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", password), "test password shape")
    with tempfile.TemporaryDirectory() as tmp:
        run(collab["login"](str(ip), "owner", password), tmp, "--reopen" in sys.argv)
