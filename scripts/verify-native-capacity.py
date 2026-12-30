#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise the full live repository catalogue on a disposable native pair."""

import argparse
import hashlib
import http.client
import ipaddress
from pathlib import Path
import re
import runpy
import sys
import tempfile
import time


scripts = Path(__file__).parent
account = runpy.run_path(str(scripts / "verify-native-account.py"))
Browser, form, grant, new_user, require = (
    account[name] for name in ("Browser", "form", "grant", "new_user", "require")
)
git = runpy.run_path(str(scripts / "verify-native-import.py"))["git"]
lfs = runpy.run_path(str(scripts / "verify-native-repository-lifecycle.py"))["lfs"]

ANCHOR = "sandbox"
SLUGS = tuple(f"capacity-{index:02}" for index in range(1, 31)) + ("capacity-31-" + "x" * 51,)
VISIBLE = SLUGS[::2]
STOCK = (SLUGS[0], SLUGS[12], SLUGS[-1])
LAST = SLUGS[-1]
READER = "capacity-reader"
PAYLOAD = b"LFS from the last enrolled catalogue member\n"


def repo_paths(page):
    return re.findall(r'<a class="repo-row" href="/r/([a-z0-9-]+)"><span class="repo-icon">', page)


def ready(browser, slug):
    until = time.monotonic() + 40
    while True:
        try:
            return browser.page("/r/" + slug)
        except (ConnectionError, http.client.RemoteDisconnected, TimeoutError, RuntimeError) as error:
            if (isinstance(error, RuntimeError) and not re.search(r"returned (404|502|503)", str(error))) or time.monotonic() >= until:
                raise
            time.sleep(0.15)


def resource_url(owner, slug):
    return f"http://{owner.address}:18081/git/{slug}.git"


def token(owner, slug, scope="read"):
    path = f"/r/{slug}/tokens"
    data = form(owner.page(path), path + "/issue", "csrf", "nonce")
    page = owner.page(path + "/issue", dict(data, scope=scope, days="1", label="Catalogue capacity fixture"))
    found = re.search(r'<code id="pat-secret">(rvp_[A-Za-z0-9_-]{43})</code>', page)
    require(found, "issued an authorized Git token")
    return found[1]


def populate(owner):
    data = form(owner.page("/"), "/repos", "csrf")
    for number, slug in enumerate(SLUGS, 1):
        path = "/r/" + slug
        require(owner.page("/repos", dict(data, slug=slug), 303) == path, "new member registration")
        require("Files appear after you push the first commit." in ready(owner, slug), "new member is live in browser")
        if number in {7, 15, 23, len(SLUGS)}:
            print(f"Registered and opened {number + 1} real repositories including the anchor.", flush=True)
    body = owner.page("/repos", dict(data, slug="capacity-overflow"), 409)
    require("repository limit" in body and "32" in body, "capacity returns an intentional conflict")
    owner.page("/r/capacity-overflow", status=404)


def catalogue(owner):
    paths = []
    for page, size in enumerate((12, 12, 8), 1):
        body = owner.page("/" if page == 1 else f"/?page={page}")
        found = repo_paths(body)
        require(len(found) == size and f"Page {page} of 3" in body, "bounded catalogue pages")
        paths.extend(found)
        if page < 3:
            require(f'rel="next" class="btn button-neutral" href="/?page={page + 1}"' in body, "stable next page link")
    require(paths == [*SLUGS, ANCHOR], "all registered repositories appear exactly once")
    filtered = owner.page("/?q=capacity-&page=2")
    require(repo_paths(filtered) == list(SLUGS[12:24]) and 'q=capacity-&amp;page=3' in filtered,
            "pagination preserves the active repository query")
    owner.page("/?page=4", status=400)


def private_catalogue(owner, password, reopen):
    if not reopen:
        new_user(owner, READER, "reader", password)
        for slug in VISIBLE:
            grant(owner, f"/r/{slug}", READER, "viewer")
    viewer = Browser(owner.address)
    viewer.login(READER, password)
    combined = []
    for path in ("/", "/?page=2"):
        body = viewer.page(path)
        require("of 2" in body and f'href="/r/{SLUGS[1]}"' not in body, "page count and links are scoped to reader grants")
        combined.extend(repo_paths(body))
    require(tuple(combined) == VISIBLE, "all reader grants survive catalogue pagination")
    require(repo_paths(viewer.page("/?q=capacity-02")) == [], "query cannot expose a hidden repository")
    viewer.page("/r/" + SLUGS[1], status=404)
    readonly = viewer.page("/r/" + LAST)
    require(f'action="/r/{LAST}/preferences"' in readonly and "Create file</a>" not in readonly, "reader preferences stay separate from write rights")


def stock(owner, scratch, reopen):
    for index, slug in enumerate(STOCK):
        url = resource_url(owner, slug)
        if not reopen:
            source = scratch / f"source-{index}"
            source.mkdir()
            git(source, "init", "-q")
            git(source, "config", "user.name", "Catalogue QA")
            git(source, "config", "user.email", "catalogue@example.invalid")
            (source / "README.md").write_text(f"# Capacity fixture {slug}\n", encoding="utf-8")
            git(source, "add", "README.md")
            git(source, "commit", "-qm", "Initial capacity fixture")
            writer = token(owner, slug, "write")
            git(source, "push", "-q", url, "HEAD:refs/heads/main", token=writer)
            if slug == LAST:
                lfs(slug, writer, PAYLOAD, "PUT", 200)
        reader = token(owner, slug)
        target = scratch / f"clone-{index}"
        git(scratch, "clone", "-q", url, str(target), token=reader)
        git(target, "fsck", "--strict", "--full")
        require((target / "README.md").read_text(encoding="utf-8") == f"# Capacity fixture {slug}\n"
                and f"Capacity fixture {slug}" in owner.page("/r/" + slug), "stock Git and Code agree on the repository content")
        if slug == LAST:
            require(lfs(slug, reader, PAYLOAD, "GET", 200) == PAYLOAD, "late member's LFS object is scoped and readable")


def legacy(owner, scratch):
    require(repo_paths(owner.page("/")) == [ANCHOR], "legacy single-anchor catalogue")
    owner.page("/repos/new", status=503)
    read_token = token(owner, ANCHOR)
    target = scratch / "legacy-clone"
    git(scratch, "clone", "-q", resource_url(owner, ANCHOR), str(target), token=read_token)
    git(target, "fsck", "--strict", "--full")
    require((target / "README.md").is_file(), "legacy anchor remains readable with stock Git")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("--reopen", action="store_true")
    parser.add_argument("--legacy", action="store_true")
    args = parser.parse_args()
    require(args.address.is_private, "use only the isolated test network")
    bootstrap = sys.stdin.readline().rstrip("\r\n")
    require(re.fullmatch(r"[a-f0-9]{64}", bootstrap), "synthetic bootstrap input")
    password = hashlib.sha256(("capacity-fixture" + bootstrap).encode()).hexdigest()
    owner = Browser(str(args.address))
    lfs.__globals__["ADDRESS"] = owner.address
    owner.login("owner", bootstrap)
    with tempfile.TemporaryDirectory(prefix="rv-capacity-") as temp:
        scratch = Path(temp)
        if args.legacy:
            legacy(owner, scratch)
            print("Verified the legacy catalogue and stock Git anchor.", flush=True)
            return
        if not args.reopen:
            populate(owner)
        catalogue(owner)
        stock(owner, scratch, args.reopen)
        private_catalogue(owner, password, args.reopen)
    print(f"Verified 32 live repositories {'after verified replacement' if args.reopen else 'and bounded refusal at 33'}, stock Git, LFS and ACL-scoped pagination.", flush=True)


if __name__ == "__main__":
    main()
