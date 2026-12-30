#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise the ordinary Git lane of an isolated native supervisor fixture."""

import argparse
import base64
import html
import http.client
import os
from pathlib import Path
import random
import re
import runpy
import subprocess
import sys
import time


fixture = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
check, Client, pat = (fixture[k] for k in ("check", "Client", "pat"))
REPO = fixture["REPO"]


def stock_git(directory, token):
    basic = base64.b64encode(("owner:" + token).encode()).decode("ascii")
    options = [
        ("protocol.version", "0"),
        ("http.extraHeader", "Authorization: Basic " + basic),
        ("http.extraHeader", "Host: " + fixture["HOST"]),
        ("http.extraHeader", "X-Forwarded-Proto: https"),
        ("user.name", "Transport QA"),
        ("user.email", "qa@example.invalid"),
    ]
    env = {
        "HOME": str(directory),
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": str(len(options)),
    }
    for i, (name, value) in enumerate(options):
        env[f"GIT_CONFIG_KEY_{i}"] = name
        env[f"GIT_CONFIG_VALUE_{i}"] = value

    def git(*args, expected_failure=False):
        result = subprocess.run(["git", *args], cwd=directory, env=env, capture_output=True, timeout=90)
        # Never print Git's raw HTTP diagnostics or configuration.
        check((result.returncode != 0) == expected_failure, f"stock Git {args[0]} returned {result.returncode}")
        return result.stdout.decode("utf-8").strip()

    return git


def clone(ip, directory, token):
    directory.mkdir()
    git = stock_git(directory, token)
    git("clone", "-q", f"http://{ip}:18081/git/sandbox.git", ".")
    return git


def wire_post(ip, token, operation, body):
    auth = base64.b64encode(("owner:" + token).encode()).decode("ascii")
    headers = {
        "Authorization": "Basic " + auth,
        "Host": fixture["HOST"],
        "X-Forwarded-Proto": "https",
        "Content-Type": f"application/x-git-{operation}-pack-request",
    }
    connection = http.client.HTTPConnection(ip, 18081, timeout=60)
    try:
        connection.request("POST", f"/git/sandbox.git/git-{operation}-pack", body, headers)
        response = connection.getresponse()
        return response.status, response.read(130 * 1024 * 1024)
    finally:
        connection.close()


def verify_negotiation(ip, token, want, have):
    def packet(line):
        return f"{len(line) + 4:04x}".encode() + line

    def request(want_id, have_id):
        body = (packet(f"want {want_id} multi_ack_detailed\n".encode()) + b"0000" +
                packet(f"have {have_id}\n".encode()) + packet(b"done\n"))
        return wire_post(ip, token, "upload", body)

    status, reduced = request(want, have)
    check(status == 200 and reduced.startswith(f"0031ACK {have}\nPACK".encode()),
          "upload acknowledges an authorized reachable commit")
    count = int.from_bytes(reduced[57:61], "big")
    check(count == 3, "incremental pack contains the changed blob, tree and commit")
    missing = "9" * 40
    status, full = request(want, missing)
    check(status == 200 and full.startswith(b"0008NAK\nPACK") and len(full) > len(reduced),
          "unknown have cannot exclude any objects")
    print(f"Negotiation produced {len(reduced)} bytes for {count} new objects, {len(full)} bytes for a complete clone.", flush=True)
    status, error = request(have, missing)
    check(status != 200 and b"PACK" not in error, "unadvertised want cannot obtain objects")


def open_large_pull(client, git, publishing, tip):
    git("switch", "-qc", "feature/scale", tip)
    (publishing / "followup.txt").write_text("Review on the larger repository\n")
    git("add", "followup.txt")
    git("commit", "-qm", "Follow up after the import")
    git("push", "-q", "origin", "HEAD:feature/scale")
    comparison = client.page(REPO + "/compare?base=main&head=feature%2Fscale")
    link = re.search(r'<a class="[^"]*compare-create" href="([^"]+)">', comparison)
    check(link, "browser compares branches in the larger repository")
    page = client.page(html.unescape(link[1]))
    form = re.search(r'<form class="panel compare-new".*?</form>', page, re.S)
    check(form, "prepare a review of the larger repository")
    fields = {name: fixture["value"](form[0], name)
              for name in ("csrf", "source", "target", "expected_source", "expected_target")}
    check(fields["expected_target"] == tip and fields["expected_source"] == git("rev-parse", "HEAD"),
          "pull request pins the exact Git refs")
    fields.update(title="Transport scale review", body="Verify the complete graph.")
    location = client.page(REPO + "/pulls/create", fields, 303)
    check(location == REPO + "/pulls/1", "PR preparation accepts the larger closure")
    check("followup.txt" in client.page(location + "/files"), "browser renders the changed file")
    (publishing.parent / "pull").write_text(location + "\n")


def generate(ip, root, token, bundle, client, extended):
    publishing = root / "publishing"
    git = clone(ip, publishing, token)
    initial = git("rev-parse", "HEAD")
    check(wire_post(ip, token, "receive", b"0000") == (200, b""), "authorized large push probe")
    check(wire_post(ip, token, "receive", b"0000extra")[0] == 400, "probe may not carry extra data")
    check(wire_post(ip, "rvp_" + "Z" * 43, "receive", b"0000")[0] == 401, "probe requires a live write token")
    for n in range(36):
        git("commit", "-q", "--allow-empty", "-m", f"Journal update {n + 1}")
        git("push", "-q", "origin", "HEAD:main")
    print("Stock Git published 36 sequential updates", flush=True)

    (publishing / "wide").mkdir()
    for n in range(2100):
        (publishing / "wide" / f"file{n:04}.txt").write_text(f"wide tree entry {n}\n")
    deep = publishing.joinpath(*(f"level{n}" for n in range(40)))
    deep.mkdir(parents=True)
    (deep / "leaf.txt").write_text("At depth 40\n")
    rng = random.Random(12)
    data = rng.randbytes(1536 * 1024)
    (publishing / "bulk.bin").write_bytes(data)
    if extended:
        # Cross the former count and receive bounds in the same commit.
        # Each directory and blob still has to meet its own independent cap.
        (publishing / "batch").mkdir()
        for n in range(6500):
            (publishing / "batch" / f"part{n:04}.txt").write_text(f"part {n}\n")
        for n in range(2):
            (publishing / f"segment-{n}.bin").write_bytes(rng.randbytes(8 * 1024 * 1024))
    git("add", ".")
    git("commit", "-qm", "Wide tree and large blob")
    if bundle:
        git("fetch", "-q", str(bundle), "HEAD")
        tip = git("commit-tree", "HEAD^{tree}", "-p", "HEAD", "-p", "FETCH_HEAD", "-m", "Import local RattleVCS history")
        git("reset", "--hard", tip)
        (root / "imported").write_text(git("rev-parse", "HEAD^2") + "\n")
    objects = git("rev-list", "--objects", "HEAD").splitlines()
    print(f"Publishing a verified fixture with {len(objects)} reachable objects.", flush=True)
    if extended:
        check(len(objects) > 8192, "expanded object fixture")
    git("push", "-q", "origin", "HEAD:main")
    before = git("rev-parse", "HEAD")
    mirror = clone(ip, root / "mirror", token)
    check(mirror("rev-parse", "HEAD") == before, "fresh clone reaches the pushed tip")
    check((root / "mirror" / "bulk.bin").read_bytes() == data, "large blob clone preserves bytes")
    if extended:
        for n in range(2):
            name = f"segment-{n}.bin"
            check((root / "mirror" / name).read_bytes() == (publishing / name).read_bytes(), "8 MiB blob boundary")
        check(len(list((root / "mirror" / "batch").iterdir())) == 6500, "extended tree")
    check(len(list((root / "mirror" / "wide").iterdir())) == 2100, "wide tree clone preserves every entry")
    check((root / "mirror" / deep.relative_to(publishing) / "leaf.txt").read_text() == "At depth 40\n", "deep path clone")
    mirror("fsck", "--strict", "--full")
    print("Stock clone and strict fsck passed for wide, deep and large objects", flush=True)

    # This resembles an existing large file closely enough for stock Git
    # to use a REF_DELTA against the client's existing base.
    edited = bytearray(data)
    edited[512:516] = b"edit"
    (publishing / "bulk.bin").write_bytes(edited)
    git("commit", "-qam", "Edit large file in place")
    git("push", "-q", "origin", "HEAD:main")
    tip = git("rev-parse", "HEAD")
    mirror("fetch", "-q", "origin", "main")
    mirror("reset", "--hard", "FETCH_HEAD")
    check(mirror("rev-parse", "HEAD") == tip, "fetch advances to exact tip")
    check((root / "mirror" / "bulk.bin").read_bytes() == edited, "fetch preserves the edit")
    mirror("fsck", "--strict", "--full")
    verify_negotiation(ip, token, tip, before)

    git("push", "-q", "--force", "origin", initial + ":main", expected_failure=True)
    (publishing / "too-large.bin").write_bytes(bytes(8 * 1024 * 1024 + 1))
    git("add", "too-large.bin")
    git("commit", "-qm", "Oversized fixture blob")
    git("push", "-q", "origin", "HEAD:main", expected_failure=True)
    check(git("ls-remote", "--heads", "origin", "main").split()[0] == tip,
          "ref is unchanged after forced rewind and oversized blob")
    (root / "tip").write_text(tip + "\n")
    print("Stock fetch, strict fsck and refused updates passed", flush=True)
    open_large_pull(client, git, publishing, tip)
    print("Browser opened a pinned pull request over the larger repository", flush=True)


def after_restart(ip, root, token, client):
    git = clone(ip, root / "restart", token)
    tip = (root / "tip").read_text().strip()
    check(git("rev-parse", "HEAD") == tip, "fresh clone keeps the tip across restart")
    if (root / "imported").exists():
        imported = (root / "imported").read_text().strip()
        check(git("rev-parse", "HEAD^^2") == imported, "full local RattleVCS source history survived")
    git("fsck", "--strict", "--full")
    pull = (root / "pull").read_text().strip()
    check("Transport scale review" in client.page(pull), "the larger repository's PR survived restart")
    print("Verified restart, exact ref and strict fsck", flush=True)


def graph_boundary(ip, root, token):
    publishing = root / "publishing"
    git = clone(ip, publishing, token)
    rng = random.Random(54)
    began = time.monotonic()
    size = 8 * 1024 * 1024
    for batch in range(5):
        for i in range(batch * 3, batch * 3 + 3):
            (publishing / f"blob-{i:02}.bin").write_bytes(rng.randbytes(size))
        git("add", ".")
        git("commit", "-qm", f"Boundary fixture batch {batch + 1}")
        git("push", "-q", "origin", "HEAD:main")
    tip = git("rev-parse", "HEAD")
    print(f"Stock Git published 120 MiB of unique blob bodies in {time.monotonic() - began:.2f}s.", flush=True)
    began = time.monotonic()
    mirror = clone(ip, root / "mirror", token)
    check(mirror("rev-parse", "HEAD") == tip, "clone sees the exact near-limit graph")
    for i in range(15):
        name = f"blob-{i:02}.bin"
        check((root / "mirror" / name).read_bytes() == (publishing / name).read_bytes(), "near-limit blob bytes")
    mirror("fsck", "--strict", "--full")
    print(f"Stock clone and strict fsck completed in {time.monotonic() - began:.2f}s.", flush=True)

    (publishing / "blob-15.bin").write_bytes(rng.randbytes(size))
    git("add", "blob-15.bin")
    git("commit", "-qm", "Canonically above 128 MiB")
    git("push", "-q", "origin", "HEAD:main", expected_failure=True)
    check(git("ls-remote", "--heads", "origin", "refs/heads/main").split()[0] == tip,
          "canonical byte limit leaves the verified ref in place")
    git("reset", "--hard", tip)
    for group in range(5):
        folder = publishing / f"object-batch-{group}"
        folder.mkdir()
        for number in range(6600):
            (folder / f"part-{number:04}.txt").write_text(f"Object boundary {group} {number}\n")
    git("add", ".")
    git("commit", "-qm", "Above 32768 objects")
    check(len(git("rev-list", "--objects", "HEAD").splitlines()) > 32768, "object fixture crosses its own bound")
    git("push", "-q", "origin", "HEAD:main", expected_failure=True)
    check(git("ls-remote", "--heads", "origin", "refs/heads/main").split()[0] == tip,
          "object count limit leaves the verified ref in place")
    print("The independent graph byte and object-count refusals kept the same published tip.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip")
    parser.add_argument("work", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--restart", action="store_true")
    parser.add_argument("--extended", action="store_true")
    parser.add_argument("--graph-boundary", action="store_true")
    args = parser.parse_args()
    if args.graph_boundary:
        check(args.ip == "127.0.0.1" and not (args.bundle or args.extended or args.restart),
              "graph boundary exercise requires a fresh loopback fixture")
        for kind, original in (("mnt", "PARENT_MNT"), ("net", "PARENT_NET")):
            prior = os.environ.get(original)
            check(prior and prior != os.readlink(f"/proc/self/ns/{kind}"), "private mount and network namespaces required")
    client = Client(args.ip)
    client.page("/login", {"username": "owner", "password": sys.stdin.readline().rstrip("\n")}, 303)
    token = pat(client)
    if args.restart:
        after_restart(args.ip, args.work, token, client)
    else:
        args.work.mkdir(mode=0o700)
        if args.graph_boundary:
            graph_boundary(args.ip, args.work, token)
        else:
            generate(args.ip, args.work, token, args.bundle, client, args.extended)


if __name__ == "__main__":
    main()
