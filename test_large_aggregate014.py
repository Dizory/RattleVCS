#!/usr/bin/env python3
"""Real offline HTTPS: independent 22+20 MiB ordinary Git pushes and >40 MiB clone.

Reuse the 0.14 loopback Nginx + actual app harness, isolated credentials and
repositories. No Git LFS, live domain, deployment changes, or persistent state.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

from test_large_git014 import (HERE, MIB, PRIVATE, Edge, Meter, Redactor, StockGit,
                               _assert_blob, _filesystem_type, _qemu_checkout, certpair,
                               make_blob, require, serve)


def receive_wire(edge: Edge, start):
    rows = [r.split()[-5:] for r in edge.access_rows()[start:]
            if r.startswith(f"POST /git/{PRIVATE}.git/git-receive-pack ".encode())]
    require(rows and len(rows[-1]) == 5, "Git push had no observable real Nginx receive-pack")
    return rows[-1]


def push(client, source, edge, account, *, full, fixed_length, mib):
    args = ["-c", "http.postBuffer=67108864"] if fixed_length else []
    if full:
        args += ["-c", "pack.window=0", "-c", "pack.depth=0"]
    command = ["push"] + (["--no-thin"] if full else [])
    command += [edge.url(PRIVATE), "HEAD:refs/heads/main"]
    require(not any((source / ".git" / "objects" / "pack").glob("*.pack")),
            "Push fixture unexpectedly reused an existing pack")
    start = len(edge.access_rows())
    with Meter(edge) as meter:
        result = client.cmd(source, *args, *command, account=account, allowed=None)
    wire = receive_wire(edge, start)
    if result.returncode:
        # A Git-level rejection can itself use HTTP 200. Only use fixed labels
        # and transfer sizes in diagnostics, not raw client output or headers.
        kinds = []
        for pattern, kind in ((b"PACK deltas are not supported", "delta"),
                              (b"payload", "payload budget"),
                              (b"HTTP 413", "HTTP size cap"),
                              (b"storage budget", "storage budget")):
            if pattern in result.stderr:
                kinds.append(kind)
        details = ",".join(kinds) if kinds else "unclassified"
        raise AssertionError(f"Stock push {mib} MiB rejected; HTTP {wire[0].decode('ascii')}, "
                             f"request bytes {int(wire[1])}, reason={details}; full={full}")
    observed = edge.assert_access(start, "POST", PRIVATE, "git-receive-pack", 200)
    require(mib * MIB <= observed["request_bytes"] < (mib + 1) * MIB,
            "Push sent other bulk content (possibly the previous blob), or was not a real bulk request")
    require(observed["transfer_encoding"] == ("-" if fixed_length else "chunked"),
            "Unexpected stock Git wire framing")
    return {**meter.result, "http": observed}


def activate(edge, store, principals, redact):
    owner, writer, reader = principals
    login = edge.call("/login", form={"username": owner[0], "password": owner[1]})
    require(login.status == 303, "Owner fixture could not log in")
    cookie = login.session_cookie()
    csrf = edge.call("/settings", cookie=cookie).csrf()
    redact.secret(cookie.split("=", 1)[1])
    redact.secret(csrf)
    form = {"slug": PRIVATE, "csrf": csrf}
    require(edge.call("/repos", cookie=cookie, form=form).status == 303, "Could not create fixture repo")
    require(edge.call("/stream/enable", cookie=cookie, form=form).status == 303, "Could not activate Large Git")
    store.add_user(*writer, "writer")
    store.add_user(*reader, "reader")
    store.grant(PRIVATE, writer[0], "contributor")
    store.grant(PRIVATE, reader[0], "viewer")
    _, wr_key = store.issue_pat(writer[0], PRIVATE, "write", 1, "Aggregate writer fixture")
    _, rd_key = store.issue_pat(reader[0], PRIVATE, "read", 1, "Aggregate reader fixture")
    pats = ((writer[0], wr_key), (reader[0], rd_key))
    for credential in pats:
        redact.account(credential)
    return pats


def run(work, app, nginx, *, fixed_length=False, full=False):
    from forge_auth import Store
    from smart_http import pkt

    root, source = work / "forge", work / "source"
    root.mkdir(mode=0o700)
    source.mkdir(mode=0o700)
    principals = tuple((name, secrets.token_urlsafe(27)) for name in
                       ("aggregate-owner", "aggregate-writer", "aggregate-reader"))
    owner = principals[0]
    redact = Redactor()
    for principal in principals:
        redact.account(principal)
    store = Store(root / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redact, fixed_length)
    client.cmd(source, "init", "--object-format=sha1", "-b", "main", "-q")
    client.cmd(source, "config", "gc.auto", "0")

    samples, identities, tids = {}, [], []
    with serve(work / "edge", root, app, nginx, cert, key, "branch") as edge:
        writer_pat, reader_pat = activate(edge, store, principals, redact)
        for mib, name in ((22, "alpha-random.bin"), (20, "beta-random.bin")):
            digest = make_blob(source / name, mib, "noise")
            require(not identities or digest != identities[0][2], "Fixture blobs are not independent")
            identities.append((name, mib * MIB, digest))
            tip = client.commit(source, f"Independent ordinary {mib} MiB full blob")
            if tids:
                require(client.tip(source, "HEAD^") == tids[-1], "Second update is not a fast-forward")
                require(client.remote(work, edge, reader_pat) == tids[-1], "Wrong ref before second push")
            samples[f"push_{mib}m"] = push(client, source, edge, writer_pat, full=full,
                                           fixed_length=fixed_length, mib=mib)
            require(client.remote(work, edge, reader_pat) == tip, "Stock Git did not publish the exact pushed tip")
            tids.append(tip)

        start = len(edge.access_rows())
        with Meter(edge) as meter:
            client.cmd(work, "clone", "--branch", "main", edge.url(PRIVATE), "aggregate-clone", account=reader_pat)
        clone = work / "aggregate-clone"
        observed = edge.assert_access(start, "POST", PRIVATE, "git-upload-pack", 200)
        # Exact response is one NAK pkt-line and one complete raw PACK. Body
        # bytes measured at real HTTPS socket, not an estimate from file size.
        pack_bytes = observed["response_body_bytes"] - len(pkt(b"NAK\n"))
        require(40 * MIB < pack_bytes < 57 * MIB, f"Bad aggregate fetch length: {pack_bytes}")
        require(client.tip(clone) == tids[1] and client.tip(clone, "HEAD^") == tids[0],
                "Clone did not preserve the exact two-commit ancestry")
        for name, size, digest in identities:
            _assert_blob(client, clone, name, size, digest)
            with (source / name).open("rb") as file:
                require(hashlib.file_digest(file, "sha256").hexdigest() == digest,
                        "Local fixture changed")
        samples["clone"] = {**meter.result, "http": observed, "pack_bytes": pack_bytes}
        edge.assert_clean(redact)
    return {
        "stock_git": client.cmd(work, "--version").stdout.decode().strip(),
        "transport": "stock Git HTTPS via local Nginx",
        "push_mode": "configured full no-delta" if full else "stock-default",
        "request_mode": "fixed length" if fixed_length else "stock-default",
        "fixture_filesystem_type": _filesystem_type(work),
        "parent_commits": [oid.decode() for oid in tids],
        "payloads": [{"name": name, "bytes": size, "sha256": digest} for name, size, digest in identities],
        "transfer_samples": samples,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=HERE)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--work-root", type=Path, help="Parent for disposable fixtures")
    parser.add_argument("--qemu", type=Path, help="Run the packaged guests through local qemu-x86_64")
    parser.add_argument("--fixed-length", action="store_true", help="Configure client http.postBuffer=64 MiB")
    parser.add_argument("--full", action="store_true", help="Disable all client pack delta generation")
    args = parser.parse_args()
    app, nginx = args.app.resolve(strict=True), args.nginx.resolve(strict=True)
    require((app / "forge_server.py").is_file() and nginx.is_file(), "Missing local app or Nginx")
    parent = args.work_root.resolve(strict=True) if args.work_root else None
    with tempfile.TemporaryDirectory(prefix="rv-large-aggregate014-", dir=parent) as work:
        workspace = Path(work)
        if args.qemu:
            app = _qemu_checkout(app, workspace / "app-guest", args.qemu.resolve(strict=True))
        sys.path.insert(0, str(app))
        result = run(workspace, app, nginx, fixed_length=args.fixed_length, full=args.full)
        result["execution"] = "QEMU x86-64 on this host (not physical ARM)" if args.qemu else "native on this host"
    print(json.dumps(result, indent=2, sort_keys=True))
    print("PASS 22 MiB + 20 MiB separate pushes, >40 MiB ordinary clone, exact bytes and strict fsck")


if __name__ == "__main__":
    main()
