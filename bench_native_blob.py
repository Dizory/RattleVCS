#!/usr/bin/env python3
"""Read-only released-tool tests; writes everything under a disposable local scratch."""
import argparse
import hashlib
import os
from pathlib import Path
import random
import resource
import subprocess as sp
import sys
import tempfile
import time

MI = 1 << 20
parser = argparse.ArgumentParser()
parser.add_argument("app", type=Path)
parser.add_argument("--qemu", action="store_true", help="use wrappers already placed in app")
args = parser.parse_args()
app = args.app.resolve()
sys.path.insert(0, str(app))
from test_forge_branches import serve
import forge_git


def git(cwd, *cmd, expected=0, input_bytes=None, overlay=None, out_file=None):
    e = {k:v for k,v in os.environ.items() if not k.startswith(("GIT_", "CURL_"))
         and k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")}
    e.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    e.update(overlay or {})
    p = sp.run(["git", *cmd], cwd=cwd, env=e, input=input_bytes, stdout=out_file or sp.PIPE,
               stderr=sp.PIPE, timeout=50)
    if expected is not None and p.returncode != expected:
        raise RuntimeError((cmd, p.returncode, p.stderr.decode(errors="replace")[-350:]))
    return p


def native(out, cmd, inp=None, expected_prefix=b"+"):
    start = time.perf_counter()
    with out.open("wb") as w:
        p = sp.Popen([str(x) for x in cmd], stdin=inp if inp else sp.DEVNULL,
                     stdout=w, stderr=sp.DEVNULL)
        _, code, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(code)
    with out.open("rb") as file:
        ok = file.read(len(expected_prefix)) == expected_prefix and p.returncode == 0
    return ok, round(time.perf_counter()-start, 3), usage.ru_maxrss


def makefile(data, size, predictable):
    rng = random.Random(1234)
    h = hashlib.sha256()
    with data.open("wb") as f:
        for i in range(0, size, MI):
            n = min(MI, size-i)
            block = b"\0"*n if predictable else rng.randbytes(n)
            h.update(block); f.write(block)
    return h.hexdigest()


def case(parent, size, zeros):
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        tmp = Path(tmp)
        local, root = tmp / "local", tmp / "forge"
        local.mkdir(); root.mkdir(mode=0o700)
        repo = forge_git.create(root, "project")
        git(local, "init", "-q", "--initial-branch=main")
        asset = local / "payload.bin"
        digest = makefile(asset, size, zeros)
        git(local, "add", "payload.bin")
        git(local, "-c", "user.name=Boundary Fixture", "-c", "user.email=boundary@example.invalid",
            "commit", "-qm", "One blob")
        oid = git(local, "rev-parse", "HEAD:payload.bin").stdout.strip().decode()
        pack = tmp / "stock.pack"
        with pack.open("wb") as w:
            git(local, "pack-objects", "--stdout", "--revs", "--window=0", "--compression=6",
                input_bytes=b"refs/heads/main\n", out_file=w)
        git(local, "index-pack", "--strict", "-o", str(tmp / "stock.idx"), str(pack))
        idx = tmp / "native.idx"
        with pack.open("rb") as r:
            index, index_time, index_rss = native(idx, [app / "rv-indexpack"], r)
        read, read_rss = False, 0
        if index:
            rawidx=tmp / "real-native.idx"
            with idx.open("rb") as f:
                f.read(1); rawidx.write_bytes(f.read())
            decoded=tmp / "decoded"
            read, _, read_rss = native(decoded, [app / "rv-pack", oid, rawidx, pack], expected_prefix=b"+\x03")
            if read:
                with decoded.open("rb") as r:
                    r.read(2)
                    assert hashlib.file_digest(r, "sha256").hexdigest() == digest
        # Independently isolate the raw-blob canonicalization and H packet limits.
        pin = tmp/"p.in"
        blob = tmp/"canonical"
        with pin.open("wb") as w, asset.open("rb") as r:
            w.write(b"PB")
            while chunk := r.read(MI): w.write(chunk)
        with pin.open("rb") as r:
            canon, _, canon_rss = native(blob, [app/"rv-core"], r)
        h_ok = False
        if canon:
            hin=tmp/"h.in"
            with hin.open("wb") as w, blob.open("rb") as r:
                w.write(b"H"); assert r.read(1)==b"+"
                while chunk := r.read(MI): w.write(chunk)
            with hin.open("rb") as r:
                h_ok, _, _ = native(tmp/"digest", [app/"rv-core"], r)
            if h_ok: assert (tmp/"digest").read_bytes()[1:].hex() == oid
        with serve(root) as (url, _):
            p = git(local, "-c", "http.postBuffer=33554432", "push", url, "main", expected=None)
            published = (repo/"refs"/"heads"/"main").exists()
            assert published == (p.returncode == 0)
            if published:
                git(tmp, "clone", "-q", url, "clone")
                git(tmp/"clone", "fsck", "--strict")
                with (tmp/"clone"/"payload.bin").open("rb") as r:
                    assert hashlib.file_digest(r, "sha256").hexdigest() == digest
            err = next((row.strip() for row in p.stderr.decode(errors="replace").splitlines()
                        if "pack rejected" in row or "HTTP 400" in row or "remote rejected" in row), "")
        print(f"{'zeros' if zeros else 'random'} raw={size} wire={pack.stat().st_size} "
              f"index={index} lookup={read} core_P={canon} core_H={h_ok} push_clone_fsck={published} "
              f"rss_kib_index={index_rss} lookup={read_rss} core_P={canon_rss} "
              f"index_s={index_time} {err}", flush=True)


with tempfile.TemporaryDirectory(prefix="rv-size-cases-", dir=Path.cwd()) as temp:
    root = Path(temp)
    cases = [(16*MI-14, True),(16*MI, True),(16*MI+1, True),
             (24*MI, True),(15*MI, False),(16*MI, False)]
    if args.qemu:
        cases = [(16*MI, True),(16*MI+1, True),(16*MI, False)]
    for size, zeros in cases:
        case(root, size, zeros)
