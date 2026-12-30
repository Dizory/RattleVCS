#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only admission check with stock Git histories and the native client."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def must(value, message):
    if not value:
        raise SystemExit(message)


def main():
    rv = Path(sys.argv[1]).resolve(strict=True)
    helper = Path(__file__).with_name("check-forge-import.py").resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        cwd = Path(tmp)
        env = dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_COMMITTER_NAME="Test",
                   GIT_AUTHOR_EMAIL="q@example.org", GIT_COMMITTER_EMAIL="q@example.org",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_ALLOW_PROTOCOL="file", GIT_TERMINAL_PROMPT="0")

        def git(*args, data=b""):
            return subprocess.run(["git", *args], cwd=cwd, input=data, capture_output=True,
                                  env=env, check=True).stdout

        def check(rev, error=None):
            p = subprocess.run([sys.executable, "-IB", helper, "--revision=" + rev, "--rv", rv, "--json"],
                               cwd=cwd, env=env, capture_output=True, check=False)
            result = json.loads(p.stdout)
            must((p.returncode, result["ok"]) == ((1, False) if error else (0, True)), "import status")
            if error:
                must(error in result["error"], f"expected {error}")
            return result

        def native(tip, data, ok):
            r = subprocess.run([rv, "forge", "check-import", tip], cwd=cwd, env=env, input=data,
                               capture_output=True, check=False)
            must((r.returncode == 0) == ok, "unexpected native admission result")
            if ok:
                return json.loads(r.stdout)
            must(not r.stdout and bool(r.stderr), "invalid pack produced a report")

        git("init", "-q", "--initial-branch=main")
        check("HEAD", "Git could not read")
        (cwd / "a").write_bytes(b"identical\n")
        (cwd / "b").write_bytes(b"identical\n")
        git("add", "a", "b")
        git("commit", "-qm", "root")
        base = git("rev-parse", "HEAD").decode().strip()
        (cwd / "a").write_bytes(
            b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"c" * 64 + b"\nsize 432\n")
        git("commit", "-qam", "LFS pointer")
        tip = git("rev-parse", "HEAD").decode().strip()
        git("gc", "--quiet")
        before = git("show-ref")
        stats = check("HEAD")
        must(stats["objects"] == 6 and stats["commits"] == stats["trees"] == stats["blobs"] == 2,
             "expected two complete versions")
        must(stats["lfs_pointers"] == 1 and stats["native_verified"], "expected LFS pointer notice")
        must(check("HEAD~1")["objects"] == 3, "deduplicated tree")
        check("--help", "Git could not read")
        must(before == git("show-ref") and not git("status", "--porcelain"), "preflight changed source state")
        packed = git("pack-objects", "--stdout", "--revs", data=b"HEAD\n")
        must(native(tip, packed, True)["graph_bytes"] == stats["graph_bytes"], "native graph bytes")
        native(tip, packed[:-1], False)
        native(base, packed, False)
        native(tip, git("pack-objects", "--stdout", "--revs", data=b"HEAD~1\n"), False)
        for mode, name, oid, message in [
            ("120000", "link", git("hash-object", "-w", "--stdin", data=b"a").decode().strip(), "symbolic link"),
            ("160000", "nested", base, "submodule"),
            ("100644", "large", git("hash-object", "-w", "--stdin", data=b"x" * (8 * 1024 * 1024 + 1)).decode().strip(), "Blob"),
        ]:
            git("update-index", "--add", "--cacheinfo", mode, oid, name)
            tree = git("write-tree").decode().strip()
            root = git("commit-tree", tree, "-p", tip, "-m", "incompatible").decode().strip()
            # Remove the incompatible path at the next tip. Checking only HEAD's
            # tree would miss the object in its parent.
            git("update-index", "--force-remove", name)
            final = git("commit-tree", "HEAD^{tree}", "-p", root, "-m", "clean").decode().strip()
            check(final, message)
            native(final, git("pack-objects", "--stdout", "--revs", data=final.encode() + b"\n"), False)
        must(before == git("show-ref"), "preflight changed refs")
    print("Verified local graph checks, PACK decoding, old paths, oversized blobs, LFS and source integrity.")


if __name__ == "__main__":
    main()
