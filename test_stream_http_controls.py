"""Preserved old-size HTTP controls; this is NOT a test of large-file Forge ingress.

Uses the explicitly selected previous app tree (default ./fixtures/releases/0.12) or `--app`
to test the current native-only pilot. Actual stock Git, real Nginx TLS and
legacy `/repo.git` listen only on ephemeral localhost fixture ports. Existing
40 MiB Git LFS regression remains independently in test_lfs_roundtrip.py.
"""

import argparse
import contextlib
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time
from unittest.mock import patch

from test_stream_native_corpus import MIB, _bytes_at, require


HERE = Path(__file__).resolve().parent


def start_legacy(work, app):
    from test_lfs_roundtrip import _free_port

    repo, port = work / "legacy.git", _free_port()
    read, write = ("rattle", secrets.token_urlsafe(27)), ("rattle", secrets.token_urlsafe(27))
    for key, account in (("read", read), ("write", write)):
        f = work / (key + ".token")
        fd = os.open(f, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(account[1] + "\n")
    sp.run([sys.executable, "-B", str(app / "rv.py"), "init-bare", str(repo)],
           check=True, capture_output=True, timeout=20)
    child = sp.Popen([sys.executable, "-B", str(app / "smart_http.py"), "--bare", "--repo", str(repo),
                      "--port", str(port), "--token-file", str(work / "read.token"), "--write-token-file",
                      str(work / "write.token"), "--write-branch", "main"],
                     stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            require(child.poll() is None, "Legacy localhost process exited")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                    return child, port, read, write
            except OSError:
                time.sleep(0.05)
        raise AssertionError("Legacy localhost process not ready")
    except BaseException:
        child.terminate()
        child.wait(timeout=8)
        raise


def _controls(app, nginx):
    # The importing child must use only the selected app's actual modules.
    sys.path.insert(0, str(app))
    import pilot
    from forge_auth import Store
    from test_lfs_roundtrip import Git, _advert, _log_in, certpair, running

    with tempfile.TemporaryDirectory(prefix="rv-stream-http-controls-") as temp, contextlib.ExitStack() as stack:
        work = Path(temp)
        root = work / "forge"
        root.mkdir(mode=0o700)
        owner = ("fixture-owner", secrets.token_urlsafe(27))
        Store(root / "auth").bootstrap(*owner)
        crt, key = certpair(work)
        git = Git(work, crt)
        source = work / "source"
        source.mkdir(mode=0o700)
        git.run(source, "init", "--object-format=sha1", "-b", "main", "-q")
        (source / "README.md").write_text("Fixture of preserved ordinary Git behavior.\n")
        tip = git.commit(source, "Initial stock Git commit")
        child, port, legacy_read, legacy_write = start_legacy(work, app)
        stack.callback(child.wait, 10)
        stack.callback(child.terminate)
        generate = pilot.forge_edge_config
        stack.enter_context(patch.object(pilot, "forge_edge_config", side_effect=lambda lfs=False:
                            generate(lfs=lfs).replace("127.0.0.1:8082", f"127.0.0.1:{port}")))
        edge_work = work / "edge"
        edge_work.mkdir(mode=0o700)
        with running(edge_work, root, nginx, crt, key) as edge:
            cookie = _log_in(edge, owner)
            csrf = edge.call("/settings", cookie=cookie).csrf()
            slug = "stream-control"
            require(edge.call("/repos", cookie=cookie, form={"slug": slug, "csrf": csrf}).status == 303,
                    "Could not create ordinary Forge control repo")
            git.run(source, "push", edge.url(slug), "main", account=owner)
            legacy = edge.origin + "/repo.git"
            git.run(source, "push", legacy, "main", account=legacy_write)
            require(git.run(work, "ls-remote", legacy, "refs/heads/main", account=legacy_read).split()[0] == tip,
                    "Legacy /repo.git ordinary Git initial tip missing")
            git.run(work, "clone", legacy, "legacy-before", account=legacy_read)
            git.run(work / "legacy-before", "fsck", "--strict")
            for size, family in ((24, "noise"), (32, "pattern")):
                branch = f"control-{size}-{family}"
                git.run(source, "switch", "-c", branch, tip.decode())
                asset = source / "ordinary.bin"
                _bytes_at(asset, size * MIB, family, 2713 + size)
                candidate = git.commit(source, "Synthetic oversized ordinary Git object")
                require(git.run(source, "cat-file", "-s", candidate.decode() + ":ordinary.bin") == str(size * MIB).encode(),
                        "Control silently stored an LFS pointer instead of an ordinary large Git blob")
                before = edge.access.read_bytes().splitlines()
                git.run(source, "-c", "pack.window=0", "-c", "pack.depth=0", "push", "--no-thin", edge.url(slug),
                        branch + ":main", account=owner, fails=True)
                after = edge.access.read_bytes().splitlines()[len(before):]
                status = b"413" if family == "noise" else b"200"
                require(b"POST /git/stream-control.git/git-receive-pack " + status in after,
                        "Control did not distinguish ingress rejection from application Git refusal")
                require(_advert(work, git, edge, owner, slug) == tip, "Rejected ordinary push changed Forge main")
                print(f"EXPECTED refusal: {size} MiB {family} ordinary Git blob, HTTP {status.decode()}, ref unchanged")
            require(git.run(work, "ls-remote", legacy, "refs/heads/main", account=legacy_read).split()[0] == tip,
                    "Forge probe changed legacy /repo.git history")
            git.run(work, "clone", legacy, "legacy-after", account=legacy_read)
            git.run(work / "legacy-after", "fsck", "--strict")
            require(git.run(work / "legacy-after", "rev-parse", "HEAD") == tip,
                    "Legacy checkout was not byte-consistent with original commit")
    print("PASS: real Nginx old-size Forge controls + distinct, unchanged legacy /repo.git clone and strict fsck")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=HERE / "fixtures" / "releases" / "0.12")
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")))
    args = parser.parse_args()
    _controls(args.app.resolve(strict=True), args.nginx.resolve(strict=True))


if __name__ == "__main__":
    main()
