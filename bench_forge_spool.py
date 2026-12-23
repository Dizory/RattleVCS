"""Loopback-only Forge 0.11 versus 0.10 corpus, using normal Git and real Nginx.

Prepare two executable app trees first; optionally use identical QEMU launchers
in each. No endpoint or account from a real deployment appears in the fixture.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import random
import resource
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

MiB = 1024 * 1024


def git(cwd, *args):
    clean = {k: v for k, v in os.environ.items()
             if not k.startswith(("GIT_", "CURL_"))
             and k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")}
    clean.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    return subprocess.run(["git", *args], cwd=cwd, env=clean, capture_output=True, timeout=100)


def commit(src, title):
    git(src, "add", ".").check_returncode()
    git(src, "-c", "user.name=Bench", "-c", "user.email=bench@example.invalid",
        "-c", "commit.gpgSign=false", "commit", "-qm", title).check_returncode()
    return git(src, "rev-parse", "HEAD").stdout.decode("ascii").strip()


def require(ok, message):
    if not ok:
        raise AssertionError(message)


@contextmanager
def edge(directory, app, backend, nginx):
    if nginx is None:
        yield backend
        return
    upstream = urlsplit(backend)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    directives = (app / "nginx-forge.conf").read_text().split("location ^~ /git/ {", 1)[1].split("}", 1)[0]
    directives = directives.replace("http://127.0.0.1:8083", f"http://127.0.0.1:{upstream.port}")
    config = directory / "nginx.conf"
    paths = "\n".join(f"{key}_temp_path {directory / key};"
                      for key in ("client_body", "proxy", "fastcgi", "scgi", "uwsgi"))
    config.write_text(
        f"pid {directory}/nginx.pid; error_log stderr error; events {{}} http {{ access_log off;"
        f"proxy_buffering off; proxy_read_timeout 45s; {paths} server {{ listen 127.0.0.1:{port};"
        f"location / {{{directives}}} }} }}"
    )
    child = subprocess.Popen([str(nginx), "-p", str(directory), "-c", str(config), "-g", "daemon off;"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for i in range(75):
            if child.poll() is not None:
                raise RuntimeError("local Nginx fixture exited")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.1):
                    break
            except OSError:
                time.sleep(.04)
        else:
            raise RuntimeError("local Nginx fixture did not become ready")
        yield f"http://127.0.0.1:{port}" + upstream.path
    finally:
        child.terminate()
        child.wait(timeout=10)


def run():
    arg = argparse.ArgumentParser()
    arg.add_argument("--app", type=Path, required=True)
    arg.add_argument("--nginx", type=Path)
    arg.add_argument("--layout", choices=("forked", "linear"), required=True)
    arg.add_argument("--expect-24", action="store_true")
    arg.add_argument("--exercise-merge", action="store_true",
                     help="after the 24 MiB proof, check a real FF or 3-way closure")
    options = arg.parse_args()
    app = options.app.resolve()
    nginx = options.nginx.resolve() if options.nginx else None
    sys.path.insert(0, str(app))
    from forge_git import create, from_branch
    from test_forge_branches import serve
    rng = random.Random(1822027)
    with tempfile.TemporaryDirectory(prefix="rv-medium-local-") as raw:
        temp = Path(raw)
        root = temp / "forge"
        src = temp / "src"
        root.mkdir(mode=0o700)
        src.mkdir()
        repo = create(root, "project")
        git(src, "init", "-q", "-b", "main").check_returncode()
        with serve(root) as (origin, repo_guard), edge(temp, app, origin, nginx) as endpoint:
            samples = []
            expect = [(6, "main", True), (9, "main", True),
                      (9, "side" if options.layout == "forked" else "main", options.expect_24)]
            first = None
            heads = {}
            for n, (size, branch, expected) in enumerate(expect):
                if n == 2 and branch == "side":
                    git(src, "switch", "-c", "side", first).check_returncode()
                    require(not (src / "data-1.bin").exists(), "fork fixture did not diverge")
                file = src / f"data-{n}.bin"
                file.write_bytes(rng.randbytes(size * MiB))
                new = commit(src, f"increment-{n}")
                first = first or new
                start = time.monotonic()
                result = git(src, "push", "-q", endpoint, branch)
                ok = result.returncode == 0
                samples.append(dict(content_increment_mib=size, branch=branch, ok=ok,
                                    seconds=round(time.monotonic() - start, 3)))
                why = result.stderr.decode("utf-8", "replace")
                require(ok == expected, f"unexpected increment result {n}: {why.splitlines()[-4:]}")
                if not ok:
                    require("budget" in why or "limit" in why, "baseline refused for reason other than a cap")
                if ok:
                    heads[branch] = new
                if n == 1 and options.expect_24 and options.exercise_merge and options.layout == "linear":
                    with repo_guard:
                        require(from_branch(root, "project", "ff-target", "main") == new, "FF fixture creation")
                    heads["ff-target"] = new
                stored = repo / "refs" / "heads" / branch
                require((stored.read_text().strip() if stored.exists() else None) == heads.get(branch),
                        "increment publish/ref correctness")
            refusal_seconds = None
            if options.expect_24:
                # The updated fork itself would be 17 MiB, under the 24 MiB
                # limit, but all visible tips together would total 26 MiB.
                (src / "too-much.bin").write_bytes(rng.randbytes(2 * MiB))
                commit(src, "over-union")
                branch = samples[-1]["branch"]
                start = time.monotonic()
                result = git(src, "push", "-q", endpoint, branch)
                refusal_seconds = round(time.monotonic() - start, 3)
                why = result.stderr.decode("utf-8", "replace")
                require(result.returncode != 0 and "budget" in why, "26 MiB union did not fail its budget")
                require((repo / "refs" / "heads" / branch).read_text().strip() == heads[branch],
                        "rejected update touched a ref")
                require(not list(repo.glob(".rattle-quarantine-*")), "failed update leaked quarantine")
            start = time.monotonic()
            git(temp, "clone", "-q", endpoint, "clone").check_returncode()
            clone_seconds = round(time.monotonic() - start, 3)
            clone = temp / "clone"
            for branch, revision in heads.items():
                got = git(clone, "rev-parse", f"refs/remotes/origin/{branch}").stdout.decode("ascii").strip()
                require(got == revision, "cloned wrong ref")
            git(clone, "fsck", "--strict").check_returncode()
            merge_seconds = None
            if options.expect_24 and options.exercise_merge:
                from forge_compare import merge_ff, ref_witness
                from forge_merge3 import merge as merge_three
                started = time.monotonic()
                with repo_guard:
                    if options.layout == "forked":
                        target = "main"
                        result = merge_three(root, "project", "side", target, heads["side"], heads[target])
                    else:
                        target = "ff-target"
                        result = merge_ff(root, "project", "main", target, heads["main"], heads[target])
                    observed = ref_witness(root, "project", target, sync=True)
                    require(observed is not None and observed[0] == result, "merged ref durability evidence")
                merge_seconds = round(time.monotonic() - started, 3)
                git(clone, "fetch", "-q", "origin").check_returncode()
                fetched = git(clone, "rev-parse", f"refs/remotes/origin/{target}").stdout.decode("ascii").strip()
                require(fetched == result, "merged result not fetchable")
                if options.layout == "forked":
                    parents = git(clone, "show", "-s", "--format=%P", result).stdout.decode("ascii").split()
                    require(parents == [heads["main"], heads["side"]], "generated merge parents")
                git(clone, "fsck", "--strict").check_returncode()
            print(json.dumps(dict(layout=options.layout, edge=nginx is not None, expected_24=options.expect_24,
              samples=samples, rejected_union_seconds=refusal_seconds, clone_seconds=clone_seconds, merge_seconds=merge_seconds,
              python_maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
              child_maxrss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)))


if __name__ == "__main__":
    run()
