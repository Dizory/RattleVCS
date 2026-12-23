"""Offline stock Git ordinary-blob HTTPS acceptance, separately runnable for 0.13.

python3 -B test_large_git014.py --app ./fixtures/releases/0.13 --mode disabled [--json report.json]
python3 -B test_large_git014.py --mode branch [--json report.json]
python3 -B test_large_git014.py --work-root /path/to/disk-backed-scratch --qemu /path/to/qemu-x86_64

All listeners are 127.0.0.1 and ephemeral, with actual Nginx, the chosen app
tree, and fresh temporary repositories. No Git LFS filters/hooks/commands.
"""

import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode, urlsplit

from test_forge_roundtrip import Response, require


HERE = Path(__file__).resolve().parent
MIB = 1024 * 1024
HOST = "forge.example.invalid"
PRIVATE = "ordinary-large"
OTHER = "ordinary-other"
OVERSIZE = "ordinary-oversize"
COMPAT = "ordinary-unchanged"
DELTA = "ordinary-delta"
WIRE_BRANCH = "main"
REF = "refs/heads/" + WIRE_BRANCH
SAMPLE_SEC = 0.020

# Child uses the selected checkout's actual application on loopback with a test
# TLS origin (outside listener configured below). Open the app's same store on
# restart. Public boot and deployment sequencing have separate release tests.
APP_CHILD = """
import json, os, sys
from pathlib import Path
import forge_server
os.umask(0o077)
with forge_server.make_server(Path(sys.argv[1]), ('127.0.0.1', int(sys.argv[2])),
                              sys.argv[3], **json.loads(sys.argv[4])) as server:
    server.serve_forever(poll_interval=0.05)
"""


def app_options(mode):
    return ({"stream_enabled": True}, {"stream_enabled": True}) if mode == "branch" else ({}, {})


def _env():
    return {k: v for k, v in os.environ.items()
            if not k.startswith(("GIT_", "CURL_", "GCM_", "PYTHON")) and not k.upper().endswith("_PROXY")}


def _sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def make_blob(path, mib, family):
    data = b"RattleVCS Forge: synthetic binary specimen\x00\x01\xff\n"
    pattern = (data * (MIB // len(data) + 1))[:MIB]
    generator = random.Random(140124 + mib)
    digest = hashlib.sha256()
    with path.open("wb") as stream:
        for _ in range(mib):
            chunk = generator.randbytes(MIB) if family == "noise" else pattern
            stream.write(chunk)
            digest.update(chunk)
    return digest.hexdigest()


def _basic(account):
    return "Basic " + base64.b64encode(":".join(account).encode()).decode("ascii")


class Redactor:
    def __init__(self):
        self.hidden = set()

    def account(self, account):
        self.hidden.add(account[1].encode())
        self.hidden.add(_basic(account).split()[1].encode())

    def secret(self, value):
        self.hidden.add(value.encode())

    def check(self, contents):
        require(not any(secret in contents for secret in self.hidden) and
                not re.search(rb"rvp_[A-Za-z0-9_-]{43}", contents),
                "A fixture credential appeared in diagnostics (details intentionally suppressed)")


class StockGit:
    def __init__(self, work, cert, redact, fixed_length=False):
        self.redact = redact
        self.fixed_length = fixed_length
        home = work / "git-home"
        home.mkdir(mode=0o700)
        self.env = _env()
        self.env.update(HOME=str(home), XDG_CONFIG_HOME=str(home), LC_ALL="C", GIT_CONFIG_NOSYSTEM="1",
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false",
                        GIT_SSL_CAINFO=str(cert), SSL_CERT_FILE=str(cert))

    def cmd(self, cwd, *args, account=None, allowed=(0,)):
        env = self.env.copy()
        if account:
            env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                       GIT_CONFIG_VALUE_0="Authorization: " + _basic(account))
        # Never echo Git's arguments, arbitrary response text or environment in
        # failures. No credential in argv, URL, Git config or Git history.
        call = sp.run(["git", *args], cwd=cwd, env=env, capture_output=True, timeout=160)
        self.redact.check(call.stdout)
        self.redact.check(call.stderr)
        if allowed is not None and call.returncode not in allowed:
            hints = tuple(code.decode() for code in (b"401", b"403", b"404", b"413", b"422", b"500", b"503",
                                                       b"unpack", b"rejected", b"authentication", b"RPC failed")
                          if code in call.stderr)
            raise AssertionError(f"Stock Git {args[0]} returned {call.returncode}: {hints}")
        return call

    def tip(self, cwd, ref="HEAD"):
        return self.cmd(cwd, "rev-parse", ref).stdout.strip()

    def remote(self, cwd, edge, account, slug=PRIVATE, ref=REF):
        parts = self.cmd(cwd, "ls-remote", "--refs", edge.url(slug), ref, account=account).stdout.split()
        require(len(parts) == 2 and parts[1] == ref.encode() and re.fullmatch(rb"[0-9a-f]{40}", parts[0]),
                "Remote did not advertise exactly the requested live ref")
        return parts[0]

    def commit(self, cwd, message):
        self.cmd(cwd, "add", "-A")
        self.cmd(cwd, "-c", "user.name=Forge Bulk Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", message)
        return self.tip(cwd)

    def push(self, cwd, edge, account, slug=PRIVATE, branch=WIRE_BRANCH, expected=True, full=False):
        # Start with stock defaults. The original source has only loose
        # objects, so the first push cannot reuse old pack delta encodings.
        require(not any((cwd / ".git" / "objects" / "pack").glob("*.pack")),
                "Push source has on-disk packs and could unexpectedly reuse deltas")
        options = ["-c", "http.postBuffer=67108864"] if self.fixed_length else []
        if full:
            options.extend(("-c", "pack.window=0", "-c", "pack.depth=0"))
        refspec = ["--no-thin"] if full else []
        call = self.cmd(cwd, *options, "push", *refspec, edge.url(slug), "HEAD:refs/heads/" + branch,
                        account=account, allowed=(0,) if expected else None)
        require(expected == (call.returncode == 0), "Stock ordinary Git push did not match expected acceptance")
        return call


def _free_port(exclude=()):
    while True:
        with socket.socket() as test:
            test.bind(("127.0.0.1", 0))
            value = test.getsockname()[1]
            if value not in exclude:
                return value


def certpair(work):
    cert, key = work / "fixture-origin.pem", work / "fixture-origin.key"
    sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            "-out", str(cert), "-keyout", str(key)], capture_output=True, check=True, timeout=25)
    return cert, key


class Edge:
    def __init__(self, port, cert, access, logs, app_pid, nginx_pid, temp_dirs, repo_top):
        self.port = port
        self.origin = f"https://127.0.0.1:{port}"
        self.access = access
        self.logs = logs
        self.tls = ssl.create_default_context(cafile=str(cert))
        self.roots = {"forge": app_pid, "nginx": nginx_pid}
        self.temp_dirs = temp_dirs
        self.repo_top = repo_top

    def url(self, slug):
        return self.origin + f"/git/{slug}.git"

    def call(self, path, *, account=None, cookie=None, form=None):
        headers = {}
        if account:
            headers["Authorization"] = _basic(account)
        if cookie:
            headers["Cookie"] = cookie
        body = None
        if form is not None:
            body = urlencode(form).encode("ascii")
            headers.update(Origin=self.origin)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=8, context=self.tls)
        try:
            conn.request("GET" if body is None else "POST", path, body=body, headers=headers)
            with conn.getresponse() as r:
                return Response(r.status, r.headers, r.read(1_000_001))
        finally:
            conn.close()

    def access_rows(self):
        return self.access.read_bytes().splitlines() if self.access.exists() else []

    def assert_access(self, offset, verb, slug, endpoint, code):
        rows = self.access_rows()[offset:]
        prefix = f"{verb} /git/{slug}.git/{endpoint} ".encode()
        matches = [row[len(prefix):].split() for row in rows if row.startswith(prefix)]
        require(matches and len(matches[-1]) == 5, "Expected actual Nginx request not observed")
        status, wire, sent, encoding, content_length = matches[-1]
        require(int(status) == code, f"Real Nginx final {endpoint} status {status.decode()} vs expected {code}")
        return {"http": int(status), "request_bytes": int(wire), "response_body_bytes": int(sent),
                "transfer_encoding": encoding.decode("ascii"),
                "content_length": None if content_length == b"-" else int(content_length)}

    def assert_clean(self, redact):
        require(all(b"/info/lfs/" not in row for row in self.access_rows()),
                "Fixture unexpectedly sent a Git LFS request")
        for log in (self.access, *self.logs):
            if log.exists():
                redact.check(log.read_bytes())


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@contextlib.contextmanager
def serve(work, root, app, nginx, cert, key, mode, *, delta_enabled=False, branch_enabled=False, thin_enabled=False, history_enabled=False, large_pr_enabled=False, large_tags_enabled=False, import_enabled=False, fetch_enabled=False):
    import pilot

    app_flags, edge_flags = app_options(mode)
    if branch_enabled: app_flags={**app_flags,"branch_enabled":True}
    if thin_enabled: app_flags={**app_flags,"thin_enabled":True}
    if history_enabled: app_flags={**app_flags,"history_enabled":True}
    if fetch_enabled: app_flags={**app_flags,"fetch_024_enabled":True}
    if import_enabled: app_flags={**app_flags,"import_512_enabled":True}
    if large_tags_enabled: app_flags={**app_flags,"large_tags_enabled":True}
    if large_pr_enabled: app_flags={**app_flags,"large_pr_enabled":True}
    if delta_enabled: app_flags={**app_flags,"delta_enabled":True}
    public = _free_port()
    inner = _free_port((public,))
    backend = _free_port((public, inner))
    for temp in (work, work / "scratch", work / "client", work / "proxy"):
        temp.mkdir(mode=0o700)
    original = pilot.forge_edge_config(lfs=False, **edge_flags)
    require("listen 8081" in original and "127.0.0.1:8083" in original, "Unexpected selected Nginx config")
    changing = original.replace("listen 8081", f"listen 127.0.0.1:{inner}")
    changing = changing.replace("127.0.0.1:8083", f"127.0.0.1:{backend}")
    access, config = work / "http.log", work / "nginx.conf"
    app_log, nginx_log = work / "app.log", work / "nginx.log"
    config.write_text(f"""worker_processes 1;
pid {work}/nginx.pid;
error_log stderr warn;
events {{ worker_connections 64; }}
http {{
    access_log off;
    log_format rv_fixture '$request_method $uri $status $request_length $body_bytes_sent $http_transfer_encoding $http_content_length';
    client_body_temp_path {work}/client;
    proxy_temp_path {work}/proxy;
    fastcgi_temp_path {work}/fastcgi;
    uwsgi_temp_path {work}/uwsgi;
    scgi_temp_path {work}/scgi;
    server {{
        listen 127.0.0.1:{public} ssl;
        server_name 127.0.0.1;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        access_log {access} rv_fixture;
        client_max_body_size 65m;
        location / {{
            proxy_request_buffering off;
            proxy_buffering off;
            proxy_pass http://127.0.0.1:{inner};
            proxy_http_version 1.1;
            proxy_set_header Host {HOST};
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header Connection close;
        }}
    }}
    {changing}
}}
""")
    with contextlib.ExitStack() as cleanup:
        aout = cleanup.enter_context(app_log.open("wb"))
        nout = cleanup.enter_context(nginx_log.open("wb"))
        env = _env()
        env["TMPDIR"] = str(work / "scratch")
        app_proc = sp.Popen([sys.executable, "-B", "-c", APP_CHILD, str(root), str(backend),
                             f"https://127.0.0.1:{public}", json.dumps(app_flags)], cwd=app, env=env,
                            stdout=aout, stderr=aout, start_new_session=True)
        cleanup.callback(_stop, app_proc)
        edge_proc = sp.Popen([str(nginx), "-p", str(work) + "/", "-c", str(config), "-g", "daemon off;"],
                             stdout=nout, stderr=nout, start_new_session=True)
        cleanup.callback(_stop, edge_proc)
        edge = Edge(public, cert, access, (app_log, nginx_log), app_proc.pid, edge_proc.pid,
                    (work / "scratch", work / "client", work / "proxy"), root / "repos")
        deadline = time.monotonic() + 16
        while time.monotonic() < deadline:
            require(app_proc.poll() is None and edge_proc.poll() is None,
                    "Local Forge or Nginx exited during fixture startup")
            try:
                if edge.call("/").status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.06)
        else:
            raise AssertionError("Local Forge/Nginx not ready for HTTPS")
        yield edge


def _snapshot_pids():
    # Mature Linux variants may omit /proc/.../task/.../children entirely.
    # Host PPid includes children spawned by any thread of the given process.
    children, rss = {}, {}
    try:
        table = Path("/proc").iterdir()
        for directory in table:
            if not directory.name.isdigit():
                continue
            try:
                status = (directory / "status").read_text().splitlines()
                pid = int(directory.name)
                ppid = int(next(row.split()[1] for row in status if row.startswith("PPid:")))
                memory = next((int(row.split()[1]) for row in status if row.startswith("VmRSS:")), None)
                children.setdefault(ppid, []).append(pid)
                rss[pid] = memory
            except (OSError, ValueError, StopIteration, IndexError):
                continue
    except OSError:
        pass
    return children, rss


def _tree_pids(root, children):
    todo, all_pids = [root], set()
    while todo:
        pid = todo.pop()
        if pid not in all_pids:
            all_pids.add(pid)
            todo.extend(children.get(pid, ()))
    return all_pids


def _files_size(dirs, owners, repo_top):
    # Count blocks, not logical bytes; deduplicate anonymous/deleted open files
    # and pathname-visible spools by inode. Never open or read file contents.
    seen = {}

    def add(path):
        try:
            st = os.stat(path)
            if stat.S_ISREG(st.st_mode):
                seen[(st.st_dev, st.st_ino)] = st.st_blocks * 512
        except OSError:
            pass

    # Include named quarantine below repositories when the adapter explicitly
    # declares a temporary directory, not permanent content-addressed objects.
    stages = []
    try:
        for pattern in (".rattle-quarantine-*", "*.git/.rattle-quarantine-*", "*.git/.rv-*"):
            for stage in repo_top.glob(pattern):
                if stage.is_dir() and not stage.is_symlink():
                    stages.append(stage)
    except OSError:
        pass
    dirs = (*dirs, *stages)
    for folder in dirs:
        for parent, _, names in os.walk(folder, followlinks=False):
            for name in names:
                add(Path(parent) / name)
    for pid in owners:
        try:
            for fd in Path(f"/proc/{pid}/fd").iterdir():
                try:
                    target = os.readlink(fd)
                except OSError:
                    continue
                if target.startswith("/") and (any(target.startswith(str(d) + "/") for d in dirs)
                                                or (target.startswith(str(repo_top) + "/")
                                                    and target.endswith(" (deleted)"))):
                    add(fd)
        except OSError:
            pass
    return sum(seen.values())


class Meter:
    """Linux interval sampling; not RSS guarantees or a cgroup quota test."""

    def __init__(self, edge):
        self.edge = edge
        self.done = threading.Event()
        self.result = {"samples": 0, "combined_rss_kib": 0, "forge_rss_kib": 0, "nginx_rss_kib": 0,
                       "largest_forge_child_rss_kib": 0, "forge_process_count": 0, "nginx_process_count": 0,
                       "spool_allocated_bytes": 0}
        self.thread = threading.Thread(target=self.worker, daemon=True)

    def sample(self):
        children, values_by_pid = _snapshot_pids()
        pids = {label: _tree_pids(root, children) for label, root in self.edge.roots.items()}
        rss = {pid: values_by_pid.get(pid) for pid in set.union(*pids.values())}
        usages = {label: sum(rss[pid] or 0 for pid in group) for label, group in pids.items()}
        if rss[self.edge.roots["forge"]] is None or rss[self.edge.roots["nginx"]] is None:
            return
        self.result["samples"] += 1
        values = {label + "_rss_kib": count for label, count in usages.items()}
        values["combined_rss_kib"] = sum(usages.values())
        values.update({label + "_process_count": len(group) for label, group in pids.items()})
        values["largest_forge_child_rss_kib"] = max((rss[pid] or 0 for pid in pids["forge"]
                                                     if pid != self.edge.roots["forge"]), default=0)
        values["spool_allocated_bytes"] = _files_size(self.edge.temp_dirs, rss, self.edge.repo_top)
        for key, value in values.items():
            self.result[key] = max(value, self.result[key])

    def worker(self):
        while not self.done.wait(SAMPLE_SEC):
            self.sample()

    def __enter__(self):
        self.started = time.monotonic()
        self.sample()
        self.idle = {k: v for k, v in self.result.items() if k != "samples"}
        self.thread.start()
        return self

    def __exit__(self, typ, val, tb):
        self.done.set()
        self.thread.join(timeout=3)
        if typ is None:
            require(not self.thread.is_alive(), "RSS metrics sampler failed to stop")
            self.sample()
            self.result["elapsed_s"] = round(time.monotonic() - self.started, 3)
            self.result["idle"] = self.idle
            if self.result["samples"] == 0:
                self.result["unavailable"] = True


def _config_forge(edge, store, principals, redact, mode, family, delta):
    owner, writer, reader, outsider = principals
    login = edge.call("/login", form={"username": owner[0], "password": owner[1]})
    require(login.status == 303, "Owner fixture could not log in")
    cookie = login.session_cookie()
    redact.secret(cookie.split("=", 1)[1])
    csrf = edge.call("/settings", cookie=cookie).csrf()
    redact.secret(csrf)
    large_slugs = (PRIVATE, OVERSIZE) if mode == "branch" and family == "pattern" else (PRIVATE,)
    if delta:
        large_slugs += (DELTA,)
    standard_slugs = (OTHER, COMPAT) if family == "noise" else (OTHER,)
    for slug in (*large_slugs, *standard_slugs):
        require(edge.call("/repos", cookie=cookie, form={"slug": slug, "csrf": csrf}).status == 303,
                "Could not create fixture Git repository")
    if mode == "branch":
        for slug in large_slugs:
            activate = edge.call("/stream/enable", cookie=cookie, form={"slug": slug, "csrf": csrf})
            require(activate.status == 303, "Could not explicitly activate the new empty repository")
    store.add_user(*writer, "writer")
    store.add_user(*reader, "reader")
    store.add_user(*outsider, "writer")
    store.grant(PRIVATE, writer[0], "contributor")
    store.grant(PRIVATE, reader[0], "viewer")
    store.grant(OTHER, outsider[0], "contributor")
    writer_id, writer_secret = store.issue_pat(writer[0], PRIVATE, "write", 1, "Fixture bulk writer")
    _, reader_secret = store.issue_pat(reader[0], PRIVATE, "read", 1, "Fixture bulk reader")
    _, outsider_secret = store.issue_pat(outsider[0], OTHER, "write", 1, "Other repository only")
    tokens = ((writer[0], writer_secret), (reader[0], reader_secret), (outsider[0], outsider_secret))
    for credential in tokens:
        redact.account(credential)
    return (*tokens, writer_id, cookie, csrf)


def _assert_blob(client, workspace, path, size, digest):
    require(not (workspace / ".gitattributes").exists(), "Fixture contains unexpected Git LFS attributes")
    require((workspace / path).stat().st_size == size and _sha(workspace / path) == digest,
            "Working-tree file size or SHA-256 disagrees with source")
    require(client.cmd(workspace, "cat-file", "-t", "HEAD:" + path).stdout.strip() == b"blob" and
            client.cmd(workspace, "cat-file", "-s", "HEAD:" + path).stdout.strip() == str(size).encode(),
            "Committed ordinary Git blob type/size disagrees (possible pointer)")
    require(client.cmd(workspace, "check-attr", "filter", "--", path).stdout.strip().endswith(b": unspecified"),
            "Asset has a custom content filter")
    client.cmd(workspace, "fsck", "--strict")


def _ordinary_compat(work, client, edge, owner, fixed_length, peaks):
    source = work / "compat-source"
    source.mkdir(mode=0o700)
    client.cmd(source, "init", "--object-format=sha1", "-b", "main", "-q")
    asset = "legacy.bin"
    digest = make_blob(source / asset, 2, "noise")
    tip = client.commit(source, "Normal 2 MiB ordinary Git push, no per-repo pilot")
    start = len(edge.access_rows())
    with Meter(edge) as meter:
        client.push(source, edge, owner, slug=COMPAT)
    peaks["unflagged_2m_push"] = meter.result
    wire = edge.assert_access(start, "POST", COMPAT, "git-receive-pack", 200)
    peaks["unflagged_2m_push"]["http"] = wire
    require(wire["request_bytes"] >= 2 * MIB and (fixed_length or wire["transfer_encoding"] == "chunked"),
            "Unflagged repo compatibility did not exercise a real 2 MiB ordinary transfer")
    require(client.remote(work, edge, owner, COMPAT) == tip, "Unflagged 2 MiB stock Git push returned wrong ref")
    with Meter(edge) as meter:
        client.cmd(work, "clone", "--branch", WIRE_BRANCH, edge.url(COMPAT), "compat-clone", account=owner)
    peaks["unflagged_2m_clone"] = meter.result
    require(client.tip(work / "compat-clone") == tip, "Unflagged 2 MiB stock Git clone returned wrong ref")
    _assert_blob(client, work / "compat-clone", asset, 2 * MIB, digest)
    print("PASS unflagged repo: actual default 2 MiB ordinary HTTPS push/clone/strict fsck"
          if not fixed_length else "PASS unflagged repo: actual fixed-length 2 MiB ordinary HTTPS push/clone/strict fsck")


def _delta_acceptance(work, client, edge, owner):
    source = work / "delta-source"
    source.mkdir(mode=0o700)
    client.cmd(source, "init", "--object-format=sha1", "-b", "main", "-q")
    (source / "readme").write_text("Independent stock-Git delta compatibility fixture.\n")
    base = client.commit(source, "Small baseline for delta compatibility")
    client.push(source, edge, owner, slug=DELTA)
    original = random.Random(140203).randbytes(256 * 1024)
    changed = original[:4096] + b"supported as full object" + original[4096 + 24:]
    for folder, contents in (("former", original), ("latter", changed)):
        (source / folder).mkdir()
        (source / folder / "specimen.bin").write_bytes(contents)
    candidate = client.commit(source, "Two similar ordinary binary blobs; stock Git chooses delta")
    response = client.push(source, edge, owner, slug=DELTA, expected=False)
    require(b"PACK deltas are not supported" in response.stderr,
            "Ordinary Git-generated delta did not receive the explicit documented refusal")
    require(client.remote(work, edge, owner, DELTA) == base, "Ref moved after ordinary Git delta refusal")
    client.push(source, edge, owner, slug=DELTA, full=True)
    require(client.remote(work, edge, owner, DELTA) == candidate, "Same commit with full pack was not accepted")
    client.cmd(work, "clone", "--branch", WIRE_BRANCH, edge.url(DELTA), "delta-clone", account=owner)
    clone = work / "delta-clone"
    require(client.tip(clone) == candidate, "Full-pack retry clone returned wrong ref")
    for folder, contents in (("former", original), ("latter", changed)):
        _assert_blob(client, clone, folder + "/specimen.bin", len(contents), hashlib.sha256(contents).hexdigest())
    print("PASS stock Git-generated delta refused; unchanged ref and same commit accepted on full-pack retry")


def _phase(mode, app, nginx, work, mib, family, fixed_length, delta=False):
    from forge_auth import Store

    work.mkdir(mode=0o700)
    root = work / "forge"
    root.mkdir(mode=0o700)
    source = work / "source"
    source.mkdir(mode=0o700)
    principals = tuple((name, secrets.token_urlsafe(27))
                       for name in ("fixture-owner", "fixture-writer", "fixture-reader", "fixture-outsider"))
    owner, _, _, outsider = principals
    redact = Redactor()
    for account in principals:
        redact.account(account)
    store = Store(root / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redact, fixed_length)
    client.cmd(source, "init", "--object-format=sha1", "-b", "main", "-q")
    client.cmd(source, "config", "gc.auto", "0")
    (source / "README.md").write_text("Isolated, ordinary Git binary specimen.\n")
    base = client.commit(source, "Baseline small ordinary Git commit")
    report = {"fixture": f"{mib}MiB-{family}", "stock_git": client.cmd(work, "--version").stdout.decode().strip(),
              "case_stats": {}, "stock_default_push": not fixed_length}
    peaks = report["case_stats"]
    path = "specimen.bin"
    with serve(work / "edge", root, app, nginx, cert, key, mode) as edge:
        writer_pat, reader_pat, other_pat, write_id, cookie, csrf = _config_forge(
            edge, store, principals, redact, mode, family, delta)
        client.push(source, edge, owner, slug=OTHER)
        if family == "noise":
            _ordinary_compat(work, client, edge, owner, fixed_length, peaks)
        client.push(source, edge, writer_pat)
        if delta:
            _delta_acceptance(work, client, edge, owner)
        if mode == "branch":
            nonempty = edge.call("/stream/enable", cookie=cookie, form={"slug": OTHER, "csrf": csrf})
            require(nonempty.status in (400, 409), "Branch pilot accepted activation on non-empty unflagged repo")
            require(client.remote(work, edge, other_pat, OTHER) == base, "Activation rejection changed unrelated ref")
        require(client.remote(work, edge, reader_pat) == base, "Read PAT cannot see baseline")
        require(client.remote(work, edge, other_pat, OTHER) == base, "Other repo unexpectedly missing before test")
        client.cmd(work, "clone", "--branch", WIRE_BRANCH, edge.url(PRIVATE), "fetch-client", account=reader_pat)
        fetched = work / "fetch-client"
        require(client.tip(fetched) == base, "Authorized ordinary clone did not match baseline")
        require(edge.call(f"/git/{PRIVATE}.git/info/refs?service=git-receive-pack", account=reader_pat).status == 403,
                "Read PAT was allowed to discover write service")
        for account, slug in ((reader_pat, OTHER), (writer_pat, OTHER), (other_pat, PRIVATE), (outsider, PRIVATE)):
            response = edge.call(f"/git/{slug}.git/info/refs?service=git-upload-pack", account=account)
            require(response.status in (401, 403, 404) and base not in response.body,
                    "Unauthorized identity got repository advertisement or a tip")
            denied = client.cmd(work, "ls-remote", edge.url(slug), account=account, allowed=None)
            require(denied.returncode != 0 and not denied.stdout, "Stock Git accepted an unauthorized repository")

        digest = make_blob(source / path, mib, family)
        candidate = client.commit(source, f"Synthetic {mib} MiB {family} ordinary binary")
        _assert_blob(client, source, path, mib * MIB, digest)
        require(client.tip(source, "HEAD^") == base, "Large candidate is not a fast-forward of advertised HEAD")
        before = len(edge.access_rows())
        with Meter(edge) as meter:
            client.push(source, edge, writer_pat, expected=(mode == "branch"))
        peaks["push"] = meter.result
        status = 200 if mode == "branch" or family == "pattern" else 413
        peaks["push"]["http"] = edge.assert_access(before, "POST", PRIVATE, "git-receive-pack", status)
        if family == "noise" and not fixed_length and mode == "branch":
            wire = peaks["push"]["http"]
            require(wire["transfer_encoding"] == "chunked" and wire["request_bytes"] >= 24 * MIB,
                    "Uncompressed workload did not use the actual default chunked Git HTTPS push")
        if mode == "disabled":
            require(client.remote(work, edge, reader_pat) == base, "Old-size refusal changed selected ref")
            print(f"PASS control: ordinary {mib} MiB {family}; HTTP {status}, push refused, tip unchanged")
            current = base
        else:
            current = candidate
            require(client.remote(work, edge, reader_pat) == current, "Accepted ordinary push did not publish exact ref")
            # The same ordinary payload cannot enter a sibling unflagged repo,
            # even though its separate PAT has writer rights and the edge has
            # branch-pilot routing enabled globally.
            client.push(source, edge, other_pat, slug=OTHER, expected=False)
            require(client.remote(work, edge, other_pat, OTHER) == base, "Unflagged sibling accepted large ordinary Git")
            client.push(source, edge, writer_pat, branch="not-enabled", expected=False)
            require(not client.cmd(work, "ls-remote", "--refs", edge.url(PRIVATE), "refs/heads/not-enabled",
                                   account=reader_pat).stdout, "New unsupported branch escaped main-only policy")
            within = len(edge.access_rows())
            with Meter(edge) as meter:
                client.cmd(fetched, "fetch", edge.url(PRIVATE), REF, account=reader_pat)
            peaks["fetch"] = meter.result
            meter.result["http"] = edge.assert_access(within, "POST", PRIVATE, "git-upload-pack", 200)
            require(client.tip(fetched, "FETCH_HEAD") == current, "Ordinary fetch returned wrong ref")
            client.cmd(fetched, "merge", "--ff-only", "FETCH_HEAD")
            _assert_blob(client, fetched, path, mib * MIB, digest)
            within = len(edge.access_rows())
            with Meter(edge) as meter:
                client.cmd(work, "clone", "--branch", WIRE_BRANCH, edge.url(PRIVATE), "clone", account=reader_pat)
            peaks["clone"] = meter.result
            meter.result["http"] = edge.assert_access(within, "POST", PRIVATE, "git-upload-pack", 200)
            require(client.tip(work / "clone") == current, "Fresh clone returned wrong ref")
            _assert_blob(client, work / "clone", path, mib * MIB, digest)
            print(f"PASS ordinary Git push + fetch + clone + strict fsck: {mib} MiB {family}, SHA-256 {digest}")

            (source / "README.md").write_text("Isolated Git specimen with a subsequent small change.\n")
            descendant = client.commit(source, "Small fast-forward on top of the large binary")
            require(client.tip(source, "HEAD^") == current, "Small descendant is not built from accepted binary history")
            client.push(source, edge, writer_pat)
            require(client.remote(work, edge, reader_pat) == descendant, "Small descendant was not advertised")
            current = descendant

            # Isolate object-size policy from cumulative graph limits. In a
            # second, explicitly active repository, the rejected history is
            # only baseline + one full non-delta 33 MiB ordinary Git blob.
            if family == "pattern":
                client.cmd(source, "switch", "--detach", base.decode())
                client.push(source, edge, owner, slug=OVERSIZE)
                oversize_digest = make_blob(source / path, 33, "pattern")
                oversize = client.commit(source, "Normal Git blob outside the supported decoded object size")
                _assert_blob(client, source, path, 33 * MIB, oversize_digest)
                require(client.tip(source, "HEAD^") == base and oversize != base, "Oversize test is not a valid new FF")
                before = len(edge.access_rows())
                client.push(source, edge, owner, slug=OVERSIZE, expected=False, full=True)
                offer = edge.assert_access(before, "POST", OVERSIZE, "git-receive-pack", 200)
                require(offer["request_bytes"] < 2 * MIB, "Oversize test did not isolate decoded object vs. wire limit")
                require(client.remote(work, edge, owner, OVERSIZE) == base, "Ref moved after oversized object refusal")
                client.cmd(source, "switch", "main")
                print("PASS ordinary 33 MiB full blob refused without advancing ref; viable wire size and graph under limit")

            # Valid fast-forward waiting for credentials, not a simultaneous
            # malformed/oversize/unrelated-ref refusal.
            (source / "denied.txt").write_text("Valid but unauthorized follow-up.\n")
            pending = client.commit(source, "Valid but unauthorized follow-up")
            require(client.tip(source, "HEAD^") == current and pending != current,
                    "Credential negative fixture is not a valid forward update")

        client.push(source, edge, reader_pat, expected=False)
        require(store.revoke_pat(writer_pat[0], write_id), "Write PAT revoked no record")
        client.push(source, edge, writer_pat, expected=False)
        require(client.remote(work, edge, reader_pat) == current, "Ref moved after limited or revoked identity push")
        require(client.remote(work, edge, other_pat, OTHER) == base, "Private repo update changed unrelated repo's ref")
        edge.assert_clean(redact)
    if mode == "branch":
        with serve(work / "edge-disabled", root, app, nginx, cert, key, "disabled") as edge:
            denied = edge.call(f"/git/{PRIVATE}.git/info/refs?service=git-upload-pack", account=reader_pat)
            require(denied.status == 503 and current not in denied.body,
                    "Disabled feature unexpectedly advertised a large-mode repo")
            require(client.remote(work, edge, other_pat, OTHER) == base, "Pausing pilot broke unrelated ordinary repo")
            edge.assert_clean(redact)
    with serve(work / "edge-restart", root, app, nginx, cert, key, mode) as edge:
        require(client.remote(work, edge, reader_pat) == current, "Per-repo read PAT or selected ref lost across restart")
        require(edge.call(f"/git/{PRIVATE}.git/info/refs?service=git-receive-pack", account=writer_pat).status == 401,
                "Revoked write PAT became usable after restart")
        with Meter(edge) as meter:
            client.cmd(work, "clone", "--branch", WIRE_BRANCH, edge.url(PRIVATE), "after-restart", account=reader_pat)
        peaks["restart_clone"] = meter.result
        cloned = work / "after-restart"
        require(client.tip(cloned) == current, "Post-restart clone returned wrong ref")
        if mode == "branch":
            _assert_blob(client, cloned, path, mib * MIB, digest)
        else:
            require(not (cloned / path).exists(), "Old control unexpectedly had a large Git blob after restart")
            client.cmd(cloned, "fsck", "--strict")
        edge.assert_clean(redact)
    if mode == "branch":
        bare = root / "repos" / (PRIVATE + ".git")
        require(client.cmd(work, "--git-dir", str(bare), "rev-parse", "HEAD").stdout.strip() == current,
                "Subsequent offline bare Git check disagrees with advertised HEAD")
        client.cmd(work, "--git-dir", str(bare), "fsck", "--strict")
        require(not list((root / "repos").glob(".rattle-quarantine-*"))
                and not list((root / "repos").glob("*.git/.rattle-quarantine-*")),
                "Closed transfer unexpectedly retained a temporary stage")
    print("PASS scoped read/write/outsider/other-repo identities, revoked token and unchanged expected ref after restart")
    print("PASS no credential exposed in Git output or Nginx/Forge logs; no Git LFS requests or commands")
    return report


def _qemu_checkout(original, shadow, emulator):
    """Reuse the packaged guest-launch script from a disposable checkout."""
    shutil.copytree(original, shadow, ignore=shutil.ignore_patterns("__pycache__", ".git"))
    guest = shadow / "guest"
    guest.mkdir(mode=0o700, exist_ok=True)
    (guest / "qemu-x86_64").symlink_to(emulator)
    for name in ("rv-core", "rv-pack", "rv-indexpack", "rv-blobstream", "rv-deltastream"):
        normal = shadow / name
        if normal.is_file():
            normal.rename(guest / name)
            os.link(shadow / "rv-arm-launch.sh", normal)
    return shadow


def _filesystem_type(directory):
    try:
        table = Path("/proc/self/mountinfo").read_text()
        entries = [line.split(" - ", 1) for line in table.splitlines()]
        hits = [(left.split()[4], right.split()[0]) for left, right in entries
                if Path(left.split()[4]) in (directory, *directory.parents)]
        return max(hits, key=lambda value: len(value[0]))[1] if hits else None
    except (OSError, ValueError, IndexError):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=HERE)
    parser.add_argument("--mode", choices=("disabled", "branch"), default="branch")
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--json", type=Path)
    parser.add_argument("--work-root", type=Path,
                        help="Base for a disposable fixture, preferably disk-backed; default OS temp directory")
    parser.add_argument("--qemu", type=Path, help="Adapt actual native guests through local qemu-x86_64")
    parser.add_argument("--fixed-length", action="store_true",
                        help="Set finite stock Git client http.postBuffer=64 MiB if testing Content-Length explicitly")
    parser.add_argument("--case", choices=("noise", "pattern"), help="Select one synthetic corpus")
    parser.add_argument("--include-delta", action="store_true", help="Add an independent real Git default-delta/full-pack retry")
    args = parser.parse_args()
    if args.include_delta and args.mode != "branch":
        parser.error("--include-delta applies only to --mode branch")
    app, nginx = args.app.resolve(strict=True), args.nginx.resolve(strict=True)
    require((app / "forge_server.py").is_file() and nginx.is_file(), "Missing local app or Nginx")
    # App only when importing live runtime modules; the server itself is a child
    # process launched from the target checkout, not a local fake or test stub.
    originals = {name: _sha(app / name) for name in (
        "forge_server.py", "forge_large_http.py", "forge_large_graph.py", "forge_large_objects.py",
        "forge_large_mode.py", "nginx-forge.conf", "nginx-stream014.conf", "rv-blobstream",
    ) if (app / name).is_file()}
    parent = args.work_root.resolve(strict=True) if args.work_root else None
    with tempfile.TemporaryDirectory(prefix="rv-large-git014-", dir=parent) as work:
        workspace = Path(work)
        if args.qemu:
            app = _qemu_checkout(app, workspace / "app-guest", args.qemu.resolve(strict=True))
        sys.path.insert(0, str(app))
        report = {"mode": args.mode, "sample_interval_s": SAMPLE_SEC, "transport": "stock Git HTTPS via local Nginx",
                  "fixture_filesystem_type": _filesystem_type(workspace), "selected_source_sha256": originals,
                  "execution": "x86-64 Linux guest binaries running through qemu-x86_64; not a physical ARM host"
                               if args.qemu else "native guest binaries on this host",
                  "note": "non-concurrent /proc VmRSS samples; assigned temporary dirs (disk allocation); "
                          "excludes client, file cache, other disks and unsampled peaks; tmpfs blocks may consume RAM "
                          "outside process RSS; shared pages may be counted twice",
                  "cases": [_phase(args.mode, app, nginx, workspace / family, mib, family, args.fixed_length,
                                   delta=args.include_delta and family == (args.case or "noise"))
                            for mib, family in ((24, "noise"), (32, "pattern")) if not args.case or args.case == family]}
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
