"""Local Forge 0.12 stock Git LFS transfer rehearsal behind real Nginx HTTPS.

    RV_TEST_NGINX=/path/to/nginx python3 -B test_lfs_roundtrip.py

All repositories, credentials, data, certificates and ingress listeners are
synthetic and temporary. Server runtime uses the shipped Forge and Nginx origin
configuration; stock Git and Git LFS act only as independent external clients.

The failed-transfer case checks normal Git LFS pre-push behavior. It does NOT
claim the Git ref and LFS data operations are atomic across protocols: a client
can encounter or introduce a Git pointer whose LFS object is missing. Git refs
are not advertised as proof that all the pointed-to LFS objects are available.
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
import subprocess as sp
import tempfile
import threading
import time
from urllib.parse import urlencode, urlsplit

from forge_auth import Store
from test_forge_roundtrip import Response, require


HERE = Path(__file__).resolve().parent
HOST = "forge.example.invalid"
REPO = "lfs-assembly"
OTHER = "other-catalog"
BIG_PATH = "assembly.cad"
BIG_BYTES = 40 * 1024 * 1024
BAD_PATH = "interrupted.cad"
BAD_DATA = b"Synthetic transfer interrupted at the local HTTPS edge.\n" * 1024
BAD_HASH = hashlib.sha256(BAD_DATA).hexdigest()
NEW_PATH = "tooling.cad"
NEW_DATA = b"Synthetic later version stored by Git LFS.\n" * 1024
ORPHAN_PATH = "orphan.cad"
ORPHAN_DATA = b"This valid LFS object has no reachable Git pointer in the fixture.\n" * 64
MEDIA = "application/vnd.git-lfs+json"
PAT = re.compile(rb"rvp_[A-Za-z0-9_-]{43}")


def _basic(account):
    return "Basic " + base64.b64encode(":".join(account).encode()).decode("ascii")


def _pointer(digest, size):
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{digest}\nsize {size}\n".encode("ascii")


def _sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _fixture_file(path):
    # Deterministic incompressible bytes, one MiB at a time; don't retain the
    # 40 MiB file in Python memory or accidentally weaken the Git pack limit.
    generator = random.Random(120340)
    digest = hashlib.sha256()
    with path.open("wb") as stream:
        for _ in range(40):
            chunk = generator.randbytes(1024 * 1024)
            digest.update(chunk)
            stream.write(chunk)
    return digest.hexdigest()


class Git:
    def __init__(self, work, cert):
        self.askpass = work / "askpass"
        self.askpass.write_text("""#!/bin/sh
case "$1" in
  *sername*) printf '%s\\n' "$RV_FIXTURE_USERNAME" ;;
  *assword*) printf '%s\\n' "$RV_FIXTURE_PASSWORD" ;;
  *) exit 1 ;;
esac
""")
        self.askpass.chmod(0o700)
        home = work / "home"
        home.mkdir(mode=0o700)
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("GIT_", "CURL_", "GCM_")) and not key.upper().endswith("_PROXY")}
        self.env.update(HOME=str(home), XDG_CONFIG_HOME=str(home), LC_ALL="C", GIT_CONFIG_NOSYSTEM="1",
                        GIT_CONFIG_GLOBAL=str(home / ".gitconfig"), GIT_TERMINAL_PROMPT="0", GIT_ASKPASS=str(self.askpass),
                        GIT_SSL_CAINFO=str(cert), SSL_CERT_FILE=str(cert))
        self.run(work, "config", "--global", "http.sslCAInfo", str(cert))
        self.run(work, "config", "--global", "lfs.concurrenttransfers", "1")
        self.run(work, "config", "--global", "lfs.transfer.maxretries", "1")
        self.run(work, "config", "--global", "lfs.transfer.maxretrydelay", "1")
        self.run(work, "lfs", "install", "--skip-repo")

    def run(self, cwd, *args, account=None, skip_smudge=False, fails=False, plain_git=False):
        env = self.env.copy()
        if plain_git:
            env["GIT_CONFIG_GLOBAL"] = os.devnull
        if account:
            env.update(RV_FIXTURE_USERNAME=account[0], RV_FIXTURE_PASSWORD=account[1],
                       GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                       GIT_CONFIG_VALUE_0="Authorization: " + _basic(account))
        if skip_smudge:
            env["GIT_LFS_SKIP_SMUDGE"] = "1"
        result = sp.run(["git", *args], cwd=cwd, env=env, capture_output=True, timeout=100)
        label = " ".join(args[:2]) if args[0] == "lfs" else args[0]
        if bool(result.returncode) is not fails:
            # Never include arbitrary server responses or Git credentials in a
            # failed assertion. Only report recognizable diagnostic categories.
            seen = tuple(value.decode() for value in (
                b"413", b"501", b"403", b"404", b"401", b"x509", b"authentication", b"LFS", b"pre-push",
            ) if value in result.stderr)
            raise AssertionError(f"Stock Git {label}: exit={result.returncode} unexpected; signals={seen}")
        return result.stdout.strip()

    def commit(self, cwd, title, *, plain_git=False):
        self.run(cwd, "add", "-A", plain_git=plain_git)
        self.run(cwd, "-c", "user.name=Forge LFS Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", title, plain_git=plain_git)
        return self.run(cwd, "rev-parse", "HEAD", plain_git=plain_git)


def _free_port():
    with socket.socket() as test:
        test.bind(("127.0.0.1", 0))
        return test.getsockname()[1]


def certpair(work):
    cert, key = work / "localhost.pem", work / "localhost.key"
    sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-out", str(cert),
            "-keyout", str(key)], check=True, capture_output=True, timeout=15)
    return cert, key


class Ingress:
    def __init__(self, origin, cert, access, error):
        self.origin = origin
        self.port = urlsplit(origin).port
        self.tls = ssl.create_default_context(cafile=str(cert))
        self.access = access
        self.error = error

    def url(self, slug):
        return self.origin + f"/git/{slug}.git"

    def call(self, path, *, account=None, cookie=None, form=None, method=None, body=None, headers=None):
        h = dict(headers or {})
        if account:
            h["Authorization"] = _basic(account)
        if cookie:
            h["Cookie"] = cookie
        if form is not None:
            assert body is None and method is None
            method = "POST"
            body = urlencode(form).encode("ascii")
            h.update({"Origin": self.origin, "Content-Type": "application/x-www-form-urlencoded"})
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=15, context=self.tls)
        try:
            conn.request(method or "GET", path, body=body, headers=h)
            with conn.getresponse() as r:
                return Response(r.status, r.headers, r.read(1_000_001))
        finally:
            conn.close()

    def batch(self, slug, operation, digest, size, account=None):
        return self.call(f"/git/{slug}.git/info/lfs/objects/batch", account=account, method="POST",
                         headers={"Content-Type": MEDIA, "Accept": MEDIA}, body=json.dumps({
                             "operation": operation, "transfers": ["basic"],
                             "objects": [{"oid": digest, "size": size}],
                         }).encode("ascii"))

    def download_action(self, reply, digest):
        require(reply.status == 200 and reply.headers.get("Content-Type", "").startswith(MEDIA),
                "LFS batch download did not succeed")
        value = json.loads(reply.body)
        require(value.get("transfer", "basic") == "basic", "LFS did not negotiate the Basic transfer adapter")
        require(len(value["objects"]) == 1 and value["objects"][0]["oid"] == digest, "Batch changed the SHA-256 OID")
        act = value["objects"][0]["actions"]["download"]
        href = urlsplit(act["href"])
        require(f"{href.scheme}://{href.netloc}" == self.origin and not href.username and not href.query and not href.fragment,
                "LFS action escaped the configured HTTPS host or embedded a credential in its URL")
        return href.path, act.get("header", {})


@contextlib.contextmanager
def running(work, root, nginx, cert, key, *, lfs=None, block_fixture_put=False, stream_enabled=False, delta_enabled=False, branch_enabled=False, thin_enabled=False):
    import forge_server
    import pilot

    outside, inside = _free_port(), _free_port()
    while inside == outside:
        inside = _free_port()
    edge = f"https://127.0.0.1:{outside}"
    server = forge_server.make_server(root, ("127.0.0.1", 0), edge, lfs=lfs, stream_enabled=stream_enabled, delta_enabled=delta_enabled, branch_enabled=branch_enabled, thin_enabled=thin_enabled)
    # Exactly the shipped Forge origin with fixture-only listener/upstream port
    # substitutions. The first server models Dokploy's external TLS edge and
    # does not replace the Forge or LFS application upstream.
    original = pilot.forge_edge_config(lfs=lfs is not None,stream_enabled=stream_enabled)
    original = original.replace("listen 8081", f"listen 127.0.0.1:{inside}")
    original = original.replace("127.0.0.1:8083", f"127.0.0.1:{server.server_address[1]}")
    drop = f'''map_hash_bucket_size 256;
    map "$request_method:$uri" $rv_fixture_block {{
      default 0; "PUT:/git/{REPO}.git/info/lfs/objects/{BAD_HASH}" 1;
    }}''' if block_fixture_put else ""
    guard = "if ($rv_fixture_block) { return 413; }" if block_fixture_put else ""
    log = work / "http.log"
    diagnostics = work / "nginx.log"
    config = work / "nginx.conf"
    config.write_text(f'''worker_processes 1;
pid {work}/nginx.pid;
error_log stderr warn;
events {{ worker_connections 64; }}
http {{
    access_log off;
    log_format rv_fixture '$request_method $uri $status';
    client_body_temp_path {work}/client;
    proxy_temp_path {work}/proxy;
    fastcgi_temp_path {work}/fastcgi;
    uwsgi_temp_path {work}/uwsgi;
    scgi_temp_path {work}/scgi;
    {drop}
    server {{
        listen 127.0.0.1:{outside} ssl;
        server_name 127.0.0.1;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        access_log {log} rv_fixture;
        client_max_body_size 65m;
        {guard}
        location / {{
            proxy_request_buffering off;
            proxy_buffering off;
            proxy_pass http://127.0.0.1:{inside};
            proxy_http_version 1.1;
            proxy_set_header Host {HOST};
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header Connection close;
        }}
    }}
    {original}
}}
''')
    tester = Ingress(edge, cert, log, diagnostics)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        with diagnostics.open("wb") as stream:
            proc = sp.Popen([str(nginx), "-p", str(work) + "/", "-c", str(config), "-g", "daemon off;"],
                            stdout=stream, stderr=stream)
            try:
                limit = time.monotonic() + 15
                while time.monotonic() < limit:
                    require(proc.poll() is None, "Fixture Nginx startup failed")
                    try:
                        if tester.call("/").status == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(0.05)
                else:
                    raise AssertionError("Fixture HTTPS edge did not start")
                yield tester
            finally:
                proc.terminate()
                proc.wait(timeout=10)
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def _log_in(edge, account):
    reply = edge.call("/login", form=dict(zip(("username", "password"), account)))
    require(reply.status == 303, "Forge fixture login failed")
    return reply.session_cookie()


def _issue(edge, cookie, slug, scope, label):
    csrf = edge.call("/tokens", cookie=cookie).csrf()
    issue = edge.call("/tokens/issue", cookie=cookie, form={
        "csrf": csrf, "slug": slug, "scope": scope, "days": "1", "label": label,
    })
    value = PAT.findall(issue.body)
    require(issue.status == 200 and len(value) == 1, "Could not issue a real fixture Git PAT")
    from test_forge_roundtrip import FormFields
    ids = set(FormFields(edge.call("/tokens", cookie=cookie).body).values("id"))
    require(len(ids) == 1, "Unexpected fixture token index cardinality")
    return value[0].decode("ascii"), ids.pop(), csrf


def _advert(work, client, edge, account, slug=REPO):
    result = client.run(work, "ls-remote", edge.url(slug), "refs/heads/main", account=account).split()
    require(len(result) == 2 and result[1] == b"refs/heads/main", "Existing Git main advertised incorrectly")
    return result[0]


def _absent_or_denied(reply):
    if reply.status in (401, 403, 404):
        return True
    if reply.status != 200:
        return False
    try:
        objects = json.loads(reply.body)["objects"]
        return bool(objects) and all("actions" not in obj and obj.get("error", {}).get("code") in (401, 403, 404)
                                     for obj in objects)
    except (ValueError, KeyError, TypeError):
        return False


def _get_small_asset(edge, slug, account, digest, body):
    path, headers = edge.download_action(edge.batch(slug, "download", digest, len(body), account), digest)
    require(path == f"/git/{slug}.git/info/lfs/objects/{digest}", "LFS returned an action targeting a different repository")
    auth_headers = dict(headers)
    auth_headers.setdefault("Authorization", _basic(account))
    reply = edge.call(path, headers=auth_headers)
    require(reply.status == 200 and reply.body == body, "LFS object did not return its exact stored bytes")


def _same_oid(work, client, edge, store, source, a_tip, writer, reader):
    digest = hashlib.sha256(NEW_DATA).hexdigest()
    canonical = client.run(source, "show", a_tip.decode() + ":" + NEW_PATH) + b"\n"
    require(canonical == _pointer(digest, len(NEW_DATA)), "A does not have the canonical LFS pointer")
    _get_small_asset(edge, REPO, reader, digest, NEW_DATA)

    # Simulate a normal Git client with no LFS installation configured. The
    # server deliberately treats the text pointer as an ordinary Git blob.
    # No LFS object is sent in this step; the second repo must not see A's one.
    client.run(work, "clone", edge.url(OTHER), "other-writer", account=writer, plain_git=True)
    target = work / "other-writer"
    require(not (target / ".git" / "hooks" / "pre-push").exists(), "Pointer-only fixture unexpectedly has a pre-push hook")
    (target / NEW_PATH).write_bytes(canonical)
    b_tip = client.commit(target, "Same canonical pointer, no LFS object in this repository yet", plain_git=True)
    require(client.run(target, "show", "HEAD:" + NEW_PATH) + b"\n" == canonical,
            "B Git pointer bytes differ from A")
    client.run(target, "push", "origin", "main", account=writer, plain_git=True)
    require(_advert(work, client, edge, reader, OTHER) == b_tip, "B's Git pointer ref did not publish")
    missing = edge.batch(OTHER, "download", digest, len(NEW_DATA), reader)
    require(missing.status == 200 and json.loads(missing.body)["objects"][0].get("error", {}).get("code") == 404,
            "B reader was denied the whole repository or could see A's object")
    client.run(work, "clone", edge.url(OTHER), "other-missing-smudge", account=reader, fails=True)
    client.run(work, "clone", edge.url(OTHER), "other-pointer-only", account=reader, skip_smudge=True)
    require((work / "other-pointer-only" / NEW_PATH).read_bytes() == canonical,
            "Authorized B client did not receive the bare Git pointer")
    client.run(work / "other-pointer-only", "lfs", "pull", "origin", account=reader, fails=True)

    # Run the stock clean filter on identical real content to populate B's
    # independent local LFS cache. It produces the same tracked Git pointer.
    (target / NEW_PATH).write_bytes(NEW_DATA)
    client.run(target, "add", NEW_PATH)
    require(not client.run(target, "status", "--porcelain"), "Actual B bytes changed its already-published pointer")
    client.run(target, "lfs", "push", "--object-id", "origin", digest, account=writer)
    require(_advert(work, client, edge, reader, OTHER) == b_tip, "Explicit B LFS upload moved a Git ref")
    _get_small_asset(edge, OTHER, reader, digest, NEW_DATA)
    with store.open(REPO, digest) as (left, left_size), store.open(OTHER, digest) as (right, right_size):
        a, b = os.fstat(left.fileno()), os.fstat(right.fileno())
        require(left_size == right_size == len(NEW_DATA) and left.read() == right.read() == NEW_DATA,
                "A/B store bytes differ after explicit upload")
        require(a.st_dev == b.st_dev and a.st_ino != b.st_ino and a.st_nlink == b.st_nlink == 1,
                "Same OID is not independently stored per repository")
    client.run(work, "clone", edge.url(OTHER), "other-materialized", account=reader)
    require((work / "other-materialized" / NEW_PATH).read_bytes() == NEW_DATA,
            "B clone still could not hydrate after its own explicit upload")
    return b_tip


def _retained_orphan(work, client, edge, source, base, expected, writer, reader):
    digest = hashlib.sha256(ORPHAN_DATA).hexdigest()
    # Valid upload first; a later nonlinear Git update against this disposable
    # repo is independently rejected. Forge does not roll back this object.
    client.run(source, "switch", "-c", "fixture-orphan", base.decode(), skip_smudge=True)
    (source / ORPHAN_PATH).write_bytes(ORPHAN_DATA)
    local = client.commit(source, "Local divergent fixture with a valid LFS object")
    require(client.run(source, "show", local.decode() + ":" + ORPHAN_PATH) + b"\n" ==
            _pointer(digest, len(ORPHAN_DATA)), "Orphan fixture doesn't refer to its uploaded LFS object")
    before = client.run(work, "ls-remote", "--heads", edge.url(REPO), account=reader)
    require(before.split() == [expected, b"refs/heads/main"], "Unexpected branch before rejected fixture update")
    client.run(source, "lfs", "push", "--object-id", "origin", digest, account=writer)
    _get_small_asset(edge, REPO, reader, digest, ORPHAN_DATA)
    receive = f"POST /git/{REPO}.git/git-receive-pack ".encode()
    seen = edge.access.read_bytes().count(receive)
    client.run(source, "push", "--force", "origin", "fixture-orphan:main", account=writer, fails=True)
    require(edge.access.read_bytes().count(receive) > seen, "Ref rejection was local-only, not a received Git update")
    require(client.run(work, "ls-remote", "--heads", edge.url(REPO), account=reader) == before,
            "Rejected nonlinear Git update changed remote branch refs")
    _get_small_asset(edge, REPO, reader, digest, ORPHAN_DATA)
    return digest


def _lfs_store(path, forge, policy):
    from forge_lfs_boot import prepare
    from forge_lfs_store import LFSStore
    return LFSStore(prepare(path, forge, policy))


def _browser(edge, owner, reader, digest, chromium, screenshots):
    from playwright.sync_api import expect, sync_playwright
    from test_v09_browser import post

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=chromium,
                                     args=["--disable-dev-shm-usage"])
        try:
            for name, profile, account in (
                ("desktop", {"viewport": {"width": 1440, "height": 900}, "color_scheme": "dark"}, owner),
                ("mobile", {"viewport": {"width": 390, "height": 664}, "color_scheme": "light",
                            "device_scale_factor": 2, "is_mobile": True, "has_touch": True}, reader),
            ):
                context = browser.new_context(**profile, ignore_https_errors=True)
                page = context.new_page()
                page.goto(edge.origin + "/")
                login = page.locator('form[action="/login"]')
                login.locator('input[name="username"]').fill(account[0])
                login.locator('input[name="password"]').fill(account[1])
                post(page, edge.origin, "/login", login.locator('button[type="submit"]'))
                expect(page.locator('form.global-search input[name="q"]:visible')).to_be_visible()
                assert page.goto(edge.origin + f"/r/{REPO}").status == 200
                help_panel = page.locator("details#lfs-help")
                help_panel.locator("summary").click()
                expect(help_panel.get_by_text("git lfs install", exact=True)).to_be_visible()
                tracking = help_panel.locator(".lfs-track")
                assert bool(tracking.count()) == (account == owner), "LFS write instructions broke access context"
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
                if screenshots:
                    page.evaluate("window.scrollTo(0,0)")
                    page.screenshot(path=str(screenshots / f"{name}-lfs-help.png"), full_page=True, animations="disabled")
                page.get_by_role("link", name=BIG_PATH, exact=True).click()
                pointer = page.locator("#lfs-pointer")
                expect(pointer.locator("#lfs-pointer-oid")).to_have_text(digest)
                expect(pointer.locator("#lfs-pointer-size")).to_have_text("41\u202f943\u202f040 байт")
                expect(pointer.get_by_text("git lfs pull", exact=True)).to_be_visible()
                expect(page.locator("pre.source code")).to_contain_text("version https://git-lfs.github.com/spec/v1")
                require(not pointer.locator('a[href*="/info/lfs/"]').count(), "UI exposed a direct binary action")
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
                if screenshots:
                    page.evaluate("window.scrollTo(0,0)")
                    page.screenshot(path=str(screenshots / f"{name}-lfs-pointer.png"), full_page=True, animations="disabled")
                context.close()
        finally:
            browser.close()
    print("PASS: Chromium desktop/mobile LFS help, role-appropriate hint, exact pointer metadata and responsive layout")


def _exercise(nginx, chromium=None, screenshots=None):
    import forge_boot
    with tempfile.TemporaryDirectory(prefix="rv-git-lfs-roundtrip-") as temp, contextlib.ExitStack() as resources:
        work = Path(temp)
        root, lfs_path = work / "forge", work / "lfs"
        root.mkdir(mode=0o700)
        lfs_path.mkdir(mode=0o700)
        owner, writer, reader = (("fixture-owner", secrets.token_urlsafe(27)),
                                 ("fixture-writer", secrets.token_urlsafe(27)),
                                 ("fixture-reader", secrets.token_urlsafe(27)))
        cert, key = certpair(work)
        resources.callback(os.close, forge_boot.prepare(root, cert.read_bytes()))
        db = Store(root / "auth")
        db.bootstrap(*owner)
        db.add_user(*writer, "writer")
        db.add_user(*reader, "reader")
        git = Git(work, cert)
        source = work / "source"
        source.mkdir(mode=0o700)
        git.run(source, "init", "--object-format=sha1", "-b", "main", "-q")
        git.run(source, "lfs", "install", "--local")
        git.run(source, "lfs", "track", "*.cad")
        (source / "README.md").write_text("Fixture only. No user data.\n")
        base = git.commit(source, "Initial ordinary Git commit")
        disabled = work / "disabled"
        disabled.mkdir(mode=0o700)
        with running(disabled, root, nginx, cert, key) as edge:
            admin = _log_in(edge, owner)
            csrf = edge.call("/settings", cookie=admin).csrf()
            for slug in (REPO, OTHER):
                require(edge.call("/repos", cookie=admin, form={"slug": slug, "csrf": csrf}).status == 303,
                        "Could not create fixture repository")
                git.run(source, "push", edge.url(slug), "main", account=owner)
            require(_advert(work, git, edge, owner) == base, "Default disabled app changed ordinary Git")
            require(edge.batch(REPO, "download", "1" * 64, 10, account=owner).status == 404,
                    "LFS API is not opt-in")
            for account, level in ((writer, "contributor"), (reader, "viewer")):
                for slug in (REPO, OTHER):
                    require(edge.call("/access", cookie=admin, form={"csrf": csrf, "slug": slug,
                             "username": account[0], "level": level}).status == 303, "Could not grant fixture ACL")
        data = _lfs_store(lfs_path, root, "fresh")
        enabled = work / "enabled"
        enabled.mkdir(mode=0o700)
        with running(enabled, root, nginx, cert, key, lfs=data, block_fixture_put=True) as edge:
            writer_cookie, reader_cookie = _log_in(edge, writer), _log_in(edge, reader)
            write, writer_id, writer_csrf = _issue(edge, writer_cookie, REPO, "write", "Fixture LFS write")
            read, reader_id, reader_csrf = _issue(edge, reader_cookie, REPO, "read", "Fixture LFS read")
            write_pat, read_pat = (writer[0], write), (reader[0], read)
            git.run(source, "remote", "add", "origin", edge.url(REPO))
            big_path = source / BIG_PATH
            big_sha = _fixture_file(big_path)
            main = git.commit(source, "Track actual 40 MiB assembly with Git LFS")
            require(git.run(source, "show", "HEAD:" + BIG_PATH) + b"\n" == _pointer(big_sha, BIG_BYTES),
                    "Git object is not a canonical Git LFS pointer")
            cap_probe = edge.call(f"/git/{REPO}.git/git-receive-pack", account=write_pat, method="POST", headers={
                "Content-Type": "application/x-git-receive-pack-request", "Content-Length": str(17 * 1024 * 1024 + 1),
            })
            require(cap_probe.status == 413 and _advert(work, git, edge, read_pat) == base,
                    "Ordinary Git ingress body cap was relaxed or changed a ref")
            git.run(source, "push", "origin", "main", account=write_pat)
            require(_advert(work, git, edge, read_pat) == main, "Git LFS upload did not precede the pushed ref")
            authless = edge.batch(REPO, "download", big_sha, BIG_BYTES)
            require(authless.status == 401, "Anonymous LFS request was not challenged")
            require(_absent_or_denied(edge.batch(REPO, "upload", BAD_HASH, len(BAD_DATA), read_pat)),
                    "Read PAT unexpectedly requests LFS upload")
            require(_absent_or_denied(edge.batch(OTHER, "download", big_sha, BIG_BYTES, read_pat)),
                    "Repo-scoped read PAT was accepted by unrelated repo")
            require(_absent_or_denied(edge.batch(OTHER, "download", big_sha, BIG_BYTES, reader)),
                    "Object appeared in another repo even with a valid ACL there")
            download = edge.batch(REPO, "download", big_sha, BIG_BYTES, read_pat)
            require(read.encode() not in download.body and _basic(read_pat).encode() not in download.body,
                    "LFS returned a raw PAT or authorization value in the batch response")
            cached_action = edge.download_action(download, big_sha)
            expected = b"fixture integrity original"
            wrong = bytes((expected[0] ^ 1,)) + expected[1:]
            checksum = hashlib.sha256(expected).hexdigest()
            verify = edge.call(f"/git/{REPO}.git/info/lfs/objects/{checksum}", account=write_pat,
                               method="PUT", body=wrong, headers={"Content-Type": "application/octet-stream"})
            require(verify.status == 422 and _absent_or_denied(edge.batch(REPO, "download", checksum, len(wrong), read_pat)),
                    "Wrong-content upload was not refused or became downloadable")

            git.run(work, "clone", edge.url(REPO), "pointer-clone", account=read_pat, skip_smudge=True)
            pointer = work / "pointer-clone"
            require((pointer / BIG_PATH).read_bytes() == _pointer(big_sha, BIG_BYTES), "Skipped smudge clone isn't a pointer")
            git.run(pointer, "lfs", "fetch", "origin", "main", account=read_pat)
            git.run(pointer, "lfs", "checkout")
            require((pointer / BIG_PATH).stat().st_size == BIG_BYTES and _sha(pointer / BIG_PATH) == big_sha,
                    "Stock LFS fetch and checkout changed the assembly bytes")
            git.run(work, "clone", edge.url(REPO), "smudge-clone", account=read_pat)
            smudged = work / "smudge-clone"
            require((smudged / BIG_PATH).stat().st_size == BIG_BYTES and _sha(smudged / BIG_PATH) == big_sha,
                    "Stock clone did not automatically hydrate the 40 MiB asset")
            git.run(smudged, "fsck", "--strict")

            # The stock pre-push hook talks to the real Batch API. The outer
            # TLS fixture alone refuses PUT for this synthetic OID; normal
            # upstream authorization/pointer handling remains unmodified.
            (source / BAD_PATH).write_bytes(BAD_DATA)
            git.commit(source, "Attempt intentionally blocked LFS upload")
            git.run(source, "push", "origin", "main", account=write_pat, fails=True)
            require(_advert(work, git, edge, read_pat) == main,
                    "A failed stock LFS pre-push transfer advanced the Git ref")
            require(_absent_or_denied(edge.batch(REPO, "download", BAD_HASH, len(BAD_DATA), read_pat)),
                    "A blocked PUT appeared as an available LFS object")
            access = edge.access.read_bytes()
            require(f"PUT /git/{REPO}.git/info/lfs/objects/{BAD_HASH} 413".encode() in access,
                    "The test did not observe a real failed LFS PUT")
            require(f"PUT /git/{REPO}.git/info/lfs/objects/{big_sha} 2".encode() in access,
                    "The test did not observe a real successful large LFS PUT")

            # Keep the failed local commit for diagnostics, without pushing it
            # or rewinding any remote ref. Use an ordinary separate FF commit.
            git.run(source, "switch", "-c", "fixture-ok", main.decode(), skip_smudge=True)
            (source / NEW_PATH).write_bytes(NEW_DATA)
            git.run(source, "add", NEW_PATH)
            git.run(source, "-c", "user.name=Forge LFS Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "Later LFS asset")
            later = git.run(source, "rev-parse", "HEAD")
            git.run(source, "push", "origin", "fixture-ok:main", account=write_pat)
            git.run(pointer, "fetch", "origin", account=read_pat)
            git.run(pointer, "merge", "--ff-only", "origin/main", account=read_pat, skip_smudge=True)
            require((pointer / NEW_PATH).read_bytes() == _pointer(hashlib.sha256(NEW_DATA).hexdigest(), len(NEW_DATA)),
                    "Did not get a pointer before LFS pull")
            git.run(pointer, "lfs", "pull", "origin", account=read_pat)
            require((pointer / NEW_PATH).read_bytes() == NEW_DATA and _sha(pointer / BIG_PATH) == big_sha,
                    "Stock LFS pull did not preserve the checked-out objects")
            require(git.run(pointer, "rev-parse", "HEAD") == later, "LFS pull unexpectedly changed the Git ref")
            git.run(pointer, "fsck", "--strict")

            other_tip = _same_oid(work, git, edge, data, source, later, writer, reader)
            orphan = _retained_orphan(work, git, edge, source, base, later, write_pat, read_pat)

            for cookie, pat, tid, csrf in ((writer_cookie, write_pat, writer_id, writer_csrf),
                                           (reader_cookie, read_pat, reader_id, reader_csrf)):
                remain = edge.call("/tokens/revoke", cookie=cookie, form={"id": tid, "csrf": csrf})
                require(remain.status == 303, "Fixture could not revoke PAT")
                require(_absent_or_denied(edge.batch(REPO, "download", big_sha, BIG_BYTES, pat)),
                        "Revoked Git PAT still authorizes a batch transfer")
                git.run(work, "ls-remote", edge.url(REPO), account=pat, fails=True)
            path, action_headers = cached_action
            headers = dict(action_headers)
            headers.setdefault("Authorization", _basic(read_pat))
            require(edge.call(path, headers=headers).status in (401, 403, 404),
                    "Cached LFS action remained valid after PAT revocation")
            require(_advert(work, git, edge, owner) == later and _advert(work, git, edge, owner, OTHER) == other_tip,
                    "Revoking PAT or failed upload changed an unrelated Git ref")

        restarted = work / "restarted"
        restarted.mkdir(mode=0o700)
        with running(restarted, root, nginx, cert, key, lfs=_lfs_store(lfs_path, root, "existing")) as edge:
            if chromium:
                _browser(edge, owner, reader, big_sha, chromium, screenshots)
            git.run(work, "clone", edge.url(REPO), "after-restart", account=owner)
            final = work / "after-restart"
            require(_sha(final / BIG_PATH) == big_sha and (final / NEW_PATH).read_bytes() == NEW_DATA,
                    "Restarted Forge and reopened bound LFS store lost LFS bytes")
            require(git.run(final, "rev-parse", "HEAD") == later, "Retained LFS restart lost its Git tip")
            git.run(final, "fsck", "--strict")
            require(ORPHAN_PATH.encode() not in git.run(final, "rev-list", "--objects", "--all"),
                    "Orphan acquired a reachable Git pointer after the rejected ref update")
            _get_small_asset(edge, REPO, owner, orphan, ORPHAN_DATA)
            _get_small_asset(edge, OTHER, reader, hashlib.sha256(NEW_DATA).hexdigest(), NEW_DATA)
            require(_absent_or_denied(edge.batch(REPO, "download", big_sha, BIG_BYTES, read_pat)),
                    "Restart restored a revoked PAT")

        for stage in (disabled, enabled, restarted):
            for log in (stage / "http.log", stage / "nginx.log"):
                data = log.read_bytes()
                for credential in (owner, writer, reader, write_pat, read_pat):
                    require(credential[1].encode() not in data and _basic(credential).encode() not in data,
                            "Fixture detected raw credentials in Nginx output")
                for cookie in (admin, writer_cookie, reader_cookie):
                    require(cookie.partition("=")[2].encode() not in data, "Fixture session escaped into the Nginx log")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", default=None, help="Optional real Chromium binary for pointer UI checks")
    parser.add_argument("--screenshots", type=Path, help="Optional fixture-only PNGs outside the app folder")
    args = parser.parse_args()
    screenshots = args.screenshots.resolve() if args.screenshots else None
    if screenshots:
        if not args.chromium or screenshots.is_relative_to(HERE):
            parser.error("Screenshots need --chromium and an output path outside the release folder")
        screenshots.mkdir(parents=True, exist_ok=True)
    need = [program for program in ("git", "git-lfs", "openssl") if not shutil.which(program)]
    if need:
        raise SystemExit("Install missing external test programs: " + ", ".join(need))
    nginx = Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve(strict=True)
    _exercise(nginx, args.chromium, screenshots)
    print("PASS: real Nginx TLS + stock Git LFS 40 MiB upload, smudge clone, fetch and pull, SHA-256, PAT scope/revocation, missing-object and failed-PUT isolation, Git ref integrity and bound-store restart; same-OID repo separation and retained unreachable LFS object")


if __name__ == "__main__":
    main()
