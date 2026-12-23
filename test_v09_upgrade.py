"""Disposable v0.8.1 -> cloned v0.9 -> v0.8.1 rollback through real Nginx.

Run as a non-root user with the application trees, Nginx and stock Git installed:
  RV_TEST_V08_APP=/path/to/old RV_TEST_NEW_APP=/path/to/new \\
  RV_TEST_NGINX=/path/to/nginx python3 test_v09_upgrade.py

The process harness substitutes only temporary volume paths/mount evidence and
binds the private ingress to loopback. It does not claim Docker mount or public
TLS coverage. It never uses an external host, user credentials or a user volume.
"""
import base64
import contextlib
import hashlib
import http.client
from pathlib import Path
import os
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import urlencode


HERE = Path(__file__).resolve().parent
HOST = "forge.example.invalid"
ORIGIN = "https://" + HOST
ORIGIN_PORT = 8081
PROJECT = "retained-project"
NEW_PROJECT = "v09-only"
ORIGINAL_BYTES = b"Original Forge 0.8.1 commit.\n"
ADDED_BYTES = b"Committed only after moving to the v0.9 copy.\n"
READY = b"RATTLE_PRIVATE_PILOT_READY"
FORGE_URL = f"http://127.0.0.1:{ORIGIN_PORT}/git/{PROJECT}.git"
LEGACY_URL = f"http://127.0.0.1:{ORIGIN_PORT}/repo.git"


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def _child(app, data, forge, previous, nginx, source_read_only):
    sys.path.insert(0, str(app))
    import pilot
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    pilot.DATA, pilot.FORGE, pilot.PREVIOUS = data, forge, previous
    pilot.TLS = data.parent / "unused-external-tls"
    lfs=Path(os.environ["RV_TEST_MOUNT_LFS"]) if "RV_TEST_MOUNT_LFS" in os.environ else None
    if lfs is not None:pilot.LFS=lfs

    def temp_mount(path, table=None, readonly=False):
        path = Path(path)
        # Match only these specific temporary directories. Test the production
        # policy decision without pretending a normal temp directory is a real
        # Docker mount. Deliberately do not claim these root dirs are read-only.
        if readonly:
            return source_read_only and path == previous
        return path in (data, forge, previous) or (lfs is not None and path==lfs)

    pilot.exact_mount = temp_mount
    config = pilot.config

    def localhost_config(*args, **kwargs):
        # Restrict the fixture's ingress bind; preserve all routing directives.
        return config(*args, **kwargs).replace("listen 8081", "listen 127.0.0.1:8081")

    pilot.config = localhost_config
    try:
        pilot.main(str(nginx))
    except (ValueError, OSError, RuntimeError) as exc:
        # Application-raised messages are fixed text without credentials.
        print("PILOT_REFUSED", str(exc).splitlines()[0], file=sys.stderr)
        raise SystemExit(1)


def _snapshot(root):
    """Fingerprint bytes, non-access times, identities and permission metadata."""
    rows = {}
    for entry in [root, *sorted(root.rglob("*"))]:
        info = entry.lstat()
        require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode),
                "Fixture unexpectedly contains a symlink/non-regular file")
        checksum = hashlib.sha256(entry.read_bytes()).digest() if stat.S_ISREG(info.st_mode) else None
        rows[str(entry.relative_to(root))] = (
            info.st_mode, info.st_uid, info.st_gid, info.st_dev, info.st_ino,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns, checksum,
        )
    return rows


def _db_version(root):
    path = root / "auth" / "auth.sqlite3"
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        return conn.execute("PRAGMA user_version").fetchone()[0]


def _headers(account=None):
    result = {"Host": HOST, "X-Forwarded-Proto": "https"}
    if account:
        result["Authorization"] = "Basic " + base64.b64encode(":".join(account).encode()).decode("ascii")
    return result


def _http(path, *, account=None, cookie=None, form=None):
    headers = _headers(account)
    if cookie:
        headers["Cookie"] = cookie
    if form is not None:
        headers["Origin"] = ORIGIN
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn = http.client.HTTPConnection("127.0.0.1", ORIGIN_PORT, timeout=20)
    try:
        conn.request("POST" if form is not None else "GET", path,
                     body=urlencode(form).encode() if form is not None else None, headers=headers)
        with conn.getresponse() as raw:
            from test_forge_roundtrip import Response
            response = Response(raw.status, raw.headers, raw.read(1_000_001))
            require(len(response.body) <= 1_000_000, "Unexpectedly large fixture response")
            return response
    finally:
        conn.close()


def _git(cwd, *args, account=None):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "CURL_")) and not key.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false")
    if account:
        headers = _headers(account)
        env["GIT_CONFIG_COUNT"] = str(len(headers))
        for index, (key, value) in enumerate(headers.items()):
            env[f"GIT_CONFIG_KEY_{index}"] = "http.extraHeader"
            env[f"GIT_CONFIG_VALUE_{index}"] = key + ": " + value
    result = sp.run(["git", *args], cwd=cwd, env=env, capture_output=True, timeout=80)
    require(result.returncode == 0, f"Stock Git {args[0]} failed (exit {result.returncode})")
    return result.stdout.strip()


def _commit(directory, filename, content):
    (directory / filename).write_bytes(content)
    _git(directory, "add", filename)
    _git(directory, "-c", "user.name=Forge test", "-c", "user.email=fixture@example.invalid",
         "commit", "-qm", "Fixture " + filename)
    return _git(directory, "rev-parse", "HEAD")


def _clone_and_check(work, folder, account, expected, *, url=FORGE_URL, filename="original.txt",
                     content=ORIGINAL_BYTES):
    _git(work, "clone", "-q", url, folder, account=account)
    clone = work / folder
    require(_git(clone, "rev-parse", "HEAD") == expected and (clone / filename).read_bytes() == content,
            "Stock Git did not preserve the expected ref and bytes")
    _git(clone, "fsck", "--strict")


class Harness:
    def __init__(self, work, nginx):
        self.work, self.nginx = work, nginx
        self.data = work / "data"
        self.old = work / "forge08"
        self.new = work / "forge"
        self.no_source = work / "no-source"
        for root in (self.data, self.old, self.new):
            root.mkdir(mode=0o700)
        self.logs = []

    @contextlib.contextmanager
    def _process(self, label, app, forge_root, *, domain, enabled, policy=None, ro=True, source=None, lfs=None, lfs_policy="existing", stream_enabled=False, delta_enabled=False, branch_enabled=False, thin_enabled=False, history_enabled=False, large_pr_enabled=False, large_tags_enabled=False, import_enabled=False, fetch_enabled=False):
        if source is None:
            source = self.old if ro or policy == "copy08" else self.no_source
        env = {key: value for key, value in os.environ.items() if not key.startswith("RV_")}
        env.update(RV_PILOT_BOOTSTRAP="1", RV_DOKPLOY_DOMAIN=str(int(domain)),
                   RV_FORGE=str(int(enabled)), PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1")
        if stream_enabled: env["RV_STREAM014"]="1"
        if branch_enabled: env["RV_BRANCH017"]="1"
        if thin_enabled: env["RV_THIN018"]="1"
        if history_enabled: env["RV_HISTORY020"]="1"
        if fetch_enabled: env["RV_FETCH024"]="1"
        if import_enabled: env["RV_IMPORT023"]="1"
        if large_tags_enabled: env["RV_LARGETAGS022"]="1"
        if large_pr_enabled: env["RV_LARGEPR021"]="1"
        if delta_enabled: env["RV_DELTA016"]="1"
        if lfs is not None:
            env.update(RV_TEST_MOUNT_LFS=str(lfs),RV_LFS="1",RV_LFS_INIT=lfs_policy)
        if policy is not None:
            env["RV_FORGE09_INIT"] = policy
            env["RV_FORGE010_INIT"] = policy
            env["RV_FORGE011_INIT"] = policy
        log = self.work / (label + ".log")
        self.logs.append(log)
        with log.open("wb") as stream:
            child = sp.Popen(
                [sys.executable, "-B", str(Path(__file__).resolve()), "--child", str(app),
                 str(self.data), str(forge_root), str(source), str(self.nginx), str(int(ro))],
                env=env, stdout=stream, stderr=stream, start_new_session=True,
            )
        try:
            yield child, log
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(14)
                except sp.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(5)
                require(child.returncode == 0, f"Pilot {label} did not stop cleanly")

    @contextlib.contextmanager
    def ready(self, label, app, forge_root, **opts):
        with self._process(label, app, forge_root, **opts) as (child, log):
            limit = time.monotonic() + 55
            while READY not in log.read_bytes():
                if child.poll() is not None:
                    # Only report recognized static diagnostics, not raw logs.
                    known = (b"Forge source fingerprint changed", b"Unexpected or incomplete Forge volume",
                             b"Cannot load certificate", b"bind()", b"PQ group not found",
                             b"Legacy read/write scope mismatch")
                    details = next((item.decode() for item in known if item in log.read_bytes()), "see local fixture")
                    raise AssertionError(f"Pilot {label} failed startup ({child.returncode}; {details})")
                require(time.monotonic() < limit, f"Pilot {label} startup timed out")
                time.sleep(0.10)
            yield

    def refuses(self, label, app, forge_root, expectation, **opts):
        with self._process(label, app, forge_root, **opts) as (child, log):
            try:
                status = child.wait(40)
            except sp.TimeoutExpired:
                raise AssertionError(f"Pilot {label} did not reject invalid state") from None
            contents = log.read_bytes()
            require(status != 0 and READY not in contents, f"Pilot {label} accepted invalid state")
            require(expectation in contents, f"Pilot {label} did not give the expected safe refusal")


def _bootstrap_previous(app, forge_root, account):
    # The 0.8.1 auth module is loaded by the fixture path, not imported from the
    # current checkout, and bootstrap is scoped to the private fixture only.
    import importlib.util
    spec = importlib.util.spec_from_file_location("fixture_forge_auth_081", app / "forge_auth.py")
    old_auth = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old_auth)
    old_auth.Store(forge_root / "auth").bootstrap(*account)


def _check_ports():
    for port in (8080, 8081, 8082, 8083, 8443):
        with socket.socket() as test:
            test.settimeout(0.4)
            require(test.connect_ex(("127.0.0.1", port)) != 0, f"Local test port {port} is already in use")


def _exercise(old_app, new_app, nginx):
    from unittest.mock import patch
    from test_forge_roundtrip import password
    import persist_probe

    _check_ports()
    owner, viewer = (("fixture-owner", password()), ("fixture-viewer", password()))
    with tempfile.TemporaryDirectory(prefix="rv-test-v09-upgrade-") as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        source = work / "git-worktree"
        source.mkdir(mode=0o700)
        _git(source, "init", "--object-format=sha1", "-b", "main", "-q")
        old_tip = _commit(source, "original.txt", ORIGINAL_BYTES)

        with patch.object(persist_probe.pilot, "exact_mount", side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("legacy-tls", old_app, h.old, domain=False, enabled=False):
                persist_probe.probe("seed", data=h.data, app=old_app)
            with h.ready("legacy-domain", old_app, h.old, domain=True, enabled=False):
                require(_http("/").body == b"RattleVCS test service\n", "Could not enable previous domain service")
            legacy_files = h.data / ".rv-dokploy-domain-v1"
            legacy_rd = ("rattle", (legacy_files / "read.token").read_text().strip())
            legacy_wr = ("rattle", (legacy_files / "write.token").read_text().strip())
            cert_path = h.data / persist_probe.private_boot.DIR / "pilot-ca.pem"
            fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_path.read_text())).hexdigest()
            legacy_tip = persist_probe.C.encode()

            with h.ready("old-forge", old_app, h.old, domain=True, enabled=True):
                require(_db_version(h.old) == 1, "Previous test executable did not create schema 1")
                _bootstrap_previous(old_app, h.old, owner)
                owner_cookie = _http("/login", form=dict(zip(("username", "password"), owner))).session_cookie()
                csrf = _http("/settings", cookie=owner_cookie).csrf()
                require(_http("/users", cookie=owner_cookie, form={
                    "csrf": csrf, "username": viewer[0], "password": viewer[1], "role": "reader",
                }).status == 303, "Previous owner could not create global reader")
                viewer_cookie = _http("/login", form=dict(zip(("username", "password"), viewer))).session_cookie()
                require(_http("/repos", cookie=owner_cookie, form={"csrf": csrf, "slug": PROJECT}).status == 303,
                        "Previous owner could not create repo")
                _git(source, "push", FORGE_URL, "main", account=owner)
                require(_http(f"/r/{PROJECT}", cookie=viewer_cookie).status == 200,
                        "Previous global reader could not see repository")
                _clone_and_check(work, "clone-old", viewer, old_tip)
                require(_git(work, "ls-remote", LEGACY_URL, "refs/heads/main", account=legacy_rd).split()[0] == legacy_tip,
                        "Original legacy Git endpoint lost its fixture")

            original_data = _snapshot(h.data)
            original_forge = _snapshot(h.old)

            # Rehearse updating the image with Forge disabled before switching
            # volumes. The old /forge stays mounted but must not be used.
            with h.ready("new-image-forge-disabled", new_app, h.old, domain=True, enabled=False, ro=False):
                require(_http("/").body == b"RattleVCS test service\n", "Disabled Forge exposed its website")
                require(_http(f"/r/{PROJECT}", cookie=owner_cookie).status == 404 and
                        _http(f"/git/{PROJECT}.git/info/refs?service=git-upload-pack", account=owner).status == 404,
                        "Disabled Forge exposed private browser or Git endpoints")
                require(_git(work, "ls-remote", LEGACY_URL, "refs/heads/main", account=legacy_rd).split()[0] == legacy_tip,
                        "Updating the disabled image changed the legacy Git tip")
                _clone_and_check(work, "clone-legacy-new-disabled", legacy_rd, legacy_tip, url=LEGACY_URL,
                                 filename=persist_probe.FILE, content=persist_probe.PAYLOAD)
            require(_snapshot(h.old) == original_forge and _snapshot(h.data) == original_data,
                    "Updating the disabled image modified old /forge or /data")

            h.refuses("reject-rw-source", new_app, h.new, b"read-only /forge08",
                      domain=True, enabled=True, policy="copy08", ro=False)
            require(not any(h.new.iterdir()), "Rejected read-write source left modified destination")
            h.refuses("reject-in-place", new_app, h.old, b"Unexpected or incomplete Forge",
                      domain=True, enabled=True, policy="existing", ro=False)
            partial = work / "partial"
            partial.mkdir(mode=0o700)
            (partial / ".rv-v09-copy-in-progress").mkdir(mode=0o700)
            partial_before = _snapshot(partial)
            h.refuses("reject-interrupted-copy", new_app, partial, b"Unexpected or incomplete Forge",
                      domain=True, enabled=True, policy="existing")
            require(_snapshot(partial) == partial_before, "Rejected incomplete destination was modified")
            require(_snapshot(h.old) == original_forge and _snapshot(h.data) == original_data,
                    "Rejected migration changed old volume bytes or metadata")

            with h.ready("copied-v09", new_app, h.new, domain=True, enabled=True, policy="copy08"):
                require(_db_version(h.new) == 2, "New independent volume did not receive schema 2")
                require(_db_version(h.old) == 1, "Migration touched old database version")
                require(b"/r/" + PROJECT.encode() in _http("/", cookie=owner_cookie).body,
                        "Inherited owner session or repo catalogue was lost")
                require(b"/r/" + PROJECT.encode() not in _http("/", cookie=viewer_cookie).body,
                        "Previous global reader automatically inherited repository read access")
                require(_http(f"/r/{PROJECT}", cookie=viewer_cookie).status == 404,
                        "Ungrant migrated repo did not return 404")
                git_path = f"/git/{PROJECT}.git/info/refs?service=git-upload-pack"
                require(_http(git_path, account=viewer).status == 404,
                        "Previous global Git credential automatically inherited repository access")
                current_csrf = _http("/settings", cookie=owner_cookie).csrf()
                require(current_csrf == csrf, "Migration discarded the deliberately retained owner session")
                require(_http("/access", cookie=owner_cookie, form={
                    "csrf": current_csrf, "slug": PROJECT, "username": viewer[0], "level": "viewer",
                }).status == 303, "Owner could not grant the migrated repository")
                require(b"/r/" + PROJECT.encode() in _http("/", cookie=viewer_cookie).body,
                        "Retained reader session did not see its explicit grant")
                _clone_and_check(work, "clone-copied", viewer, old_tip)
                require(_http("/repos", cookie=owner_cookie, form={"csrf": csrf, "slug": NEW_PROJECT}).status == 303,
                        "Could not create independent v0.9-only repository")
                new_tip = _commit(source, "new-only.txt", ADDED_BYTES)
                _git(source, "push", FORGE_URL, "main", account=owner)
                _git(source, "push", f"http://127.0.0.1:{ORIGIN_PORT}/git/{NEW_PROJECT}.git", "main", account=owner)
                _clone_and_check(work, "clone-legacy-new", legacy_rd, legacy_tip, url=LEGACY_URL,
                                 filename=persist_probe.FILE, content=persist_probe.PAYLOAD)
                persist_probe.probe("verify", fingerprint, data=h.data, app=new_app)
                require(_snapshot(h.old) == original_forge and _snapshot(h.data) == original_data,
                        "Live v0.9 operation modified a previous volume")

            other_source = work / "different-forge08-snapshot"
            shutil.copytree(h.old, other_source)
            with (other_source / "repos" / (PROJECT + ".git") / "config").open("ab") as fixture:
                fixture.write(b"\n")
            new_before_bad_restart = _snapshot(h.new)
            h.refuses("reject-different-copy-source", new_app, h.new, b"Offline Forge migration precondition failed",
                      domain=True, enabled=True, policy="copy08", source=other_source)
            require(_snapshot(h.new) == new_before_bad_restart, "Mismatched source modified the migrated volume")

            with h.ready("restarted-v09", new_app, h.new, domain=True, enabled=True, policy="copy08"):
                require(_http(f"/r/{PROJECT}", cookie=viewer_cookie).status == 200, "Migrated grant did not persist")
                require(_http(f"/r/{NEW_PROJECT}", cookie=owner_cookie).status == 200, "v0.9-only repo did not persist")
                _clone_and_check(work, "clone-new-restart", viewer, new_tip, filename="new-only.txt", content=ADDED_BYTES)
                require(_git(work, "ls-remote", LEGACY_URL, "refs/heads/main", account=legacy_rd).split()[0] == legacy_tip,
                        "Legacy Git endpoint changed after new restart")
            require(not h.no_source.exists(), "Existing-mode fixture unexpectedly has a migration source")
            with h.ready("restarted-v09-without-source", new_app, h.new, domain=True, enabled=True,
                         policy="existing", ro=False):
                require(_http("/settings", cookie=owner_cookie).csrf() == csrf,
                        "Existing mode without source did not preserve the owner session")
                owner_home = _http("/", cookie=owner_cookie)
                require(all(b"/r/" + slug.encode() in owner_home.body for slug in (PROJECT, NEW_PROJECT)),
                        "Existing mode without source lost owner repository visibility")
                require(_http(f"/r/{PROJECT}", cookie=viewer_cookie).status == 200 and
                        _http(f"/r/{NEW_PROJECT}", cookie=viewer_cookie).status == 404,
                        "Existing mode without source did not preserve repository ACL isolation")
                _clone_and_check(work, "clone-existing-no-source", viewer, new_tip,
                                 filename="new-only.txt", content=ADDED_BYTES)
            updated_forge = _snapshot(h.new)

            with h.ready("rollback-v081", old_app, h.old, domain=True, enabled=True):
                require(_http(f"/r/{PROJECT}", cookie=viewer_cookie).status == 200,
                        "Prior session/role did not work under rollback")
                require(_http(f"/r/{NEW_PROJECT}", cookie=owner_cookie).status == 404,
                        "Rollback contaminated the v0.8.1 volume with a v0.9-only repo")
                _clone_and_check(work, "clone-rollback", viewer, old_tip)
                _clone_and_check(work, "clone-legacy-rollback", legacy_rd, legacy_tip, url=LEGACY_URL,
                                 filename=persist_probe.FILE, content=persist_probe.PAYLOAD)
                persist_probe.probe("verify", fingerprint, data=h.data, app=old_app)

            with h.ready("rollback-v081-forge-disabled", old_app, h.old, domain=True, enabled=False, ro=False):
                require(_http("/").body == b"RattleVCS test service\n", "Disabled rollback exposed Forge's website")
                require(_http(f"/git/{PROJECT}.git/info/refs?service=git-upload-pack", account=owner).status == 404,
                        "Disabled rollback exposed private Forge Git")
                require(_git(work, "ls-remote", LEGACY_URL, "refs/heads/main", account=legacy_rd).split()[0] == legacy_tip,
                        "Disabling Forge under rollback changed the legacy Git tip")

        require(_snapshot(h.old) == original_forge and _snapshot(h.data) == original_data,
                "Rollback changed the prior repository bytes or metadata")
        require(_snapshot(h.new) == updated_forge, "Rollback modified or discarded the v0.9-only data")
        for log in h.logs:
            contents = log.read_bytes()
            for account in (owner, viewer, legacy_rd, legacy_wr):
                require(account[1].encode() not in contents and _headers(account)["Authorization"].encode() not in contents,
                        "Pilot diagnostics leaked a fixture credential")
            for token in (owner_cookie.partition("=")[2], viewer_cookie.partition("=")[2], csrf):
                require(token.encode() not in contents, "Pilot diagnostics leaked a fixture session or CSRF token")


def test_v09_upgrade():
    nginx = Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve(strict=True)
    old = Path(os.environ.get("RV_TEST_V08_APP", HERE / "fixtures" / "releases" / "0.81")).resolve(strict=True)
    new = Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(strict=True)
    require(not os.path.samefile(old, new), "Use distinct old and new application trees")
    _exercise(old, new, nginx)
    print("PASS actual v0.8.1 -> cloned v0.9 -> rollback, real Nginx/Rattle/stock Git; "
          "source data and metadata unchanged, v0.9-only data retained")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        _child(*(Path(value) for value in sys.argv[2:7]), sys.argv[7] == "1")
    else:
        test_v09_upgrade()
