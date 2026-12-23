"""Local v0.9 schema2 -> copied v0.10 schema3 -> isolated v0.10 rollback.

RV_TEST_V010_APP=/old/app RV_TEST_NEW_APP=/new/app RV_TEST_NGINX=/path/to/nginx
python3 -B test_v011_upgrade.py

Reuses the shipped pilot harness, actual Nginx/Rattle binaries and stock Git.
Only temporary volume mount evidence and ingress bind are substituted. Never
uses the live host or a real user's credentials, repository, or volume.
"""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

from test_v09_upgrade import (FORGE_URL, LEGACY_URL, PROJECT, Harness, _bootstrap_previous,
                              _check_ports, _clone_and_check, _commit, _db_version, _git,
                              _headers, _http, _snapshot, require)


HERE = Path(__file__).resolve().parent
PULLS = f"/r/{PROJECT}/pulls"
ADVERT = f"/git/{PROJECT}.git/info/refs?service=git-upload-pack"
PUSH_ADVERT = f"/git/{PROJECT}.git/info/refs?service=git-receive-pack"
HIDDEN = "not-granted"
INITIAL = b"Original Forge 0.9 fixture.\n"
ADDITION = b"Feature commit inherited intact in the schema-3 copy.\n"
PAT = re.compile(rb"rvp_[A-Za-z0-9_-]{43}")


def _tables(root):
    path = root / "auth" / "auth.sqlite3"
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity check failed")
        require(db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite foreign-key check failed")
        return {name: set(db.execute("SELECT * FROM " + name)) for name in (
            "users", "sessions", "repositories", "repo_grants", "personal_tokens",
        )}


def _filestore(root):
    records = _snapshot(root / "repos")
    # Exclude times and inode numbers: copies must have different identities.
    return {path: (r[0], r[1], r[2], r[-1]) for path, r in records.items()}


def _child_copy(app, data, old, destination, evidence):
    sys.path.insert(0, str(app))
    import forge_copy_job
    from forge_copy_job import private_boot
    # The real Compose job supplies read-only mounts and UID 65532. Exercise
    # its complete decision/locking/copy code without mounting or changing UID.
    def mount(path, *, readonly):
        expected = {data: True, old: evidence == "ro", destination: False}
        forge_copy_job.need(path in expected and expected[path] is readonly)
        private_boot.check_dir(path)
    forge_copy_job.mount = mount
    try:
        forge_copy_job.run(data, old, destination, uid=os.geteuid())
    except (ValueError, OSError, RuntimeError) as exc:
        # Don't return SQLite row contents, headers, or other credentials.
        print("COPY_REFUSED", type(exc).__name__)
        raise SystemExit(1)
    print("COPY_OK")


def _copy(h, app, *, readonly=True, succeeds=True):
    result = sp.run([sys.executable, "-B", str(Path(__file__).resolve()), "--copy-child", str(app),
                     str(h.data), str(h.old), str(h.new), "ro" if readonly else "rw"],
                    capture_output=True, timeout=60)
    require((result.returncode == 0) is succeeds, "Offline copy job delivered an unexpected outcome")
    require((b"COPY_OK" in result.stdout) is succeeds, "Offline copy job omitted its completion marker")


def _auth_demo(owner, viewer):
    owner_cookie = _http("/login", form=dict(zip(("username", "password"), owner))).session_cookie()
    owner_csrf = _http("/settings", cookie=owner_cookie).csrf()
    require(_http("/users", cookie=owner_cookie, form={"csrf": owner_csrf, "username": viewer[0],
            "password": viewer[1], "role": "reader"}).status == 303, "Could not add old viewer")
    for slug in (PROJECT, HIDDEN):
        require(_http("/repos", cookie=owner_cookie, form={"slug": slug, "csrf": owner_csrf}).status == 303,
                "Could not create fixture in v0.9")
    require(_http("/access", cookie=owner_cookie, form={"csrf": owner_csrf, "slug": PROJECT,
            "username": viewer[0], "level": "viewer"}).status == 303, "Could not create old grant")
    viewer_cookie = _http("/login", form=dict(zip(("username", "password"), viewer))).session_cookie()
    viewer_csrf = _http("/tokens", cookie=viewer_cookie).csrf()
    response = _http("/tokens/issue", cookie=viewer_cookie, form={"csrf": viewer_csrf, "slug": PROJECT,
                     "scope": "read", "days": "30", "label": "Fixture read only"})
    matches = PAT.findall(response.body)
    require(response.status == 200 and len(matches) == 1, "Could not issue old PAT")
    return owner_cookie, owner_csrf, viewer_cookie, viewer_csrf, (viewer[0], matches[0].decode("ascii"))


def _verify_inherited(owner_cookie, owner_csrf, viewer_cookie, viewer_csrf, pat):
    require(_http("/settings", cookie=owner_cookie).csrf() == owner_csrf, "Original owner session no longer works")
    require(_http("/tokens", cookie=viewer_cookie).csrf() == viewer_csrf, "Original viewer session no longer works")
    require(_http(f"/r/{PROJECT}", cookie=viewer_cookie).status == 200, "Original viewer grant was lost")
    require(_http(f"/r/{HIDDEN}", cookie=viewer_cookie).status == 404, "Hidden project ACL was weakened")
    require(_http(ADVERT, account=pat).status == 200 and _http(PUSH_ADVERT, account=pat).status == 403,
            "Original read PAT stopped working or gained write scope")
    require(_http(f"/git/{HIDDEN}.git/info/refs?service=git-upload-pack", account=pat).status == 401,
            "Read PAT stopped being repository-scoped")
    listing = _http("/tokens", cookie=viewer_cookie)
    require(b"Fixture read only" in listing.body and pat[1].encode() not in listing.body,
            "Inherited PAT metadata missing or raw secret leaked")


def _exercise(old_app, new_app, nginx):
    import persist_probe

    _check_ports()
    owner, viewer = ("test-owner", secrets.token_urlsafe(27)), ("test-viewer", secrets.token_urlsafe(27))
    with tempfile.TemporaryDirectory(prefix="rv-v010-rehearsal-") as temp:
        work = Path(temp)
        h = Harness(work, nginx)
        source = work / "client"
        source.mkdir(mode=0o700)
        _git(source, "init", "--object-format=sha1", "-b", "main", "-q")
        initial = _commit(source, "original.txt", INITIAL)
        with patch.object(persist_probe.pilot, "exact_mount", side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("v09-legacy-tls", old_app, h.old, domain=False, enabled=False):
                persist_probe.probe("seed", data=h.data, app=old_app)
            with h.ready("v09-legacy-domain", old_app, h.old, domain=True, enabled=False):
                require(_http("/").body == b"RattleVCS test service\n", "Legacy domain did not initialize")
            old_domain = h.data / ".rv-dokploy-domain-v1"
            legacy_read = ("rattle", (old_domain / "read.token").read_text().strip())
            legacy_write = ("rattle", (old_domain / "write.token").read_text().strip())
            cert = h.data / persist_probe.private_boot.DIR / "pilot-ca.pem"
            thumbprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
            legacy_tip = persist_probe.C.encode()

            with h.ready("v09-forge", old_app, h.old, domain=True, enabled=True, policy="fresh", ro=False):
                require(_db_version(h.old) == 3, "Previous image is not Forge schema 3")
                result=sp.run([sys.executable,"-B","-c","import json,sys; from pathlib import Path; import forge_auth; forge_auth.Store(Path(sys.argv[1])/'auth').bootstrap(*json.load(sys.stdin))",str(h.old)],cwd=old_app,input=json.dumps(owner).encode(),capture_output=True,timeout=10)
                require(not result.returncode,"Independent old-version fixture bootstrap failed")
                auth = _auth_demo(owner, viewer)
                owner_cookie, owner_csrf, viewer_cookie, viewer_csrf, pat = auth
                _git(source, "push", FORGE_URL, "main", account=owner)
                _git(source, "switch", "-c", "fixture-review")
                feature = _commit(source, "feature.txt", ADDITION)
                _git(source, "push", FORGE_URL, "fixture-review", account=owner)
                _verify_inherited(*auth)
                old_issue=_http("/issues/create",cookie=owner_cookie,form={"csrf":owner_csrf,"slug":PROJECT,"title":"Previous generation issue","description":"Private synthetic fixture."}).headers.get("Location","")
                old_pr=_http("/pulls/create",cookie=owner_cookie,form={"csrf":owner_csrf,"slug":PROJECT,"source":"fixture-review","target":"main","title":"Previous generation open PR","description":"Pre-existing review."}).headers.get("Location","")
                require(old_issue.startswith("/r/") and old_pr.startswith("/r/"),"Old fixture records missing")
                require(_http("/issues/comment",cookie=viewer_cookie,form={"csrf":viewer_csrf,"slug":PROJECT,"id":old_issue.rsplit("/",1)[1],"body":"Pre-existing issue reply"}).status==303,"Previous Issue comment rejected")
                require(_http("/pulls/comment",cookie=viewer_cookie,form={"csrf":viewer_csrf,"slug":PROJECT,"id":old_pr.rsplit("/",1)[1],"body":"Pre-existing PR reply"}).status==303,"Previous PR comment rejected")
                _clone_and_check(work, "old-view-clone", pat, initial, filename="original.txt", content=INITIAL)
                require(_git(source, "ls-remote", FORGE_URL, "refs/heads/fixture-review", account=pat).split()[0]
                        == feature, "Previous named ref missing over actual Git transport")
                _copy(h, new_app, succeeds=False)
                require(not any(h.new.iterdir()), "Offline copy unexpectedly proceeded against a running pilot")

            capture_old = _snapshot(h.old)
            capture_legacy = _snapshot(h.data)
            old_records = _tables(h.old)
            require(len(old_records["repo_grants"]) == len(old_records["personal_tokens"]) == 1,
                    "Schema 3 fixture lacks real grants or PAT metadata")

            with h.ready("v010-staged-disabled", new_app, h.old, domain=True, enabled=False, ro=False):
                require(_http("/").body == b"RattleVCS test service\n", "Staging exposed Forge")
                require(_http(ADVERT, account=pat).status == _http(PULLS, cookie=owner_cookie).status == 404,
                        "Staging exposed private Forge endpoints")
                _clone_and_check(work, "legacy-stage-clone", legacy_read, legacy_tip, url=LEGACY_URL,
                                 filename=persist_probe.FILE, content=persist_probe.PAYLOAD)
            require(_snapshot(h.old) == capture_old and _snapshot(h.data) == capture_legacy,
                    "Disabled staging modified an old volume")

            h.refuses("reject-v010-in-place", new_app, h.old, b"Unexpected or incomplete Forge",
                      domain=True, enabled=True, ro=False)
            _copy(h, new_app, readonly=False, succeeds=False)
            require(not any(h.new.iterdir()), "Rejected migration partially populated destination")
            _copy(h, new_app)
            require(_db_version(h.old) == 3 and _db_version(h.new) == 4, "Upgrade did not isolate schema versions")
            require(_tables(h.new) == old_records, "Migration changed inherited users/sessions/repository/grant/PAT rows")
            require(_filestore(h.new) == _filestore(h.old), "Migration changed object/ref bytes or permissions")
            require(_snapshot(h.old) == capture_old and _snapshot(h.data) == capture_legacy,
                    "Offline migration modified original Forge or legacy /data")
            require(not h.no_source.exists(), "Expected no attached migration source in serving configuration")

            with h.ready("v010-existing-detached", new_app, h.new, domain=True, enabled=True, ro=False):
                _verify_inherited(*auth)
                require(_http(PULLS, cookie=owner_cookie).status == 200, "New PR index unavailable")
                require(b"Pre-existing issue reply" in _http(old_issue,cookie=viewer_cookie).body and b"Pre-existing PR reply" in _http(old_pr,cookie=viewer_cookie).body,"Migration lost Issue or PR discussion")
                require(_http("/assets/forge.css").status==200,"Forge stylesheet missing")
                _git(source,"push",FORGE_URL,"fixture-review:refs/heads/qa/review",account=owner)
                entry = _http("/pulls/create", cookie=owner_cookie, form={
                    "csrf": owner_csrf, "slug": PROJECT, "source": "qa/review", "target": "main",
                    "title": "Migration QA", "description": "Created only on the migrated copy.",
                })
                pr_url = entry.headers.get("Location", "")
                require(entry.status == 303 and re.fullmatch(re.escape(PULLS) + r"/[1-9][0-9]*", pr_url),
                        "Could not create PR on migrated copy")
                require(_http(pr_url, cookie=viewer_cookie).status == 200, "Inherited viewer cannot see new PR")
                require(_http("/pulls/comment", cookie=viewer_cookie, form={"csrf": viewer_csrf, "slug": PROJECT,
                        "id": pr_url.rsplit("/", 1)[1], "body": "Confirmed migrated viewer session."}).status == 303,
                        "Inherited viewer session cannot comment")
                merge = _http("/pulls/merge", cookie=owner_cookie, form={"csrf": owner_csrf, "slug": PROJECT,
                              "id": pr_url.rsplit("/", 1)[1], "expected_source": feature.decode(),
                              "expected_target": initial.decode()})
                require(merge.status == 303, "Migrated repo rejected an ordinary PR fast-forward")
                _clone_and_check(work, "copied-merged-clone", pat, feature, filename="feature.txt", content=ADDITION)
                persist_probe.probe("verify", thumbprint, data=h.data, app=new_app)

            with h.ready("v010-restart-detached", new_app, h.new, domain=True, enabled=True, ro=False):
                _verify_inherited(*auth)
                require(b"Confirmed migrated viewer session." in _http(pr_url, cookie=viewer_cookie).body,
                        "New PR comment did not survive detached restart")
                require(_git(source, "ls-remote", FORGE_URL, "refs/heads/main", account=pat).split()[0] == feature,
                        "Merged target did not survive detached restart")
            capture_new = _snapshot(h.new)
            h.refuses("reject-v09-on-v010", old_app, h.new, b"Unexpected or incomplete Forge",
                      domain=True, enabled=True, policy="existing", ro=False)
            require(_snapshot(h.new) == capture_new, "Old binary changed new volume on incompatible startup")

            with h.ready("rollback-v09-original", old_app, h.old, domain=True, enabled=True,
                         policy="existing", ro=False):
                _verify_inherited(*auth)
                require(_http(PULLS, cookie=owner_cookie).status == 200 and _http(pr_url, cookie=owner_cookie).status == 404,
                        "Rollback showed v0.10-only PR data")
                _clone_and_check(work, "rollback-old-clone", pat, initial, filename="original.txt", content=INITIAL)
                require(_git(source, "ls-remote", FORGE_URL, "refs/heads/fixture-review", account=pat).split()[0]
                        == feature, "Rollback lost previous feature ref")
                _clone_and_check(work, "legacy-rollback-clone", legacy_read, legacy_tip, url=LEGACY_URL,
                                 filename=persist_probe.FILE, content=persist_probe.PAYLOAD)
                persist_probe.probe("verify", thumbprint, data=h.data, app=old_app)

            require(_snapshot(h.old) == capture_old and _snapshot(h.data) == capture_legacy,
                    "Copy or rollback changed original bytes, file identities or permissions")
            require(_snapshot(h.new) == capture_new, "Rollback modified v0.10-only data")
            credentials = (owner, viewer, pat, legacy_read, legacy_write)
            sensitive = tuple(account[1] for account in credentials) + tuple(
                _headers(account)["Authorization"] for account in credentials
            ) + (owner_cookie.partition("=")[2], viewer_cookie.partition("=")[2], owner_csrf, viewer_csrf)
            require(not any(token.encode() in p.read_bytes() for token in sensitive for p in h.logs),
                    "Rehearsal service logs contained a fixture credential")


def main():
    old = Path(os.environ.get("RV_TEST_V010_APP", HERE / "fixtures" / "releases" / "0.10")).resolve(strict=True)
    new = Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(strict=True)
    nginx = Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve(strict=True)
    require(not os.path.samefile(old, new), "Rehearsal requires different old and new application trees")
    _exercise(old, new, nginx)
    print("PASS: real Nginx v0.10 schema 3 -> disabled staging -> offline schema 4 copy -> detached startup/restart -> isolated v0.10 rollback; PAT, grants, sessions, refs, and legacy preserved")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--copy-child":
        _child_copy(*(Path(arg) for arg in sys.argv[2:6]), sys.argv[6])
    else:
        main()
