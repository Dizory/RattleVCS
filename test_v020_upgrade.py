"""Offline v0.19 -> v0.20 history opt-in -> exact v0.19 -> v0.20.

All listeners and stock Git clients use local loopback. A verified stock Git
mirror and complete bundle are made before rollback; synthetic directories
stand in for isolated persistent Docker mounts.
"""
import contextlib
import hashlib
import os
from pathlib import Path
import random
import secrets
import sqlite3
import tempfile
from urllib.parse import urlencode

from unittest.mock import patch

import forge_auth
import persist_probe
import receive_pack
import smart_http
from test_forge_large_graph import _git as _raw_git
from test_v09_upgrade import (
    FORGE_URL, Harness, _check_ports, _commit, _db_version, _git, _http,
    _snapshot, require,
)
from test_v011_upgrade import PAT, _auth_demo
from test_v012_upgrade import request
from test_v015_upgrade import BLOB_SIZE, FIRST_TEXT, LEGACY_README, LFS_OBJECTS, ORDINARY_BRANCH, _forms, _regular
from test_v016_upgrade import _runtime
from test_v017_upgrade import GIT_PATH, MULTI, MULTI_URL, NESTED, _seed_source
from test_v018_upgrade import _seed_owner
from test_v019_upgrade import _classic_git

HERE = Path(__file__).resolve().parent
HISTORY = "three-revisions"
HISTORY_PATH = "/git/" + HISTORY + ".git"
HISTORY_URL = FORGE_URL.rsplit("/", 1)[0] + "/" + HISTORY + ".git"
HISTORY_PAGE = "/r/" + HISTORY
PROFILE_FORM = "/large/history/enable"
HISTORY_BRANCH = "factory/fixture/design"
HISTORY_REF = "refs/heads/" + HISTORY_BRANCH
ORDINARY_TEXT = b"Untouched classic Large Git uses the old profile.\n"
REGULAR_ROLLBACK = b"Exact 0.19 could also write this normal non-Large project.\n"
ROLLBACK_TEXT = b"Exact 0.19 appended this change to an untouched Large Git project.\n"
HISTORY_BYTES = 3 * BLOB_SIZE


def _guest_parity(old, new):
    require(_runtime(old, "0.19") == _runtime(new, "0.20"), "The prior native executables changed")
    old_manifest = (old / "rv-deltastream.sha256").read_bytes()
    require(old_manifest == (new / "rv-deltastream.sha256").read_bytes(), "Delta guest manifest changed")
    expected, name = old_manifest.decode("ascii").split()
    for app in (old, new):
        guest = app / "guest" / name
        if not guest.is_file():
            guest = app / name
        with guest.open("rb") as file:
            require(hashlib.file_digest(file, "sha256").hexdigest() == expected,
                    "Old or new delta guest differs from the declared identity")


def _refs(work, owner, expected):
    got = set(_git(work, "ls-remote", "--refs", HISTORY_URL, account=owner).splitlines())
    wanted = {tip + b"\trefs/heads/" + name.encode("ascii") for name, tip in expected.items()}
    require(got == wanted, "Wrong set of advertised extended Large Git refs")


def _pinned(tip, suffix, *, path=None):
    if suffix == "/large":
        params = dict(branch=HISTORY_BRANCH, tip=tip.decode(), view="file")
    else:
        params = dict(branch=HISTORY_BRANCH, tip=tip.decode())
    if path:
        params["path"] = path
    return HISTORY_PAGE + suffix + "?" + urlencode(params)


def _token(owner_store, account, cookie, csrf):
    label = "Revocable history repository access"
    result = _http("/tokens/issue", cookie=cookie, form=dict(
        csrf=csrf, slug=HISTORY, scope="read", days="3", label=label))
    tokens = PAT.findall(result.body)
    require(result.status == 200 and len(tokens) == 1, "History repo PAT not issued")
    matching = [row["id"] for row in owner_store.list_pats(account[0]) if row["label"] == label]
    require(len(matching) == 1, "History repo PAT id missing")
    return (account[0], tokens[0].decode("ascii")), matching[0]


def _revision(source, revision):
    model = source / "model.step"
    with model.open("wb") as file:
        rng = random.Random(3141592650 + revision)
        for _ in range(BLOB_SIZE // (256 * 1024)):
            file.write(rng.randbytes(256 * 1024))
    with model.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").digest()
    _git(source, "add", "model.step")
    note = f"Extended profile holds model revision {revision} on the nested branch.\n".encode()
    return _commit(source, "docs/note.txt", note), digest, note


def _verify_history_contents(mirror, main, revisions):
    latest = revisions[-1][0]
    required = {main + b" refs/heads/main", latest + b" " + HISTORY_REF.encode()}
    require(set(_git(mirror, "show-ref", "--heads").splitlines()) == required,
            "Offline mirror or bundle has altered/incomplete refs")
    require(_git(mirror, "rev-list", "--first-parent", "-3", HISTORY_REF).splitlines()
            == [tip for tip, digest, text in reversed(revisions)], "Offline history lost a distinct revision")
    identities = set()
    for tip, digest, text in revisions:
        selection = tip.decode() + ":model.step"
        identities.add(_git(mirror, "rev-parse", selection))
        with tempfile.TemporaryFile(mode="w+b") as output:
            _raw_git(mirror, "cat-file", "blob", selection, out=output)
            require(output.seek(0, os.SEEK_END) == BLOB_SIZE, "Historic blob was not a full 20 MiB Git object")
            output.seek(0)
            require(hashlib.file_digest(output, "sha256").digest() == digest, "Historic blob bytes changed")
        require(_git(mirror, "show", tip.decode() + ":docs/note.txt") == text.strip(), "Historic text bytes changed")
    require(len(identities) == 3 and HISTORY_BYTES > 56 * 1024 * 1024,
            "Fixture did not cross the old unique reachable object budget")
    _git(mirror, "fsck", "--strict")


def _export_before_rollback(work, owner, main, revisions):
    mirror = work / "extended-offline-mirror.git"
    _git(work, "clone", "--mirror", "-q", HISTORY_URL, str(mirror), account=owner)
    _verify_history_contents(mirror, main, revisions)
    bundle = work / "extended-before-rollback.bundle"
    _git(mirror, "bundle", "create", str(bundle), "--all")
    _git(mirror, "bundle", "verify", str(bundle))
    # Restore a second independent bare repo FROM THE LOCAL BUNDLE. No HTTP
    # origin, credentials or mounted Forge storage participates.
    copy = work / "reopened-complete-bundle.git"
    _git(work, "clone", "--mirror", "-q", str(bundle), str(copy))
    _verify_history_contents(copy, main, revisions)
    return copy


def _check_download_access(cookie, tip, text):
    # Exercise all existing read paths after profile expansion. The small raw
    # text fits the response harness; the large model is verified via stock Git.
    raw = _http(_pinned(tip, "/large/raw", path="docs/note.txt"), cookie=cookie)
    browse = _http(_pinned(tip, "/large", path="docs/note.txt"), cookie=cookie)
    require(raw.status == 200 and raw.body == text and browse.status == 200
            and text.strip() in browse.body, "Existing pinned browse/raw lost the new profile's tip")


def _refused_without_bytes(response, tips, where):
    status, body = response
    require((status >= 400 or b"ERR " in body or b"ng refs/heads/" in body)
            and b"PACK" not in body and b"ok refs/heads/" not in body
            and all(value not in body for value in tips),
            "An incompatible app served or changed extended Git content: " + where)


def _deny_history(owner, cookie, latest, candidate, candidate_pack):
    tips = (latest, candidate)
    for service in (smart_http.UPLOAD, smart_http.RECEIVE):
        advert = _http(HISTORY_PATH + "/info/refs?service=" + service, account=owner)
        _refused_without_bytes((advert.status, advert.body), tips, "Git discovery")
    upload = smart_http.pkt(b"want " + latest + b"\n") + b"0000" + smart_http.pkt(b"done\n")
    _refused_without_bytes(request(HISTORY_PATH + "/git-upload-pack", owner, "POST", upload,
                                   "application/x-git-upload-pack-request"), tips, "extended upload-pack")
    # Legitimate one-ref fast-forward data from the successful stock clone:
    # ensures the private fixture is refused at direct Git receive as well as
    # discovery, without relying on a malformed or synthetic exploit input.
    wire = receive_pack.pkt(latest + b" " + candidate + b" " + HISTORY_REF.encode()
                            + b"\0report-status object-format=sha1\n")
    wire += b"0000" + candidate_pack
    _refused_without_bytes(request(HISTORY_PATH + "/git-receive-pack", owner, "POST", wire,
                                   "application/x-git-receive-pack-request"), tips, "extended receive-pack")
    for path in (HISTORY_PAGE, _pinned(latest, "/large", path="docs/note.txt"),
                 _pinned(latest, "/large/raw", path="docs/note.txt"), _pinned(latest, "/large/archive.zip")):
        result = _http(path, cookie=cookie)
        _refused_without_bytes((result.status, result.body), tips, "browser content")


def _candidate(work, source, latest):
    candidate = _commit(source, "docs/note.txt", b"Valid later fast-forward must wait for compatible mode.\n")
    require(_git(source, "rev-parse", "HEAD^") == latest, "Refusal specimen not an extended fast-forward")
    with tempfile.TemporaryFile(mode="w+b", dir=work) as pack:
        _raw_git(source, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=candidate + b"\n^" + latest + b"\n", out=pack)
        pack.seek(0)
        data = pack.read(1024 * 1024 + 1)
    require(data.startswith(b"PACK") and 32 <= len(data) <= 1024 * 1024,
            "Unexpected refusal specimen PACK size")
    return candidate, data


def exercise(old, new, nginx):
    _check_ports()
    require(old != new, "Release and candidate must be different local trees")
    _guest_parity(old, new)
    owner, reader = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)))
    payload = b"Established independent rollback LFS specimen.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    work_parent = os.environ.get("RV_TEST_HISTORY_WORKDIR")
    with tempfile.TemporaryDirectory(prefix="rv-v020-lifecycle-", dir=work_parent) as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, classic, native = (work / "lfs", work / "standard", work / "classic", work / "history")
        for root in (lfs, standard, classic, native):
            root.mkdir(mode=0o700)
        classic_main, classic_hash = _seed_source(classic, 3141592601)
        _git(classic, "switch", "-c", NESTED)
        classic_tip = _commit(classic, "docs/note.txt", ORDINARY_TEXT)
        history_main, initial_digest = _seed_source(native, 3141592602)
        _git(native, "switch", "-c", HISTORY_BRANCH)
        initial = _commit(native, "docs/note.txt", FIRST_TEXT + b"History starting branch.\n")
        revisions = [(initial, initial_digest, FIRST_TEXT + b"History starting branch.\n")]
        _git(standard, "init", "--object-format=sha1", "-b", "main", "-q")
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True,
                    delta_enabled=True, branch_enabled=True, thin_enabled=True)
        repos = h.old / "repos"
        extended_repo = repos / (HISTORY + ".git")
        classic_repo = repos / (MULTI + ".git")
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-019", old, h.old, policy="fresh", lfs_policy="fresh", **args):
                _seed_owner(old, h.old, owner)
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                for slug in (HISTORY, MULTI):
                    _forms("/repos", oc, ox, slug=slug)
                    _forms("/stream/enable", oc, ox, slug=slug)
                    _forms("/access", oc, ox, slug=slug, username=reader[0], level="viewer")
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, "main", account=owner)
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, HISTORY_BRANCH, account=owner)
                _git(classic, "-c", "pack.window=0", "push", MULTI_URL, "main", account=owner)
                _git(classic, "-c", "pack.window=0", "push", MULTI_URL, NESTED, account=owner)
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, ORDINARY_BRANCH, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                _refs(work, dead, {"main": history_main, HISTORY_BRANCH: initial})
                _classic_git(work, "original-classic", owner, rc, classic_main, classic_tip, classic_hash, ORDINARY_TEXT)
                _regular(work, "original", auth, regular_tip, pointer, payload, lfs_key)
            baseline = (_snapshot(h.data), _snapshot(lfs))
            old_config = (extended_repo / "config").read_bytes()
            classic_config = (classic_repo / "config").read_bytes()
            root_names = {item.name for item in extended_repo.iterdir()}
            original_hist = _snapshot(extended_repo)

            with h.ready("stage-020-off", new, h.old, policy="existing", **args):
                _regular(work, "stage-off", auth, regular_tip, pointer, payload, lfs_key)
                _refs(work, owner, {"main": history_main, HISTORY_BRANCH: initial})
                result = _http(PROFILE_FORM, cookie=oc, form=dict(csrf=ox, slug=HISTORY, confirm="extended"))
                require(result.status in (400, 403, 404, 409, 503), "Disabled history flag accepted profile activation")
            require(_snapshot(extended_repo) == original_hist, "Disabled mode altered existing bare files")

            with h.ready("extended-020", new, h.old, policy="existing", history_enabled=True, **args):
                _refs(work, owner, {"main": history_main, HISTORY_BRANCH: initial})
                refused = _http(PROFILE_FORM, cookie=rc, form=dict(csrf=rx, slug=HISTORY, confirm="extended"))
                require(refused.status in (403, 404) and _snapshot(extended_repo) == original_hist,
                        "Reader could activate extended history or the existing repo changed without owner choice")
                _forms(PROFILE_FORM, oc, ox, slug=HISTORY, confirm="extended")
                _refs(work, owner, {"main": history_main, HISTORY_BRANCH: initial})
                config = (extended_repo / "config").read_bytes()
                require(config != old_config and _git(extended_repo, "config", "--get", "rattlevcs.historyprofile") == b"1"
                        and {item.name for item in extended_repo.iterdir()} == root_names,
                        "Extended profile did not use the single stock-readable configuration marker")
                for i in (2, 3):
                    record = _revision(native, i)
                    _git(native, "-c", "pack.window=0", "push", HISTORY_URL, HISTORY_BRANCH, account=owner)
                    revisions.append(record)
                latest = revisions[-1][0]
                _check_download_access(rc, latest, revisions[-1][2])
                offline = _export_before_rollback(work, owner, history_main, revisions)
                _regular(work, "active", auth, regular_tip, pointer, payload, lfs_key)
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                _forms("/access", oc, ox, slug=HISTORY, username=reader[0], level="none")
                require(_http(HISTORY_PAGE, cookie=rc).status == 404
                        and _http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401,
                        "Revocation did not take effect")
            frozen = _snapshot(extended_repo)
            require(_db_version(h.old) == 4 and (classic_repo / "config").read_bytes() == classic_config,
                    "Profile changed schema or implicitly converted another repo")
            _verify_history_contents(offline, history_main, revisions)
            blocked, pack = _candidate(work, native, latest)
            print("PASS 0.20: only owner activation, three distinct 20MiB revisions, complete stock mirror and offline bundle restore", flush=True)

            with h.ready("rollback-019", old, h.old, policy="existing", **args):
                _deny_history(owner, oc, latest, blocked, pack)
                require(_snapshot(extended_repo) == frozen, "Exact old .19 modified the extended repo")
                _verify_history_contents(offline, history_main, revisions)
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                _classic_git(work, "rollback-classic", owner, rc, classic_main, classic_tip, classic_hash, ORDINARY_TEXT)
                ordinary_write = _commit(standard, "rollback.txt", REGULAR_ROLLBACK)
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, "main:refs/heads/" + ORDINARY_BRANCH, account=owner)
                _regular(work, "rollback-write-normal", auth, ordinary_write, pointer, payload, lfs_key)
                require((work / "rollback-write-normal-regular" / "rollback.txt").read_bytes() == REGULAR_ROLLBACK,
                        "Exact 0.19 failed to preserve the stock new write in the ordinary project")
                old_write = _commit(classic, "docs/note.txt", ROLLBACK_TEXT)
                _git(classic, "-c", "pack.window=0", "push", MULTI_URL, NESTED, account=owner)
                _classic_git(work, "rollback-classic-write", owner, rc, classic_main, old_write, classic_hash, ROLLBACK_TEXT)
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401,
                        "Revoked history PAT returned after 0.19 rollback")
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            require(_snapshot(extended_repo) == frozen, "Old Git reads/writes altered protected extended storage")
            print("PASS exact 0.19: extended repo refuses all content and Git writes, independent bundle still readable, untouched Large and regular repos work", flush=True)

            with h.ready("return-020-off", new, h.old, policy="existing", **args):
                _deny_history(owner, oc, latest, blocked, pack)
                require(_http(HISTORY_PAGE + "/settings", cookie=oc).status == 200,
                        "Owner recovery settings unavailable with .20 history flag off")
                _regular(work, "return-off", auth, ordinary_write, pointer, payload, lfs_key)
                _classic_git(work, "return-off-classic", owner, rc, classic_main, old_write, classic_hash, ROLLBACK_TEXT)
            require(_snapshot(extended_repo) == frozen, "0.20 history off changed protected repository files")

            with h.ready("return-020-on", new, h.old, policy="existing", history_enabled=True, **args):
                _refs(work, owner, {"main": history_main, HISTORY_BRANCH: latest})
                cloned = work / "return-extended.git"
                _git(work, "clone", "--mirror", "-q", HISTORY_URL, str(cloned), account=owner)
                _verify_history_contents(cloned, history_main, revisions)
                _check_download_access(oc, latest, revisions[-1][2])
                require(_http(_pinned(latest, "/large/raw", path="docs/note.txt"), cookie=rc).status == 404
                        and _http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401,
                        "Revoked browser or Git access unexpectedly returned")
                _regular(work, "return-on", auth, ordinary_write, pointer, payload, lfs_key)
                _classic_git(work, "return-on-classic", owner, rc, classic_main, old_write, classic_hash, ROLLBACK_TEXT)
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            require(_snapshot(extended_repo) == frozen, "Returning on history mode modified existing objects or refs")

        require((_snapshot(h.data), _snapshot(lfs)) == baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes) == vol_ids
                and not any(h.new.iterdir()), "Version switches created or replaced a persistent volume")
        require(_db_version(h.old) == 4 and (classic_repo / "config").read_bytes() == classic_config
                and (extended_repo / "config").read_bytes() == config, "Schema or profile marker changed")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version, enabled in ((2, "0.19", False), (3, "0.20", False), (4, "0.20", True),
                                        (5, "0.19", False), (6, "0.20", False), (7, "0.20", True)):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and (b"RATTLE_HISTORY020_READY" in log) == enabled and b"RATTLE_THIN018_READY" in log
                    and (not enabled or b"RATTLE_HISTORY020_READY opt_in=yes closure_mib=192 objects=512 pack_mib=196" in log)
                    and b"RATTLE_BRANCH017_READY" in log and b"RATTLE_LFS_READY" in log,
                    "Unexpected executable startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: exact 0.19 -> 0.20 opt-in -> exact 0.19 -> 0.20 off/on; 60 MiB native history, stock mirror+bundle, "
          "protected extended repo refuses old/off, classic Large old writes continue, no lost ACL/PAT/session/LFS/ZIP")


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V019_APP", HERE / "fixtures" / "releases" / "0.19")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
