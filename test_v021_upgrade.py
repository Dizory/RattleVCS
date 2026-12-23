"""Offline v0.20 -> v0.21 Large PR -> guarded v0.20 rollback -> v0.21.

Real stock Git/Nginx and synthetic Forge volumes. The pending/blocked negative
rehearsal uses independent copies, never the originals or an actual site.
"""
import contextlib
import hashlib
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import sqlite3
import tempfile

from unittest.mock import patch

import forge_auth
import forge_compare
import forge_large_pr_publish as publisher
import forge_pr
import persist_probe
from test_v09_upgrade import (
    FORGE_URL, Harness, PROJECT, _check_ports, _commit, _db_version, _git, _http,
    _snapshot, require,
)
from test_v011_upgrade import _auth_demo
from test_v012_upgrade import request
from test_v015_upgrade import BLOB_SIZE, LEGACY_README, LFS_OBJECTS, ORDINARY_BRANCH, _forms, _regular
from test_v016_upgrade import _runtime
from test_v017_upgrade import _seed_source
from test_v018_upgrade import _seed_owner
from test_v020_upgrade import HISTORY, HISTORY_BRANCH, HISTORY_PAGE, HISTORY_PATH, HISTORY_URL, PROFILE_FORM, _refs, _token

HERE = Path(__file__).resolve().parent
PREFLIGHT = runpy.run_path(str(HERE / "preflight-downgrade021.py"))
STALE_BRANCH = "factory/fixture/recheck"
OLD_BRANCH = "manufacturing/older/review"
REGULAR_PR_BRANCH = "ordinary/persistent-review"
ORDINARY_COMMENT = b"Ordinary review stays public only to permitted readers."
LARGE_COMMENT = b"Large review comment survives version rollback."
LARGE_TITLE = "Certified large ordinary Git fast-forward"
STALE_TITLE = "Future Large review must not use a stale target"
BASE_NOTE = b"Original large repo main from 0.20.\n"
FEATURE_NOTE = b"Large PR source added this exact CNC test fixture.\n"
STALE_NOTE = b"Independent later proposal whose target will move.\n"
OLD_NOTE = b"Exact 0.20 advanced main after successful Large Git review.\n"


def _guest_parity(old, new):
    require(_runtime(old, "0.20") == _runtime(new, "0.21"), "The prior native executables changed")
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


def _number(slug, cookie, csrf, source, title):
    response = _http("/pulls/create", cookie=cookie, form=dict(csrf=csrf, slug=slug,
                     source=source, target="main", title=title, description="Synthetic isolated review."))
    match = re.fullmatch(r"/r/" + re.escape(slug) + r"/pulls/([1-9][0-9]*)", response.headers.get("Location", ""))
    require(response.status == 303 and bool(match), "Fixture PR open did not redirect to its own record")
    return match.group(1)


def _comment(slug, number, cookie, csrf, body):
    _forms("/pulls/comment", cookie, csrf, slug=slug, id=number, body=body.decode())


def _pr_page(slug, number, cookie):
    return _http(f"/r/{slug}/pulls/{number}", cookie=cookie)


def _merge(slug, number, cookie, csrf, source, target, *, status):
    answer = _http("/pulls/merge", cookie=cookie, form=dict(
        csrf=csrf, slug=slug, id=number, expected_source=source.decode(), expected_target=target.decode()))
    require(answer.status == status, "Unexpected pinned merge outcome")


def _ordinary_pr(number, cookie):
    answer = _pr_page(PROJECT, number, cookie)
    require(answer.status == 200 and ORDINARY_COMMENT in answer.body,
            "An existing ordinary PR comment disappeared during version changes")


def _record(root, slug, number):
    database = root / "auth" / "auth.sqlite3"
    with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as conn:
        return conn.execute(
            "SELECT status,merged_oid,source_oid,target_oid FROM pull_requests WHERE slug=? AND number=?",
            (slug, int(number)),
        ).fetchone()


def _actor(cookie, csrf):
    return cookie.split("=", 1)[1], csrf


def _preflight(root):
    def mount(path):
        require(path == root, "Unexpected synthetic preflight source")
    return PREFLIGHT["check"](root, uid=os.geteuid(), verify_mount=mount)


def _probe_refusal(root):
    before = _snapshot(root)
    try:
        _preflight(root)
    except PREFLIGHT["UnresolvedMerge"]:
        pass
    else:
        raise AssertionError("Downgrade gate accepted an unresolved journal")
    require(_snapshot(root) == before, "The read-only refusal altered bytes or file metadata")


def _rehearse_interrupted(work, original, number, actor, previous_target, intended_source):
    """Use a real publish and forced observation interruption on copies only."""
    baseline = _snapshot(original)
    shadow = work / "interrupted-merge-copy"
    shutil.copytree(original, shadow)
    store = forge_pr.PRStore(forge_auth.Store(shadow / "auth"))
    number = int(number)
    refs_main = shadow / "repos" / (HISTORY + ".git") / "refs" / "heads" / "main"
    require(refs_main.read_bytes() == previous_target + b"\n", "Fixture started with the wrong target ref")

    def unavailable(_branch):
        raise forge_pr.MergeUncertain("synthetic post-publication observation interruption")

    def publish(*args, **kwargs):
        return publisher.merge_ff(shadow, HISTORY, *args, **kwargs)

    try:
        store.merge(HISTORY, number, actor=actor, publish=publish, observe=unavailable)
    except (forge_pr.MergeUncertain, forge_compare.PublicationUncertain):
        pass
    else:
        raise AssertionError("Expected the synthetic post-publish interruption")
    assert store.pending() == [(HISTORY, number)]
    require(refs_main.read_bytes() == intended_source + b"\n",
            "There was no real Fast-Forward before the injected lost observation")
    _probe_refusal(shadow)

    # A detached copy doesn't retain the original fs/inode witness. Current
    # 0.21 recovery must leave it blocked, and the gate must still deny it.
    blocked = work / "blocked-merge-copy"
    shutil.copytree(shadow, blocked)
    detached = forge_pr.PRStore(forge_auth.Store(blocked / "auth"))
    result = detached.reconcile(HISTORY, number,
                                observe=lambda branch: publisher.ref_witness(blocked, HISTORY, branch, sync=True))
    require(result == "blocked" and not detached.pending(), "Detached copy adopted an invalid ref witness")
    _probe_refusal(blocked)

    # Reconciliation on the exact intact synthetic original witness succeeds.
    result = store.reconcile(HISTORY, number,
                             observe=lambda branch: publisher.ref_witness(shadow, HISTORY, branch, sync=True))
    require(result == "merged" and not store.pending(), "Current-version reconciliation lost a valid receipt")
    _preflight(shadow)
    require(_snapshot(original) == baseline and _record(original, HISTORY, number)[0] == "open",
            "The copied interruption test touched the real lifecycle fixture")
    print("PASS offline preflight: pending and blocked denied read-only, exact witnessed recovery passes", flush=True)


def _check_stock(work, label, owner, expected, digest, text):
    folder = label + "-large"
    _git(work, "clone", "-q", "--branch", "main", HISTORY_URL, folder, account=owner)
    clone = work / folder
    require(_git(clone, "rev-parse", "HEAD") == expected and (clone / "docs" / "note.txt").read_bytes() == text,
            "Large Git clone changed target tip or its committed note")
    model = clone / "model.step"
    with model.open("rb") as file:
        require(hashlib.file_digest(file, "sha256").digest() == digest and model.stat().st_size == BLOB_SIZE,
                "Large Git clone changed the ordinary 20 MiB model")
    _git(clone, "fsck", "--strict")


def exercise(old, new, nginx):
    _check_ports()
    require(old != new, "Release and candidate must be different local trees")
    _guest_parity(old, new)
    owner, reader = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)))
    payload = b"Established independent rollback LFS specimen.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    parent = os.environ.get("RV_TEST_PR_WORKDIR")
    with tempfile.TemporaryDirectory(prefix="rv-v021-lifecycle-", dir=parent) as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, native = (work / "lfs", work / "standard", work / "native")
        for root in (lfs, standard, native):
            root.mkdir(mode=0o700)
        _, digest = _seed_source(native, 3141592602)
        main = _commit(native, "docs/note.txt", BASE_NOTE)
        _git(native, "switch", "-c", HISTORY_BRANCH)
        feature = _commit(native, "docs/note.txt", FEATURE_NOTE)
        _git(standard, "init", "--object-format=sha1", "-b", "main", "-q")
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        _git(standard, "switch", "-c", REGULAR_PR_BRANCH)
        _commit(standard, "proposal.txt", b"Ordinary non-Large proposed change.\n")
        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True,
                    delta_enabled=True, branch_enabled=True, thin_enabled=True, history_enabled=True)
        repo = h.old / "repos" / (HISTORY + ".git")
        target_ref = repo / "refs" / "heads" / "main"
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-020", old, h.old, policy="fresh", lfs_policy="fresh", **args):
                _seed_owner(old, h.old, owner)
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                _forms("/repos", oc, ox, slug=HISTORY)
                _forms("/stream/enable", oc, ox, slug=HISTORY)
                _forms("/access", oc, ox, slug=HISTORY, username=reader[0], level="viewer")
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, "main", account=owner)
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, HISTORY_BRANCH, account=owner)
                _forms(PROFILE_FORM, oc, ox, slug=HISTORY, confirm="extended")
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, ORDINARY_BRANCH, account=owner)
                _git(standard, "push", FORGE_URL, REGULAR_PR_BRANCH, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                reg = _number(PROJECT, oc, ox, REGULAR_PR_BRANCH, "Old ordinary PR")
                _comment(PROJECT, reg, rc, rx, ORDINARY_COMMENT)
                _ordinary_pr(reg, rc)
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _refs(work, dead, {"main": main, HISTORY_BRANCH: feature})
                _check_stock(work, "old", owner, main, digest, BASE_NOTE)
                _regular(work, "old", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(HISTORY_PAGE + "/pulls", cookie=oc).status == 409,
                        "Exact 0.20 unexpectedly exposed Large PRs before upgrade")
            baseline = (_snapshot(h.data), _snapshot(lfs))
            expected_profile = (repo / "config").read_bytes()
            regular_db_record = _record(h.old, PROJECT, reg)
            _preflight(h.old)

            with h.ready("020-to-021-off", new, h.old, policy="existing", **args):
                _ordinary_pr(reg, rc)
                _refs(work, owner, {"main": main, HISTORY_BRANCH: feature})
                require(_http(HISTORY_PAGE + "/pulls", cookie=oc).status == 409,
                        "Disabled .21 exposed Large PRs")
            with h.ready("active-021", new, h.old, policy="existing", large_pr_enabled=True, **args):
                _ordinary_pr(reg, rc)
                number = _number(HISTORY, oc, ox, HISTORY_BRANCH, LARGE_TITLE)
                _comment(HISTORY, number, rc, rx, LARGE_COMMENT)
                open_page = _pr_page(HISTORY, number, rc)
                require(open_page.status == 200 and LARGE_COMMENT in open_page.body,
                        "Permitted viewer cannot comment on new Large PR")
                before = target_ref.stat()
                _merge(HISTORY, number, oc, ox, feature, main, status=303)
                after = target_ref.stat()
                require((before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                        and target_ref.read_bytes() == feature + b"\n",
                        "Fast-forward didn't publish the exact source tip atomically")
                feature_record = _record(h.old, HISTORY, number)
                require(feature_record == ("merged", feature.decode(), feature.decode(), main.decode()),
                        "Merge receipt doesn't record the original pinned refs and actual FF result")
                require(not forge_pr.PRStore(forge_auth.Store(h.old / "auth")).pending(),
                        "A completed merge left an unresolved receipt")
                _check_stock(work, "after-ff", owner, feature, digest, FEATURE_NOTE)
                _regular(work, "new", auth, regular_tip, pointer, payload, lfs_key)

                _git(native, "switch", "-c", STALE_BRANCH, feature.decode())
                stale_source = _commit(native, "docs/note.txt", STALE_NOTE)
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, STALE_BRANCH, account=owner)
                stale_id = _number(HISTORY, oc, ox, STALE_BRANCH, STALE_TITLE)
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                _forms("/access", oc, ox, slug=HISTORY, username=reader[0], level="none")
                require(_pr_page(HISTORY, number, rc).status == 404, "Old reader was not denied after ACL revoked")
            _preflight(h.old)
            _rehearse_interrupted(work, h.old, stale_id, _actor(oc, ox), feature, stale_source)
            # Never start the older image unless the actual stopped Forge
            # fixture (not the recovered shadow) passes on its own.
            _preflight(h.old)
            before_rollback = _snapshot(repo)

            with h.ready("rollback-020", old, h.old, policy="existing", **args):
                require(_pr_page(HISTORY, number, oc).status == 409 and _pr_page(HISTORY, stale_id, oc).status == 409,
                        "Old 0.20 didn't hide Large PRs")
                _ordinary_pr(reg, rc)
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                _refs(work, owner, {"main": feature, HISTORY_BRANCH: feature, STALE_BRANCH: stale_source})
                _check_stock(work, "old-merged", owner, feature, digest, FEATURE_NOTE)
                require(_record(h.old, PROJECT, reg) == regular_db_record
                        and _record(h.old, HISTORY, number) == feature_record
                        and _snapshot(repo) == before_rollback, "Old read or startup changed pinned data")
                _git(native, "switch", "main")
                _git(native, "reset", "--hard", feature.decode())
                older_main = _commit(native, "docs/note.txt", OLD_NOTE)
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, "main", account=owner)
                _git(native, "switch", "-c", OLD_BRANCH)
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, OLD_BRANCH, account=owner)
                _refs(work, owner, {"main": older_main, OLD_BRANCH: older_main,
                                    HISTORY_BRANCH: feature, STALE_BRANCH: stale_source})
                _check_stock(work, "old-advance", owner, older_main, digest, OLD_NOTE)
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401,
                        "Revoked Large Git PAT returned after 0.20 downgrade")
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            after_rollback = _snapshot(repo)

            with h.ready("return-021", new, h.old, policy="existing", large_pr_enabled=True, **args):
                _ordinary_pr(reg, rc)
                _regular(work, "return", auth, regular_tip, pointer, payload, lfs_key)
                reopened = _pr_page(HISTORY, number, oc)
                require(reopened.status == 200 and LARGE_COMMENT in reopened.body and LARGE_TITLE.encode() in reopened.body
                        and _record(h.old, HISTORY, number) == feature_record,
                        "Large PR, comment or FF receipt didn't return intact")
                require(_pr_page(HISTORY, stale_id, oc).status == 200, "Stale PR did not return intact")
                _merge(HISTORY, stale_id, oc, ox, stale_source, feature, status=409)
                require(_record(h.old, HISTORY, stale_id) == ("open", None, stale_source.decode(), feature.decode()),
                        "Stale prior PR did not remain open with its original pins")
                _refs(work, owner, {"main": older_main, OLD_BRANCH: older_main,
                                    HISTORY_BRANCH: feature, STALE_BRANCH: stale_source})
                _check_stock(work, "return", owner, older_main, digest, OLD_NOTE)
                require(_pr_page(HISTORY, number, rc).status == 404
                        and _http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401,
                        "Revoked browser or Git access unexpectedly returned")
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            _preflight(h.old)
            require(_snapshot(repo) == after_rollback, "Read or stale merge attempt changed Git bytes")
            require(_record(h.old, PROJECT, reg) == regular_db_record, "Ordinary PR metadata changed")
        require((_snapshot(h.data), _snapshot(lfs)) == baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes) == vol_ids
                and not any(h.new.iterdir()), "Version switches created or replaced a persistent volume")
        require(_db_version(h.old) == 4 and (repo / "config").read_bytes() == expected_profile,
                "Schema or extended profile marker changed")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version, enabled in ((2, "0.20", False), (3, "0.21", False), (4, "0.21", True),
                                        (5, "0.20", False), (6, "0.21", True)):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and (b"RATTLE_LARGEPR021_READY" in log) == enabled
                    and (not enabled or b"RATTLE_LARGEPR021_READY merge=ff_only named_refs=yes" in log)
                    and b"RATTLE_HISTORY020_READY" in log and b"RATTLE_THIN018_READY" in log
                    and b"RATTLE_BRANCH017_READY" in log and b"RATTLE_LFS_READY" in log,
                    "Unexpected executable startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: exact 0.20 -> 0.21 Large FF/comment -> guarded 0.20 -> 0.21, retained schema4/triple; "
          "ordinary and Large discussion data, atomic receipt, older Git writes/new branch, stale refusal, "
          "revoked access, extended profile, existing ZIP/LFS/TLS")


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V020_APP", HERE / "fixtures" / "releases" / "0.20")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
