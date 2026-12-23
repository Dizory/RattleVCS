"""Defensive downgrade guard fixtures; no app process or external network."""
import contextlib
import fcntl
import os
from pathlib import Path
import runpy
import sqlite3
import tempfile
import unittest

import yaml

import forge_auth
import forge_boot
import forge_catalogue
import forge_large_mode
import forge_large_tag_profile
import forge_pr
from test_v09_upgrade import _snapshot

HERE = Path(__file__).resolve().parent
PREFLIGHT = runpy.run_path(str(HERE / "preflight-downgrade024.py"))
SLUG = "synthetic-project"


@unittest.skipIf(os.geteuid() == 0, "use the non-root fixture owner")
class PreflightFixtures(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        lock = forge_boot.prepare(self.root, b"synthetic disposable pilot CA identity")
        os.close(lock)
        self.store = forge_auth.Store(self.root / "auth")
        password = "disposable local validation password"
        self.store.bootstrap("owner", password)
        self.actor = self.store.login("owner", password)
        self.assertIsNotNone(self.actor)
        forge_catalogue.create(self.root, self.store, SLUG)
        self.repo = self.root / "repos" / (SLUG + ".git")
        self.assertTrue(forge_large_mode.activate(self.repo))
        self.pr = forge_pr.PRStore(self.store)
        self.record = self.pr.open(SLUG, actor=self.actor, source="fixture/nested", target="main",
                                   source_oid="a"*40, target_oid="b"*40, title="Synthetic preflight", body="")
        self.db = self.root / "auth" / "auth.sqlite3"

    def run_guard(self):
        def mount(path):
            self.assertEqual(path, self.root)
        PREFLIGHT["check"](self.root, uid=os.geteuid(), verify_mount=mount)

    def test_quiesced_exact_source_permits_open_proposal_without_intent(self):
        before = _snapshot(self.root)
        self.run_guard()
        self.assertEqual(_snapshot(self.root), before)

    def test_lock_active_or_sidecar_refused_without_changes(self):
        lock = self.root / forge_boot.LOCK
        before = _snapshot(self.root)
        with lock.open("rb") as held:
            fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_guard()
        self.assertEqual(_snapshot(self.root), before)
        journal = self.db.with_name(self.db.name + "-journal")
        journal.write_bytes(b"synthetic incomplete sidecar; no replay")
        before = _snapshot(self.root)
        with self.assertRaises(PREFLIGHT["DowngradeRefused"]):
            self.run_guard()
        self.assertEqual(_snapshot(self.root), before)

    def test_witnessed_interruption_and_current_reconciled_blocked_both_deny(self):
        def interrupted(*args, before_publish, publication_guard):
            before_publish(30, 40)
            raise forge_pr.MergeUncertain("synthetic staged operation interrupted")
        with self.assertRaises(forge_pr.MergeUncertain):
            self.pr.merge(SLUG, self.record["number"], actor=self.actor, publish=interrupted, observe=lambda _: None)
        self.assertEqual(self.pr.pending(), [(SLUG, self.record["number"])])
        for expected in ("pending", "blocked"):
            with contextlib.closing(sqlite3.connect(self.db)) as db:
                self.assertEqual(db.execute("SELECT state FROM pull_request_merges").fetchall(), [(expected,)])
            before = _snapshot(self.root)
            with self.assertRaises(PREFLIGHT["UnresolvedMerge"]):
                self.run_guard()
            self.assertEqual(_snapshot(self.root), before)
            if expected == "pending":
                # Only the current release's trusted reconciler can choose to
                # block a witnessed mismatch; the preflight never reconciles.
                self.assertEqual(self.pr.reconcile(SLUG, self.record["number"], observe=lambda _: None), "blocked")
        self.assertEqual(self.pr.pending(), [])

    def test_config_branch_and_tag_lock_all_refuse_without_replay(self):
        self.assertTrue(forge_large_tag_profile.enable(self.repo))
        main = self.repo / "refs" / "heads" / "main"
        main.write_text("a" * 40 + chr(10))
        tag = self.repo / "refs" / "tags" / "prior-release"
        tag.write_text("a" * 40 + chr(10))
        main.chmod(0o600)
        tag.chmod(0o600)
        self.run_guard()
        nested = self.repo / "refs" / "heads" / "fixture"
        nested.mkdir(mode=0o700)
        for lock in (self.repo / "config.lock", nested / "candidate.lock", tag.with_name("new-release.lock")):
            lock.touch(mode=0o600)
            before = _snapshot(self.root)
            with self.assertRaises(PREFLIGHT["UnresolvedRef"]):
                self.run_guard()
            self.assertEqual(_snapshot(self.root), before)
            lock.unlink()

    def test_unregistered_repository_never_permits_downgrade(self):
        extra = self.root / "repos" / "unregistered.git"
        extra.mkdir(mode=0o700)
        before = _snapshot(self.root)
        with self.assertRaises(PREFLIGHT["DowngradeRefused"]):
            self.run_guard()
        self.assertEqual(_snapshot(self.root), before)

    def test_unknown_sql_schema_never_permits_downgrade(self):
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.execute("CREATE TABLE unrelated_fixture (secret TEXT)")
        before = _snapshot(self.root)
        with self.assertRaises(PREFLIGHT["DowngradeRefused"]):
            self.run_guard()
        self.assertEqual(_snapshot(self.root), before)


class ComposeTests(unittest.TestCase):
    def test_current_image_offline_nonroot_single_ro_source(self):
        self.skipTest("Operator-specific Compose recipe intentionally omitted from the public source export")


if __name__ == "__main__":
    unittest.main()

# This historical job speaks the sealed schema 4 format, not a serving 0.25 DB.
def load_tests(loader, tests, pattern):
    from qa_release_base import legacy_suite
    return legacy_suite(__name__, tests)
