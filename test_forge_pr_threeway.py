"""Contract tests for v0.11 SQLite receipt of a generated merge commit."""
from pathlib import Path
import tempfile
import unittest

import forge_auth as auth
import forge_pr as pr

OLD = "a" * 40
SOURCE = "b" * 40
RESULT = "c" * 40
OTHER = "d" * 40
PASSWORD = "disposable three way receipt fixture"
DEVICE = 7
INODE = 129


class LostProcess(BaseException):
    pass


class RefFixture:
    """Trusted adapter double; nothing here is a public Git/HTTP input."""
    def __init__(self):
        self.target = (OLD, DEVICE, 33)
        self.source = SOURCE
        self.result = RESULT
        self.publications = 0
        self.stage = None
        self.after_stage = lambda: None
        self.override_readback = None
        self.got_planned = []

    def observe(self, target):
        if target != "main":
            raise AssertionError("incorrect target")
        return self.override_readback if self.override_readback is not None else self.target

    def publish(self, source, target, source_oid, target_oid, *, before_publish, publication_guard):
        if (source, target) != ("feature", "main"):
            raise AssertionError("unexpected branches")
        if self.stage == "no-proof":
            raise LostProcess()
        if (source_oid, target_oid) != (self.source, self.target[0]):
            raise pr.PRConflict("stale preflight snapshot")
        before_publish(DEVICE, INODE, self.result)
        self.got_planned.append(self.result)
        self.after_stage()
        if self.stage == "before-rename":
            raise LostProcess()
        with publication_guard():
            if (source_oid, target_oid) != (self.source, self.target[0]):
                raise pr.PRConflict("stale final snapshot")
            self.target = (self.result, DEVICE, INODE)
            self.publications += 1
            if self.stage == "after-rename":
                raise LostProcess()


class GeneratedReceiptTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "auth"
        self.store = auth.Store(self.directory)
        self.store.bootstrap("owner", PASSWORD)
        self.store.add_user("writer", PASSWORD, "writer")
        self.store.register_repo("paper")
        self.store.grant("paper", "writer", "contributor")
        self.owner = self.store.login("owner", PASSWORD)
        self.writer = self.store.login("writer", PASSWORD)
        self.pr = pr.PRStore(self.store)
        self.pr.open(
            "paper", actor=self.writer, title="Merge branches", body="", source="feature", target="main",
            source_oid=SOURCE, target_oid=OLD,
        )

    def fresh(self):
        return pr.PRStore(auth.Store(self.directory))

    def row(self):
        return self.pr.detail("paper", 1, self.owner[0])

    def intent(self):
        with self.store._connection(snapshot=True) as conn:
            return conn.execute(
                "SELECT device,inode,result_oid,state FROM pull_request_merges WHERE slug='paper' AND pr_number=1"
            ).fetchone()

    def merge(self, fixture):
        return self.pr.merge("paper", 1, actor=self.writer, publish=fixture.publish, observe=fixture.observe)

    def test_pins_generated_result_before_publication_and_keeps_source_audit(self):
        fixture = RefFixture()
        seen = []
        fixture.after_stage = lambda: seen.append((self.intent(), fixture.target, self.row()["status"]))
        record = self.merge(fixture)
        self.assertEqual(seen, [((str(DEVICE), str(INODE), RESULT, "pending"), (OLD, DEVICE, 33), "open")])
        self.assertEqual((record["status"], record["source_oid"], record["target_oid"],
                          record["merged_oid"], record["merged_by"]), ("merged", SOURCE, OLD, RESULT, "writer"))
        self.assertEqual(self.fresh().detail("paper", 1, self.owner[0])["merged_oid"], RESULT)
        self.assertIsNone(self.intent())
        self.assertEqual(fixture.publications, 1)
        with self.assertRaises(pr.PRConflict):
            self.merge(fixture)
        self.assertEqual(fixture.publications, 1)

    def test_failures_before_publication_never_move_or_replay(self):
        fixture = RefFixture()
        fixture.stage = "no-proof"
        with self.assertRaises(LostProcess):
            self.merge(fixture)
        self.assertEqual(self.intent(), (None, None, None, "pending"))
        self.assertEqual(self.fresh().reconcile("paper", 1, observe=fixture.observe), "none")
        fixture.stage = "before-rename"
        with self.assertRaises(LostProcess):
            self.merge(fixture)
        self.assertEqual(self.intent(), (str(DEVICE), str(INODE), RESULT, "pending"))
        self.assertEqual(self.fresh().reconcile("paper", 1, observe=fixture.observe), "blocked")
        self.assertEqual(self.fresh().reconcile("paper", 1, observe=fixture.observe), "blocked")
        self.assertEqual((fixture.target[0], fixture.publications), (OLD, 0))

    def test_after_rename_reconciliation_proves_the_generated_result_once(self):
        fixture = RefFixture()
        fixture.stage = "after-rename"
        with self.assertRaises(LostProcess):
            self.merge(fixture)
        self.assertEqual(self.row()["status"], "open")
        self.assertEqual(self.intent(), (str(DEVICE), str(INODE), RESULT, "pending"))
        recovered = self.fresh()
        self.assertEqual(recovered.reconcile("paper", 1, observe=fixture.observe), "merged")
        self.assertEqual(recovered.reconcile("paper", 1, observe=fixture.observe), "merged")
        self.assertEqual(self.row()["merged_oid"], RESULT)
        self.assertEqual(fixture.publications, 1)

    def test_does_not_certify_old_source_or_permit_new_write_on_stale_ref(self):
        fixture = RefFixture()
        fixture.after_stage = lambda: setattr(fixture, "source", OTHER)
        with self.assertRaises(pr.PRConflict):
            self.merge(fixture)
        self.assertEqual(fixture.publications, 0)
        # Another operation landed only the pre-merge source. Even an otherwise
        # exact file identity is not proof of our different planned result.
        fixture.target = (SOURCE, DEVICE, INODE)
        self.assertEqual(self.fresh().reconcile("paper", 1, observe=fixture.observe), "blocked")
        self.assertEqual((self.row()["status"], self.row()["merged_oid"]), ("open", None))
        self.assertEqual(fixture.publications, 0)

    def test_exact_oid_without_same_receipt_does_not_certify(self):
        fixture = RefFixture()
        fixture.stage = "after-rename"
        with self.assertRaises(LostProcess):
            self.merge(fixture)
        fixture.target = (RESULT, DEVICE, INODE + 1)
        self.assertEqual(self.fresh().reconcile("paper", 1, observe=fixture.observe), "blocked")
        self.assertIsNone(self.row()["merged_oid"])
        self.assertEqual(fixture.publications, 1)

    def test_live_csrf_session_gate_rechecks_after_receipt_is_staged(self):
        fixture = RefFixture()
        fixture.after_stage = lambda: self.store.logout(self.writer[0])
        with self.assertRaises(auth.ActorDenied):
            self.merge(fixture)
        self.assertEqual(self.row()["status"], "open")
        self.assertEqual(fixture.publications, 0)
        self.assertEqual(self.fresh().reconcile("paper", 1, observe=fixture.observe), "blocked")

    def test_invalid_or_noop_planned_results_do_not_create_receipt(self):
        fixture = RefFixture()
        for result in (OLD, "0" * 40, "Z" * 40, "a" * 39, 3):
            with self.subTest(result=result), self.assertRaises(pr.MergeUncertain):
                fixture.result = result
                self.merge(fixture)
            self.assertIsNone(self.intent())
        self.assertEqual(fixture.publications, 0)
        self.assertEqual(self.row()["status"], "open")


if __name__ == "__main__":
    unittest.main()
