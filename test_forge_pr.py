"""Private PR SQLite lifecycle and cross-store interruption tests.

Git callbacks below are local contract fakes for deterministic crash boundaries.
Real branch proof/publication is independently covered in test_forge_git and
the v0.10 round-trip suite; these tests never touch external repositories.
"""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_pr as pr
from test_forge_git import TEST_GIT, commit, git

OLD = "a" * 40
NEW = "b" * 40
LATER = "c" * 40
PASSWORD = "disposable PR test password"


class LostProcess(BaseException):
    pass


class RefFixture:
    def __init__(self):
        self.target = (OLD, 7, 42)
        self.source = (NEW, 7, 44)
        self.renames = 0
        self.failpoint = None
        self.after_staged = lambda: None

    def observe(self, target):
        if target != "main":
            raise AssertionError("incorrect target")
        return self.target

    def publish(self, source, target, source_oid, target_oid, *, before_publish, publication_guard):
        if (source, target) != ("feature", "main"):
            raise AssertionError("incorrect branches")
        if self.failpoint == "before-witness":
            raise LostProcess()
        if self.source[0] != source_oid or self.target[0] != target_oid:
            raise pr.PRConflict("stale tip")
        before_publish(9, 123)
        self.after_staged()
        if self.failpoint == "after-witness":
            raise LostProcess()
        with publication_guard():
            if self.source[0] != source_oid or self.target[0] != target_oid:
                raise pr.PRConflict("stale tip")
            self.target = (source_oid, 9, 123)
            self.renames += 1
            if self.failpoint == "after-rename":
                raise OSError("publication returned an uncertain outcome")


class PRTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name) / "auth"
        self.store = auth.Store(self.directory)
        self.store.bootstrap("owner", PASSWORD)
        self.store.add_user("writer", PASSWORD, "writer")
        self.store.add_user("reader", PASSWORD, "reader")
        self.store.add_user("isolated", PASSWORD, "writer")
        for slug in ("paper", "other"):
            self.store.register_repo(slug)
        self.store.grant("paper", "writer", "contributor")
        self.store.grant("paper", "reader", "viewer")
        self.store.grant("other", "isolated", "contributor")
        self.owner = self.store.login("owner", PASSWORD)
        self.writer = self.store.login("writer", PASSWORD)
        self.reader = self.store.login("reader", PASSWORD)
        self.isolated = self.store.login("isolated", PASSWORD)
        self.pr = pr.PRStore(self.store)

    def opened(self, *, slug="paper", source="feature", actor=None, **options):
        choices = {"title": "Сверить результат", "body": "Review <fixture> & notes.",
                   "source_oid": NEW, "target_oid": OLD}
        choices.update(options)
        return self.pr.open(slug, actor=actor if actor is not None else self.writer, source=source,
                            target="main", **choices)

    def reopened(self):
        return pr.PRStore(auth.Store(self.directory))

    def test_read_and_write_acl_csrf_and_session_expiry(self):
        result = self.opened()
        self.assertEqual((result["author"], result["status"]), ("writer", "open"))
        self.assertEqual(self.pr.detail("paper", 1, self.reader[0])["title"], "Сверить результат")
        for cookie in (None, "z" * 43, self.isolated[0]):
            with self.assertRaises(FileNotFoundError):
                self.pr.list("paper", cookie)
            with self.assertRaises(FileNotFoundError):
                self.pr.detail("paper", 1, cookie)
            with self.assertRaises(FileNotFoundError):
                self.pr.counts("paper", cookie)
        with self.assertRaises(FileNotFoundError):
            self.pr.detail("other", 1, self.owner[0])
        with self.assertRaises(auth.ActorDenied):
            self.opened(source="viewer-cannot-open", actor=self.reader)
        with self.assertRaises(auth.ActorDenied):
            self.pr.close("paper", 1, actor=self.reader)
        with self.assertRaises(auth.ActorDenied):
            self.pr.comment("paper", 1, "wrong account", actor=self.isolated)
        with self.assertRaises(auth.ActorDenied):
            self.pr.comment("paper", 1, "wrong CSRF", actor=(self.reader[0], self.writer[1]))
        with self.assertRaises(auth.ActorDenied):
            self.pr.comment("paper", 1, "missing actor", actor=None)
        with patch.object(pr.time, "time", return_value=result["created_at"] + auth.SESSION_SECONDS + 1):
            with self.assertRaises(auth.ActorDenied):
                self.pr.comment("paper", 1, "expired session", actor=self.reader)
            with self.assertRaises(FileNotFoundError):
                self.pr.detail("paper", 1, self.reader[0])
        posted = self.pr.comment("paper", 1, "Нужно проверить\r\nещё раз.", actor=self.reader)
        self.assertEqual(posted["author"], "reader")
        self.assertEqual(posted["body"], "Нужно проверить\nещё раз.")
        self.store.grant("paper", "reader", "none")
        with self.assertRaises(FileNotFoundError):
            self.pr.detail("paper", 1, self.reader[0])
        with self.assertRaises(auth.ActorDenied):
            self.pr.comment("paper", 1, "grant revoked", actor=self.reader)
        self.assertEqual(self.pr.detail("paper", 1, self.owner[0])["comments"][0], posted)

    def test_pagination_repository_numbering_history_and_counts(self):
        self.opened()
        with self.assertRaises(pr.PRConflict):
            self.opened()
        closed = self.pr.close("paper", 1, actor=self.owner)
        self.assertEqual((closed["status"], closed["closed_by"]), ("closed", "owner"))
        self.opened()
        self.opened(source="alternative")
        other = self.opened(slug="other", actor=self.isolated)
        self.assertEqual(other["number"], 1)
        self.assertEqual(other["author"], "isolated")
        self.assertEqual(self.pr.counts("paper", self.owner[0]), {"open": 2, "closed": 1, "merged": 0})
        before = None
        numbers = []
        while True:
            result = self.pr.list("paper", self.reader[0], before=before, limit=1)
            numbers.extend(item["number"] for item in result["items"])
            before = result["next_before"]
            if before is None:
                break
        self.assertEqual(numbers, [3, 2, 1])
        for number in range(3):
            self.pr.comment("paper", 2, f"comment {number}", actor=self.reader)
        first = self.pr.detail("paper", 2, self.reader[0], limit=2)
        self.assertEqual(first["comment_count"], 3)
        self.assertEqual(first["next_after"], 2)
        second = self.pr.detail("paper", 2, self.reader[0], after=first["next_after"])
        self.assertEqual([x["number"] for x in second["comments"]], [3])
        self.assertIsNone(second["next_after"])
        self.store.revoke("writer")
        self.assertEqual(self.pr.detail("paper", 1, self.owner[0])["author"], "writer")
        with self.assertRaises(FileNotFoundError):
            self.reopened().detail("paper", 1, self.writer[0])

    def test_input_and_storage_bounds(self):
        for title in (" ", "long\nline", "я" * 121, "😀" * 61, "\ud800"):
            with self.assertRaises(ValueError):
                self.opened(title=title)
        with self.assertRaises(ValueError):
            self.opened(body="x" * (pr.MAX_BODY_BYTES + 1))
        with self.assertRaises(ValueError):
            self.opened(source="invalid//branch")
        with self.assertRaises(pr.PRConflict):
            self.opened(source_oid=OLD)
        with self.assertRaises(ValueError):
            self.opened(body="x" * (pr.MAX_DISCUSSION_CHARS + 1))
        self.opened(title="я" * 120, body="😀" * pr.MAX_DISCUSSION_CHARS)
        for cursor in (True, 0, -1, 2 ** 31, "2"):
            with self.assertRaises(ValueError):
                self.pr.list("paper", self.owner[0], before=cursor)
        with self.assertRaises(ValueError):
            self.pr.detail("paper", 1, self.owner[0], limit=pr.MAX_PAGE + 1)
        with self.assertRaises(ValueError):
            self.pr.comment("paper", 1, "x" * (pr.MAX_COMMENT_BYTES + 1), actor=self.reader)
        with self.assertRaises(ValueError):
            self.pr.comment("paper", 1, "😀" * 513, actor=self.reader)
        with self.assertRaises(ValueError):
            self.pr.comment("paper", 1, "x" * (pr.MAX_DISCUSSION_CHARS + 1), actor=self.reader)
        with patch.object(pr, "MAX_COMMENTS_PER_PR", 1):
            self.pr.comment("paper", 1, "😀" * 512, actor=self.reader)
            with self.assertRaises(pr.PRConflict):
                self.pr.comment("paper", 1, "beyond cap", actor=self.reader)
        with patch.object(pr, "MAX_PRS_PER_REPO", 1):
            with self.assertRaises(pr.PRConflict):
                self.opened(source="beyond-cap")

    def test_one_successful_merge_disallows_replay(self):
        self.opened()
        f = RefFixture()
        with self.assertRaises(auth.ActorDenied):
            self.pr.merge("paper", 1, actor=self.reader, publish=f.publish, observe=f.observe)
        success = self.pr.merge("paper", 1, actor=self.writer, publish=f.publish, observe=f.observe)
        self.assertEqual((success["status"], success["merged_by"], success["merged_oid"]), ("merged", "writer", NEW))
        self.assertEqual(self.reopened().counts("paper", self.owner[0]), {"open": 0, "closed": 0, "merged": 1})
        with self.assertRaises(pr.PRConflict):
            self.pr.merge("paper", 1, actor=self.owner, publish=f.publish, observe=f.observe)
        self.assertEqual(f.renames, 1)
        self.assertEqual(self.pr.pending(), [])

    def test_changed_source_or_target_has_no_publication(self):
        self.opened()
        for field in ("source", "target"):
            f = RefFixture()
            setattr(f, field, (LATER, 7, 55))
            with self.assertRaises(pr.PRConflict):
                self.pr.merge("paper", 1, actor=self.writer, publish=f.publish, observe=f.observe)
            self.assertEqual(f.renames, 0)
            self.assertEqual(self.pr.pending(), [])
            self.assertEqual(self.pr.detail("paper", 1, self.owner[0])["status"], "open")
        self.pr.close("paper", 1, actor=self.writer)
        self.assertEqual(self.opened(source_oid=LATER)["number"], 2)

    def test_revocation_after_staging_prevents_publication(self):
        self.opened()
        f = RefFixture()
        f.after_staged = lambda: self.store.grant("paper", "writer", "viewer")
        with self.assertRaises(auth.ActorDenied):
            self.pr.merge("paper", 1, actor=self.writer, publish=f.publish, observe=f.observe)
        self.assertEqual(f.renames, 0)
        self.assertEqual(self.pr.pending(), [("paper", 1)])
        self.assertEqual(self.reopened().reconcile("paper", 1, observe=f.observe), "blocked")
        self.assertEqual(self.pr.detail("paper", 1, self.owner[0])["status"], "open")
        self.assertEqual(self.pr.close("paper", 1, actor=self.owner)["status"], "closed")

    def test_before_witness_process_exit_is_not_replayed(self):
        self.opened()
        f = RefFixture()
        f.failpoint = "before-witness"
        with self.assertRaises(LostProcess):
            self.pr.merge("paper", 1, actor=self.writer, publish=f.publish, observe=f.observe)
        self.assertEqual(self.reopened().pending(), [("paper", 1)])
        self.assertEqual(self.reopened().reconcile("paper", 1, observe=f.observe), "none")
        self.assertEqual(f.renames, 0)
        self.assertEqual(self.pr.detail("paper", 1, self.owner[0])["merge_state"], "none")

    def test_after_witness_before_rename_never_moves_branch_on_recovery(self):
        self.opened()
        f = RefFixture()
        f.failpoint = "after-witness"
        with self.assertRaises(LostProcess):
            self.pr.merge("paper", 1, actor=self.writer, publish=f.publish, observe=f.observe)
        with self.assertRaises(pr.PRConflict):
            self.pr.close("paper", 1, actor=self.owner)
        self.assertEqual(self.reopened().reconcile("paper", 1, observe=f.observe), "blocked")
        self.assertEqual(f.target[0], OLD)
        self.assertEqual(f.renames, 0)

    def test_exact_authenticated_receipt_can_reconcile_after_unconfirmed_rename(self):
        self.opened()
        f = RefFixture()
        f.failpoint = "after-rename"
        with self.assertRaises(auth.StoreError):
            self.pr.merge("paper", 1, actor=self.writer, publish=f.publish, observe=f.observe)
        self.assertEqual((self.pr.detail("paper", 1, self.owner[0])["status"], f.renames), ("open", 1))
        recovery = self.reopened()
        self.assertEqual(recovery.reconcile("paper", 1, observe=f.observe), "merged")
        self.assertEqual(recovery.reconcile("paper", 1, observe=f.observe), "merged")
        self.assertEqual(recovery.pending(), [])
        self.assertEqual(f.renames, 1)

    def test_comment_rejects_closed_merged_pending_and_blocked_states(self):
        self.opened()
        self.pr.comment("paper", 1, "open discussion", actor=self.reader)
        self.pr.close("paper", 1, actor=self.owner)
        with self.assertRaises(pr.PRConflict):
            self.pr.comment("paper", 1, "already closed", actor=self.reader)
        self.opened()
        f = RefFixture()
        f.failpoint = "after-witness"
        with self.assertRaises(LostProcess):
            self.pr.merge("paper", 2, actor=self.writer, publish=f.publish, observe=f.observe)
        with self.assertRaises(pr.PRConflict):
            self.pr.comment("paper", 2, "pending merge", actor=self.reader)
        self.assertEqual(self.pr.reconcile("paper", 2, observe=f.observe), "blocked")
        with self.assertRaises(pr.PRConflict):
            self.pr.comment("paper", 2, "blocked merge", actor=self.reader)
        self.pr.close("paper", 2, actor=self.owner)
        self.opened()
        f = RefFixture()
        self.pr.merge("paper", 3, actor=self.owner, publish=f.publish, observe=f.observe)
        with self.assertRaises(pr.PRConflict):
            self.pr.comment("paper", 3, "already merged", actor=self.reader)

    @unittest.skipUnless(TEST_GIT, "System Git is required for the local Git client")
    def test_real_git_receipt_after_publication_error_and_stock_clone(self):
        import forge_compare as cmp
        import forge_git
        from test_forge_branches import serve

        root = self.directory.parent / "git-forge"
        root.mkdir(mode=0o700)
        forge_git.create(root, "project")
        self.store.register_repo("project")
        local = self.directory.parent / "local"
        local.mkdir()
        git(local, "init", "-q", "--initial-branch=main")
        (local / "base.txt").write_text("base\n")
        old = commit(local, "Initial main")
        with serve(root) as (url, guard):
            git(local, "push", url, "main")
            git(local, "switch", "-c", "feature")
            (local / "new.txt").write_text("new\n")
            new = commit(local, "Feature commit")
            git(local, "push", url, "feature")

            def publish(source, target, source_oid, target_oid, **hooks):
                return cmp.merge_ff(root, "project", source, target, source_oid, target_oid, **hooks)

            def observe_failure(target):
                self.assertEqual(cmp.ref_witness(root, "project", target)[0], new)
                raise OSError("fixture refuses final read-back")

            with guard:
                self.pr.open("project", actor=self.owner, title="Merge", body="", source="feature", target="main",
                             source_oid=new, target_oid=old)
                with self.assertRaises(cmp.PublicationUncertain):
                    self.pr.merge("project", 1, actor=self.owner, publish=publish, observe=observe_failure)
                receipt = cmp.ref_witness(root, "project", "main", sync=True)
                self.assertEqual(self.pr.detail("project", 1, self.owner[0])["status"], "open")
                self.assertEqual(self.reopened().reconcile(
                    "project", 1, observe=lambda branch: cmp.ref_witness(root, "project", branch, sync=True)
                ), "merged")
                self.assertEqual(cmp.ref_witness(root, "project", "main", sync=True), receipt)
                self.assertEqual(self.pr.detail("project", 1, self.owner[0])["merged_oid"], new)
            git(self.directory.parent, "clone", "-q", url, "after-recovery")
            clone = self.directory.parent / "after-recovery"
            self.assertEqual(git(clone, "rev-parse", "HEAD"), new.encode())
            self.assertEqual((clone / "new.txt").read_bytes(), b"new\n")
            git(clone, "fsck", "--strict")

    def test_same_oid_from_another_ref_file_does_not_confirm_merge(self):
        self.opened()
        f = RefFixture()
        f.failpoint = "after-rename"
        with self.assertRaises(auth.StoreError):
            self.pr.merge("paper", 1, actor=self.writer, publish=f.publish, observe=f.observe)
        f.target = (NEW, 9, 777)
        recovery = self.reopened()
        self.assertEqual(recovery.reconcile("paper", 1, observe=f.observe), "blocked")
        self.assertEqual(recovery.reconcile("paper", 1, observe=f.observe), "blocked")
        row = recovery.detail("paper", 1, self.owner[0])
        self.assertEqual((row["status"], row["merge_state"], row["merged_oid"]), ("open", "blocked", None))
        self.assertEqual(f.renames, 1)


if __name__ == "__main__":
    unittest.main()
