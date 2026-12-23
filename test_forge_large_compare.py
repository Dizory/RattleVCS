"""Offline Rattle/stock Git fixtures for 0.21 Large Git PR comparisons."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_catalogue as catalogue
import forge_git as git
import forge_history_profile as profile
import forge_large_browse as browse
import forge_large_compare as compare
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_objects as objects
import forge_ui as ui
from forge_server import make_server
from test_forge_large_graph import STOCK_GIT, _deadline, _git


SLUG = "comparison-fixture"
OTHER = "neighbor"
SOURCE = "team/change"
TARGET = "main"
UTF_NAME = "parts/план & '2'.txt"
SECRET_FIXTURE_PASSWORD = "Disposable comparison ACL fixture password"


@unittest.skipUnless(STOCK_GIT, "stock Git needed for independent offline commit/pack fixtures")
class LargeCompareTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-pr-compare-"))).resolve()
        self.root, self.stock = self.home/"forge", self.home/"stock"
        self.root.mkdir(mode=0o700)
        self.stock.mkdir(mode=0o700)
        (self.root/"repos").mkdir(mode=0o700)
        self.store = auth.Store(self.root/"auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", SECRET_FIXTURE_PASSWORD)
            self.store.add_user("viewer", SECRET_FIXTURE_PASSWORD, "reader")
            self.store.add_user("outsider", SECRET_FIXTURE_PASSWORD, "reader")
            self.tokens = {name: self.store.login(name, SECRET_FIXTURE_PASSWORD)[0]
                           for name in ("owner", "viewer", "outsider")}
        for slug in (SLUG, OTHER):
            catalogue.create(self.root, self.store, slug)
        self.store.grant(SLUG, "viewer", "viewer")
        self.store.grant(OTHER, "outsider", "viewer")
        self.repo, self.neighbor = (git.repo_path(self.root, slug) for slug in (SLUG, OTHER))
        for bare in (self.repo, self.neighbor):
            mode.activate(bare)
        _git(self.stock, "init", "--object-format=sha1", "-b", "main", "-q")
        self._write("alpha.txt", b"before one\nkeep here\n")
        self._write("gone.txt", b"remove me\n")
        self._write("script.sh", b"#!/bin/sh\nprintf hello\n")
        self.base = self._record("Common history")

        self._write("target.txt", b"main received target content\n")
        self.target = self._record("Target-only work")
        self._push(TARGET, graph.ZERO, self.target)

        _git(self.stock, "switch", "-c", SOURCE, self.base)
        self._write("alpha.txt", b"after <script>\nkeep here\nmissing final LF")
        (self.stock/"gone.txt").unlink()
        (self.stock/"script.sh").chmod(0o755)
        self._write(UTF_NAME, b"Portable original filename\n")
        self._write("zero.bin", b"\x00\x17\xff")
        self.left = self._record("Source payload")
        self._git_configured("merge", "--no-ff", TARGET, "-m", "Union from both parents")
        self.source = self._rev("HEAD")
        self._push(SOURCE, graph.ZERO, self.source, already=(self.target,))
        multi.receive_branch(self.repo, "feature/premerge", graph.ZERO, self.left, {},
                             deadline=_deadline(), authorize=lambda: True)
        _git(self.repo, "fsck", "--strict")

    def _write(self, name, body):
        path = self.stock / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)

    def _git_configured(self, *args):
        return _git(self.stock, "-c", "user.name=Comparison fixture",
                    "-c", "user.email=fixture@example.invalid", *args)

    def _record(self, subject):
        _git(self.stock, "add", "-A")
        self._git_configured("commit", "-qm", subject)
        return self._rev("HEAD")

    def _rev(self, rev):
        return _git(self.stock, "rev-parse", rev).decode("ascii")

    @contextmanager
    def _staged(self, *rev):
        with tempfile.TemporaryDirectory(dir=self.home) as area, tempfile.TemporaryFile(mode="w+b") as incoming:
            _git(self.stock, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=("\n".join(rev) + "\n").encode("ascii"), out=incoming)
            incoming.seek(0)
            yield objects.stage_pack(incoming, Path(area), deadline=_deadline())

    def _push(self, branch, old, new, *, already=(), repo=None):
        with self._staged(new, *("^"+value for value in (already or ((old,) if old != graph.ZERO else ())))) as stage:
            multi.receive_branch(self.repo if repo is None else repo, branch, old, new, stage,
                                 deadline=_deadline(), authorize=lambda: True)

    def _compare(self, source=SOURCE, target=TARGET, pin_source=None, pin_target=None):
        return compare.compare_pinned(self.root, SLUG, source, target,
                                      self.source if pin_source is None else pin_source,
                                      self.target if pin_target is None else pin_target)

    def _unchanged(self):
        return {str(path.relative_to(self.repo)): (stat.st_ino, stat.st_mode, stat.st_ctime_ns,
                                                   stat.st_mtime_ns, hashlib.sha256(path.read_bytes()).digest()
                                                   if path.is_file() else None)
                for path in self.repo.rglob("*") if (stat := path.lstat())}

    def test_real_two_parent_dag_add_remove_modify_executable_and_plain_patch(self):
        before = self._unchanged()
        self.assertEqual(_git(self.stock, "rev-list", "--parents", "--max-count=1", self.source).split(),
                         [self.source.encode(), self.left.encode(), self.target.encode()])
        left, right = map(int, _git(self.stock, "rev-list", "--left-right", "--count",
                                    f"{self.source}...{self.target}").split())
        result = self._compare()
        self.assertEqual((left, right), (2, 0))
        self.assertEqual((result["ahead"], result["behind"]), (left, right))
        self.assertEqual((result["relation"], result["can_merge"], result["stale"]), ("fast-forward", True, False))
        self.assertEqual((result["source_head"], result["target_head"]), (self.source, self.target))
        self.assertEqual((result["current_source_head"], result["current_target_head"]), (self.source, self.target))
        self.assertEqual(result["source_commits"], [
            {"oid": self.source, "subject": "Union from both parents"}, {"oid": self.left, "subject": "Source payload"},
        ])
        self.assertEqual(result["target_commits"], [])
        self.assertFalse(result["commits_truncated"])
        rows = {row["path"]: row for row in result["changes"]}
        self.assertEqual({name: row["status"] for name,row in rows.items()},
                         {"alpha.txt": "M", "gone.txt": "D", "script.sh": "M", UTF_NAME: "A", "zero.bin": "A"})
        self.assertEqual((rows["script.sh"]["old_mode"], rows["script.sh"]["new_mode"]), ("100644", "100755"))
        self.assertEqual(rows["script.sh"]["diff_kind"], "mode-only")
        self.assertIn("new mode 100755", rows["script.sh"]["diff"])
        self.assertEqual((rows["gone.txt"]["old_mode"], rows["gone.txt"]["new_mode"]), ("100644", None))
        self.assertIn("-before one\n", rows["alpha.txt"]["diff"])
        self.assertIn("+after <script>\n", rows["alpha.txt"]["diff"])
        self.assertIn("\\ No newline at end of file", rows["alpha.txt"]["diff"])
        self.assertEqual((rows["zero.bin"]["diff_kind"], rows["zero.bin"]["diff"]), ("binary", None))
        self.assertEqual((result["binary_count"], result["binary_count_exact"]), (1, True))
        self.assertFalse(result["truncated"])
        status = {"A": "added", "M": "modified", "D": "deleted"}
        html = ui._pull_changes({"changes": [row | {"status": status[row["status"]]} for row in rows.values()]})
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&amp;", html)
        self.assertNotIn("<script>", html)
        self.assertEqual(self._unchanged(), before)

    def test_diverged_equal_source_behind_unrelated_use_real_branch_graph(self):
        diverged = self._compare("feature/premerge", pin_source=self.left)
        self.assertEqual((diverged["relation"], diverged["ahead"], diverged["behind"]), ("diverged", 1, 1))
        reverse = self._compare(TARGET, SOURCE, self.target, self.source)
        self.assertEqual((reverse["relation"], reverse["ahead"], reverse["behind"]), ("source-behind", 0, 2))
        equal = self._compare(TARGET, TARGET, self.target, self.target)
        self.assertEqual((equal["relation"], equal["changes"], equal["ahead"], equal["behind"]), ("equal", [], 0, 0))
        tree = self._rev(self.source + "^{tree}")
        unrelated = self._git_configured("commit-tree", tree, "-m", "Independent root").decode("ascii")
        self._push("new/root", graph.ZERO, unrelated, already=(self.source,))
        other = self._compare("new/root", pin_source=unrelated)
        self.assertEqual((other["relation"], other["ahead"], other["behind"]), ("unrelated", 1, 2))

    def test_pins_never_open_wrong_branch_foreign_unreachable_or_blob_as_roots(self):
        tree = self._rev(self.source + "^{tree}")
        foreign = self._git_configured("commit-tree", tree, "-m", "Different private repo only").decode("ascii")
        self._push(TARGET, graph.ZERO, foreign, repo=self.neighbor)
        orphan = self._git_configured("commit-tree", tree, "-m", "Never attached to a branch").decode("ascii")
        blob = self._rev(self.source + ":alpha.txt")
        seen = []
        verify = browse._stream_object

        def observed(state, oid, *args, **kwargs):
            seen.append(oid)
            return verify(state, oid, *args, **kwargs)

        with patch.object(browse, "_stream_object", side_effect=observed):
            for wrong in (self.left, self.source, foreign, orphan, blob):
                with self.subTest(wrong=wrong), self.assertRaises(compare.Conflict):
                    self._compare(pin_target=wrong)
        self.assertNotIn(foreign, seen)
        self.assertNotIn(orphan, seen)
        self.assertNotIn(blob, seen)
        for malformed in ("../src", "0"*40, self.source.upper()):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                self._compare(pin_source=malformed)
        with self.assertRaises(FileNotFoundError):
            self._compare("wrong/branch")

    def test_ancestor_pins_remain_readable_but_current_live_id_is_stale(self):
        _git(self.stock, "switch", TARGET)
        self._write("target-future.txt", b"Added after the PR was opened.\n")
        later = self._record("Advance live target")
        self._push(TARGET, self.target, later)
        result = self._compare()
        self.assertTrue(result["stale"])
        self.assertEqual(result["current_target_head"], later)
        self.assertEqual(result["target_head"], self.target)
        self.assertEqual(result["relation"], "fast-forward")
        self.assertNotIn("target-future.txt", {row["path"] for row in result["changes"]})

    def test_portable_paths_and_large_blob_no_materialization_no_fake_binary_count(self):
        self._write("Case.txt", b"casefold sibling 1")
        self._write("case.txt", b"casefold sibling 2")
        self._write("not:portable.txt", b"unsafe Windows component")
        self._write("asset.step", (b"\x00Large synthetic ordinary file!\xff" * 800000)[:20*objects.MIB])
        later = self._record("Add difficult paths and an ordinary large Git file")
        self._push(SOURCE, self.source, later)
        large_oid = self._rev(later + ":asset.step")
        checked = []
        actual_stream = browse._stream_object

        def strict_stream(state, oid, expected, deadline, *, header, accept):
            if oid == large_oid:
                self.assertEqual(expected, b"blob")
                checked.append(True)

                def not_materialized(_):
                    raise AssertionError("an oversized preview must stop at its header")

                accept = not_materialized
            return actual_stream(state, oid, expected, deadline, header=header, accept=accept)

        with patch.object(browse, "_stream_object", side_effect=strict_stream):
            result = self._compare(pin_source=later)
        self.assertTrue(checked)
        rows = {row["path"]: row for row in result["changes"]}
        self.assertEqual((rows["asset.step"]["diff_kind"], rows["asset.step"]["diff"]), ("too-large", None))
        self.assertTrue({"Case.txt", "case.txt", "not:portable.txt"}.isdisjoint(rows))
        self.assertEqual(result["binary_count"], 1)
        self.assertFalse(result["binary_count_exact"])
        self.assertTrue(result["truncated"])

    def test_independent_comparison_budgets_are_honest(self):
        for cap in ("MAX_HISTORY", "MAX_HISTORY_LINKS", "MAX_HISTORY_STEPS", "MAX_COMMIT_BYTES"):
            with self.subTest(cap=cap), patch.object(compare, cap, 1), self.assertRaises(compare.CompareLimit):
                self._compare()
        for cap in ("MAX_TREES", "MAX_TREE_LINKS", "MAX_TREE_BYTES", "MAX_CHANGES",
                    "MAX_CHANGE_BYTES", "MAX_DIFF_STEPS"):
            with self.subTest(cap=cap), patch.object(compare, cap, 1):
                result = self._compare()
            self.assertEqual((result["ahead"], result["behind"]), (2, 0))
            self.assertTrue(result["truncated"])
            self.assertTrue(result["patches_truncated"])
            self.assertFalse(result["binary_count_exact"])
        with patch.object(compare, "MAX_PATCH_FILES", 1):
            result = self._compare()
        self.assertFalse(result["truncated"])  # All changed filenames are still shown.
        self.assertTrue(result["patches_truncated"])
        self.assertFalse(result["binary_count_exact"])
        self.assertEqual((result["binary_count"], result["changes"][-1]["diff_kind"]), (0, "not-previewed"))
        with patch.object(compare, "WORK_SECONDS", 0), self.assertRaises(compare.CompareLimit):
            self._compare()

    def test_final_live_ref_recheck_rejects_moved_branch_without_releasing_stale_result(self):
        _git(self.stock, "switch", TARGET)
        self._write("later.txt", b"Target changes during this synthetic integration check.\n")
        newer = self._record("Target moves during comparison")
        real = compare._previews

        def move_at_end(rows):
            result = real(rows)
            self._push(TARGET, self.target, newer)
            return result

        with patch.object(compare, "_previews", side_effect=move_at_end), self.assertRaises(compare.Conflict):
            self._compare()
        self.assertEqual(compare.heads(self.root, SLUG)[TARGET], newer)

    def test_same_contract_on_extended_and_catalogue_guard_rejects_other_principal(self):
        classic = self._compare()
        self.assertTrue(profile.enable(self.repo))
        extended = self._compare()
        self.assertEqual(extended, classic)
        server = make_server(self.root, ("127.0.0.1", 0), "https://git.example.invalid",
                             stream_enabled=True, branch_enabled=True)
        self.addCleanup(server.server_close)
        for name in ("owner", "viewer"):
            with server.transaction(SLUG, name, session_token=self.tokens[name]):
                self.assertEqual(compare.heads(self.root, SLUG)[SOURCE], self.source)
                self.assertEqual(self._compare()["ahead"], 2)
        with patch.object(graph, "_repo", side_effect=AssertionError("unauthorized comparison opened repository")):
            with self.assertRaises(FileNotFoundError):
                with server.transaction(SLUG, "outsider", session_token=self.tokens["outsider"]):
                    self._compare()
            self.store.grant(SLUG, "viewer", "none")
            with self.assertRaises(FileNotFoundError):
                with server.transaction(SLUG, "viewer", session_token=self.tokens["viewer"]):
                    self._compare()


if __name__ == "__main__":
    unittest.main()
