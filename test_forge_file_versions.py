"""Bounded file history over verified readers and stock Git storage."""
from pathlib import Path
import re
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import forge_git as git
from forge_repo_search import SearchStale
from test_forge_git import TEST_GIT, commit as stock_commit, git as stock


def oid(number):
    return f"{number:040x}"


PATH = "док x/деталь *.txt"
PARTS = tuple(PATH.encode("utf-8").split(b"/"))
REGULAR, EXECUTABLE, DIR = b"100644", b"100755", b"40000"


class MemoryHistory:
    def __init__(self, roots, trees):
        self.roots = roots
        self.commit = Mock(side_effect=self._commit)
        self.tree = Mock(side_effect=trees.__getitem__)
        self.preview = Mock(return_value=("text", 5, "hello"))

    def _commit(self, name):
        revision = int(name, 16)
        parents = (oid(revision - 1), oid(999)) if revision > 1 else ()
        return self.roots[revision - 1], parents, f"Change {revision}\nRest".encode()

    def read(self, revision=None, parts=PARTS, until=None, *, base=None, blame=False):
        return git._file_versions(
            oid(len(self.roots)), parts, revision,
            time.monotonic() + 4 if until is None else until,
            commit=self.commit, tree=self.tree, preview=self.preview, base=base, blame=blame,
        )


class FileVersionTests(unittest.TestCase):
    def test_mode_delete_readd_exact_path_and_unchanged_snapshot(self):
        directory, name = PARTS
        old, next_ = oid(300), oid(301)
        history = MemoryHistory([oid(i) for i in range(101, 107)], {
            oid(101): [(DIR, directory, oid(201))],
            oid(102): [(DIR, directory, oid(202))],
            oid(103): [(DIR, directory, oid(203))],
            oid(104): [(DIR, directory, oid(204))],
            oid(105): [(DIR, directory, oid(204)), (REGULAR, b"unrelated", oid(302))],
            oid(106): [(REGULAR, directory, oid(302))],
            oid(201): [(REGULAR, name, old)],
            oid(202): [(EXECUTABLE, name, old)],
            oid(203): [(REGULAR, b"renamed.txt", old)],
            oid(204): [(REGULAR, name, next_)],
        })
        report = history.read()
        self.assertEqual(report, dict(
            tip=oid(6), limited=False, at_tip=False, version=None,
            changes=[
                dict(oid=oid(6), subject="Change 6", before="100644", after=None),
                dict(oid=oid(4), subject="Change 4", before=None, after="100644"),
                dict(oid=oid(3), subject="Change 3", before="100755", after=None),
                dict(oid=oid(2), subject="Change 2", before="100644", after="100755"),
                dict(oid=oid(1), subject="Change 1", before=None, after="100644"),
            ],
        ))
        history.preview.assert_not_called()
        self.assertEqual(sum(args == (oid(204),) for args, _ in history.tree.call_args_list), 1)
        for missing in (3, 6):
            with self.assertRaises(FileNotFoundError):
                history.read(oid(missing))
        history.preview.assert_not_called()

        snapshot = history.read(oid(5))["version"]
        self.assertEqual(snapshot, dict(oid=oid(5), mode="100644", kind="text", size=5, text="hello"))
        history.preview.assert_called_once_with(next_)
        with self.assertRaises(FileNotFoundError):
            history.read(parts=(directory, b"missing.txt"))
        renamed = history.read(parts=(directory, b"renamed.txt"))
        self.assertEqual([row["oid"] for row in renamed["changes"]], [oid(4), oid(3)])

    def test_first_parent_window_counts_unrelated_commits_and_stops_at_lookahead(self):
        root, prior = oid(101), oid(102)
        path = (b"file",)
        history = MemoryHistory([prior, prior] + [root] * 20, {
            prior: [(REGULAR, b"file", oid(301))], root: [(REGULAR, b"file", oid(302))],
        })
        for outside in (oid(1), oid(2), oid(999)):
            with self.assertRaises(FileNotFoundError):
                history.read(outside, path)
        self.assertNotIn(oid(999), [args[0] for args, _ in history.commit.call_args_list])
        history.tree.assert_not_called()
        history.preview.assert_not_called()

        history.commit.reset_mock()
        report = history.read(oid(3), path)
        self.assertEqual([args[0] for args, _ in history.commit.call_args_list],
                         [oid(n) for n in range(22, 1, -1)])
        self.assertTrue(report["limited"] and report["at_tip"])
        self.assertEqual(report["changes"], [
            dict(oid=oid(3), subject="Change 3", before="100644", after="100644"),
        ])
        self.assertEqual(report["version"]["oid"], oid(3))
        history.preview.assert_called_once_with(oid(302))

    def test_comparison_preserves_direction_and_reuses_one_blob_preview(self):
        blob, changed = oid(300), oid(301)
        path = (b"file",)
        history = MemoryHistory([oid(101), oid(102), oid(103)], {
            oid(101): [(REGULAR, b"file", blob)],
            oid(102): [(EXECUTABLE, b"file", blob)],
            oid(103): [(EXECUTABLE, b"file", changed)],
        })
        for base, revision, modes in ((1, 2, ("100644", "100755")),
                                      (2, 1, ("100755", "100644")),
                                      (2, 2, ("100755", "100755"))):
            with self.subTest(base=base, revision=revision):
                history.commit.reset_mock()
                history.tree.reset_mock()
                history.preview.reset_mock()
                report = history.read(oid(revision), path, base=oid(base))
                self.assertEqual((report["base"]["oid"], report["version"]["oid"]),
                                 (oid(base), oid(revision)))
                self.assertEqual((report["base"]["mode"], report["version"]["mode"]), modes)
                self.assertEqual(report["base"]["text"], report["version"]["text"])
                self.assertEqual(history.commit.call_count, 3)
                self.assertEqual(history.tree.call_count, 3)
                history.preview.assert_called_once_with(blob)
        single = history.read(oid(2), path)
        self.assertNotIn("base", single)
        self.assertEqual(single["version"], report["version"])

    def test_comparison_checks_both_sides_before_preview_and_shares_deadline(self):
        old, new = oid(300), oid(301)
        path = (b"file",)
        history = MemoryHistory([oid(101), oid(102), oid(103)], {
            oid(101): [(REGULAR, b"file", old)],
            oid(102): [],
            oid(103): [(REGULAR, b"file", new)],
        })
        with self.assertRaises(ValueError):
            history.read(parts=path, base=oid(1))
        history.commit.assert_not_called()
        for base, revision in ((1, 2), (2, 1), (999, 1), (1, 999)):
            with self.subTest(base=base, revision=revision), self.assertRaises(FileNotFoundError):
                history.read(oid(revision), path, base=oid(base))
        history.preview.assert_not_called()

        with patch.object(git.time, "monotonic", return_value=0) as clock:
            def consume_deadline(blob):
                clock.return_value = 10
                return "text", 5, "hello"

            history.preview.side_effect = consume_deadline
            with self.assertRaisesRegex(ValueError, "deadline"):
                history.read(oid(3), path, until=10, base=oid(1))
        history.preview.assert_called_once_with(old)

    def test_invalid_path_budget_deadline_and_missing_objects_fail_closed(self):
        root, blob = oid(101), oid(300)
        history = MemoryHistory([root], {
            root: [(REGULAR, b"file", blob), (REGULAR, b"other", oid(301))],
        })
        for path in ((), (b".git", b"x"), (b"..",), (b"x/y",), (b"x",) * 65, ("file",)):
            with self.subTest(path=path), self.assertRaises(ValueError):
                history.read(parts=path)
        with self.assertRaises(ValueError):
            history.read("HEAD", (b"file",))
        with self.assertRaises(ValueError):
            history.read(parts=(b"file",), until=time.monotonic())
        history.commit.assert_not_called()

        for limit in ("MAX_FILE_HISTORY_TREES", "MAX_FILE_HISTORY_ENTRIES",
                      "MAX_FILE_HISTORY_MESSAGE_BYTES"):
            with self.subTest(limit=limit), patch.object(git, limit, 1 if limit.endswith("ENTRIES") else 0):
                with self.assertRaisesRegex(ValueError, "budget"):
                    history.read(oid(1), (b"file",))
        history.preview.assert_not_called()

        history.preview.side_effect = FileNotFoundError("missing stored blob")
        with self.assertRaisesRegex(ValueError, "preview unavailable"):
            history.read(oid(1), (b"file",))
        history.tree.side_effect = FileNotFoundError("missing stored tree")
        with self.assertRaisesRegex(ValueError, "tree unavailable"):
            history.read(parts=(b"file",))

    def test_blame_window_and_lookahead_metadata(self):
        path = (b"file",)
        outside, original, edited, newer = map(oid, (300, 301, 302, 303))
        roots = [oid(101), oid(102), oid(103), oid(104)] + [oid(105)] * 17 + [oid(106)]
        trees = {
            oid(101): [(REGULAR, b"file", outside)],
            oid(102): [(REGULAR, b"file", outside)],
            oid(103): [(REGULAR, b"file", original)],
            oid(104): [(EXECUTABLE, b"file", original)],
            oid(105): [(EXECUTABLE, b"file", edited)],
            oid(106): [(REGULAR, b"file", newer)],
        }

        def load(blob):
            text = {original: "same\nold\ntail\n", edited: "added\nsame\nchanged\ntail\n"}[blob]
            return "text", len(text), text

        for existed in (True, False):
            with self.subTest(existed=existed):
                history = MemoryHistory(roots, {**trees, oid(102): trees[oid(102)] if existed else []})
                history.preview.side_effect = load
                report = history.read(oid(5), path, blame=True)
                self.assertTrue(report["limited"])
                self.assertEqual(report["blame"], [
                    dict(oid=oid(5), line=1),
                    None if existed else dict(oid=oid(3), line=1),
                    dict(oid=oid(5), line=3),
                    None if existed else dict(oid=oid(3), line=3),
                ])
                self.assertEqual([args[0] for args, _ in history.preview.call_args_list], [edited, original])
                with self.assertRaises(FileNotFoundError):
                    history.read(oid(2), path, blame=True)
                self.assertEqual(history.preview.call_count, 2)

    def test_blame_handles_absence_and_refuses_unsupported_ancestors(self):
        path = (b"file",)
        before, after = oid(300), oid(301)
        roots = [oid(101), oid(102)]
        trees = {roots[0]: [(REGULAR, b"file", before)], roots[1]: [(REGULAR, b"file", after)]}
        pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 100\n"
        for unsupported in (("text", 7, "old\rnew"), ("text", len(pointer), pointer),
                            ("binary", 10, None), ("large", git.MAX_TEXT + 1, None)):
            history = MemoryHistory(roots, trees)
            history.preview.side_effect = lambda blob: unsupported if blob == before else ("text", 4, "new\n")
            self.assertIsNone(history.read(oid(2), path, blame=True)["blame"])

        recreated = MemoryHistory([roots[0], oid(103), roots[1]], {**trees, oid(103): []})
        recreated.preview.return_value = ("text", 4, "new\n")
        self.assertEqual(recreated.read(oid(3), path, blame=True)["blame"], [dict(oid=oid(3), line=1)])
        recreated.preview.assert_called_once_with(after)
        recreated.preview.return_value = ("text", 0, "")
        self.assertEqual(recreated.read(oid(3), path, blame=True)["blame"], [])

        failed = MemoryHistory(roots, trees)
        failed.preview.side_effect = [("text", 4, "new\n"), FileNotFoundError("missing ancestor blob")]
        with self.assertRaisesRegex(ValueError, "preview unavailable"):
            failed.read(oid(2), path, blame=True)

    def test_blame_finds_noncontiguous_repeats_and_stops_after_rewrite(self):
        before, after = oid(300), oid(301)
        history = MemoryHistory([oid(100), oid(101), oid(102)], {
            oid(100): [(REGULAR, b"file", oid(299))],
            oid(101): [(REGULAR, b"file", before)],
            oid(102): [(REGULAR, b"file", after)],
        })
        # A longest common substring would lose one of the unchanged lines.
        self.assertEqual(git._blame_parents(list("aaaab"), list("babaa"), lambda _: None),
                         [None, 0, None, 1, 2])
        texts = {before: "before\n", after: "after\n"}
        history.preview.side_effect = lambda blob: ("text", len(texts[blob]), texts[blob])
        self.assertEqual(history.read(oid(3), (b"file",), blame=True)["blame"],
                         [dict(oid=oid(3), line=1)])
        self.assertEqual(history.preview.call_count, 2)

    def test_blame_selection_and_optional_budgets(self):
        path = (b"file",)
        roots = [oid(101), oid(102), oid(103)]
        old, middle, new = map(oid, (300, 301, 302))
        history = MemoryHistory(roots, {
            root: [(REGULAR, b"file", blob)] for root, blob in zip(roots, (old, middle, new))
        })
        for revision, base, blame in ((None, None, True), (oid(3), oid(2), True), (oid(1), None, 1),
                                     (oid(1), None, None), (oid(1), None, "true")):
            with self.subTest(blame=blame, revision=revision, base=base), self.assertRaises(ValueError):
                history.read(revision, path, base=base, blame=blame)
        history.commit.assert_not_called()

        texts = {old: "one\nold\n", middle: "one\nmiddle\n", new: "one\nnew\n"}
        history.preview.side_effect = lambda blob: ("text", len(texts[blob]), texts[blob])
        self.assertNotIn("blame", history.read(oid(3), path))
        for name, value in (("BLAME_MAX_LINES", 1), ("BLAME_MAX_BYTES", 16), ("BLAME_MAX_COMPARISONS", 8)):
            with self.subTest(budget=name), patch.object(git, name, value):
                self.assertIsNone(history.read(oid(3), path, blame=True)["blame"])
        with patch.object(git.time, "monotonic", return_value=0):
            self.assertIsNone(history.read(oid(3), path, until=.2, blame=True)["blame"])

        repeated = "same\n" * 1999
        texts.update({old: repeated + "old\n" + repeated, middle: repeated + "edit\n" + repeated})
        with patch.object(git, "BLAME_MAX_COMPARISONS", 5000):
            lines = history.read(oid(2), path, blame=True)["blame"]
        self.assertEqual(len(lines), 3999)
        self.assertEqual(lines[1999], dict(oid=oid(2), line=2000))
        self.assertEqual(lines[2000], dict(oid=oid(1), line=2001))

    def test_ordinary_wrapper_rechecks_the_pin_even_on_missing_path(self):
        root, tip = oid(101), oid(1)
        history = MemoryHistory([root], {root: [(REGULAR, b"file", oid(300))]})
        repo = Mock(refs={"feature/cam": tip}, deadline=time.monotonic() + 4,
                    get_commit=history.commit, tree=history.tree)
        with patch.object(git, "repo_path"), patch.object(git, "_ReadRepository", return_value=repo):
            with self.assertRaises(SearchStale):
                git.file_versions("/unused", "synthetic", "feature/cam", "file", expected_tip=oid(2))
            history.commit.assert_not_called()
            repo._refs.return_value = {"feature/cam": oid(2)}
            for name in ("file", "missing"):
                with self.subTest(name=name), self.assertRaises(SearchStale):
                    git.file_versions("/unused", "synthetic", "feature/cam", name, expected_tip=tip)
            self.assertEqual(repo._refs.call_count, 2)


@unittest.skipUnless(TEST_GIT, "stock Git needed for ordinary storage fixture")
class StockFileVersionTests(unittest.TestCase):
    def test_blame_matches_stock_git_loose_and_packed(self):
        if not all((git.APP / name).is_file() for name in ("rv-core", "rv-pack", "rv-indexpack")):
            self.skipTest("Rattle native helper executables unavailable")
        with tempfile.TemporaryDirectory(prefix="rv-python-file-blame-") as temp:
            root = Path(temp).resolve()
            repo = git.create(root, "fixture")
            work = root / "work"
            work.mkdir()
            stock(work, "init", "--object-format=sha1", "-q", "-b", "main")
            source = work / PATH
            source.parent.mkdir()
            source.write_bytes(b"first\r\nremove\nthird\r\nlast")
            first = stock_commit(work, "Root")
            source.write_bytes(b"added\nfirst\r\nthird\r\nlast")
            changed = stock_commit(work, "Insert and delete")
            source.chmod(0o755)
            mode = stock_commit(work, "Executable")
            stock(work, "switch", "-qc", "feature/line")
            source.write_bytes(b"added\nfirst\r\nthird\r\nlast\n")
            side = stock_commit(work, "Add final LF")
            stock(work, "switch", "-q", "main")
            identity = ("-c", "user.name=Local Test", "-c", "user.email=local@example.invalid",
                        "-c", "commit.gpgSign=false")
            stock(work, *identity, "merge", "-q", "--no-ff", "-m", "Merge side", "feature/line")
            merge = stock(work, "rev-parse", "HEAD").decode("ascii")
            tip = merge
            stock(work, "push", "-q", str(repo), "main")

            def read(revision):
                return git.file_versions(root, "fixture", "main", PATH,
                                         expected_tip=tip, revision=revision, blame=True)

            def oracle(revision):
                rows = stock(repo, "--literal-pathspecs", "blame", "--first-parent",
                             "--line-porcelain", revision, "--", PATH)
                headers = re.findall(rb"^([0-9a-f]{40}) ([0-9]+) ([0-9]+)(?: [0-9]+)?$", rows, re.MULTILINE)
                self.assertEqual([int(line) for _, _, line in headers], [1, 2, 3, 4])
                return [dict(oid=commit.decode("ascii"), line=int(original)) for commit, original, _ in headers]

            for packed in (False, True):
                with self.subTest(packed=packed):
                    if packed:
                        stock(repo, "gc", "--prune=now")
                        self.assertTrue(any((repo / "objects" / "pack").glob("*.pack")))
                    else:
                        self.assertTrue((repo / "objects" / tip[:2] / tip[2:]).is_file())
                    for revision in (first, changed, mode, merge):
                        self.assertEqual(read(revision)["blame"], oracle(revision))
                    self.assertNotIn(side, [entry["oid"] for entry in read(merge)["blame"]])
                    stock(repo, "fsck", "--strict", "--full")

            for _ in range(17):
                stock(work, *identity, "commit", "--allow-empty", "-qm", "Unrelated")
            tip = stock(work, "rev-parse", "HEAD").decode("ascii")
            stock(work, "push", "-q", str(repo), "main")
            self.assertEqual(stock(repo, "rev-parse", "main~19").decode("ascii"), changed)
            self.assertEqual(stock(repo, "rev-parse", "main~20").decode("ascii"), first)
            report = read(merge)
            self.assertTrue(report["limited"])
            # The oldest visible commit's baseline is also unknown if its
            # parent has the file. The reader never opens that parent's blob.
            expected = [None if entry["oid"] in (first, changed) else entry for entry in oracle(merge)]
            self.assertEqual(report["blame"], expected)
            with self.assertRaises(FileNotFoundError):
                read(first)
            stock(repo, "fsck", "--strict", "--full")

    def test_loose_and_packed_file_history_match_stock_git(self):
        if not all((git.APP / name).is_file() for name in ("rv-core", "rv-pack", "rv-indexpack")):
            self.skipTest("Rattle native helper executables unavailable")
        with tempfile.TemporaryDirectory(prefix="rv-python-file-history-") as temp:
            root = Path(temp).resolve()
            repo = git.create(root, "fixture")
            work = root / "work"
            work.mkdir()
            stock(work, "init", "--object-format=sha1", "-q", "-b", "main")
            source = work / PATH
            source.parent.mkdir()
            source.write_text("first version\n", encoding="utf-8")
            first = stock_commit(work, "Root")
            source.chmod(0o755)
            mode = stock_commit(work, "Executable")
            source.write_bytes(b"\x00binary")
            binary = stock_commit(work, "Binary")
            source.unlink()
            deleted = stock_commit(work, "Remove")
            source.write_bytes(b"x" * (git.MAX_TEXT + 1))
            tip = stock_commit(work, "Restore")
            stock(work, "push", "-q", str(repo), "main")

            def read(revision=None, *, base=None):
                return git.file_versions(root, "fixture", "main", PATH,
                                         expected_tip=tip, revision=revision, base=base)

            for stage in ("loose", "packed"):
                with self.subTest(stage=stage):
                    if stage == "packed":
                        stock(repo, "gc", "--prune=now")
                        self.assertTrue(any((repo / "objects" / "pack").glob("*.pack")))
                    else:
                        self.assertTrue((repo / "objects" / tip[:2] / tip[2:]).is_file())
                    expected = stock(repo, "--literal-pathspecs", "log", "--first-parent", "--no-renames",
                                     "--format=%H", "main", "--", PATH).decode("ascii").splitlines()
                    self.assertEqual([row["oid"] for row in read()["changes"]], expected)
                    self.assertEqual(expected, [tip, deleted, binary, mode, first])
                    self.assertFalse(read()["limited"])
                    self.assertEqual(read(first)["version"], dict(
                        oid=first, mode="100644", kind="text", size=14, text="first version\n"))
                    self.assertEqual(read(mode)["version"]["mode"], "100755")
                    self.assertEqual(read(binary)["version"]["kind"], "binary")
                    self.assertEqual(read(tip)["version"]["kind"], "large")
                    forward = read(binary, base=first)
                    reverse = read(first, base=binary)
                    self.assertEqual(forward["base"], reverse["version"])
                    self.assertEqual(forward["version"], reverse["base"])
                    self.assertEqual(forward["base"]["text"],
                                     stock(repo, "show", f"{first}:{PATH}").decode() + "\n")
                    self.assertEqual(forward["version"]["kind"], "binary")
                    for base, revision in ((None, deleted), (first, deleted), (deleted, first)):
                        with self.assertRaises(FileNotFoundError):
                            read(revision, base=base)
                    stock(repo, "fsck", "--strict", "--full")

            for _ in range(17):
                stock(work, "-c", "user.name=Local Test", "-c", "user.email=local@example.invalid",
                      "-c", "commit.gpgSign=false", "commit", "--allow-empty", "-qm", "Unrelated")
            tip = stock(work, "rev-parse", "HEAD").decode("ascii")
            stock(work, "push", "-q", str(repo), "main")
            self.assertEqual(stock(repo, "rev-parse", "main~19").decode("ascii"), binary)
            self.assertEqual(stock(repo, "rev-parse", "main~20").decode("ascii"), mode)
            edge = read(tip, base=binary)
            self.assertTrue(edge["limited"])
            self.assertEqual(edge["base"]["kind"], "binary")
            self.assertEqual(edge["version"]["kind"], "large")
            for base, revision in ((mode, tip), (tip, mode)):
                with self.assertRaises(FileNotFoundError):
                    read(revision, base=base)
            stock(repo, "fsck", "--strict", "--full")


if __name__ == "__main__":
    unittest.main()
