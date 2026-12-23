"""Loopback stock-Git oracles for the bounded Forge three-way merge driver."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import forge_compare as cmp
import forge_git
import forge_merge3 as merge3
from test_forge_branches import serve
from test_forge_git import TEST_GIT, commit, git


@unittest.skipUnless(TEST_GIT, "System Git is required for the external-client test")
class Merge3Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="rv-test-forge-merge3-")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.root = self.work / "forge"
        self.root.mkdir(mode=0o700)
        self.repo = forge_git.create(self.root, "project")
        self.heads = self.repo / "refs" / "heads"
        self.local = self.work / "local"
        self.local.mkdir()
        git(self.local, "init", "-q", "--initial-branch=main")
        folder = self.local / "code"
        folder.mkdir()
        self.code = folder / "machine.cs"
        self.lines = [f"// guard stage {i}\n" for i in range(12)]
        self.code.write_text("".join(self.lines))
        (self.local / "fixture.bin").write_bytes(b"fixture\0old")
        (self.local / "remove.txt").write_text("initial\n")
        self.base = commit(self.local, "Shared base")

    def snapshot(self):
        return {p.relative_to(self.repo): (p.stat().st_ino, p.read_bytes())
                for p in self.repo.rglob("*") if p.is_file()}

    def ref(self, name):
        return (self.heads / name).read_text().strip()

    def compare(self, source, target, *, s="feature", t="main"):
        return merge3.assess(self.root, "project", s, t, source, target)

    def merge(self, source, target, *, s="feature", t="main", **kw):
        return merge3.merge(self.root, "project", s, t, source, target, **kw)

    def prepare(self, url, *, conflict=False, feature="feature"):
        git(self.local, "push", url, "main")
        ours = self.lines.copy()
        ours[2] = "int targetOnly = 21;\n"
        self.code.write_text("".join(ours))
        self.code.chmod(0o755)
        (self.local / "remove.txt").unlink()
        if conflict:
            (self.local / "fixture.bin").write_bytes(b"ours\0")
        target = commit(self.local, "Target side updates")
        git(self.local, "push", url, "main")
        git(self.local, "switch", "-c", feature, self.base)
        theirs = self.lines.copy()
        theirs[2 if conflict else 8] = "int sourceOnly = 42;\n"
        self.code.write_text("".join(theirs))
        (self.local / "файл & note.txt").write_text("source-file\n")
        (self.local / "fixture.bin").write_bytes(b"fixture\0new")
        if conflict:
            (self.local / "remove.txt").write_text("edited in source instead of removed\n")
        source = commit(self.local, "Source side updates")
        git(self.local, "push", url, feature)
        return source, target

    def test_stock_git_tree_ordered_parents_and_guarded_receipt(self):
        with serve(self.root) as (url, guard):
            source, target = self.prepare(url)
            expected = git(self.local, "merge-tree", "--write-tree", target, source).splitlines()[0]
            seen = []
            with guard:
                before = self.snapshot()
                report = self.compare(source, target)
                self.assertEqual(("mergeable3", self.base, []),
                                 (report["status"], report["merge_base"], report["conflicts"]))
                self.assertEqual(before, self.snapshot())

                def durable(dev, ino, result):
                    self.assertNotIn(result, (source, target))
                    self.assertEqual(target, self.ref("main"))
                    locked = self.heads / "main.lock"
                    st = locked.stat()
                    self.assertEqual((dev, ino), (st.st_dev, st.st_ino))
                    self.assertEqual(result + "\n", locked.read_text())
                    self.assertTrue((self.repo / "objects" / result[:2] / result[2:]).is_file())
                    seen.append((result, dev, ino))

                @contextmanager
                def publication_guard():
                    self.assertEqual(1, len(seen))
                    self.assertEqual(target, self.ref("main"))
                    yield
                    self.assertEqual(seen[0], cmp.ref_witness(self.root, "project", "main", sync=True))

                result = self.merge(source, target, actor="operator", before_publish=durable,
                                    publication_guard=publication_guard)
                self.assertEqual(result, seen[0][0])
                self.assertEqual(result, self.ref("main"))
                self.assertEqual(source, self.ref("feature"))
                self.assertEqual(b"ref: refs/heads/main\n", (self.repo / "HEAD").read_bytes())
                self.assertFalse((self.heads / "main.lock").exists())
                self.assertFalse(list(self.repo.glob(".rattle-quarantine-*")))
                self.assertFalse(list((self.repo / "objects" / "pack").glob("*.pack")))
            git(self.work, "clone", "-q", url, "clone")
            check = self.work / "clone"
            self.assertEqual(expected, git(check, "rev-parse", "HEAD^{tree}"))
            self.assertEqual(f"{target} {source}".encode(), git(check, "show", "-s", "--format=%P", result))
            self.assertEqual(b"operator <operator@users.noreply.forge.local>",
                             git(check, "show", "-s", "--format=%an <%ae>", result))
            merged_code = (check / "code" / "machine.cs").read_text()
            self.assertIn("int targetOnly = 21;", merged_code)
            self.assertIn("int sourceOnly = 42;", merged_code)
            self.assertTrue((check / "code" / "machine.cs").stat().st_mode & 0o100)
            self.assertFalse((check / "remove.txt").exists())
            self.assertEqual(b"fixture\0new", (check / "fixture.bin").read_bytes())
            git(check, "fsck", "--strict")

    def test_nested_target_receipt_and_source_ref_are_branch_scoped(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            target_name, source_name = "release/current", "feature/retract-safe"
            git(self.local, "switch", "-c", target_name)
            (self.local / "release.txt").write_text("target\n")
            target = commit(self.local, "Target nested")
            git(self.local, "push", url, target_name)
            git(self.local, "switch", "-c", source_name, self.base)
            (self.local / "patch.txt").write_text("source\n")
            source = commit(self.local, "Source nested")
            git(self.local, "push", url, source_name)
            stock_tree = git(self.local, "merge-tree", "--write-tree", target, source).splitlines()[0]
            seen = []
            with guard:
                self.assertEqual("mergeable3", self.compare(source, target, s=source_name, t=target_name)["status"])
                result = self.merge(source, target, s=source_name, t=target_name,
                                    before_publish=lambda dev, ino, oid: seen.append((oid, dev, ino)))
                self.assertEqual(seen, [cmp.ref_witness(self.root, "project", target_name, sync=True)])
                self.assertEqual(self.base, self.ref("main"))
                self.assertEqual(result, self.ref(target_name))
                self.assertEqual(source, self.ref(source_name))
                self.assertFalse((self.heads / "release" / "current.lock").exists())
            git(self.work, "clone", "-q", "--branch=" + target_name, url, "nested")
            self.assertEqual(stock_tree, git(self.work / "nested", "rev-parse", "HEAD^{tree}"))
            git(self.work / "nested", "fsck", "--strict")

    def test_real_text_binary_and_delete_conflicts_do_not_publish(self):
        with serve(self.root) as (url, guard):
            source, target = self.prepare(url, conflict=True)
            git(self.local, "merge-tree", "--write-tree", target, source, fail=True)
            with guard:
                before = self.snapshot()
                preview = self.compare(source, target)
                self.assertEqual("conflicted", preview["status"])
                self.assertEqual({
                    "code/machine.cs": "overlap", "fixture.bin": "binary", "remove.txt": "modify-delete",
                }, {item["path"]: item["reason"] for item in preview["conflicts"]})
                with self.assertRaisesRegex(cmp.Conflict, "conflicted"):
                    self.merge(source, target)
                self.assertEqual(before, self.snapshot())

    def test_criss_cross_unrelated_and_ff_do_not_create_commits(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            (self.local / "a.txt").write_text("a\n")
            a = commit(self.local, "Root A")
            git(self.local, "switch", "-c", "other", self.base)
            (self.local / "b.txt").write_text("b\n")
            b = commit(self.local, "Root B")
            a_tree = git(self.local, "rev-parse", a + "^{tree}").decode()
            b_tree = git(self.local, "rev-parse", b + "^{tree}").decode()
            opts = ("-c", "user.name=Local Test", "-c", "user.email=local@example.invalid")
            target = git(self.local, *opts, "commit-tree", a_tree, "-p", a, "-p", b, "-m", "Merge both A").decode()
            source = git(self.local, *opts, "commit-tree", b_tree, "-p", b, "-p", a, "-m", "Merge both B").decode()
            git(self.local, "push", url, f"{target}:refs/heads/main")
            git(self.local, "push", url, f"{source}:refs/heads/feature")
            self.assertEqual({a.encode(), b.encode()}, set(git(self.local, "merge-base", "--all", target, source).splitlines()))
            git(self.local, "push", url, f"{self.base}:refs/heads/behind")
            git(self.local, "switch", "--orphan", "new-root")
            (self.local / "unrelated.txt").write_text("separate")
            unrelated = commit(self.local, "No shared roots")
            git(self.local, "push", url, "new-root")
            with guard:
                before = self.snapshot()
                self.assertEqual("ambiguous", self.compare(source, target)["status"])
                self.assertEqual("not-diverged", self.compare(self.base, target, s="behind")["status"])
                self.assertEqual("unrelated", self.compare(unrelated, target, s="new-root")["status"])
                with self.assertRaisesRegex(cmp.Conflict, "ambiguous"):
                    self.merge(source, target)
                self.assertEqual(before, self.snapshot())

    def test_stale_pins_callback_failures_and_quarantine_cleanup(self):
        with serve(self.root) as (url, guard):
            source, target = self.prepare(url)
            with guard:
                before = self.snapshot()
                with self.assertRaisesRegex(cmp.Conflict, "changed"):
                    self.merge(self.base, target)
                with self.assertRaisesRegex(cmp.Conflict, "changed"):
                    self.merge(source, self.base)
                with self.assertRaises(ValueError):
                    self.merge(source, target, actor="a\nforged")
                with mock.patch.object(merge3, "MAX_NEW_OBJECTS", 2):
                    self.assertEqual("unsupported", self.compare(source, target)["status"])

                def rejected(dev, ino, oid):
                    raise PermissionError("actor changed")

                with self.assertRaises(PermissionError):
                    self.merge(source, target, before_publish=rejected)
                self.assertEqual(before, self.snapshot())
                self.assertFalse(list(self.repo.glob(".rattle-quarantine-*")))
                self.assertFalse((self.heads / "main.lock").exists())

                @contextmanager
                def revoked():
                    raise PermissionError("actor changed")
                    yield  # pragma: no cover

                with self.assertRaises(PermissionError):
                    self.merge(source, target, publication_guard=revoked)
                self.assertEqual(before, self.snapshot())

                @contextmanager
                def post_rename_failure():
                    yield
                    raise OSError("transaction outcome pending")

                with self.assertRaises(cmp.PublicationUncertain):
                    self.merge(source, target, publication_guard=post_rename_failure)
                advanced = self.ref("main")
                self.assertNotIn(advanced, (source, target))
                self.assertEqual(advanced, cmp.ref_witness(self.root, "project", "main", sync=True)[0])
                self.assertEqual(source, self.ref("feature"))
            git(self.work, "clone", "-q", url, "survives")
            git(self.work / "survives", "fsck", "--strict")


if __name__ == "__main__":
    unittest.main()
