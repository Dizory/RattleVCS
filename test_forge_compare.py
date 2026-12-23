"""Repository compare and FF transaction checks using stock Git as a client."""
from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import forge_compare as cmp
import forge_git
from test_forge_branches import serve
from test_forge_git import TEST_GIT, commit, git


@unittest.skipUnless(TEST_GIT, "System Git is required for the external-client test")
class CompareTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="rv-test-forge-compare-")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.root = self.work / "forge"
        self.root.mkdir(mode=0o700)
        self.repo = forge_git.create(self.root, "project")
        self.heads = self.repo / "refs" / "heads"
        self.local = self.work / "local"
        self.local.mkdir()
        git(self.local, "init", "-q", "--initial-branch=main")
        (self.local / "base.txt").write_text("unchanged\n")
        (self.local / "remove.txt").write_text("see you\n")
        (self.local / "mode.sh").write_text("#!/bin/sh\n")
        (self.local / "bin.dat").write_bytes(b"first\x00binary")
        (self.local / "as-file").write_text("was a file")
        (self.local / "as-tree").mkdir()
        (self.local / "as-tree" / "nested").write_text("was in tree")
        self.old = commit(self.local, "Initial main")

    def snapshot(self):
        # Exclude atimes; content identity is unchanged by compare.
        return {p.relative_to(self.repo): (p.stat().st_ino, p.read_bytes())
                for p in self.repo.rglob("*") if p.is_file()}

    def local_edit(self, name, data):
        (self.local / name).write_bytes(data)
        return commit(self.local, f"Update {name}")

    def compare(self, source="feature", target="main"):
        return cmp.compare(self.root, "project", source, target)

    def ff(self, new, old, source="feature", target="main", **kw):
        return cmp.merge_ff(self.root, "project", source, target, new, old, **kw)

    def test_compare_files_and_commits_then_publish_and_clone(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            git(self.local, "switch", "-c", "feature")
            (self.local / "remove.txt").unlink()
            (self.local / "mode.sh").chmod(0o755)
            (self.local / "новое <file>.txt").write_text("new")
            (self.local / "as-file").unlink()
            (self.local / "as-file").mkdir()
            (self.local / "as-file" / "nested").write_text("now tree")
            (self.local / "as-tree" / "nested").unlink()
            (self.local / "as-tree").rmdir()
            (self.local / "as-tree").write_text("now file")
            first = commit(self.local, "Привет")
            new = self.local_edit("bin.dat", b"second\x00binary")
            git(self.local, "push", url, "feature")

            with guard:
                before = self.snapshot()
                orig_get = forge_git._ReadRepository.get

                def no_blob(instance, oid):
                    kind, body = orig_get(instance, oid)
                    self.assertNotEqual(b"B", kind)
                    return kind, body

                with mock.patch.object(forge_git._ReadRepository, "get", no_blob):
                    view = self.compare()
                self.assertEqual(before, self.snapshot())
                self.assertEqual((new, self.old), (view["source_head"], view["target_head"]))
                self.assertEqual(("fast-forward", 2, 0), (view["relation"], view["ahead"], view["behind"]))
                self.assertTrue(view["can_merge"])
                self.assertEqual([new, first], [row["oid"] for row in view["source_commits"]])
                self.assertEqual("Привет", view["source_commits"][1]["subject"])
                self.assertFalse(view["target_commits"])
                self.assertEqual({
                    "as-file": "D", "as-file/nested": "A", "as-tree/nested": "D", "as-tree": "A",
                    "bin.dat": "M", "mode.sh": "M", "remove.txt": "D", "новое <file>.txt": "A",
                }, {item["path"]: item["status"] for item in view["changes"]})
                self.assertFalse(view["truncated"])
                with mock.patch.object(cmp, "MAX_CHANGES", 2), mock.patch.object(cmp, "MAX_COMMIT_LIST", 1):
                    trimmed = self.compare()
                self.assertTrue(trimmed["truncated"])
                self.assertTrue(trimmed["commits_truncated"])
                self.assertEqual(2, len(trimmed["changes"]))
                self.assertEqual([new], [row["oid"] for row in trimmed["source_commits"]])
                self.assertEqual(2, trimmed["ahead"])

                events, witnesses = [], []

                def before_publish(dev, ino):
                    events.append("callback")
                    witnesses.append((dev, ino))
                    lock = (self.heads / "main.lock").stat()
                    self.assertEqual((dev, ino), (lock.st_dev, lock.st_ino))
                    self.assertEqual((new + "\n").encode(), (self.heads / "main.lock").read_bytes())
                    self.assertEqual((self.old + "\n").encode(), (self.heads / "main").read_bytes())

                @contextmanager
                def publication_guard():
                    self.assertEqual(["callback"], events)
                    events.append("guard-start")
                    yield
                    witness = cmp.ref_witness(self.root, "project", "main", sync=True)
                    self.assertEqual((new, *witnesses[0]), witness)
                    events.append("guard-end")

                self.assertEqual(new, self.ff(new, self.old, before_publish=before_publish,
                                              publication_guard=publication_guard))
                self.assertEqual(["callback", "guard-start", "guard-end"], events)
                self.assertFalse((self.heads / "main.lock").exists())
                self.assertEqual("equal", self.compare()["relation"])
                historical = cmp.compare_pinned(self.root, "project", "feature", "main", new, self.old)
                self.assertEqual(view["changes"], [{k: row[k] for k in ("path", "status")} for row in historical["changes"]])
                self.assertEqual(view["source_commits"], historical["source_commits"])
                self.assertEqual("fast-forward", historical["relation"])
                self.assertEqual((new, self.old), (historical["source_head"], historical["target_head"]))
                self.assertEqual((new, new), (historical["current_source_head"], historical["current_target_head"]))
                self.assertTrue(historical["stale"])
                with self.assertRaises(cmp.Conflict):
                    self.ff(new, new)
                self.assertEqual(b"ref: refs/heads/main\n", (self.repo / "HEAD").read_bytes())

            git(self.work, "clone", "-q", url, "after")
            after = self.work / "after"
            self.assertEqual(new.encode(), git(after, "rev-parse", "HEAD"))
            self.assertEqual(b"second\x00binary", (after / "bin.dat").read_bytes())
            self.assertFalse((after / "remove.txt").exists())
            git(after, "fsck", "--strict")

    def test_stale_source_target_and_non_fast_forward(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            git(self.local, "switch", "-c", "feature")
            first = self.local_edit("feature.txt", b"one")
            git(self.local, "push", url, "feature")
            with guard:
                preview = self.compare()
                exact = cmp.compare_pinned(self.root, "project", "feature", "main", first, self.old)
                self.assertFalse(exact["stale"])
                with self.assertRaisesRegex(cmp.Conflict, "no longer reachable"):
                    cmp.compare_pinned(self.root, "project", "feature", "main", first, first)
                self.assertEqual("source-behind", self.compare("main", "feature")["relation"])

            new = self.local_edit("feature.txt", b"two")
            git(self.local, "push", url, "feature")
            with guard:
                with self.assertRaisesRegex(cmp.Conflict, "changed"):
                    self.ff(preview["source_head"], preview["target_head"])
                reviewed = cmp.compare_pinned(self.root, "project", "feature", "main", first, self.old)
                self.assertEqual(preview["changes"], [{k: row[k] for k in ("path", "status")} for row in reviewed["changes"]])
                self.assertEqual(first, reviewed["source_head"])
                self.assertEqual(new, reviewed["current_source_head"])
                self.assertTrue(reviewed["stale"])
            git(self.local, "switch", "main")
            separate = self.local_edit("main.txt", b"different lineage")
            git(self.local, "push", url, "main")
            with guard:
                with self.assertRaisesRegex(cmp.Conflict, "changed"):
                    self.ff(new, self.old)
                view = self.compare()
                self.assertEqual(("diverged", 2, 1), (view["relation"], view["ahead"], view["behind"]))
                self.assertFalse(view["can_merge"])
                self.assertEqual([separate], [r["oid"] for r in view["target_commits"]])
                with self.assertRaisesRegex(cmp.Conflict, "cannot fast-forward"):
                    self.ff(new, separate)
                self.assertEqual(new + "\n", (self.heads / "feature").read_text())
                self.assertEqual(separate + "\n", (self.heads / "main").read_text())
                self.assertFalse((self.heads / "main.lock").exists())
            git(self.local, "switch", "--orphan", "new-root")
            root_tip = self.local_edit("new.txt", b"totally unrelated")
            git(self.local, "push", url, "new-root")
            with guard:
                self.assertEqual("unrelated", self.compare("new-root", "main")["relation"])
                with self.assertRaises(cmp.Conflict):
                    self.ff(root_tip, separate, source="new-root")
                with self.assertRaises(FileNotFoundError):
                    self.compare("not-present")
                for name in ("../main", "foo//main", "HEAD", "a.lock", "x"*65):
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        self.compare(name)
                with self.assertRaises(ValueError):
                    self.ff("0"*40, separate)
                with self.assertRaises(ValueError):
                    self.ff(first.upper(), separate)

    def test_topological_commit_order_and_utf8_paths(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            git(self.local, "switch", "-c", "feature")
            first = self.local_edit("one.txt", b"first parent")
            git(self.local, "switch", "-c", "side", "main")
            with open(os.fsencode(self.local) + b"/unsupported-\xff.txt", "wb") as stream:
                stream.write(b"valid Git path, deliberately not UTF-8")
            side = self.local_edit("two.txt", b"second parent")
            git(self.local, "switch", "feature")
            git(self.local, "-c", "user.name=Local Test", "-c", "user.email=local@example.invalid",
                "-c", "commit.gpgSign=false", "merge", "--no-ff", "-m", "Merge both", "side")
            new = git(self.local, "rev-parse", "HEAD").decode("ascii")
            git(self.local, "push", url, "feature")
            with guard:
                preview = self.compare()
                ordered = [r["oid"] for r in preview["source_commits"]]
                self.assertEqual([new] + sorted([first, side]), ordered)
                self.assertEqual((3, 0), (preview["ahead"], preview["behind"]))
                self.assertEqual({"one.txt", "two.txt"}, {r["path"] for r in preview["changes"]})
                self.assertTrue(preview["truncated"])

    def test_git_applicable_immutable_text_patches_and_marked_omissions(self):
        with serve(self.root) as (url, guard):
            code = self.local / 'C# "модель" text.cs'
            lines = [f"// context {i}\n" for i in range(12)]
            lines[6] = 'var name = "before";\n'
            (self.local / "b-large.txt").write_text("before\n")
            (self.local / "c-many-lines.txt").write_text("before\n")
            code.write_text("".join(lines))
            base = commit(self.local, "Text patch base")
            git(self.local, "push", url, "main")
            git(self.local, "switch", "-c", "feature")
            lines[6] = 'var name = "<script>after & safe";\n'
            code.write_text("".join(lines))
            (self.local / "a-new.txt").write_bytes(b"added without final LF")
            (self.local / "remove.txt").unlink()
            (self.local / "bin.dat").write_bytes(b"new binary\x00")
            (self.local / "mode.sh").chmod(0o755)
            (self.local / "b-large.txt").write_bytes(b"x" * (cmp.MAX_PATCH_BLOB + 1))
            (self.local / "c-many-lines.txt").write_text("short\n" * (cmp.MAX_PATCH_LINES + 1))
            advanced = commit(self.local, "Real escaped text and a binary")
            git(self.local, "push", url, "feature")
            with guard:
                pinned = cmp.compare_pinned(self.root, "project", "feature", "main", advanced, base)
                by_file = {row["path"]: row for row in pinned["changes"]}
                patch = by_file[code.name]["diff"]
                self.assertIn("@@ -4,7 +4,7 @@", patch)
                self.assertIn('-var name = "before";\n', patch)
                self.assertIn('+var name = "<script>after & safe";\n', patch)
                self.assertIn(" // context 3\n", patch)
                self.assertNotIn(" // context 2\n", patch)
                self.assertEqual("text", by_file["a-new.txt"]["diff_kind"])
                self.assertIn("--- /dev/null\n", by_file["a-new.txt"]["diff"])
                self.assertIn("\\ No newline at end of file\n", by_file["a-new.txt"]["diff"])
                self.assertIn("+++ /dev/null\n", by_file["remove.txt"]["diff"])
                self.assertEqual("mode-only", by_file["mode.sh"]["diff_kind"])
                self.assertIn("new mode 100755\n", by_file["mode.sh"]["diff"])
                self.assertEqual("binary", by_file["bin.dat"]["diff_kind"])
                self.assertIsNone(by_file["bin.dat"]["diff"])
                for omitted in ("b-large.txt", "c-many-lines.txt"):
                    self.assertEqual("too-large", by_file[omitted]["diff_kind"])
                    self.assertIsNone(by_file[omitted]["diff"])
                self.assertTrue(pinned["patches_truncated"])
                with mock.patch.object(cmp, "MAX_PATCH_FILES", 1):
                    trimmed = cmp.compare_pinned(self.root, "project", "feature", "main", advanced, base)
                    self.assertEqual("not-previewed", trimmed["changes"][1]["diff_kind"])
                    self.assertTrue(trimmed["patches_truncated"])
                with mock.patch.object(cmp, "MAX_PATCH_BYTES", 1):
                    trimmed = cmp.compare_pinned(self.root, "project", "feature", "main", advanced, base)
                    self.assertTrue(trimmed["patches_truncated"])
                    self.assertTrue(all(row["diff"] is None for row in trimmed["changes"]))
                with mock.patch.object(cmp, "MAX_PATCH_FILE_BYTES", 140):
                    incomplete = cmp.compare_pinned(self.root, "project", "feature", "main", advanced, base)
                    row = next(r for r in incomplete["changes"] if r["path"] == code.name)
                    self.assertEqual(("too-large", None), (row["diff_kind"], row["diff"]))
            # Stock Git actually applies every reported complete patch, including
            # the C-quoted Unicode filename, add/delete, and mode-only changes.
            git(self.local, "switch", "main")
            patch_file = self.work / "export.patch"
            patch_file.write_text("".join(row["diff"] for row in by_file.values() if row["diff"]))
            git(self.local, "apply", "--check", str(patch_file))
            git(self.local, "apply", str(patch_file))
            self.assertEqual("".join(lines), code.read_text())
            self.assertEqual(b"added without final LF", (self.local / "a-new.txt").read_bytes())
            self.assertFalse((self.local / "remove.txt").exists())
            self.assertTrue((self.local / "mode.sh").stat().st_mode & 0o100)

    def test_root_readme_plain_utf8_file_limits_and_branch_selection(self):
        with serve(self.root) as (url, guard):
            self.assertIsNone(cmp.branch_readme(self.root, "project"))
            (self.local / "doc").mkdir()
            (self.local / "doc" / "README.md").write_text("must not select a nested descendant")
            (self.local / "README.html").write_text("must not select an HTML file")
            commit(self.local, "Other README candidates")
            git(self.local, "push", url, "main")
            with guard:
                self.assertIsNone(cmp.branch_readme(self.root, "project", "main"))
            git(self.local, "switch", "-c", "feature")
            visible = 'Привет <script>literal & text</script>\n\n[No active link](https://example.invalid/)\n'
            (self.local / "README.txt").write_text("fallback text")
            (self.local / "README.md").write_text(visible, encoding="utf-8")
            commit(self.local, "Plain README")
            git(self.local, "push", url, "feature")
            with guard:
                self.assertEqual({"path": "README.md", "kind": "text", "text": visible},
                                 cmp.branch_readme(self.root, "project", "feature"))
                self.assertIsNone(cmp.branch_readme(self.root, "project"))
            (self.local / "README.md").write_bytes(b"t" * (cmp.MAX_README_BYTES + 1))
            commit(self.local, "Oversized README")
            git(self.local, "push", url, "feature")
            with guard:
                self.assertEqual({"path": "README.md", "kind": "too-large", "text": None},
                                 cmp.branch_readme(self.root, "project", "feature"))
            (self.local / "README.md").write_bytes(b"visible\x00binary-negative")
            commit(self.local, "Binary README")
            git(self.local, "push", url, "feature")
            with guard:
                self.assertEqual({"path": "README.md", "kind": "binary", "text": None},
                                 cmp.branch_readme(self.root, "project", "feature"))
                with self.assertRaises(FileNotFoundError):
                    cmp.branch_readme(self.root, "project", "not-present")
                with self.assertRaises(ValueError):
                    cmp.branch_readme(self.root, "project", "../main")

    def test_packed_refs_pack_objects_and_callback_failures(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            git(self.local, "switch", "-c", "feature")
            for i in range(34):
                (self.local / f"part-{i}.txt").write_text(f"part {i}\n")
            new = commit(self.local, "Pack contents")
            git(self.local, "push", url, "feature")
            with guard:
                self.assertEqual(1, len(list((self.repo / "objects" / "pack").glob("*.pack"))))
                packed = self.repo / "packed-refs"
                packed_text = f"# pack-refs with: sorted\n{new} refs/heads/feature\n{self.old} refs/heads/main\n"
                packed.write_text(packed_text)
                for name in ("main", "feature"):
                    (self.heads / name).unlink()
                self.assertIsNone(cmp.ref_witness(self.root, "project", "main"))
                self.assertEqual("fast-forward", self.compare()["relation"])

                def rejected(dev, ino):
                    raise PermissionError("actor changed")

                with self.assertRaises(PermissionError):
                    self.ff(new, self.old, before_publish=rejected)
                self.assertFalse((self.heads / "main.lock").exists())
                self.assertFalse((self.heads / "main").exists())

                @contextmanager
                def revoked():
                    raise PermissionError("actor changed under publication lock")
                    yield  # pragma: no cover

                with self.assertRaises(PermissionError):
                    self.ff(new, self.old, publication_guard=revoked)
                self.assertFalse((self.heads / "main.lock").exists())
                self.assertFalse((self.heads / "main").exists())

                original_sync = os.fsync
                heads_identity = cmp._identity(self.heads.stat())

                def flaky_sync(fd):
                    if cmp._identity(os.fstat(fd)) == heads_identity and (self.heads / "main").exists():
                        raise OSError("directory sync unverified")
                    return original_sync(fd)

                with mock.patch.object(cmp.os, "fsync", side_effect=flaky_sync):
                    with self.assertRaises(cmp.PublicationUncertain):
                        self.ff(new, self.old)
                    with self.assertRaises(OSError):
                        cmp.ref_witness(self.root, "project", "main", sync=True)
                self.assertEqual(new, cmp.ref_witness(self.root, "project", "main", sync=True)[0])
                self.assertEqual(packed_text, packed.read_text())
                self.assertFalse((self.heads / "feature").exists())
                self.assertEqual(b"ref: refs/heads/main\n", (self.repo / "HEAD").read_bytes())
            git(self.local, "ls-remote", url, "main")
        with serve(self.root) as (url, _):
            git(self.work, "clone", "-q", url, "packed")
            checkout = self.work / "packed"
            self.assertEqual(new.encode(), git(checkout, "rev-parse", "HEAD"))
            self.assertEqual("part 0\n", (checkout / "part-0.txt").read_text())
            git(checkout, "fsck", "--strict")

    def test_symlink_ref_rejected_without_touching_target(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            git(self.local, "push", url, "main:feature")
            with guard:
                outside = self.work / "outside"
                outside.write_text(self.old + "\n")
                feature = self.heads / "feature"
                feature.unlink()
                os.symlink(outside, feature)
                with self.assertRaises(OSError):
                    self.compare()
                with self.assertRaises(OSError):
                    self.ff(self.old, self.old)
                with self.assertRaises(OSError):
                    cmp.ref_witness(self.root, "project", "feature", sync=True)
                self.assertEqual(self.old + "\n", outside.read_text())
                self.assertTrue(feature.is_symlink())


if __name__ == "__main__":
    unittest.main()
