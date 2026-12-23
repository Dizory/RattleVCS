"""Private 0.17 branch graph tested using stock Git and real Rattle guest."""
from contextlib import contextmanager, closing
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

import forge_git
import forge_large_graph as graph
import forge_large_mode
import forge_large_multi as multi
import forge_large_objects as objects
from test_forge_large_graph import STOCK_GIT, _deadline, _git


@unittest.skipUnless(STOCK_GIT, "stock Git needed to independently verify local Git fixtures")
class MultiLargeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="rv-large-multi-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.repo = forge_git.create(self.root, "fixture-large")
        forge_large_mode.activate(self.repo)
        self.work = self.root / "source"
        self.work.mkdir(mode=0o700)
        _git(self.work, "init", "--object-format=sha1", "-b", "main", "-q")
        self.base = self._commit("base.txt", b"Common Git base revision.\n")

    def _commit(self, path, body):
        (self.work / path).write_bytes(body)
        _git(self.work, "add", path)
        _git(self.work, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "commit", "-qm", "Synthetic " + path)
        return _git(self.work, "rev-parse", "HEAD").decode("ascii")

    @contextmanager
    def _staged(self, *revisions):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch, tempfile.TemporaryFile(mode="w+b") as incoming:
            _git(self.work, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=("\n".join(revisions) + "\n").encode("ascii"), out=incoming)
            incoming.seek(0)
            yield objects.stage_pack(incoming, Path(scratch), deadline=_deadline())

    def _receive(self, branch, old, new, stage=None, authorize=lambda: True):
        multi.receive_branch(self.repo, branch, old, new, {} if stage is None else stage,
                             deadline=_deadline(), authorize=authorize)

    def _first(self, tip=None):
        tip = self.base if tip is None else tip
        with self._staged(tip) as stage:
            self._receive("main", graph.ZERO, tip, stage)
        return tip

    def _file_for(self, oid):
        return self.repo / "objects" / oid[:2] / oid[2:]

    def _independent(self):
        self._first()
        main = self._commit("main.txt", b"unique main body\0" * 20)
        with self._staged(main, "^" + self.base) as stage:
            self._receive("main", self.base, main, stage)
        _git(self.work, "switch", "-c", "feature", self.base)
        topic = self._commit("topic.txt", b"distinct side body\0" * 24)
        return main, topic

    def _export_stock(self, expected, requested, name):
        clone = self.root / name
        _git(self.root, "init", "--bare", "--object-format=sha1", "--initial-branch=main", "-q", str(clone))
        wire, length = multi.export_wants(self.repo, expected, requested, deadline=_deadline())
        with closing(wire):
            self.assertEqual(wire.tell(), 0)
            head = wire.read(12)
            self.assertEqual(head[:8], b"PACK\0\0\0\2")
            self.assertEqual(wire.seek(0, os.SEEK_END), length)
            wire.seek(0)
            _git(clone, "index-pack", "--stdin", source=wire)
        for ref, oid in expected.items():
            if oid in requested:
                _git(clone, "update-ref", "refs/heads/" + ref, oid)
        return clone, int.from_bytes(head[8:], "big")

    def test_existing_format_and_stock_multibranch_clone_and_wants(self):
        stock_blob = (b"\x00Large synthetic ordinary model.\xff" * 800000)[:20 * graph.MIB]
        shared_tip = self._commit("model.step", stock_blob)
        self._first(shared_tip)
        branch = "team/topic/cam"
        self._receive(branch, graph.ZERO, shared_tip)
        main = self._commit("main.txt", b"New in main only.\n")
        with self._staged(main, "^" + shared_tip) as stage:
            self._receive("main", shared_tip, main, stage)
        _git(self.work, "switch", "-c", "side", shared_tip)
        side = self._commit("side.txt", b"New in nested branch.\n")
        with self._staged(side, "^" + shared_tip) as stage:
            self._receive(branch, shared_tip, side, stage)
        expected = {"main": main, branch: side}
        self.assertEqual(multi.heads(self.repo), expected)
        self.assertEqual((self.repo / "HEAD").read_bytes(), b"ref: refs/heads/main\n")
        self.assertEqual((self.repo / "config").read_bytes(), graph.LARGE_CONFIG)
        _git(self.root, "clone", "--no-local", "-q", str(self.repo), "normal-stock-clone")
        working = self.root / "normal-stock-clone"
        self.assertEqual(_git(working, "symbolic-ref", "--short", "HEAD"), b"main")
        self.assertEqual(_git(working, "rev-parse", "HEAD"), main.encode())
        self.assertEqual(_git(working, "rev-parse", "origin/" + branch), side.encode())
        self.assertEqual(_git(working, "show", "origin/" + branch + ":side.txt"), b"New in nested branch.")
        with (working / "model.step").open("rb") as model:
            self.assertEqual(hashlib.file_digest(model, "sha256").digest(), hashlib.sha256(stock_blob).digest())
        _git(working, "fsck", "--strict")
        self.assertEqual((working / "model.step").stat().st_size, 20 * graph.MIB)

        all_bare, all_count = self._export_stock(expected, (main, side), "all-wants.git")
        one_bare, one_count = self._export_stock(expected, (side,), "side-want.git")
        self.assertEqual(all_count, one_count + 3)  # main adds commit + tree + its own blob
        self.assertEqual(_git(all_bare, "show", "main:main.txt"), b"New in main only.")
        self.assertEqual(_git(one_bare, "show", branch + ":side.txt"), b"New in nested branch.")
        _git(all_bare, "fsck", "--strict")
        _git(one_bare, "fsck", "--strict")
        for wants in ((shared_tip,), (side, side), (), (graph.ZERO,)):
            with self.subTest(wants=wants), self.assertRaises(multi.GraphError):
                multi.export_wants(self.repo, expected, wants, deadline=_deadline())
        with self.assertRaisesRegex(multi.GraphError, "snapshot is stale"):
            multi.export_wants(self.repo, {"main": main}, (main,), deadline=_deadline())
        # Release 0.16 paths fail closed with extra branches and don't alter them.
        for call in (lambda: graph.tip(self.repo), lambda: graph.export(self.repo, main, deadline=_deadline())):
            with self.assertRaises(graph.GraphError):
                call()
        self.assertEqual(multi.heads(self.repo), expected)

    def test_branch_limits_nested_collisions_and_empty_pack(self):
        self.assertEqual(multi.heads(self.repo), {})
        with self._staged(self.base) as stage:
            with self.assertRaisesRegex(multi.GraphError, "Create main"):
                self._receive("work/topic", graph.ZERO, self.base, stage)
            self.assertFalse((self.repo / "refs/heads/work").exists())
            self._receive("main", graph.ZERO, self.base, stage)
        self.assertEqual(graph.tip(self.repo), self.base)
        self._receive("work/topic", graph.ZERO, self.base)
        self._receive("work/other", graph.ZERO, self.base)
        for branch in ("work", "work/topic/child", "main/child", "HEAD", "work/.hidden", "refs//double"):
            with self.subTest(branch=branch), self.assertRaises(multi.GraphError):
                self._receive(branch, graph.ZERO, self.base)
        with self.assertRaises(multi.GraphError):
            self._receive("work/topic", self.base, graph.ZERO)
        with self.assertRaisesRegex(multi.GraphError, "Stale"):
            self._receive("work/topic", graph.ZERO, self.base)
        for index in range(multi.MAX_BRANCHES - 3):
            self._receive(f"fixture-{index}", graph.ZERO, self.base)
        self.assertEqual(len(multi.heads(self.repo)), multi.MAX_BRANCHES)
        with self.assertRaisesRegex(multi.GraphError, "count exceeds"):
            self._receive("one-more", graph.ZERO, self.base)

    def test_strict_storage_and_prefix_lock_no_borrow_from_orphan_file(self):
        self._first()
        h = self.repo / "refs/heads"
        alien = self.root / "outside-ref"
        alien.write_text(self.base + "\n")
        nested = h / "nested"
        nested.mkdir(mode=0o700)
        bad = nested / "suspect"
        packed = self.repo / "packed-refs"
        packed.write_text(f"{self.base} refs/heads/unexpected\n")
        with self.assertRaises(multi.GraphError):
            multi.heads(self.repo)
        packed.unlink()
        for kind in ("symlink", "hardlink", "symbolic-ref"):
            if kind == "symlink":
                bad.symlink_to(alien)
            elif kind == "hardlink":
                os.link(alien, bad)
            else:
                bad.write_bytes(b"ref: refs/heads/main\n")
            with self.subTest(kind=kind), self.assertRaises(multi.GraphError):
                multi.heads(self.repo)
            bad.unlink()
        lock = h / "new.lock"
        lock.touch(mode=0o600)
        self.assertEqual(multi.heads(self.repo), {"main": self.base})
        with self.assertRaisesRegex(multi.GraphError, "pending lock"):
            self._receive("new/nested", graph.ZERO, self.base)
        self.assertEqual(lock.read_bytes(), b"")
        self.assertFalse((h / "new").exists())
        orphan = self._commit("orphan.txt", b"not reachable yet\n")
        with self._staged(orphan, "^" + self.base) as stage:
            for oid, obj in stage.items():
                target = self._file_for(oid)
                target.parent.mkdir(mode=0o700, exist_ok=True)
                shutil.copyfile(obj.path, target)
                target.chmod(0o400)
            with self.assertRaisesRegex(multi.GraphError, "trusted history"):
                self._receive("orphan", graph.ZERO, orphan)
            self._receive("provided", graph.ZERO, orphan, stage)
        self.assertEqual(multi.heads(self.repo), {"main": self.base, "provided": orphan})
        self.assertEqual(alien.read_text(), self.base + "\n")

    def test_one_branch_ancestry_and_late_auth_with_unreferenced_immutable_data(self):
        main, topic = self._independent()
        self._receive("work/topic", graph.ZERO, self.base)
        with self._staged(topic, "^" + self.base) as stage:
            # main is not its ancestor, but the selected work/topic tip is.
            self._receive("work/topic", self.base, topic, stage)
        self._receive("from-another-ref", graph.ZERO, topic)
        with self.assertRaisesRegex(multi.GraphError, "not a fast-forward"):
            self._receive("work/topic", topic, main)
        late = self._commit("later.txt", b"Private late denied update.\n")
        expected = {"main": main, "work/topic": topic, "from-another-ref": topic}
        with self._staged(late, "^" + topic) as stage:
            with self.assertRaises(PermissionError):
                self._receive("new/early/denied", graph.ZERO, late, stage, authorize=lambda: False)
            self.assertFalse(self._file_for(late).exists())
            verdicts = iter((True, False))
            with self.assertRaises(PermissionError):
                self._receive("new/late/denied", graph.ZERO, late, stage, authorize=lambda: next(verdicts))
            self.assertTrue(self._file_for(late).exists())
            self.assertFalse((self.repo / "refs/heads/new").exists())
            self.assertEqual(multi.heads(self.repo), expected)
            with self.assertRaisesRegex(multi.GraphError, "trusted history"):
                self._receive("new/omitted", graph.ZERO, late)
            self._receive("new/retry", graph.ZERO, late, stage)
        self.assertEqual(multi.heads(self.repo), expected | {"new/retry": late})
        _git(self.repo, "fsck", "--strict")

    def test_projected_union_unique_budget_and_complete_pack_preflight(self):
        main, topic = self._independent()
        with self._staged(topic, "^" + self.base) as new_members:
            with graph._repo(self.repo, multiref=True) as state:
                disk, retained_bytes, retained_files = graph._inventory(state, _deadline())
                main_nodes = graph._walk(main, disk.get, _deadline())
                side_nodes = graph._walk(topic, new_members.get, _deadline(), cached=main_nodes)
                unions = main_nodes | side_nodes
                union_size = sum(node.size for node in unions.values())
                self.assertLess(union_size, sum(node.size for node in main_nodes.values())
                                + sum(node.size for node in side_nodes.values()))
                with closing(graph._pack(main_nodes, _deadline())[0]) as left, closing(
                        graph._pack(side_nodes, _deadline())[0]) as right:
                    single_pack_max = max(left.seek(0, os.SEEK_END), right.seek(0, os.SEEK_END))
            for constant, cap, reason in (
                ("MAX_GRAPH_BYTES", union_size - 1, "union exceeds"),
                ("MAX_GRAPH_OBJECTS", len(unions) - 1, "union object count"),
                ("MAX_PACK_BYTES", single_pack_max, "Pack output"),
                ("MAX_RETAINED_FILES", retained_files, "Retained object storage quota"),
                ("MAX_RETAINED_BYTES", retained_bytes, "Retained object storage quota"),
            ):
                with self.subTest(constant=constant), patch.object(graph, constant, cap):
                    with self.assertRaisesRegex(multi.GraphError, reason):
                        self._receive("a/topic", graph.ZERO, topic, new_members)
                self.assertEqual(multi.heads(self.repo), {"main": main})
                self.assertFalse(self._file_for(topic).exists())
            with patch.object(graph, "MAX_GRAPH_BYTES", union_size), patch.object(
                    graph, "MAX_GRAPH_OBJECTS", len(unions)):
                self._receive("a/topic", graph.ZERO, topic, new_members)
                self._receive("shared/path", graph.ZERO, topic)
        self.assertEqual(multi.heads(self.repo), {"main": main, "a/topic": topic, "shared/path": topic})

    def test_late_changed_unrelated_ref_requires_retry_and_keeps_selected_head(self):
        main, topic = self._independent()
        self._receive("work/a", graph.ZERO, self.base)
        self._receive("other", graph.ZERO, self.base)
        current = self.repo / "refs/heads/other"
        count = 0

        def authorize():
            nonlocal count
            count += 1
            if count == 2:
                # The actual service holds a single repo lock. Simulate an
                # independently altered ref to exercise the final all-head CAS.
                current.write_text(main + "\n")
            return True

        with self._staged(topic, "^" + self.base) as stage:
            with self.assertRaisesRegex(multi.GraphError, "snapshot is stale"):
                self._receive("work/a", self.base, topic, stage, authorize=authorize)
        self.assertEqual(multi.heads(self.repo), {"main": main, "other": main, "work/a": self.base})
        self.assertFalse((self.repo / "refs/heads/work/a.lock").exists())

    def test_post_rename_sync_failure_is_uncertain_at_exact_nested_branch(self):
        main, topic = self._independent()
        ref = self.repo / "refs/heads/nested/folder/work"
        real_sync = os.fsync
        calls = []

        def fail_final(fd):
            if os.readlink(f"/proc/self/fd/{fd}") == str(ref.parent) and ref.exists():
                calls.append(ref.read_text().strip())
                raise OSError("synthetic post-rename sync failure")
            return real_sync(fd)

        with self._staged(topic, "^" + self.base) as stage, patch.object(multi.os, "fsync", side_effect=fail_final):
            with self.assertRaises(multi.PublicationUncertain):
                self._receive("nested/folder/work", graph.ZERO, topic, stage)
        self.assertEqual(calls, [topic])
        self.assertFalse(ref.with_name("work.lock").exists())
        self.assertEqual(multi.heads(self.repo), {"main": main, "nested/folder/work": topic})
        _git(self.repo, "fsck", "--strict")

    def test_export_rechecks_all_heads_closes_staging_and_obeys_deadline(self):
        main, topic = self._independent()
        self._receive("other", graph.ZERO, self.base)
        expected = multi.heads(self.repo)
        packed = graph._pack
        files = []

        def concurrently_moved(nodes, deadline, **args):
            file, size = packed(nodes, deadline, **args)
            files.append(file)
            (self.repo / "refs/heads/other").write_text(main + "\n")
            return file, size

        with patch.object(graph, "_pack", side_effect=concurrently_moved):
            with self.assertRaisesRegex(multi.GraphError, "snapshot is stale"):
                multi.export_wants(self.repo, expected, (main,), deadline=_deadline())
        self.assertTrue(files and all(file.closed for file in files))
        with self.assertRaisesRegex(multi.GraphError, "deadline"):
            multi.heads(self.repo, deadline=time.monotonic() - 0.001)
        self.assertFalse(self._file_for(topic).exists())


if __name__ == "__main__":
    unittest.main()
