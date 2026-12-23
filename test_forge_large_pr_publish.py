"""Committed Large Git fast-forwards and actual PRStore receipt recovery."""
from contextlib import contextmanager
import functools
import hashlib
import os
from pathlib import Path
import random
import shutil
import stat
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_catalogue as catalogue
import forge_compare as cmp
import forge_git as git_backend
import forge_history_profile as history
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_objects as objects
import forge_large_pr_publish as publish
import forge_pr as pr
from test_forge_large_graph import _git
from test_forge_roundtrip import Client, ORIGIN, git, password

SLUG = "cad-review"
SOURCE = "cad/feature"
TARGET = "release/review"
MIB = 1024 * 1024


class Interrupted(BaseException):
    pass


@unittest.skipUnless(shutil.which("git"), "stock Git needed for independent Large Git PR fixtures")
class LargePRPublishTests(unittest.TestCase):
    def setUp(self):
        work_parent = Path(os.environ.get("RV_HISTORY_WORK_ROOT", Path.cwd().parent)).resolve()
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-pr-", dir=work_parent)))
        self.volume, self.stock = self.root / "volume", self.root / "source"
        for path in (self.volume, self.volume / "repos", self.stock):
            path.mkdir(mode=0o700)
        self.store = auth.Store(self.volume / "auth")
        self.owner = ("owner", password())
        self.writer = ("writer", password())
        self.store.bootstrap(*self.owner)
        self.store.add_user(*self.writer, "writer")
        catalogue.create(self.volume, self.store, SLUG)
        self.store.grant(SLUG, self.writer[0], "contributor")
        self.actor = self.store.login(*self.writer)
        self.admin = self.store.login(*self.owner)
        self.pr = pr.PRStore(self.store)
        self.repo = git_backend.repo_path(self.volume, SLUG)
        mode.activate(self.repo)
        git(self.stock, "init", "--object-format=sha1", "-b", "main", "-q")
        git(self.stock, "config", "user.name", "Large Git PR fixture")
        git(self.stock, "config", "user.email", "fixture@example.invalid")
        git(self.stock, "config", "gc.auto", "0")
        self.target_ref = self.repo / "refs" / "heads" / TARGET
        self.source_ref = self.repo / "refs" / "heads" / SOURCE
        self.observe = functools.partial(publish.ref_witness, self.volume, SLUG, sync=True)
        self.publish = functools.partial(publish.merge_ff, self.volume, SLUG)

    def commit(self, title):
        git(self.stock, "add", "-A")
        git(self.stock, "commit", "-qm", title)
        return git(self.stock, "rev-parse", "HEAD").decode("ascii")

    def send(self, branch, candidate):
        prior = multi.heads(self.repo)
        old = prior.get(branch, graph.ZERO)
        revisions = "\n".join([candidate, *("^" + oid for oid in sorted(set(prior.values())))]) + "\n"
        deadline = time.monotonic() + 100
        with tempfile.TemporaryDirectory(dir=self.root) as area, tempfile.TemporaryFile(dir=self.root) as incoming:
            _git(self.stock, "pack-objects", "--stdout", "--revs", "--window=0", "--compression=1",
                 data=revisions.encode("ascii"), out=incoming)
            incoming.seek(0)
            staged = objects.stage_pack(incoming, Path(area), deadline=deadline)
            multi.receive_branch(self.repo, branch, old, candidate, staged, deadline=deadline, authorize=lambda: True)
        self.assertEqual(multi.heads(self.repo)[branch], candidate)

    def branches(self, *, extended=False, sizes=()):
        if extended:
            self.assertTrue(history.enable(self.repo))
        (self.stock / "draft.txt").write_bytes(b"common CAD project\n")
        target = self.commit("published base")
        self.send("main", target)
        self.send(TARGET, target)
        git(self.stock, "switch", "-c", SOURCE)
        self.sums = {}
        if not sizes:
            (self.stock / "draft.txt").write_bytes(b"source edits ready to review\n")
            source = self.commit("candidate")
            self.send(SOURCE, source)
        else:
            for index, n in enumerate(sizes):
                name = "model-" + str(index) + ".step"
                rng = random.Random(21021 + index)
                digest = hashlib.sha256()
                with (self.stock / name).open("wb") as file:
                    for _ in range(n):
                        byte = rng.randbytes(MIB)
                        file.write(byte)
                        digest.update(byte)
                self.sums[name] = digest.digest()
                source = self.commit(f"candidate ordinary CAD asset #{index+1}")
                self.send(SOURCE, source)
        return target, source

    def open(self, old, new):
        return self.pr.open(SLUG, actor=self.actor, title="Проверка обновления",
                            body="Review the already published CAD objects.", source=SOURCE, target=TARGET,
                            source_oid=new, target_oid=old)

    def merge(self, adapter=None):
        return self.pr.merge(SLUG, 1, actor=self.actor, publish=adapter or self.publish, observe=self.observe)

    def row(self):
        return self.pr.detail(SLUG, 1, self.admin[0])

    def intent(self):
        with self.store._connection(snapshot=True) as conn:
            return conn.execute(
                "SELECT device,inode,result_oid,state FROM pull_request_merges WHERE slug=? AND pr_number=1",
                (SLUG,),
            ).fetchone()

    def recovery(self):
        return pr.PRStore(auth.Store(self.volume / "auth"))

    def object_stats(self):
        result = {}
        for path in (self.repo / "objects").rglob("*"):
            info = path.stat()
            result[str(path.relative_to(self.repo))] = (
                info.st_dev, info.st_ino, info.st_size, stat.S_IMODE(info.st_mode), info.st_mtime_ns,
            )
        return result

    @contextmanager
    def server(self, extended):
        from forge_server import make_server

        server = make_server(self.volume, ("127.0.0.1", 0), ORIGIN, stream_enabled=True,
                             branch_enabled=True, history_enabled=extended)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        thread.start()
        try:
            yield Client(server.server_port)
        finally:
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()
            self.assertFalse(thread.is_alive())

    def assert_merge_and_clone(self, *, extended, sizes):
        old, new = self.branches(extended=extended, sizes=sizes)
        self.open(old, new)
        branches = multi.heads(self.repo)
        tree_objects = self.object_stats()
        old_target = self.observe(TARGET)
        old_source = self.observe(SOURCE)
        initial = self.repo.joinpath("config").read_bytes()
        original = objects.inspect_loose
        object_reads = []

        def observe_loose(path, oid, *, metadata=False, deadline):
            value = original(path, oid, metadata=metadata, deadline=deadline)
            if value[0] == b"blob":
                self.assertFalse(metadata)
                self.assertIsNone(value[2])
                object_reads.append(value[1])
            return value

        receipt = []

        def remembered(source, target, soid, toid, *, before_publish, publication_guard):
            def record(device, inode):
                staged = self.target_ref.with_name(self.target_ref.name + ".lock")
                attrs = staged.stat()
                self.assertEqual((attrs.st_dev, attrs.st_ino), (device, inode))
                self.assertEqual(staged.read_bytes(), new.encode() + b"\n")
                self.assertEqual(self.observe(TARGET), old_target)
                before_publish(device, inode)
                receipt.append((new, device, inode))
                self.assertEqual(self.intent(), (str(device), str(inode), new, "pending"))
            return self.publish(source, target, soid, toid, before_publish=record, publication_guard=publication_guard)

        with patch.object(objects, "inspect_loose", side_effect=observe_loose):
            result = self.merge(remembered)
        self.assertGreaterEqual(sum(object_reads), sum(sizes) * MIB)
        self.assertEqual((result["status"], result["source_oid"], result["target_oid"], result["merged_oid"]),
                         ("merged", new, old, new))
        self.assertEqual(self.intent(), None)
        self.assertEqual(receipt, [self.observe(TARGET)])
        self.assertEqual(self.observe(SOURCE), old_source)
        self.assertEqual(self.repo.joinpath("config").read_bytes(), initial)
        self.assertEqual(self.repo.joinpath("HEAD").read_bytes(), b"ref: refs/heads/main\n")
        self.assertEqual(multi.heads(self.repo), {**branches, TARGET: new})
        self.assertEqual(self.object_stats(), tree_objects)
        self.assertFalse(self.target_ref.with_name(self.target_ref.name + ".lock").exists())

        with self.server(extended) as edge:
            cloned = self.root / "clone"
            git(self.root, "clone", "-q", "--branch", TARGET, edge.git_url(SLUG), str(cloned), account=self.owner)
        self.assertEqual(git(cloned, "rev-parse", "HEAD").decode(), new)
        self.assertEqual(git(cloned, "rev-parse", "refs/remotes/origin/" + SOURCE).decode(), new)
        self.assertEqual(git(cloned, "rev-list", "--parents", "-1", "HEAD"),
                         git(self.stock, "rev-list", "--parents", "-1", new))
        self.assertEqual(git(cloned, "rev-parse", "HEAD^{tree}"), git(self.stock, "rev-parse", new + "^{tree}"))
        for name, digest in self.sums.items():
            with (cloned / name).open("rb") as file:
                self.assertEqual(hashlib.file_digest(file, "sha256").digest(), digest)
        git(cloned, "fsck", "--strict", "--no-dangling")

    def test_classic_large_32mib_exact_fast_forward_preserves_objects_and_stock_clone(self):
        self.assert_merge_and_clone(extended=False, sizes=(32,))

    def test_extended_62mib_exact_fast_forward_uses_its_own_profile(self):
        self.assert_merge_and_clone(extended=True, sizes=(31, 31))

    def test_stale_source_or_divergence_and_export_refusal_never_write_ref(self):
        old, new = self.branches()
        self.open(old, new)
        self.assertIsNone(self.observe("missing/ref"))
        calls = []
        with patch.object(graph, "MAX_PACK_BYTES", 32):
            with self.assertRaises(cmp.Conflict):
                self.publish(SOURCE, TARGET, new, old, before_publish=lambda *args: calls.append(args))
        self.assertEqual(calls, [])
        self.assertEqual(self.observe(TARGET)[0], old)
        (self.stock / "source-new.txt").write_bytes(b"changed after PR creation\n")
        advanced = self.commit("source advanced")
        self.send(SOURCE, advanced)
        with self.assertRaisesRegex(cmp.Conflict, "changed"):
            self.merge()
        self.assertIsNone(self.intent())
        self.assertEqual(self.observe(TARGET)[0], old)
        git(self.stock, "switch", "-c", TARGET, old)
        (self.stock / "target-new.txt").write_bytes(b"independent target edit\n")
        diverged = self.commit("target diverged")
        self.send(TARGET, diverged)
        with self.assertRaisesRegex(cmp.Conflict, "fast-forward"):
            self.publish(SOURCE, TARGET, advanced, diverged)
        self.assertEqual(self.observe(TARGET)[0], diverged)
        self.assertEqual(self.row()["status"], "open")
        self.assertFalse(self.target_ref.with_name(self.target_ref.name + ".lock").exists())

    def test_real_post_rename_sync_failure_reconciles_matching_inode(self):
        old, new = self.branches()
        self.open(old, new)
        directory = self.target_ref.parent.stat()
        sync = os.fsync
        failed = []

        def fail_final(fd):
            attrs = os.fstat(fd)
            if ((attrs.st_dev, attrs.st_ino) == (directory.st_dev, directory.st_ino)
                    and self.target_ref.read_text().strip() == new):
                failed.append(True)
                raise OSError("fixture: emulate interruption after nested ref replacement")
            return sync(fd)

        with patch.object(multi.os, "fsync", side_effect=fail_final):
            with self.assertRaises(cmp.PublicationUncertain):
                self.merge()
        self.assertEqual(failed, [True])
        self.assertEqual(self.row()["status"], "open")
        oid, dev, ino = self.observe(TARGET)
        self.assertEqual(oid, new)
        self.assertEqual(self.intent(), (str(dev), str(ino), new, "pending"))
        self.assertFalse(self.target_ref.with_name(self.target_ref.name + ".lock").exists())
        with patch.object(os, "fsync", side_effect=OSError("cannot confirm durability yet")):
            with self.assertRaises(OSError):
                self.observe(TARGET)
        self.assertEqual(self.intent()[-1], "pending")
        self.assertEqual(self.recovery().pending(), [(SLUG, 1)])
        # Actual Forge startup invokes the mode-aware receipt reader even
        # while the creation/merge feature remains disabled for this boot.
        with self.server(False):
            self.assertEqual(self.row()["merged_oid"], new)
            self.assertEqual(self.recovery().pending(), [])
        self.assertEqual(self.recovery().reconcile(SLUG, 1, observe=self.observe), "merged")

    def test_pre_rename_interruption_cannot_recover_from_oid_alone(self):
        old, new = self.branches()
        self.open(old, new)

        def stop_after_witness(source, target, soid, toid, *, before_publish, publication_guard):
            def crash(dev, ino):
                before_publish(dev, ino)
                current_lock = self.target_ref.with_name(self.target_ref.name + ".lock")
                # Keep the witnessed inode alive, so another legitimate push
                # of the same OID deterministically has different identity.
                self.addCleanup(os.close, os.open(current_lock, os.O_RDONLY | os.O_NOFOLLOW))
                raise Interrupted()
            return self.publish(source, target, soid, toid, before_publish=crash, publication_guard=publication_guard)

        with self.assertRaises(Interrupted):
            self.merge(stop_after_witness)
        saved = self.intent()
        self.assertEqual((saved[2], saved[3], self.observe(TARGET)[0]), (new, "pending", old))
        self.assertFalse(self.target_ref.with_name(self.target_ref.name + ".lock").exists())
        self.send(TARGET, new)
        oid, dev, ino = self.observe(TARGET)
        self.assertEqual(oid, new)
        self.assertNotEqual(saved[:2], (str(dev), str(ino)))
        self.assertEqual(self.recovery().reconcile(SLUG, 1, observe=self.observe), "blocked")
        self.assertEqual((self.row()["status"], self.row()["merge_state"]), ("open", "blocked"))

    def test_revoke_after_receipt_before_live_authorization_keeps_target(self):
        old, new = self.branches()
        self.open(old, new)

        def revoke_after_witness(source, target, soid, toid, *, before_publish, publication_guard):
            def revoke(dev, ino):
                before_publish(dev, ino)
                self.store.grant(SLUG, self.writer[0], "none")
            return self.publish(source, target, soid, toid, before_publish=revoke, publication_guard=publication_guard)

        with self.assertRaises(auth.ActorDenied):
            self.merge(revoke_after_witness)
        self.assertEqual(self.observe(TARGET)[0], old)
        self.assertEqual(self.intent()[2:], (new, "pending"))
        self.assertEqual(self.recovery().reconcile(SLUG, 1, observe=self.observe), "blocked")
        self.assertFalse(self.target_ref.with_name(self.target_ref.name + ".lock").exists())

    def test_normal_repo_witness_remains_existing_adapter_compatible(self):
        catalogue.create(self.volume, self.store, "normal")
        standard = git_backend.repo_path(self.volume, "normal")
        raw = b"1" * 40 + b"\n"
        (standard / "refs" / "heads" / "main").write_bytes(raw)
        self.assertEqual(publish.ref_witness(self.volume, "normal", "main", sync=True),
                         cmp.ref_witness(self.volume, "normal", "main", sync=True))
        self.assertIsNone(publish.ref_witness(self.volume, "normal", "missing", sync=True))


if __name__ == "__main__":
    unittest.main()
