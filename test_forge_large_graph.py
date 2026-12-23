"""Known-good stock Git interoperability and offline graph refusal fixtures."""
from contextlib import contextmanager, closing
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import forge_git
import forge_large_graph as graph
import forge_large_mode
import forge_large_objects as objects

STOCK_GIT = shutil.which("git")


def _deadline():
    return time.monotonic() + 150


def _git(where, *arguments, data=None, source=None, out=subprocess.PIPE):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "CURL_")) and not key.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    result = subprocess.run([STOCK_GIT, *arguments], cwd=where, env=env, input=data, stdin=source,
                            stdout=out, stderr=subprocess.PIPE, timeout=100)
    if result.returncode != 0:
        raise AssertionError(f"Local stock Git {arguments[0]} failed: {result.stderr[:250]!r}")
    return result.stdout.strip() if result.stdout is not None else None


@unittest.skipUnless(STOCK_GIT, "stock Git needed for independent offline fixture verification")
class LargeGraphTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = forge_git.create(self.root, "synthetic-bulk")
        forge_large_mode.activate(self.repo)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        _git(self.work, "init", "--object-format=sha1", "-b", "main", "-q")
        self.base = self._commit("base.txt", b"Common synthetic history.\n")

    def _commit(self, path, value):
        (self.work / path).write_bytes(value)
        return self._record(path)

    def _record(self, path):
        _git(self.work, "add", path)
        _git(self.work, "-c", "user.name=Large graph fixture", "-c", "user.email=fixture@example.invalid",
             "commit", "-qm", "Fixture " + path)
        return _git(self.work, "rev-parse", "HEAD").decode("ascii")

    @contextmanager
    def _staged(self, *revisions):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            directory = Path(scratch)
            quarantine = directory / "q"
            quarantine.mkdir(mode=0o700)
            with tempfile.TemporaryFile(mode="w+b") as incoming:
                _git(self.work, "pack-objects", "--stdout", "--revs", "--window=0",
                     data=("\n".join(revisions) + "\n").encode("ascii"), out=incoming)
                incoming.seek(0)
                yield objects.stage_pack(incoming, quarantine, deadline=_deadline())

    def _receive(self, old, new, stage, *, authorize=lambda: True):
        graph.receive(self.repo, old, new, stage, deadline=_deadline(), authorize=authorize)

    def _first(self, oid=None):
        oid = self.base if oid is None else oid
        with self._staged(oid) as stage:
            self._receive(graph.ZERO, oid, stage)
        return oid

    def _file_for(self, oid):
        return self.repo / "objects" / oid[:2] / oid[2:]

    def test_large_ordinary_blob_then_fast_forward_and_stock_full_pack(self):
        # A true ordinary Git blob larger than the legacy 16 MiB object cap.
        sample = (b"Large synthetic source data.\x00\xff" * 32768)[:256 * 1024]
        allowed = []
        checksum = hashlib.sha256()
        with (self.work / "sample.bin").open("wb") as file:
            for _ in range(80):
                file.write(sample)
                checksum.update(sample)
        large = self._record("sample.bin")
        with self._staged(large) as stage:
            self.assertTrue(any(record.typ == b"blob" and record.size > 16 * 1024 * 1024
                                for record in stage.values()))
            self._receive(graph.ZERO, large, stage, authorize=lambda: allowed.append(True))
        self.assertEqual(len(allowed), 2)
        self.assertEqual(graph.tip(self.repo), large)
        blob = _git(self.work, "rev-parse", "HEAD:sample.bin").decode()
        self.assertEqual(stat.S_IMODE(self._file_for(blob).stat().st_mode), 0o400)
        _git(self.repo, "fsck", "--strict")
        later = self._commit("new.txt", b"Small update after the large commit.\n")
        with self._staged(later, "^" + large) as stage:
            self.assertNotIn(blob, stage)
            self._receive(large, later, stage)
        self.assertEqual(graph.tip(self.repo), later)
        with self.assertRaises(graph.GraphError):
            graph.export(self.repo, large, deadline=_deadline())

        consumer = self.root / "unmodified-stock.git"
        _git(self.root, "init", "--bare", "--object-format=sha1", "--initial-branch=main", "-q", str(consumer))
        pack, limit = graph.export(self.repo, later, deadline=_deadline())
        with closing(pack):
            self.assertEqual(pack.tell(), 0)
            self.assertGreater(limit, 32)
            head = pack.read(12)
            self.assertEqual(head[:8], b"PACK\x00\x00\x00\x02")
            self.assertGreaterEqual(int.from_bytes(head[8:], "big"), 6)
            self.assertEqual(pack.seek(0, os.SEEK_END), limit)
            pack.seek(0)
            _git(consumer, "index-pack", "--stdin", source=pack)
        _git(consumer, "update-ref", "refs/heads/main", later)
        _git(consumer, "fsck", "--strict")
        self.assertEqual(_git(consumer, "rev-list", "--parents", "-1", "HEAD").split(),
                         [later.encode(), large.encode()])
        with tempfile.TemporaryFile(mode="w+b") as exported_blob:
            _git(consumer, "cat-file", "blob", later + ":sample.bin", out=exported_blob)
            self.assertEqual(exported_blob.seek(0, os.SEEK_END), 80 * len(sample))
            exported_blob.seek(0)
            self.assertEqual(hashlib.file_digest(exported_blob, "sha256").digest(), checksum.digest())

    def test_no_adoption_of_unreachable_objects_and_no_extra_pack_members(self):
        old = self._first()
        new = self._commit("needed.txt", b"Object required in the next synthetic commit.\n")
        oid = _git(self.work, "rev-parse", "HEAD:needed.txt").decode()
        independent = _git(self.work, "hash-object", "-w", "--stdin", data=b"not part of any commit\n").decode()
        with self._staged(new, "^" + old) as stage, self._staged(independent) as extra:
            with self.assertRaisesRegex(graph.GraphError, "outside"):
                self._receive(old, new, {**stage, **extra})
            target = self._file_for(oid)
            target.parent.mkdir(mode=0o700, exist_ok=True)
            shutil.copyfile(stage[oid].path, target)
            target.chmod(0o400)
            original = target.stat().st_ino
            omitted = {key: value for key, value in stage.items() if key != oid}
            with self.assertRaisesRegex(graph.GraphError, "trusted history"):
                self._receive(old, new, omitted)
            self.assertEqual(graph.tip(self.repo), old)
            self.assertEqual(target.stat().st_ino, original)
            # When this request actually supplies the object, exact existing
            # immutable equality permits reuse without another filesystem write.
            self._receive(old, new, stage)
            self.assertEqual(target.stat().st_ino, original)
            self.assertEqual(graph.tip(self.repo), new)
            _git(self.repo, "fsck", "--strict")

    def test_non_ancestor_update_and_late_auth_never_publish_ref(self):
        old = self._commit("main.txt", b"Main-only edit on original history.\n")
        self._first(old)
        _git(self.work, "switch", "-c", "competing", self.base)
        competitor = self._commit("side.txt", b"Side history without current main ancestor.\n")
        with self._staged(competitor, "^" + self.base) as stage:
            with self.assertRaisesRegex(graph.GraphError, "fast-forward"):
                self._receive(old, competitor, stage)
        self.assertEqual(graph.tip(self.repo), old)
        self.assertFalse(any(self._file_for(x).exists() for x in (competitor,)))
        _git(self.work, "switch", "main")
        new = self._commit("next.txt", b"Would become visible if final ACL check were omitted.\n")
        with self._staged(new, "^" + old) as stage:
            decisions = iter((True, False))
            with self.assertRaises(PermissionError):
                self._receive(old, new, stage, authorize=lambda: next(decisions))
            self.assertEqual(graph.tip(self.repo), old)
            self.assertFalse((self.repo / "refs/heads/main.lock").exists())
            self.assertTrue(self._file_for(new).exists(), "Interrupted upload should leave only unreferenced immutable data")
            # An authorized proper repeat can provide its verified staged bytes.
            self._receive(old, new, stage)
        self.assertEqual(graph.tip(self.repo), new)
        _git(self.repo, "fsck", "--strict")

    def test_bounds_and_complete_export_before_publication(self):
        with self._staged(self.base) as stage:
            for constant, size in (("MAX_GRAPH_BYTES", 1), ("MAX_GRAPH_OBJECTS", 1),
                                   ("MAX_PACK_BYTES", 30), ("MAX_RETAINED_BYTES", 1),
                                   ("MAX_RETAINED_FILES", 1), ("FREE_FLOOR_BYTES", 2 ** 80)):
                with self.subTest(constant=constant), patch.object(graph, constant, size):
                    with self.assertRaises(graph.GraphError):
                        self._receive(graph.ZERO, self.base, stage)
                self.assertIsNone(graph.tip(self.repo))
                self.assertFalse(self._file_for(self.base).exists())
            self._receive(graph.ZERO, self.base, stage)
        self.assertEqual(graph.tip(self.repo), self.base)
        with self.assertRaises(graph.GraphError):
            graph.export(self.repo, self.base, deadline=time.monotonic() - 1)

    def test_post_rename_sync_failure_is_uncertain_not_an_unchanged_ref(self):
        old = self._first()
        new = self._commit("published.txt", b"Bytes installed before the reference rename.\n")
        real_sync = os.fsync
        heads = self.repo / "refs/heads"
        attempted = []

        def fail_only_published_ref(fd):
            if os.readlink(f"/proc/self/fd/{fd}") == str(heads):
                attempted.append((heads / "main").read_text().strip())
                if attempted[-1] == new:
                    raise OSError("fixture disk sync failure")
            return real_sync(fd)

        with self._staged(new, "^" + old) as stage, patch.object(graph.os, "fsync", side_effect=fail_only_published_ref):
            with self.assertRaises(graph.PublicationUncertain):
                self._receive(old, new, stage)
        self.assertIn(new, attempted)
        self.assertEqual(graph.tip(self.repo), new)
        self.assertFalse((heads / "main.lock").exists())
        _git(self.repo, "fsck", "--strict")

    def test_exact_mode_only_no_packs_tags_or_alternates_and_registration_accepted(self):
        self.assertIsNone(graph.tip(self.repo))
        mark = self.repo / ".rv-forge-registration"
        mark.write_bytes(b"synthetic-bulk:" + b"a" * 64)
        mark.chmod(0o600)
        self.assertIsNone(graph.tip(self.repo))
        for relative in ("packed-refs", "refs/tags/fixture", "objects/pack/fixture.pack",
                         "objects/info/alternates", "refs/heads/another"):
            path = self.repo / relative
            path.write_bytes(b"untouched")
            with self.subTest(relative=relative), self.assertRaises(graph.GraphError):
                graph.tip(self.repo)
            self.assertEqual(path.read_bytes(), b"untouched")
            path.unlink()
        (self.repo / "config").write_bytes(forge_large_mode.NORMAL_CONFIG)
        with self.assertRaisesRegex(graph.GraphError, "not enabled"):
            graph.tip(self.repo)


if __name__ == "__main__":
    unittest.main()
