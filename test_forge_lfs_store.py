"""LFS store tests use only synthetic data and private temporary directories."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import io
import os
from pathlib import Path
import tempfile
from threading import Event
import time
import unittest
from unittest.mock import patch

import forge_lfs_store as lfs


def oid(data):
    return hashlib.sha256(data).hexdigest()


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "store"
        self.root.mkdir(mode=0o700)
        self.store = lfs.LFSStore.initialize(self.root, free_floor=0)

    def upload(self, repo, body, **kwargs):
        return self.store.upload(repo, oid(body), len(body), io.BytesIO(body), **kwargs)

    def test_explicit_versioned_initialization_and_fail_closed_layout(self):
        with self.assertRaises(lfs.LFSStorage):
            lfs.LFSStore(self.root.parent / "missing")
        empty = self.root.parent / "empty"
        empty.mkdir(mode=0o700)
        with self.assertRaises(lfs.LFSStorage):
            lfs.LFSStore(empty)
        self.assertEqual(list(empty.iterdir()), [])
        (empty / "unknown").touch(mode=0o600)
        with self.assertRaises(lfs.LFSStorage):
            lfs.LFSStore.initialize(empty)
        self.assertEqual({p.name for p in empty.iterdir()}, {"unknown"})
        again = lfs.LFSStore.initialize(self.root, free_floor=0)
        self.assertIsNone(again.size("example", "0" * 64))
        (self.root / lfs.MARKER).unlink()
        with self.assertRaises(lfs.LFSStorage):
            again.size("example", "0" * 64)

    def test_blob_scoped_and_immutable_no_cross_repo_dedup(self):
        payload = b"bounded synthetic LFS bytes"
        key = oid(payload)
        self.assertTrue(self.upload("one", payload))
        self.assertIsNone(self.store.size("two", key))
        with self.assertRaises(FileNotFoundError):
            with self.store.open("two", key):
                pass
        self.assertFalse(self.upload("one", payload))
        self.assertTrue(self.upload("two", payload))
        a = self.root / lfs.REPOS / "one" / key
        b = self.root / lfs.REPOS / "two" / key
        self.assertNotEqual(a.stat().st_ino, b.stat().st_ino)
        self.assertEqual(a.stat().st_nlink, 1)
        self.assertEqual(a.stat().st_mode & 0o777, 0o400)
        with self.store.open("one", key, expected_size=len(payload)) as (stream, size):
            self.assertEqual((stream.read(), size), (payload, len(payload)))
        with self.assertRaises(lfs.LFSIntegrity):
            with self.store.open("one", key, expected_size=0):
                pass
        with self.assertRaises(lfs.LFSIntegrity):
            self.store.upload("one", key, len(payload), io.BytesIO(b"x" * len(payload)))
        self.assertEqual(a.read_bytes(), payload)

    def test_digest_short_timeout_and_guard_never_publish(self):
        payload = b"synthetic"
        key = oid(payload)
        with self.assertRaises(lfs.LFSIntegrity):
            self.store.upload("one", key, len(payload), io.BytesIO(b"short"))
        with self.assertRaises(lfs.LFSIntegrity):
            self.store.upload("one", "0" * 64, len(payload), io.BytesIO(payload))
        with self.assertRaises(lfs.LFSBusy):
            self.upload("one", payload, deadline=time.monotonic() - 0.1)

        @contextmanager
        def denied():
            self.assertIsNone(self.store.size("one", key))
            raise PermissionError("test ACL denial")
            yield

        with self.assertRaises(PermissionError):
            self.upload("one", payload, publication_guard=denied)
        self.assertEqual(list((self.root / lfs.STAGE).iterdir()), [])
        self.assertEqual(list((self.root / lfs.REPOS).iterdir()), [])
        self.assertIsNone(self.store.size("one", key))

    def test_guards_scope_and_leaves_existing_immutable(self):
        states = []
        payload = b"guarded fixture"
        key = oid(payload)

        @contextmanager
        def permitted():
            # Fixture stands in for the caller's live permission check.
            states.append("enter")
            yield
            states.append("exit")

        guarded = self.store.upload("one", key, len(payload), io.BytesIO(payload), publication_guard=permitted)
        duplicate = self.store.upload("one", key, len(payload), io.BytesIO(payload), publication_guard=permitted)
        self.assertEqual((guarded, duplicate, states), (True, False, ["enter","exit","enter","exit"]))

    def test_size_cap_stream_is_chunked_and_accepts_real_64_mib(self):
        class Zeros:
            seen = 0

            def read(self, n):
                assert 0 < n <= lfs.CHUNK_BYTES
                assert self.seen + n <= lfs.MAX_OBJECT_BYTES
                self.seen += n
                return bytes(n)

        expected = hashlib.sha256()
        for _ in range(lfs.MAX_OBJECT_BYTES // lfs.CHUNK_BYTES):
            expected.update(bytes(lfs.CHUNK_BYTES))
        sender = Zeros()
        key = expected.hexdigest()
        self.assertTrue(self.store.upload("one", key, lfs.MAX_OBJECT_BYTES, sender))
        self.assertEqual(sender.seen, lfs.MAX_OBJECT_BYTES)
        with self.store.open("one", key) as (payload, size):
            self.assertEqual(size, lfs.MAX_OBJECT_BYTES)
            self.assertEqual(hashlib.file_digest(payload, "sha256").hexdigest(), key)
        with self.assertRaises(lfs.LFSIntegrity):
            self.store.upload("one", key, lfs.MAX_OBJECT_BYTES + 1, io.BytesIO())
        self.assertTrue(self.upload("two", b""))

    def test_quotas_per_repo_global_bytes_count_and_free_floor(self):
        self.store = lfs.LFSStore(self.root, repo_quota=6, global_quota=10,
                                 repo_objects=2, global_objects=3, free_floor=0)
        self.assertTrue(self.upload("one", b"123456"))
        with self.assertRaises(lfs.LFSQuota):
            self.upload("one", b"x")
        self.assertTrue(self.upload("two", b"abcd"))
        with self.assertRaises(lfs.LFSQuota):
            self.upload("three", b"x")
        self.assertTrue(self.upload("two", b""))
        with self.assertRaises(lfs.LFSQuota):
            self.upload("three", b"")
        with self.assertRaises(lfs.LFSQuota):
            self.upload("two", b"x")
        self.assertEqual(list((self.root / lfs.STAGE).iterdir()), [])
        other = self.root.parent / "freefloor"
        other.mkdir(mode=0o700)
        self.store = lfs.LFSStore.initialize(other, free_floor=128)
        low = os.statvfs_result((1,1,1,1,128,1,1,1,0,255))
        with patch.object(lfs.os, "fstatvfs", return_value=low):
            with self.assertRaises(lfs.LFSQuota):
                self.upload("one", b"x")

    def test_malformed_paths_and_links_never_follow(self):
        outside = self.root.parent / "outside"
        outside.write_bytes(b"untouched")
        outside.chmod(0o400)
        key = oid(b"untouched")
        for slug in ("../outside", "a/b", "one.", ".", ""):
            with self.assertRaises(lfs.LFSIntegrity):
                self.store.size(slug, key)
        for invalid in ("../outside", "a/b", "Y" * 64):
            with self.assertRaises(lfs.LFSIntegrity):
                self.store.size("one", invalid)
        files = self.root / lfs.REPOS
        (files / "linked").symlink_to(self.root.parent, target_is_directory=True)
        with self.assertRaises(lfs.LFSStorage):
            self.store.size("linked", key)
        (files / "linked").unlink()
        (files / "one").mkdir(mode=0o700)
        target = files / "one" / key
        target.symlink_to(outside)
        with self.assertRaises(lfs.LFSStorage):
            self.store.size("one", key)
        target.unlink()
        os.link(outside, target)
        with self.assertRaises(lfs.LFSStorage):
            self.store.size("one", key)
        self.assertEqual(outside.read_bytes(), b"untouched")
        root_symlink = self.root.parent / "linked-store"
        root_symlink.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(lfs.LFSStorage):
            lfs.LFSStore(root_symlink)

    def test_interrupted_two_link_commit_recovers_only_same_valid_inode(self):
        payload = b"new verified object"
        key = oid(payload)
        original = os.unlink

        def stop_after_link(path, *, dir_fd=None):
            if str(path).endswith(".part"):
                raise OSError("simulate interrupted staging unlink")
            return original(path, dir_fd=dir_fd)

        with patch.object(lfs.os, "unlink", side_effect=stop_after_link):
            with self.assertRaises(lfs.LFSStorage):
                self.upload("one", payload)
        part = self.root / lfs.STAGE / f"one.{key}.part"
        result = self.root / lfs.REPOS / "one" / key
        self.assertTrue(part.samefile(result))
        self.assertEqual(part.stat().st_nlink, 2)
        with self.assertRaises(lfs.LFSStorage):
            self.store.size("one", key)
        recovered = lfs.LFSStore(self.root, free_floor=0)
        self.assertFalse(part.exists())
        self.assertEqual(result.stat().st_nlink, 1)
        self.assertEqual(recovered.size("one", key), len(payload))

    def test_interrupted_partial_removed_unknown_link_preserved(self):
        name = f"project.{oid(b'final')}.part"
        part = self.root / lfs.STAGE / name
        part.write_bytes(b"incomplete")
        part.chmod(0o600)
        self.store.recover()
        self.assertFalse(part.exists())
        part.write_bytes(b"final")
        part.chmod(0o400)
        outside = self.root.parent / "unrelated"
        os.link(part, outside)
        with self.assertRaises(lfs.LFSStorage):
            self.store.recover()
        self.assertTrue(outside.samefile(part))

    def test_corrupted_two_link_commit_is_not_adopted(self):
        payload = b"durable synthetic checksum"
        key = oid(payload)
        directory = self.root / lfs.REPOS / "one"
        directory.mkdir(mode=0o700)
        part = self.root / lfs.STAGE / f"one.{key}.part"
        part.write_bytes(b"corrupted bytes")
        part.chmod(0o400)
        target = directory / key
        os.link(part, target)
        with self.assertRaises(lfs.LFSStorage):
            self.store.recover()
        self.assertTrue(part.samefile(target))
        with self.assertRaises(lfs.LFSStorage):
            self.store.size("one", key)

    def test_live_store_never_follows_replaced_root_and_preserves_caller_io(self):
        payload = b"initial bytes"
        self.assertTrue(self.upload("one", payload))
        with self.assertRaises(BrokenPipeError):
            with self.store.open("one", oid(payload)):
                raise BrokenPipeError("simulated disconnected client")
        initial = self.root.with_name("old")
        self.root.rename(initial)
        self.root.mkdir(mode=0o700)
        replacement = lfs.LFSStore.initialize(self.root, free_floor=0)
        self.assertIsNone(replacement.size("one", oid(payload)))
        with self.assertRaises(lfs.LFSStorage):
            self.store.size("one", oid(payload))

    def test_writer_lock_busy_readers_remain_available(self):
        self.assertTrue(self.upload("one", b"existing"))
        entered, release = Event(), Event()

        class Block:
            def read(self, n):
                entered.set()
                if not release.wait(5):
                    raise AssertionError("test did not release sender")
                return b"new"

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.store.upload, "one", oid(b"new"), 3, Block())
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(self.store.size("one", oid(b"existing")), 8)
                with self.assertRaises(lfs.LFSBusy):
                    self.upload("two", b"wait")
            finally:
                release.set()
            self.assertTrue(future.result(timeout=5))


if __name__ == "__main__":
    unittest.main()
