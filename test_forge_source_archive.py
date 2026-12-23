"""Archive contract and genuine local stock-Git to Rattle reader round trip."""

import io
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest import mock
import zipfile

import forge_git
import forge_source_archive as source
from test_forge_git import TEST_GIT, commit, git, serve


PIN = "a" * 40
OTHER = "b" * 40
TREE = "c" * 40
SUBTREE = "d" * 40
BLOB = "e" * 40
BRANCH = "feature/fixture"
LFS_POINTER = (
    "version https://git-lfs.github.com/spec/v1\n"
    + "oid sha256:" + "19" * 32 + "\n"
    + "size 41943040\n"
).encode()


class Reader:
    def __init__(self, trees=None, blobs=None):
        self.refs = {BRANCH: PIN}
        self.trees = {TREE: (), **(trees or {})}
        self.blobs = {BLOB: (b"B", LFS_POINTER), **(blobs or {})}
        self.calls = []
        self.deadline = time.monotonic() + 10

    def get_commit(self, oid):
        self.calls.append(("commit", oid))
        return TREE, (), b"Fixture"

    def tree(self, oid):
        self.calls.append(("tree", oid))
        return iter(self.trees[oid])

    def get(self, oid):
        self.calls.append(("blob", oid))
        return self.blobs[oid]


class ArchiveTests(unittest.TestCase):
    def build(self, repo, *, branch=BRANCH, pin=PIN, slug="fixture"):
        with mock.patch.object(forge_git, "repo_path", return_value=Path("fixture")):
            with mock.patch.object(forge_git, "_ReadRepository", return_value=repo):
                return source.build(Path("fixture"), slug, branch, pin)

    def test_exact_pinned_hierarchy_bytes_and_mode_in_private_seeked_file(self):
        reader = Reader(
            trees={
                TREE: [(b"40000", b"src", SUBTREE), (b"100644", b"design.step", BLOB)],
                SUBTREE: [(b"100755", "Контур.sh".encode(), OTHER)],
            },
            blobs={OTHER: (b"B", b"#!/bin/sh\nprintf fixture\n\x00\xff")},
        )
        with self.build(reader) as result:
            self.assertEqual(result.oid, PIN)
            self.assertEqual(result.filename, "fixture-aaaaaaaaaaaa.zip")
            self.assertEqual(result.file.tell(), 0)
            payload = result.file.read()
            self.assertEqual(result.size, len(payload))
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                self.assertEqual(archive.namelist(), ["src/", "src/Контур.sh", "design.step"])
                self.assertEqual(archive.read("design.step"), LFS_POINTER)
                self.assertEqual(archive.read("src/Контур.sh"), b"#!/bin/sh\nprintf fixture\n\x00\xff")
                for name, mode in (("design.step", stat.S_IFREG | 0o644),
                                   ("src/Контур.sh", stat.S_IFREG | 0o755),
                                   ("src/", stat.S_IFDIR | 0o755)):
                    item = archive.getinfo(name)
                    self.assertEqual(item.external_attr >> 16, mode)
                    self.assertEqual(item.create_system, 3)
                    self.assertEqual(item.compress_type, zipfile.ZIP_STORED)
                    self.assertEqual(item.date_time, (1980, 1, 1, 0, 0, 0))
            with self.build(reader) as again:
                self.assertEqual(again.file.read(), payload)
        self.assertTrue(result.file.closed)
        self.assertNotIn(("blob", "19" * 32), reader.calls)

    def test_unavailable_or_stale_pin_never_reads_objects(self):
        reader = Reader()
        with self.assertRaises(source.ArchiveConflict):
            self.build(reader, pin=OTHER)
        with self.assertRaises(FileNotFoundError):
            self.build(reader, branch="main")
        self.assertEqual(reader.calls, [])
        for bad_branch, pin, slug in (("feature//x", PIN, "fixture"), (BRANCH, "0" * 40, "fixture"),
                                      (BRANCH, "Bad", "fixture"), (BRANCH, PIN, "../outside")):
            with self.subTest(branch=bad_branch, pin=pin, slug=slug):
                with mock.patch.object(forge_git, "repo_path") as path:
                    with self.assertRaises(ValueError):
                        source.build(Path("fixture"), slug, bad_branch, pin)
                    path.assert_not_called()
        self.assertEqual(reader.calls, [])

    def test_unsafe_names_and_collisions_are_rejected_not_renamed(self):
        invalid = (
            b"", b"..", b"x/../y", b"c:\\fixture", b"name:stream",
            b"trailing.", b"trailing ", b".GIT", b"git~1", b"nul.txt",
            b"AUX .doc", b"CONOUT$", "COM¹.txt".encode(), "a\u202eb.txt".encode(),
            b"x\x00y", b"\xff.txt", b"*", b"<name>", b"a" * 256,
        )
        for name in invalid:
            with self.subTest(name=name), self.assertRaises(source.ArchiveUnsupported):
                self.build(Reader({TREE: [(b"100644", name, BLOB)]}))
        for names in ((b"Tool", b"tool"), ("Café".encode(), "Cafe\u0301".encode()),
                      ("Straße".encode(), b"STRASSE")):
            with self.subTest(names=names), self.assertRaises(source.ArchiveUnsupported):
                self.build(Reader({TREE: [(b"40000", names[0], SUBTREE), (b"100644", names[1], BLOB)],
                                   SUBTREE: []}))

    def test_unsupported_object_mode_wrong_type_and_tree_cycles_fail_closed(self):
        cases = (
            Reader({TREE: [(b"120000", b"link", BLOB)]}),
            Reader({TREE: [(b"160000", b"module", BLOB)]}),
            Reader({TREE: [(b"100644", b"wrong", BLOB)]}, {BLOB: (b"T", b"")}),
            Reader({TREE: [(b"40000", b"repeat", TREE)]}),
        )
        for reader in cases:
            temp = io.BytesIO()
            with mock.patch.object(source.tempfile, "TemporaryFile", return_value=temp):
                with self.assertRaises(source.ArchiveUnsupported):
                    self.build(reader)
            self.assertTrue(temp.closed)

    def test_archive_file_entry_content_depth_and_output_caps_close_temporary(self):
        for limit, value, trees in (
            ("MAX_FILES", 1, {TREE: [(b"100644", b"a", BLOB), (b"100644", b"b", BLOB)]}),
            ("MAX_ENTRIES", 1, {TREE: [(b"40000", b"x", SUBTREE)], SUBTREE: [(b"100644", b"y", BLOB)]}),
            ("MAX_CONTENT_BYTES", 10, {TREE: [(b"100644", b"a", BLOB)]}),
            ("MAX_DEPTH", 1, {TREE: [(b"40000", b"x", SUBTREE)], SUBTREE: [(b"100644", b"y", BLOB)]}),
            ("MAX_PATH_BYTES", 5, {TREE: [(b"40000", b"aaa", SUBTREE)], SUBTREE: [(b"100644", b"bbb", BLOB)]}),
            ("MAX_ARCHIVE_BYTES", 80, {TREE: [(b"100644", b"a", BLOB)]}),
            # File data and local header fit, but the central directory does not.
            ("MAX_ARCHIVE_BYTES", 45, {TREE: [(b"100644", b"a", BLOB)]}),
        ):
            reader = Reader(trees, {BLOB: (b"B", b"short")} if value == 45 else {})
            temp = io.BytesIO()
            with self.subTest(limit=limit, value=value), mock.patch.object(source, limit, value):
                with mock.patch.object(source.tempfile, "TemporaryFile", return_value=temp):
                    with self.assertRaises(source.ArchiveLimit):
                        self.build(reader)
                self.assertTrue(temp.closed)
        expired = Reader()
        expired.deadline = 0
        with self.assertRaises(source.ArchiveLimit):
            self.build(expired)

    @unittest.skipUnless(TEST_GIT, "stock Git unavailable")
    def test_stock_git_push_zip_reads_real_rattle_verified_objects(self):
        with tempfile.TemporaryDirectory(prefix="rv-test-source-archive-") as work:
            root, client = Path(work) / "forge", Path(work) / "fixture"
            root.mkdir(mode=0o700)
            client.mkdir(mode=0o700)
            forge_git.create(root, "fixture")
            git(client, "init", "--object-format=sha1", "-b", "main", "-q")
            scripts = client / "scripts"
            scripts.mkdir()
            script = scripts / "сборка.sh"
            script.write_bytes(b"#!/bin/sh\nprintf fixture\\n\n")
            script.chmod(0o755)
            pointer = client / "assembly.step"
            pointer.write_bytes(LFS_POINTER)
            (client / "data.bin").write_bytes(b"\x00\xff\xfe\x1c")
            oid = commit(client, "Synthetic archive fixture")
            with serve(root) as port:
                git(client, "push", f"http://127.0.0.1:{port}/fixture.git", "main")
            with source.build(root, "fixture", "main", oid) as result:
                with zipfile.ZipFile(result.file) as archive:
                    self.assertEqual(archive.read("assembly.step"), LFS_POINTER)
                    self.assertEqual(archive.read("data.bin"), b"\x00\xff\xfe\x1c")
                    self.assertEqual(archive.read("scripts/сборка.sh"), script.read_bytes())
                    self.assertEqual(archive.getinfo("scripts/сборка.sh").external_attr >> 16, 0o100755)
                    self.assertEqual(archive.getinfo("data.bin").external_attr >> 16, 0o100644)


if __name__ == "__main__":
    unittest.main()
