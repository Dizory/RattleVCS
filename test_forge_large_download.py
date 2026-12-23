"""Offline stock Git, native Rattle, and ZIP interoperability for downloads."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import random
import shutil
import stat
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

import forge_git
import forge_large_browse as browse
import forge_large_download as download
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_objects as objects
from test_forge_large_browse import GIT, git

BRANCH = "review/drawing"
SLUG = "download-fixture"


def deadline():
    return time.monotonic() + 50


@unittest.skipUnless(GIT, "stock Git needed to generate release download fixtures")
class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-download-"))).resolve()
        self.repo = forge_git.create(self.root, SLUG)
        self.assertTrue(mode.activate(self.repo))
        self.stock = self.root / "source"
        self.stock.mkdir(mode=0o700)
        git(self.stock, "init", "--object-format=sha1", "-b", "main", "-q")

    def commit(self, title):
        git(self.stock, "-c", "core.ignorecase=false", "add", "-A")
        git(self.stock, "-c", "user.name=Forge tests", "-c", "user.email=fixture@example.invalid",
            "commit", "--allow-empty", "-qm", title)
        return git(self.stock, "rev-parse", "HEAD").decode("ascii")

    def publish(self, target, branch="main"):
        heads = multi.heads(self.repo)
        known = sorted(set(heads.values()))
        revisions = "\n".join([target, *("^" + oid for oid in known)]) + "\n"
        with tempfile.TemporaryDirectory(dir=self.root) as quarantine:
            with tempfile.TemporaryFile(mode="w+b", buffering=0) as pack:
                git(self.stock, "pack-objects", "--stdout", "--revs", "--window=0", "--compression=1",
                    data=revisions.encode("ascii"), out=pack)
                pack.seek(0)
                staged = objects.stage_pack(pack, Path(quarantine), deadline=deadline())
                multi.receive_branch(self.repo, branch, heads.get(branch, graph.ZERO), target, staged,
                                     deadline=deadline(), authorize=lambda: True)
        self.assertEqual(multi.heads(self.repo)[branch], target)

    def raw(self, tip, path, branch="main", *, multiref=False, until=None):
        return download.prepare_raw(self.repo, slug=SLUG, branch=branch, expected_tip=tip, path=path,
                                    multiref=multiref, deadline=until if until is not None else deadline())

    def archive(self, tip, branch="main", *, multiref=False, until=None):
        return download.prepare_zip(self.repo, slug=SLUG, branch=branch, expected_tip=tip,
                                    multiref=multiref, deadline=until if until is not None else deadline())

    @contextmanager
    def spools(self):
        files = []
        open_temp = tempfile.TemporaryFile

        def observe(*args, **kwargs):
            file = open_temp(*args, **kwargs)
            files.append(file)
            return file

        with patch.object(download.tempfile, "TemporaryFile", side_effect=observe):
            yield files

    def anonymous(self, result, tip, size):
        self.assertEqual((result.oid, result.file.tell(), result.size), (tip, 0, size))
        attrs = os.fstat(result.file.fileno())
        self.assertTrue(stat.S_ISREG(attrs.st_mode))
        self.assertEqual((attrs.st_uid, attrs.st_nlink, attrs.st_mode & 0o077, attrs.st_size),
                         (os.geteuid(), 0, 0, size))

    def test_exact_32mib_ordinary_file_zip_modes_utf8_and_selected_nested_branch(self):
        (self.stock / "README.txt").write_bytes(b"common description\n")
        main = self.commit("main helps establish the trusted graph")
        self.publish(main)
        git(self.stock, "switch", "-c", BRANCH)
        folder, name = "детали", "Модель e\u0301 (rev #1).step"
        (self.stock / folder).mkdir()
        filepath = self.stock / folder / name
        rng = random.Random(19032)
        expected = hashlib.sha256()
        with filepath.open("wb") as file:
            for _ in range(32):
                data = rng.randbytes(download.MIB)
                expected.update(data)
                file.write(data)
        script = self.stock / "run.sh"
        script.write_bytes(b"#!/bin/sh\nexit 0\n")
        script.chmod(0o755)
        pointer = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a"*64 + b"\nsize 99\n"
        (self.stock / "pointer.bin").write_bytes(pointer)
        feature = self.commit("independent feature with a binary CAD file")
        self.publish(feature, BRANCH)
        git(self.stock, "switch", "main")
        (self.stock / "README.txt").write_bytes(b"changed only on main\n")
        other = self.commit("advance only main while feature remains pinned")
        self.publish(other)

        # Compare with stock Git's raw bytes independently of either builder.
        with tempfile.TemporaryFile() as output:
            git(self.repo, "cat-file", "blob", f"{feature}:{folder}/{name}", out=output)
            output.seek(0)
            self.assertEqual(hashlib.file_digest(output, "sha256").digest(), expected.digest())

        using_native = browse._stream_object
        received = []

        def observe(repo, oid, kind, until, *, header, accept):
            def chunk(data):
                if kind == b"blob":
                    self.assertLessEqual(len(data), objects.CHUNK)
                    received.append(len(data))
                accept(data)
            return using_native(repo, oid, kind, until, header=header, accept=chunk)

        with patch.object(browse, "_stream_object", side_effect=observe):
            with self.raw(feature, (folder, name), BRANCH, multiref=True) as prepared:
                self.anonymous(prepared, feature, download.RAW)
                self.assertEqual(prepared.filename, name)
                self.assertEqual(hashlib.file_digest(prepared.file, "sha256").digest(), expected.digest())
            self.assertTrue(prepared.file.closed)
        self.assertEqual(sum(received), download.RAW)
        self.assertGreater(len(received), 32)

        with self.archive(feature, BRANCH, multiref=True) as prepared:
            self.anonymous(prepared, feature, prepared.size)
            self.assertGreater(prepared.size, download.RAW)
            self.assertLess(prepared.size, download.ARCHIVE)
            self.assertEqual(prepared.filename, f"{SLUG}-{feature[:12]}.zip")
            with zipfile.ZipFile(prepared.file) as archive:
                self.assertEqual(set(archive.namelist()),
                                 {"README.txt", "run.sh", "pointer.bin", folder + "/", f"{folder}/{name}"})
                self.assertEqual(archive.getinfo("run.sh").external_attr >> 16, stat.S_IFREG | 0o755)
                self.assertEqual(archive.getinfo(folder + "/").external_attr >> 16, stat.S_IFDIR | 0o755)
                self.assertEqual(archive.read("README.txt"), b"common description\n")
                self.assertEqual(archive.read("pointer.bin"), pointer)
                with archive.open(f"{folder}/{name}") as entry:
                    self.assertEqual(hashlib.file_digest(entry, "sha256").digest(), expected.digest())
            if shutil.which("unzip"):
                physical = self.root / "side-oracle.zip"
                prepared.file.seek(0)
                with physical.open("wb") as out:
                    shutil.copyfileobj(prepared.file, out, length=128 * 1024)
                subprocess.run(["unzip", "-tqq", str(physical)], check=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        self.assertTrue(prepared.file.closed)
        with self.archive(other, multiref=True) as prepared, zipfile.ZipFile(prepared.file) as archive:
            self.assertEqual(archive.namelist(), ["README.txt"])
            self.assertEqual(archive.read("README.txt"), b"changed only on main\n")
        git(self.repo, "fsck", "--strict")

    def test_repeated_tree_charged_per_path_with_real_expanded_cap(self):
        for folder in ("left", "right"):
            (self.stock / folder).mkdir()
        source = self.stock / "left" / "same.bin"
        with source.open("wb") as f:
            for _ in range(29):
                f.write(b"U" * download.MIB)
        shutil.copyfile(source, self.stock / "right" / "same.bin")
        tip = self.commit("same actual 29 MiB object in two repeated trees")
        left = git(self.stock, "rev-parse", "HEAD:left")
        self.assertEqual(left, git(self.stock, "rev-parse", "HEAD:right"))
        self.publish(tip)
        oid = git(self.stock, "rev-parse", "HEAD:left/same.bin").decode()
        using_native = objects._read_loose
        attempted = []
        payload = 0

        def observe(path, target, *, header, accept, deadline):
            if target == oid:
                attempted.append(target)

                def stream(chunk):
                    nonlocal payload
                    payload += len(chunk)
                    accept(chunk)

                return using_native(path, target, header=header, accept=stream, deadline=deadline)
            return using_native(path, target, header=header, accept=accept, deadline=deadline)

        with self.spools() as files, patch.object(objects, "_read_loose", side_effect=observe):
            with self.assertRaisesRegex(download.ArchiveLimit, "Source content"):
                self.archive(tip)
        self.assertEqual(attempted, [oid, oid])
        self.assertEqual(payload, 29 * download.MIB)
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].closed)

    def test_casefold_nfc_and_portable_path_conflicts_do_not_rename_files(self):
        for names, spelling in ((("e\u0301.txt", "é.txt"), "collision"),
                                (("Part.txt", "part.txt"), "collision"),
                                (("CON.txt",), "Unsupported archive path")):
            with self.subTest(names=names):
                for entry in self.stock.iterdir():
                    if entry.name != ".git":
                        entry.unlink()
                for index, name in enumerate(names):
                    (self.stock / name).write_bytes(bytes([65 + index]))
                tip = self.commit("a Git tree with nonportable ZIP names")
                self.publish(tip)
                for index, name in enumerate(names):
                    with self.raw(tip, (name,)) as item:
                        self.assertEqual((item.filename, item.file.read()), (name, bytes([65 + index])))
                with self.spools() as files:
                    with self.assertRaisesRegex(download.ArchiveUnsupported, spelling):
                        self.archive(tip)
                self.assertEqual(len(files), 1)
                self.assertTrue(files[0].closed)

    def test_empty_stale_work_limits_space_and_unsupported_paths(self):
        empty = self.commit("empty committed tree")
        self.publish(empty)
        with self.archive(empty) as result, zipfile.ZipFile(result.file) as archive:
            self.assertEqual(archive.namelist(), [])
        with self.assertRaises(FileNotFoundError):
            self.raw(empty, ("not-present",))
        with self.assertRaises(FileNotFoundError):
            self.archive(empty, "unknown", multiref=True)
        with self.assertRaises(ValueError):
            self.archive(empty, "unsupported-without-flag")
        with self.assertRaises(ValueError):
            self.raw(empty, (".git",))
        with self.assertRaises(download.ArchiveLimit):
            self.archive(empty, until=time.monotonic() - 0.1)

        (self.stock / "dir").mkdir()
        (self.stock / "dir" / "large.txt").write_bytes(b"r" * 150)
        (self.stock / "small.txt").write_bytes(b"works")
        current = self.commit("advance main")
        self.publish(current)
        with patch.object(browse, "_commit", side_effect=AssertionError("stale pin reached object reader")):
            with self.assertRaises(download.ArchiveConflict):
                self.archive(empty)
        with self.assertRaises(FileNotFoundError):
            self.raw(current, ("dir",))
        with self.spools() as files, patch.object(browse, "_branch_tip", side_effect=[current, empty]):
            with self.assertRaises(download.ArchiveConflict):
                self.raw(current, ("small.txt",))
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].closed)

        with patch.object(download, "MAX_FILES", 1):
            with self.assertRaisesRegex(download.ArchiveLimit, "archived files"):
                self.archive(current)
        with patch.object(download, "ARCHIVE", 250):
            with self.assertRaisesRegex(download.ArchiveLimit, "output size"):
                self.archive(current)
        with patch.object(download, "RAW", 50):
            with self.assertRaisesRegex(download.ArchiveLimit, "Raw download"):
                self.raw(current, ("dir", "large.txt"))
        with self.spools() as files, patch.object(download.os, "fstatvfs", return_value=SimpleNamespace(
                f_bavail=0, f_frsize=4096)):
            with self.assertRaisesRegex(download.ArchiveLimit, "temporary disk"):
                self.archive(current)
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].closed)

    def test_corrupt_storage_returns_no_spool_to_caller(self):
        (self.stock / "draft.txt").write_bytes(b"draft fixture\n")
        tip = self.commit("then model a damaged disk object")
        self.publish(tip)
        oid = git(self.stock, "rev-parse", "HEAD:draft.txt").decode()
        loose = self.repo / "objects" / oid[:2] / oid[2:]
        body = loose.read_bytes()
        loose.unlink()  # Replace only this disposable 0400 test object.
        loose.write_bytes(body[:-1] + bytes([body[-1] ^ 1]))
        loose.chmod(0o400)
        with self.spools() as files:
            for request in (lambda: self.raw(tip, ("draft.txt",)), lambda: self.archive(tip)):
                with self.assertRaises(download.ArchiveUnavailable):
                    request()
        self.assertEqual(len(files), 2)
        self.assertTrue(all(f.closed for f in files))


if __name__ == "__main__":
    unittest.main()
