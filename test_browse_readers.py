"""Compatibility of the optional read-only pilot helpers with the Rattle guests."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
import zlib

import forge_git as git


class HelperSelection(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory()
        self.addCleanup(tree.cleanup)
        self.app = Path(tree.name)
        patch = mock.patch.object(git, "APP", self.app)
        patch.start()
        self.addCleanup(patch.stop)
        self.readers = self.app / "browse-readers"

    def install(self):
        self.readers.mkdir(mode=0o755)
        for name in ("rv-core", "rv-pack"):
            binary = self.readers / name
            binary.touch()
            binary.chmod(0o555)

    def test_absence_uses_original_tools_but_partial_installations_fail(self):
        fallback = object()
        self.assertEqual(git._browse_tools(), self.app)
        self.assertIs(git._browse_decoder(fallback), fallback)
        self.install()
        self.assertEqual(git._browse_tools(), self.readers)
        (self.readers / "rv-pack").unlink()
        with self.assertRaises(ValueError):
            git._browse_tools()
        with self.assertRaises(ValueError):
            git._browse_decoder(fallback)

    def test_refuses_redirected_writable_or_non_executable_tools(self):
        self.install()
        program = self.readers / "rv-core"
        for mode in (0o644, 0o775):
            program.chmod(mode)
            with self.assertRaises(ValueError):
                git._browse_tools()
        program.unlink()
        program.symlink_to(self.readers / "rv-pack")
        with self.assertRaises(ValueError):
            git._browse_tools()
        self.readers.rename(self.app / "elsewhere")
        self.readers.symlink_to(self.app / "elsewhere", target_is_directory=True)
        with self.assertRaises(ValueError):
            git._browse_tools()

    def test_writes_and_smart_http_keep_all_shipped_programs(self):
        self.install()
        with mock.patch.object(git.receive_pack, "ReceivePack") as make:
            git._receiver("repo", browse=True)
            make.assert_called_once_with("repo", self.app / "rv-indexpack",
                                        self.readers / "rv-pack", self.readers / "rv-core",
                                        branch="main")
            make.reset_mock()
            git._receiver("repo")
            make.assert_called_once_with("repo", self.app / "rv-indexpack",
                                        self.app / "rv-pack", self.app / "rv-core",
                                        branch="main")


def run(binary, request=b"", *args):
    return subprocess.run([binary, *args], input=request, capture_output=True,
                          check=True, timeout=6).stdout


def wire_cases():
    oid = b"1" * 40
    blob = b"blob 3\0one"
    commit = (b"tree " + oid + b"\nparent " + b"2" * 40 +
              b"\nauthor A <a@example.invalid> 1 +0000\ncommitter A <a@example.invalid> 1 +0000\n\nedit")
    tree = (b"100644 " + "Деталь 1.txt".encode() + b"\0" + b"x" * 20)
    packed = oid + b" refs/heads/main\n"
    yield b"H" + blob, True
    yield b"H", True
    for level in (0, 1, 9):
        yield b"D" + zlib.compress(blob, level), True
    yield b"D" + zlib.compress(b"abcdefghij" * 10240), True
    yield b"D" + zlib.compress(blob)[:-1], False
    yield b"D" + zlib.compress(blob) + b"trailing", False
    yield b"LC" + commit, True
    yield b"LC" + commit.replace(oid, b"0" * 40), False
    yield b"LC" + commit.split(b"\n\n")[0], False
    yield b"LT" + tree, True
    yield b"LT", True
    yield b"LT" + tree[:-1], False
    yield b"LT" + tree * 2, False
    yield b"F" + packed, True
    yield b"F" + packed[:-1], False
    yield b"F" + packed * 2, False


def compare_pack(test, repo):
    """Check all objects, lookup order, and a missing ID using just the two adapters."""
    index, = (repo / "objects" / "pack").glob("*.idx")
    pack = index.with_suffix(".pack")

    def compare(arg):
        expected = run(git.APP / "rv-pack", b"", arg, index, pack)
        test.assertEqual(run(git._browse_tools() / "rv-pack", b"", arg, index, pack), expected)
        return expected

    names = compare("--list")
    test.assertEqual(names[:2], b"+\0")
    test.assertGreater(len(names), 2)
    test.assertEqual((len(names) - 2) % 20, 0)
    for i in range(2, len(names), 20):
        test.assertEqual(compare(names[i:i+20].hex())[:1], b"+")
    test.assertEqual(compare("f" * 40), b"-")
    return (len(names) - 2) // 20 + 2


@unittest.skipUnless((git.APP / "browse-readers").is_dir() and (git.APP / "rv-core").is_file(),
                     "Install the pilot guests and build the optional browser helpers first")
class ReaderCompatibility(unittest.TestCase):
    def test_wire_produces_the_same_bytes_and_rejections(self):
        tool = git._browse_tools() / "rv-core"
        for index, (request, allowed) in enumerate(wire_cases()):
            with self.subTest(case=index):
                expected = run(git.APP / "rv-core", request)
                self.assertEqual(expected[:1], b"+" if allowed else b"-")
                self.assertEqual(run(tool, request), expected)
        for request in (b"", b"Edata", b"PBblob", b"W\0\0\0\0", b"Rmain", b"Q"):
            self.assertEqual(run(tool, request), b"-")

    @unittest.skipUnless(shutil.which("git"), "Stock Git required for the synthetic history")
    def test_window_across_loose_packed_and_delta_objects(self):
        from test_forge_git import commit, git as stock
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            work = root / "work"
            work.mkdir(mode=0o700)
            stock(work, "init", "--object-format=sha1", "-q", "-b", "main")
            repo = git.create(root, "fixture")
            name = "src/Деталь 1.txt"
            (work / "src").mkdir()
            revisions = []
            common = "line of shared text\n" * 128
            for n in range(1, 22):
                (work / name).write_text(common + f"Шаг {n}\n", encoding="utf-8")
                revisions.append(commit(work, f"Версия {n:02d}"))
            tip = revisions[-1]
            stock(work, "push", "-q", str(repo), "main")

            def read(rev=None):
                return git.file_versions(root, "fixture", "main", name, expected_tip=tip, revision=rev)

            for state in ("loose", "packed"):
                with self.subTest(state=state):
                    if state == "packed":
                        stock(repo, "gc", "--prune=now")
                        index, = (repo / "objects" / "pack").glob("*.idx")
                        rows = stock(repo, "verify-pack", "-v", str(index)).splitlines()
                        self.assertTrue(any(len(row.split()) == 7 and row.split()[1] == b"blob"
                                            for row in rows), "fixture needs at least one blob delta")
                        self.assertGreater(compare_pack(self, repo), 80)
                    else:
                        self.assertTrue((repo / "objects" / tip[:2] / tip[2:]).is_file())
                    listing = read()
                    self.assertTrue(listing["limited"])
                    self.assertEqual([x["oid"] for x in listing["changes"]], revisions[:0:-1])
                    self.assertEqual(listing["changes"][-1]["before"], "100644")
                    self.assertEqual(read(revisions[1])["version"]["text"], common + "Шаг 2\n")
                    with self.assertRaises(FileNotFoundError):
                        read(revisions[0])
                    current = git.snapshot(root, "fixture", "main", name, expected_tip=tip)
                    self.assertEqual(current["text"], common + "Шаг 21\n")
                    stock(repo, "fsck", "--strict", "--full")


if __name__ == "__main__":
    unittest.main()
