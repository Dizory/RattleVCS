"""Offline stock Git and shipped native codecs for the Large Git browser."""
from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile
import time
import unittest
from unittest import mock

import forge_git
import forge_large_browse as browse
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_objects as objects


GIT = shutil.which("git")


def git(cwd, *args, data=None, out=sp.PIPE):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "CURL_"))
           and not k.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    result = sp.run([GIT, *args], cwd=cwd, env=env, input=data, stdout=out,
                    stderr=sp.PIPE, check=True, timeout=60)
    return result.stdout.strip() if result.stdout is not None else None


def until():
    return time.monotonic() + 30


class VersionsAdapterTests(unittest.TestCase):
    tip = "a" * 40
    revision = "b" * 40
    path = ("каталог", "file")

    def test_requires_a_pinned_tip_file_path_and_valid_optional_revision(self):
        invalid = (
            {"expected_tip": None}, {"expected_tip": "A" * 40}, {"path": ()},
            {"path": (".git",)}, {"revision": "0" * 40}, {"revision": "B" * 40},
            {"revision": "b" * 39}, {"revision": 9}, {"section": "file"},
            {"section": "tree"}, {"section": "history", "path": ()},
            {"revision": None, "base": self.tip}, {"base": "0" * 40},
            {"base": "A" * 40}, {"base": "a" * 39}, {"base": 9},
            {"section": "file", "base": self.tip},
            {"revision": None, "blame": 1}, {"section": "file", "blame": 1},
            {"base": self.tip, "blame": 1}, {"blame": 0}, {"blame": 4097},
            {"blame": True}, {"blame": "1"},
        )
        with mock.patch.object(graph, "_repo", side_effect=AssertionError("invalid request read repo")):
            for replaced in invalid:
                args = dict(expected_tip=self.tip, section="versions", path=self.path,
                            revision=self.revision, deadline=until())
                args.update(replaced)
                with self.subTest(replaced=replaced), self.assertRaises(browse.BrowseError):
                    browse.view(object(), **args)

    def test_delegates_verified_decoders_and_rechecks_the_tip(self):
        repo, state = object(), object()
        tree_oid, blob_oid = "c" * 40, "d" * 40
        version = {"oid": self.revision, "mode": "100644", "kind": "text", "size": 7, "text": "fixture"}
        comparison_base = {**version, "oid": self.tip}

        def versions(tip, parts, revision, deadline, *, commit, tree, preview, base):
            self.assertEqual((tip, parts, revision, base),
                             (self.tip, ("каталог".encode(), b"file"), self.revision, self.tip))
            self.assertGreater(deadline, time.monotonic())
            self.assertLessEqual(deadline - time.monotonic(), browse.READ_SECONDS)
            self.assertEqual(commit(tip), (tree_oid, (self.revision,), b"fixture subject"))
            self.assertEqual(list(tree(tree_oid)), [(b"100644", b"file", blob_oid)])
            self.assertEqual(preview(blob_oid), ("text", 7, "fixture"))
            return dict(tip=tip, changes=[], limited=False, at_tip=True, version=version, base=comparison_base)

        with mock.patch.object(graph, "_repo", return_value=nullcontext(state)), \
                mock.patch.object(graph, "_tip", side_effect=[self.tip, self.tip]) as get_tip, \
                mock.patch.object(browse, "_commit", return_value=(tree_oid, (self.revision,), b"fixture subject")) as commit, \
                mock.patch.object(browse, "_tree", return_value={b"file": (b"100644", blob_oid)}) as tree, \
                mock.patch.object(browse, "_file", return_value=("text", 7, "fixture")) as preview, \
                mock.patch.object(forge_git, "_file_versions", side_effect=versions, create=True):
            result = browse.view(repo, expected_tip=self.tip, section="versions", path=self.path,
                                 revision=self.revision, base=self.tip, deadline=until())
        self.assertEqual((result["section"], result["path"], result["version"], result["base"]),
                         ("versions", self.path, version, comparison_base))
        self.assertEqual(get_tip.call_args_list, [mock.call(state), mock.call(state)])
        deadline = commit.call_args.args[2]
        native = commit.call_args.kwargs["native"]
        self.assertTrue(callable(native))
        commit.assert_called_once_with(state, self.tip, deadline, native=native)
        tree.assert_called_once_with(state, tree_oid, deadline, native=native)
        preview.assert_called_once_with(state, blob_oid, deadline)

        args = dict(expected_tip=self.tip, section="versions", path=self.path, deadline=until())
        with mock.patch.object(graph, "_repo", return_value=nullcontext(state)), \
                mock.patch.object(graph, "_tip", return_value=self.revision), \
                mock.patch.object(forge_git, "_file_versions", side_effect=AssertionError("stale tip read history")):
            with self.assertRaises(browse.BrowseStale):
                browse.view(repo, **args)
        with mock.patch.object(graph, "_repo", return_value=nullcontext(state)), \
                mock.patch.object(graph, "_tip", side_effect=[self.tip, self.revision]), \
                mock.patch.object(forge_git, "_file_versions", return_value={}):
            with self.assertRaises(browse.BrowseStale):
                browse.view(repo, **args)

    def test_distinguishes_missing_versions_from_storage_failures(self):
        args = dict(expected_tip=self.tip, section="versions", path=self.path, deadline=until())

        with mock.patch.object(graph, "_repo", return_value=nullcontext(object())), \
                mock.patch.object(graph, "_tip", return_value=self.tip):
            with mock.patch.object(forge_git, "_file_versions", side_effect=FileNotFoundError, create=True):
                with self.assertRaises(browse.BrowseMissing):
                    browse.view(object(), **args)
            with mock.patch.object(forge_git, "_file_versions", side_effect=ValueError, create=True):
                with self.assertRaises(browse.BrowseError):
                    browse.view(object(), **args)
            with mock.patch.object(browse, "_commit", side_effect=FileNotFoundError):
                with self.assertRaises(browse.BrowseError):
                    browse.view(object(), **args)

    def test_blame_is_requested_only_with_a_start_and_keeps_all_rows(self):
        state = object()
        args = dict(expected_tip=self.tip, section="versions", path=self.path,
                    revision=self.revision, deadline=until())
        version = dict(oid=self.revision, kind="text", text="first\nsecond\r\nthird")
        rows = [dict(oid=self.tip, line=4), None, dict(oid=self.revision, line=3)]
        overview = dict(tip=self.tip, version=version)
        with mock.patch.object(graph, "_repo", return_value=nullcontext(state)), \
                mock.patch.object(graph, "_tip", return_value=self.tip), \
                mock.patch.object(forge_git, "_file_versions", return_value=overview) as read:
            ordinary = browse.view(object(), **args)
            self.assertNotIn("blame_start", ordinary)
            self.assertNotIn("blame", ordinary)
            self.assertNotIn("blame", read.call_args.kwargs)

            read.return_value = {**overview, "blame": rows}
            attributed = browse.view(object(), blame=4096, **args)
            self.assertIs(read.call_args.kwargs["blame"], True)
            self.assertEqual((attributed["blame_start"], attributed["blame"]), (4096, rows))

            read.return_value = {**overview, "blame": None}
            unavailable = browse.view(object(), blame=1, **args)
            self.assertEqual((unavailable["blame_start"], unavailable["blame"]), (1, None))

            for unexpected in ({}, {"blame": rows[1:]}, {"blame": None, "blame_start": 1},
                               {"blame": [{"oid": self.tip, "line": True}, None, None]}):
                read.return_value = {**overview, **unexpected}
                with self.subTest(unexpected=unexpected), self.assertRaises(browse.BrowseError):
                    browse.view(object(), blame=1, **args)
            read.return_value = {**overview, "blame": rows}
            with self.assertRaises(browse.BrowseError):
                browse.view(object(), **args)


@unittest.skipUnless(GIT, "stock Git needed to generate PACK browse fixtures")
class BrowseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="rv-large-browse-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = forge_git.create(self.root, "large-fixture")
        mode.activate(self.repo)
        self.work = self.root / "source"
        self.work.mkdir(mode=0o700)
        git(self.work, "init", "--object-format=sha1", "-b", "main", "-q")

    def commit(self, title):
        git(self.work, "add", "-A")
        git(self.work, "-c", "user.name=Browse Test", "-c", "user.email=browse@example.invalid",
            "commit", "--allow-empty", "-qm", title)
        return git(self.work, "rev-parse", "HEAD").decode("ascii")

    def publish(self, target):
        old = graph.tip(self.repo)
        refs = target.encode() + b"\n" + (b"^" + old.encode() + b"\n" if old else b"")
        with tempfile.TemporaryDirectory(dir=self.root) as quarantine:
            with tempfile.TemporaryFile(mode="w+b", buffering=0) as file:
                git(self.work, "pack-objects", "--stdout", "--revs", "--window=0", data=refs, out=file)
                file.seek(0)
                staged = objects.stage_pack(file, Path(quarantine), deadline=until())
                graph.receive(self.repo, old or graph.ZERO, target, staged, deadline=until(),
                              authorize=lambda: True)
        self.assertEqual(graph.tip(self.repo), target)

    def test_native_tree_file_binary_large_and_only_one_optional_root_readme(self):
        folder = self.work / "src"
        folder.mkdir()
        (self.work / "README.md").write_text("<script>literal & text</script>\n", encoding="utf-8")
        name, content = "Привет & PLC#.cs", 'var file = "<script>literal & text</script>";\n'
        (folder / name).write_text(content, encoding="utf-8")
        (folder / name).chmod(0o755)
        (folder / "binary.dat").write_bytes(b"fixture\0binary\xff")
        (folder / "exact.txt").write_bytes(b"t" * (browse.MAX_PREVIEW_BYTES - 2) + b"\r\n")
        (folder / "oversize.txt").write_bytes(b"t" * (browse.MAX_PREVIEW_BYTES + 1))
        block = b"\x00Large synthetic ordinary blob\xff" * 12300
        digest = hashlib.sha256()
        with (folder / "actual-large.bin").open("wb") as file:
            for _ in range(60):
                file.write(block)
                digest.update(block)
        size = len(block) * 60
        self.assertGreater(size, 16 * 1024 * 1024)
        head = self.commit("История рабочей копии <unchanged>")
        self.publish(head)

        baseline = browse._object
        read_kinds = []

        def observe(repo, oid, expected, until, **kwargs):
            read_kinds.append((oid, expected))
            return baseline(repo, oid, expected, until, **kwargs)

        with mock.patch.object(browse, "_object", side_effect=observe):
            root = browse.view(self.repo, expected_tip=head, deadline=until())
            result = browse.view(self.repo, expected_tip=head, path=("src",), deadline=until())
            history = browse.view(self.repo, section="history", deadline=until())
        self.assertEqual(root["tip"], head)
        self.assertEqual(root["entries"], [{"name": "README.md", "kind": "blob", "mode": "100644"},
                                           {"name": "src", "kind": "tree", "mode": "40000"}])
        self.assertEqual(root["readme"], {"name": "README.md", "kind": "text",
                                          "text": "<script>literal & text</script>\n"})
        readme_oid = git(self.work, "rev-parse", "HEAD:README.md").decode()
        self.assertEqual([(oid, kind) for oid, kind in read_kinds if kind == b"blob"],
                         [(readme_oid, b"blob")])
        self.assertEqual(history["commits"], [{"oid": head, "subject": "История рабочей копии <unchanged>"}])
        self.assertFalse(history["commits_truncated"])
        self.assertIn({"name": name, "kind": "blob", "mode": "100755"}, result["entries"])
        self.assertEqual(result["path"], ("src",))
        self.assertFalse(result["entries_truncated"])
        cases = [(name, "text", content.encode()),
                 ("binary.dat", "binary", b"fixture\0binary\xff"),
                 ("exact.txt", "text", b"t" * (browse.MAX_PREVIEW_BYTES - 2) + b"\r\n"),
                 ("oversize.txt", "large", b"t" * (browse.MAX_PREVIEW_BYTES + 1))]
        for path, kind, expected in cases:
            with self.subTest(path=path):
                data = browse.view(self.repo, section="file", expected_tip=head,
                                   path=("src", path), deadline=until())
                self.assertEqual((data["kind"], data["size"]), (kind, len(expected)))
                self.assertEqual(data["text"], expected.decode() if kind == "text" else None)

        large = browse.view(self.repo, section="file", path=("src", "actual-large.bin"), deadline=until())
        self.assertEqual((large["kind"], large["size"], large["text"]), ("large", size, None))
        with tempfile.TemporaryFile() as output:
            git(self.repo, "cat-file", "blob", head + ":src/actual-large.bin", out=output)
            output.seek(0)
            self.assertEqual(hashlib.file_digest(output, "sha256").digest(), digest.digest())
        git(self.repo, "fsck", "--strict")

    def test_root_readme_preview_skips_before_streaming_large_or_binary(self):
        path = self.work / "README.md"
        with path.open("wb") as file:
            for _ in range(18):
                file.write(b"A" * (1024 * 1024))
        (self.work / "README.txt").write_text("secondary candidate, not an oversized substitute")
        first = self.commit("Root oversized README")
        self.publish(first)
        oid = git(self.work, "rev-parse", "HEAD:README.md").decode()
        baseline = objects._read_loose
        attempted, delivered = [], []

        def observe(file, expected, *, header, accept, deadline):
            if expected != oid:
                return baseline(file, expected, header=header, accept=accept, deadline=deadline)
            attempted.append(expected)

            def data(raw):
                delivered.append(len(raw))
                accept(raw)

            return baseline(file, expected, header=header, accept=data, deadline=deadline)

        with mock.patch.object(objects, "_read_loose", side_effect=observe):
            self.assertIsNone(browse.view(self.repo, deadline=until())["readme"])
        self.assertEqual(attempted, [oid])
        self.assertEqual(delivered, [])  # header refused, never swallowed the full contents
        path.write_bytes(b"README with a NUL\0")
        second = self.commit("Root binary README")
        self.publish(second)
        self.assertIsNone(browse.view(self.repo, deadline=until())["readme"])

    def test_file_history_uses_one_parent_for_context_but_never_exposes_it(self):
        path = ("src", "Деталь 1.txt")
        (self.work / path[0]).mkdir()
        commits = []
        for n in range(1, 22):
            self.work.joinpath(*path).write_text(f"Шаг {n}\n", encoding="utf-8")
            commits.append(self.commit(f"Версия {n:02d}"))
        tip = commits[-1]
        self.publish(tip)

        def versions(rev=None, *, base=None):
            return browse.view(self.repo, expected_tip=tip, section="versions", path=path,
                               revision=rev, base=base, deadline=until(), multiref=True)

        result = versions()
        self.assertTrue(result["limited"])
        self.assertEqual([x["oid"] for x in result["changes"]], commits[:0:-1])
        self.assertEqual(result["changes"][-1]["before"], "100644")
        oldest, later = commits[1], commits[-3]
        preview = versions(oldest)
        self.assertEqual(preview["version"]["text"], "Шаг 2\n")
        self.assertNotIn("base", preview)
        for rev, base in ((later, oldest), (oldest, later), (oldest, oldest)):
            with self.subTest(rev=rev, base=base):
                compared = versions(rev, base=base)
                for key, oid in (("version", rev), ("base", base)):
                    with tempfile.TemporaryFile() as output:
                        git(self.repo, "show", oid + ":" + "/".join(path), out=output)
                        output.seek(0)
                        data = output.read()
                    self.assertEqual(compared[key], dict(oid=oid, mode="100644", kind="text",
                                                        size=len(data), text=data.decode("utf-8")))
        with self.assertRaises(browse.BrowseMissing):
            versions(commits[0])
        with self.assertRaises(browse.BrowseMissing):
            versions(later, base=commits[0])

    def test_file_versions_preview_follows_the_pinned_loose_commit_chain(self):
        folder = self.work / "история"
        folder.mkdir()
        tracked = folder / "файл.txt"
        tracked.write_text("первая версия\n", encoding="utf-8")
        first = self.commit("Файл создан")
        tracked.write_bytes(b"byte\x00fixture")
        second = self.commit("Двоичное содержимое")
        tracked.unlink()
        tip = self.commit("Файл удалён")
        self.publish(tip)

        def version(revision=None, *, base=None):
            return browse.view(self.repo, expected_tip=tip, section="versions", path=("история", "файл.txt"),
                               revision=revision, base=base, deadline=until())

        listed = version()
        self.assertEqual((listed["tip"], listed["section"], listed["at_tip"], listed["limited"], listed["version"]),
                         (tip, "versions", False, False, None))
        self.assertEqual([(row["oid"], row["before"], row["after"]) for row in listed["changes"]],
                         [(tip, "100644", None), (second, "100644", "100644"), (first, None, "100644")])
        text = version(first)["version"]
        self.assertEqual((text["oid"], text["mode"], text["kind"], text["text"]),
                         (first, "100644", "text", "первая версия\n"))
        binary = version(second)["version"]
        self.assertEqual((binary["kind"], binary["size"], binary["text"]), ("binary", 12, None))
        self.assertEqual(version(first, base=second)["base"], binary)
        with self.assertRaises(browse.BrowseMissing):
            version(tip)
        with self.assertRaises(browse.BrowseMissing):
            version(first, base=tip)
        with self.assertRaises(browse.BrowseMissing):
            version("1" * 40)
        git(self.repo, "fsck", "--strict")

    def test_line_history_matches_stock_git_for_a_pinned_historical_revision(self):
        path = ("каталог", "файл.txt")
        (self.work / path[0]).mkdir()
        tracked = self.work.joinpath(*path)
        tracked.write_bytes("первая\r\nстарая\nбез LF".encode())
        first = self.commit("Файл создан")
        tracked.write_bytes("вставка\nпервая\r\nновая\nбез LF".encode())
        revision = self.commit("Строки изменены")
        tracked.write_bytes(b"not text\0")
        tip = self.commit("Теперь двоичный файл")
        self.publish(tip)

        args = dict(expected_tip=tip, section="versions", path=path, deadline=until())
        expected = git(self.repo, "blame", "--first-parent", "--line-porcelain", revision, "--", "/".join(path))
        headers = re.findall(rb"^([0-9a-f]{40}) ([0-9]+) [0-9]+(?: [0-9]+)?$", expected, re.MULTILINE)
        rows = [dict(oid=oid.decode("ascii"), line=int(line)) for oid, line in headers]
        self.assertEqual([row["oid"] for row in rows], [revision, first, revision, first])

        result = browse.view(self.repo, revision=revision, blame=2, **args)
        self.assertEqual((result["tip"], result["version"]["oid"], result["blame_start"], result["blame"]),
                         (tip, revision, 2, rows))
        unavailable = browse.view(self.repo, revision=tip, blame=1, **args)
        self.assertEqual((unavailable["version"]["kind"], unavailable["blame_start"], unavailable["blame"]),
                         ("binary", 1, None))
        git(self.repo, "fsck", "--strict")

    def test_stale_unborn_normal_mode_and_unsafe_input(self):
        empty = browse.view(self.repo, deadline=until())
        self.assertEqual((empty["tip"], empty["entries"], empty["path"]), (None, [], ()))
        self.assertEqual(browse.view(self.repo, section="history", deadline=until())["commits"], [])
        with self.assertRaises(browse.BrowseStale):
            browse.view(self.repo, expected_tip="a"*40, deadline=until())
        with self.assertRaises(FileNotFoundError):
            browse.view(self.repo, section="file", path=("unborn",), deadline=until())
        normal = forge_git.create(self.root, "normal-fixture")
        with self.assertRaises(browse.BrowseError):
            browse.view(normal, deadline=until())
        for parts in (("",), (".",), ("..",), (".GiT",), ("a/b",), ("a\\b",), ("x\n",),
                      ("bidi\u202e",), ("surrogate\udcff",), ("x"*256,), ("x",) * 65, ["list"]):
            with self.subTest(parts=parts), self.assertRaises(browse.BrowseError):
                browse.view(self.repo, path=parts, deadline=until())
        with self.assertRaises(browse.BrowseError):
            browse.view(self.repo, expected_tip="0"*40, deadline=until())
        with self.assertRaises(browse.BrowseError):
            browse.view(self.repo, section="history", path=("source",), deadline=until())
        with self.assertRaises(browse.BrowseError):
            browse.view(self.repo, deadline=time.monotonic()-1)

        (self.work / "read.txt").write_text("first\n")
        first = self.commit("first")
        self.publish(first)
        (self.work / "read.txt").write_text("second\n")
        second = self.commit("second")
        self.publish(second)
        with self.assertRaises(browse.BrowseStale):
            browse.view(self.repo, expected_tip=first, section="file", path=("read.txt",), deadline=until())

        secret = b"orphan object must not be selectable"
        orphan = git(self.repo, "hash-object", "-w", "--stdin", data=secret).decode()
        with mock.patch.object(browse, "_object", side_effect=AssertionError("stale pin read an object")):
            with self.assertRaises(browse.BrowseStale):
                browse.view(self.repo, expected_tip=orphan, deadline=until())
        with self.assertRaises(FileNotFoundError):
            browse.view(self.repo, section="file", path=(orphan,), deadline=until())
        with self.assertRaises(FileNotFoundError):
            browse.view(self.repo, section="tree", path=("read.txt",), deadline=until())
        with mock.patch.object(graph, "_tip", side_effect=[second, first]):
            with self.assertRaises(browse.BrowseStale):
                browse.view(self.repo, deadline=until())

    def test_directory_and_history_caps_and_invalid_utf8_name(self):
        for i in range(browse.MAX_ENTRIES + 1):
            (self.work / f"part-{i:03}.txt").write_text("same content, same blob\n")
        commits = [self.commit("Root")]
        for i in range(browse.MAX_COMMITS + 1):
            commits.append(self.commit(f"Commit {i+1}"))
        self.publish(commits[-1])
        tree = browse.view(self.repo, deadline=until())
        self.assertEqual(len(tree["entries"]), browse.MAX_ENTRIES)
        self.assertTrue(tree["entries_truncated"])
        history = browse.view(self.repo, section="history", deadline=until())
        self.assertEqual([row["oid"] for row in history["commits"]],
                         list(reversed(commits))[:browse.MAX_COMMITS])
        self.assertTrue(history["commits_truncated"])
        args = dict(expected_tip=commits[-1], section="versions", path=("part-000.txt",), deadline=until())
        versions = browse.view(self.repo, **args)
        self.assertEqual((versions["limited"], versions["at_tip"], versions["changes"]), (True, True, []))
        with self.assertRaises(browse.BrowseMissing):
            browse.view(self.repo, revision=commits[0], **args)
        with open(os.fsencode(self.work) + b"/zz-invalid-\xff.txt", "wb") as file:
            file.write(b"A Git path allowed in the repo but unsupported by browser.")
        current = self.commit("Invalid UTF8 filename")
        self.publish(current)
        with self.assertRaises(browse.BrowseError):
            browse.view(self.repo, deadline=until())
        file = browse.view(self.repo, section="file", path=("part-000.txt",), deadline=until())
        self.assertEqual(file["text"], "same content, same blob\n")

    def test_corrupt_or_symlink_blob_is_not_previewed(self):
        (self.work / "preview").write_text("Verify this loose blob\n")
        head = self.commit("Preview file")
        self.publish(head)
        oid = git(self.work, "rev-parse", "HEAD:preview").decode()
        loose = self.repo / "objects" / oid[:2] / oid[2:]
        untouched = self.root / "outside"
        original = loose.read_bytes()
        untouched.write_bytes(original)
        loose.unlink()
        loose.symlink_to(untouched)
        # A tree view reads identifiers, not their pointed-to objects.
        self.assertEqual(browse.view(self.repo, deadline=until())["entries"][0]["name"], "preview")
        with self.assertRaises(browse.BrowseError):
            browse.view(self.repo, section="file", path=("preview",), deadline=until())
        self.assertEqual(untouched.read_bytes(), original)
        loose.unlink()
        loose.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        with self.assertRaises(browse.BrowseError):
            browse.view(self.repo, section="file", path=("preview",), deadline=until())


if __name__ == "__main__":
    unittest.main()
