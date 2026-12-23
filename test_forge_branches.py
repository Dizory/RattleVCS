"""Loopback tests for the optional Forge named-branch writer."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import tempfile
from threading import Lock, Thread
import unittest
from unittest import mock

import forge_branches
import forge_git
import receive_pack
from test_forge_git import TEST_GIT, _TestHandler, commit, git


class _NamedHandler(_TestHandler):
    def _route(self):
        slug_repo, sep, suffix = self.path.removeprefix("/").partition("/")
        if not sep or not slug_repo.endswith(".git"):
            self.reply(404, b"Unknown path\n")
            return
        forge_git.serve_git(self, self.server.root, slug_repo[:-4], "/" + suffix,
                            guard=lambda: self.server.repo_guard, enable_named_branches=True)

    do_GET = _route
    do_POST = _route


@contextmanager
def serve(root):
    with ThreadingHTTPServer(("127.0.0.1", 0), _NamedHandler) as server:
        server.root = root
        server.repo_guard = Lock()
        loop = Thread(target=server.serve_forever, daemon=True)
        loop.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/project.git", server.repo_guard
        finally:
            server.shutdown()
            loop.join(timeout=5)


@unittest.skipUnless(TEST_GIT, "System Git is required for the external-client test")
class NamedBranchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="rv-test-forge-branches-")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.root = self.work / "forge"
        self.root.mkdir(mode=0o700)
        self.repo = forge_git.create(self.root, "project")
        self.local = self.work / "local"
        self.local.mkdir()
        git(self.local, "init", "-q", "--initial-branch=main")
        (self.local / "base.txt").write_text("common ancestor\n")
        self.base = commit(self.local, "Initial main")

    def get_ref(self, name):
        return (self.repo / "refs" / "heads" / name).read_text().strip()

    def update(self, cwd, name, value):
        (cwd / name).write_text(value)
        return commit(cwd, value)

    def test_create_push_ff_clone_fetch_and_reject_invalid_updates(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main:feature", fail=True)
            self.assertFalse((self.repo / "refs" / "heads" / "feature").exists())
            git(self.local, "push", url, "main")
            self.assertEqual(self.base, self.get_ref("main"))

            git(self.local, "switch", "-c", "feature")
            first = self.update(self.local, "feature.txt", "feature root")
            git(self.local, "push", url, "feature")
            self.assertEqual(first, self.get_ref("feature"))
            # Branch creation without a new commit relies solely on an
            # advertised root; no object from the existing repository is sent.
            git(self.local, "push", url, "feature:alias")
            self.assertEqual(first, self.get_ref("alias"))
            git(self.work, "clone", "-q", url, "checkout")
            checkout = self.work / "checkout"
            self.assertEqual(b"main", git(checkout, "branch", "--show-current"))
            self.assertEqual(self.base.encode(), git(checkout, "rev-parse", "HEAD"))
            self.assertEqual(first.encode(), git(checkout, "rev-parse", "origin/feature"))

            second = self.update(self.local, "feature.txt", "feature fast-forward")
            git(self.local, "push", url, "feature")
            git(checkout, "fetch", "-q", "origin")
            self.assertEqual(second.encode(), git(checkout, "rev-parse", "origin/feature"))
            git(checkout, "fsck", "--strict")
            git(self.local, "push", url, "+" + first + ":refs/heads/feature", fail=True)
            git(self.local, "push", url, ":feature", fail=True)
            git(self.local, "push", url, "feature:release.1", fail=True)
            git(self.local, "push", url, "feature:refs/heads/HEAD", fail=True)
            git(self.local, "push", url, "feature:group/feature.with-dot", fail=True)
            git(self.local, "push", url, "feature:refs/notes/topic", fail=True)
            git(self.local, "push", url, "feature:another", "feature:also", fail=True)
            self.assertEqual(second, self.get_ref("feature"))
            self.assertEqual(self.base, self.get_ref("main"))
            self.assertEqual(b"ref: refs/heads/main\n", (self.repo / "HEAD").read_bytes())
            with guard:
                self.assertEqual(second, forge_git.from_branch(self.root, "project", "ui", "feature"))
                with self.assertRaises(FileExistsError):
                    forge_git.from_branch(self.root, "project", "ui", "main")
                with self.assertRaises(FileNotFoundError):
                    forge_git.from_branch(self.root, "project", "new", "not-here")
                with self.assertRaises(ValueError):
                    forge_git.from_branch(self.root, "project", "../outside", "feature")

            view = forge_git.snapshot(self.root, "project", "ui", "feature.txt")
            self.assertEqual("feature fast-forward", view["text"])
            self.assertEqual(["alias", "feature", "main", "ui"], view["branches"])
            self.assertEqual(second.encode(), git(checkout, "ls-remote", url, "ui").split()[0])
        with serve(self.root) as (url, _):
            git(self.work, "clone", "-q", "--branch=ui", url, "again")
            self.assertEqual(second.encode(), git(self.work / "again", "rev-parse", "HEAD"))

    def test_concurrent_loose_and_packed_branches_and_existing_packed_ref(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            for name in ("packed", "loose"):
                git(self.work, "clone", "-q", url, name)
            large, small = self.work / "packed", self.work / "loose"
            git(large, "switch", "-c", "packed")
            git(small, "switch", "-c", "loose")
            for i in range(34):
                (large / f"part-{i}.txt").write_text(f"part {i}\n")
            packed_tip = commit(large, "Pack contents")
            loose_tip = self.update(small, "loose.txt", "Loose contents")
            with ThreadPoolExecutor(max_workers=2) as pool:
                big = pool.submit(git, large, "push", url, "packed")
                little = pool.submit(git, small, "push", url, "loose")
                big.result(timeout=30)
                little.result(timeout=30)
            self.assertEqual(packed_tip, self.get_ref("packed"))
            self.assertEqual(loose_tip, self.get_ref("loose"))
            pairs = sorted(p.suffix for p in (self.repo / "objects" / "pack").iterdir())
            self.assertEqual([".idx", ".pack"], pairs)
            self.assertEqual(b"ref: refs/heads/main\n", (self.repo / "HEAD").read_bytes())
            self.assertEqual(self.base, self.get_ref("main"))
            with guard:
                # Model an offline, owner-controlled packed-ref layout.
                (self.repo / "packed-refs").write_text(f"# pack-refs with: sorted\n{packed_tip} refs/heads/packed\n")
                (self.repo / "refs" / "heads" / "packed").unlink()
            moved = self.update(large, "part-0.txt", "packed branch updated from packed ref")
            git(large, "push", url, "packed")
            self.assertEqual(moved, self.get_ref("packed"))
            git(self.work, "clone", "-q", url, "verify")
            verified = self.work / "verify"
            self.assertEqual(b"main", git(verified, "branch", "--show-current"))
            self.assertEqual(moved.encode(), git(verified, "rev-parse", "origin/packed"))
            self.assertEqual(loose_tip.encode(), git(verified, "rev-parse", "origin/loose"))
            git(verified, "fsck", "--strict")

    def test_branch_cap_aggregate_budget_and_symlink_ref(self):
        with serve(self.root) as (url, guard):
            git(self.local, "push", url, "main")
            git(self.local, "switch", "-c", "feature")
            first = self.update(self.local, "feature.txt", "Feature")
            git(self.local, "push", url, "feature")
            with mock.patch.object(forge_branches, "MAX_BRANCHES", 2):
                git(self.local, "push", url, "feature:overflow", fail=True)
                with guard, self.assertRaises(ValueError):
                    forge_git.from_branch(self.root, "project", "overflow", "feature")
            git(self.local, "switch", "main")
            self.update(self.local, "other.txt", "Independent")
            with mock.patch.object(receive_pack, "MAX_OBJECTS", 8):
                git(self.local, "push", url, "main:over-budget", fail=True)
            self.assertEqual(self.base, self.get_ref("main"))
            self.assertEqual(first, self.get_ref("feature"))
            self.assertFalse((self.repo / "refs" / "heads" / "over-budget").exists())
            self.assertFalse(list(self.repo.glob(".rattle-quarantine-*")))
            sentinel = self.work / "sentinel"
            sentinel.write_bytes(b"untouched")
            unsafe = self.repo / "refs" / "heads" / "unsafe"
            unsafe.symlink_to(sentinel)
            with guard, self.assertRaises(OSError):
                forge_git.from_branch(self.root, "project", "unsafe", "main")
            self.assertEqual(b"untouched", sentinel.read_bytes())
            self.assertTrue(unsafe.is_symlink())


if __name__ == "__main__":
    unittest.main()
