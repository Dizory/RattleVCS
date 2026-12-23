"""Synthetic Forge nested-branch interoperability and defensive storage checks."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import forge_compare
import forge_git
import forge_refs
import receive_pack
from forge_auth import Store
from test_forge_roundtrip import commit, git, log_in, password, require, running


NESTED = "feature/cam/check"
TARGET = "release/cam"
REPO = "shared-project"
PRIVATE = "private-project"


def grant(http, owner_cookie, csrf, slug, name, level):
    require(http.post("/access", {"csrf": csrf, "slug": slug, "username": name, "level": level},
                      cookie=owner_cookie).status == 303, "Could not assign fixture grant")


def helpers_ref(http, work, credentials, slug, branch):
    reply = git(work, "ls-remote", http.git_url(slug), "refs/heads/" + branch, account=credentials)
    record = reply.split()
    require(len(record) == 2 and record[1].decode() == "refs/heads/" + branch,
            "Client did not see its requested nested ref")
    return record[0]


def _exercise_nested_git_and_acl():
    with tempfile.TemporaryDirectory(prefix="rv-test-nested-branches-") as temp:
        work = Path(temp)
        root = work / "forge"
        root.mkdir(mode=0o700)
        owner = ("test-owner", password())
        writer = ("test-writer", password())
        viewer = ("test-viewer", password())
        store = Store(root / "auth")
        store.bootstrap(*owner)
        store.add_user(*writer, "writer")
        store.add_user(*viewer, "reader")
        source = work / "source"
        source.mkdir(mode=0o700)
        git(source, "init", "--object-format=sha1", "-b", "main", "-q")
        base = commit(source, "base.txt", b"base\n")
        with running(root) as http:
            admin_cookie = log_in(http, *owner)
            writer_cookie = log_in(http, *writer)
            viewer_cookie = log_in(http, *viewer)
            csrf = http.get("/settings", cookie=admin_cookie).csrf()
            for slug in (REPO, PRIVATE):
                require(http.post("/repos", {"csrf": csrf, "slug": slug}, cookie=admin_cookie).status == 303,
                        "Owner could not create test repository")
            grant(http, admin_cookie, csrf, REPO, writer[0], "contributor")
            grant(http, admin_cookie, csrf, REPO, viewer[0], "viewer")
            url, private_url = http.git_url(REPO), http.git_url(PRIVATE)
            git(source, "push", url, "main", account=owner)
            git(source, "push", private_url, "main", account=owner)
            git(source, "switch", "-c", NESTED)
            first = commit(source, "change.txt", b"first nested change\n")
            git(source, "push", url, NESTED, account=writer)
            git(source, "push", private_url, NESTED, account=owner)
            require(helpers_ref(http, work, viewer, REPO, NESTED) == first, "Reader missed nested ref")
            git(work, "ls-remote", private_url, "refs/heads/" + NESTED, account=viewer, expect_failure=True)
            require(http.get(f"/r/{PRIVATE}?branch=feature%2Fcam%2Fcheck", cookie=viewer_cookie).status == 404,
                    "Nested browser branch escaped the repository ACL")
            require(http.get(f"/r/{REPO}?branch=feature%2Fcam%2Fcheck&path=change.txt", cookie=viewer_cookie).status == 200,
                    "Branch browser rejected an encoded slash-separated ref")

            git(work, "clone", "-b", NESTED, url, "nested-clone", account=viewer)
            nested = work / "nested-clone"
            require(git(nested, "branch", "--show-current").decode() == NESTED, "Git did not check out slash branch")
            advanced = commit(source, "second.txt", b"fast-forward nested branch\n")
            git(source, "push", url, NESTED, account=writer)
            git(nested, "fetch", "origin", account=viewer)
            require(git(nested, "rev-parse", "origin/" + NESTED) == advanced,
                    "Nested branch update absent after stock Git fetch")
            git(nested, "fsck", "--strict")
            git(source, "push", url, "+" + first.decode() + ":refs/heads/" + NESTED, account=writer,
                expect_failure=True)
            git(source, "push", url, ":refs/heads/" + NESTED, account=writer, expect_failure=True)
            for collision in ("feature/cam", NESTED + "/child", "main/nested"):
                git(source, "push", url, "HEAD:refs/heads/" + collision, account=writer, expect_failure=True)
                require(http.post("/branches", {"csrf": csrf, "slug": REPO, "new": collision, "source": "main"},
                                  cookie=admin_cookie).status == 409, "Browser branch accepted a file/dir collision")
            require(helpers_ref(http, work, owner, REPO, NESTED) == advanced, "Denied update changed nested tip")
            require(helpers_ref(http, work, owner, PRIVATE, NESTED) == first, "Shared push altered another repo's same branch")
            require(helpers_ref(http, work, owner, REPO, "main") == base, "Shared push moved symbolic HEAD's branch")

            require(http.post("/branches", {"csrf": csrf, "slug": REPO, "new": TARGET, "source": "main"},
                              cookie=admin_cookie).status == 303, "Couldn't create nested target using UI action")
            writer_csrf = http.get("/", cookie=writer_cookie).csrf()
            creation = http.post("/pulls/create", {"csrf": writer_csrf, "slug": REPO, "source": NESTED,
                                 "target": TARGET, "title": "Nested refs", "description": "Fixture"}, cookie=writer_cookie)
            route = creation.headers.get("Location", "")
            require(creation.status == 303 and route.startswith(f"/r/{REPO}/pulls/"),
                    "Could not create PR between two nested branches")
            require(http.get(route, cookie=viewer_cookie).status == 200, "Nested PR comparison unavailable")
            merged = http.post("/pulls/merge", {"csrf": writer_csrf, "slug": REPO, "id": route.rsplit("/", 1)[1],
                               "expected_source": advanced.decode(), "expected_target": base.decode()}, cookie=writer_cookie)
            require(merged.status == 303, "Nested PR fast-forward not published")
            require(helpers_ref(http, work, owner, REPO, TARGET) == advanced, "Nested target didn't advance")
            result = forge_compare.ref_witness(root, REPO, TARGET, sync=True)
            actual = (forge_git.repo_path(root, REPO) / "refs" / "heads" / TARGET).stat()
            require(result == (advanced.decode(), actual.st_dev, actual.st_ino),
                    "Nested ref receipt didn't identify the actual durable branch file")
            require((forge_git.repo_path(root, REPO) / "HEAD").read_bytes() == b"ref: refs/heads/main\n",
                    "Nested branch rewrote symbolic HEAD")
        with running(root) as http:
            nested_remote = http.git_url(REPO)
            git(work, "clone", "-b", TARGET, nested_remote, "nested-after-restart", account=viewer)
            verified = work / "nested-after-restart"
            require(git(verified, "rev-parse", "HEAD") == advanced, "Nested target did not survive service restart")
            git(verified, "fsck", "--strict")
    print("PASS: stock Git nested push/clone/fetch/fsck, ACL namespace isolation, collision/refusal, nested PR and restart")


class RefSafetyTests(unittest.TestCase):
    def test_ref_name_subset(self):
        accepted = ("leaf", "group/task", "a/b/c/d/e/f/g/h", "sprint-5/cam_rules", "a" * 64)
        rejected = ("", "HEAD", "./group", "group/../leaf", "group//leaf", "/group", "group/", "group/a.lock",
                    "group/rev@{1}", "group/ä", "group/a b", "group/a\t", "group/a\x00", "group/\\x",
                    "group/a.b", "group/-flag", "a/b/c/d/e/f/g/h/i", "a" * 65, "/".join(["a" * 64] * 4))
        for branch in accepted:
            self.assertTrue(forge_refs.good_branch(branch), branch)
            git(Path.cwd(), "check-ref-format", "--branch", branch)
        for branch in rejected:
            self.assertFalse(forge_refs.good_branch(branch), repr(branch))
        self.assertFalse(forge_refs.good_wire_branch(b"refs/tags/group/task"))
        cmd = receive_pack.pkt(b"0" * 40 + b" " + b"1" * 40 + b" refs/heads/group/task\0report-status\n") + b"0000"
        with self.assertRaises(receive_pack.ReceiveError):
            receive_pack.split_request(cmd)
        self.assertEqual(receive_pack.split_request(cmd, ref_validator=forge_refs.good_wire_branch)[2],
                         b"refs/heads/group/task")

    def test_symlink_hardlink_and_mount_scope(self):
        with tempfile.TemporaryDirectory(prefix="rv-test-ref-storage-") as temp:
            work = Path(temp)
            root = work / "forge"
            root.mkdir(mode=0o700)
            repo = forge_git.create(root, "project")
            heads = repo / "refs" / "heads"
            outside = work / "outside"
            outside.mkdir(mode=0o700)
            original = b"1" * 40 + b"\n"
            (outside / "leaf").write_bytes(original)
            (heads / "foreign").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(OSError):
                forge_refs.read_loose(heads, "foreign/leaf")
            (heads / "foreign").unlink()
            (heads / "signed").mkdir(mode=0o700)
            leaf = heads / "signed" / "leaf"
            leaf.hardlink_to(outside / "leaf")
            with self.assertRaises(OSError):
                forge_refs.read_loose(heads, "signed/leaf")
            leaf.unlink()
            leaf.write_bytes(original)
            self.assertEqual(forge_refs.read_loose(heads, "signed/leaf")[0], b"1" * 40)
            native_mount = forge_refs._mount
            location = forge_refs.identity(leaf.parent.stat())
            with mock.patch.object(forge_refs, "_mount", side_effect=lambda fd: native_mount(fd) +
                                   (location == forge_refs.identity(os.fstat(fd)))):
                with self.assertRaises(OSError):
                    forge_refs.loose_branches(heads, ref_limit=128, entry_limit=1024, deadline=time.monotonic() + 2)
            self.assertEqual((outside / "leaf").read_bytes(), original)

    def test_packed_file_prefix_collision_and_rollback_empty_namespace(self):
        with tempfile.TemporaryDirectory(prefix="rv-test-ref-packed-") as temp:
            root = Path(temp)
            repo = forge_git.create(root, "project")
            heads = repo / "refs" / "heads"
            (repo / "packed-refs").write_text(f"{'1' * 40} refs/heads/packed\n")
            (heads / "packed").mkdir(mode=0o700)
            (heads / "packed" / "sub").write_text("2" * 40 + "\n")
            with self.assertRaises(ValueError):
                forge_git._ReadRepository(repo)
            with self.assertRaises(RuntimeError):
                with forge_refs.parent(heads, "new/leaf/ref", create=True):
                    raise RuntimeError("synthetic pre-publication refusal")
            self.assertFalse((heads / "new").exists())


class NamedBranchIntegrationTests(unittest.TestCase):
    def test_nested_git_and_acl(self):
        _exercise_nested_git_and_acl()


if __name__ == "__main__":
    unittest.main()
