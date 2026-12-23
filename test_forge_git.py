"""Loopback integration tests; system Git is a test client, never a backend."""
from contextlib import contextmanager
from email.message import Message
import http.client
import io
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest import mock

import forge_git
import smart_http

TEST_GIT = shutil.which("git")


def git(cwd, *args, fail=False):
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "CURL_"))
             and k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")}
    clean.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    result = subprocess.run([TEST_GIT, *args], cwd=cwd, env=clean, timeout=30, capture_output=True)
    if bool(result.returncode) != fail:
        raise AssertionError((args, result.returncode, result.stdout, result.stderr))
    return result.stdout.strip()


def commit(cwd, title):
    git(cwd, "add", ".")
    git(cwd, "-c", "user.name=Local Test", "-c", "user.email=local@example.invalid",
        "-c", "commit.gpgSign=false", "commit", "-qm", title)
    return git(cwd, "rev-parse", "HEAD").decode("ascii")


class _TestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    reply = smart_http.Handler.reply

    def log_message(self, *args):
        pass

    def _route(self):
        slug_repo, sep, suffix = self.path.removeprefix("/").partition("/")
        if not sep or not slug_repo.endswith(".git"):
            self.reply(404, b"Unknown path\n")
            return
        forge_git.serve_git(self, self.server.root, slug_repo[:-4], "/" + suffix)

    do_GET = _route
    do_POST = _route


@contextmanager
def serve(root):
    with HTTPServer(("127.0.0.1", 0), _TestHandler) as server:
        server.root = root
        loop = Thread(target=server.serve_forever, daemon=True)
        loop.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            loop.join(timeout=5)


def request(port, path, method="GET", body=None, headers=None):
    con = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        con.request(method, path, body=body, headers=headers or {})
        with con.getresponse() as res:
            return res.status, res.getheader("Content-Type"), res.read()
    finally:
        con.close()


class GitForgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rv-test-forge-git-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.root = self.work / "forge"
        self.root.mkdir(mode=0o700)

    def test_create_and_empty(self):
        path = forge_git.create(self.root, "valid-name-2")
        self.assertEqual(self.root / "repos" / "valid-name-2.git", path)
        self.assertEqual(b"ref: refs/heads/main\n", (path / "HEAD").read_bytes())
        self.assertEqual(0o700, path.stat().st_mode & 0o777)
        with self.assertRaises(FileExistsError):
            forge_git.create(self.root, "valid-name-2")
        self.assertEqual(b"ref: refs/heads/main\n", (path / "HEAD").read_bytes())
        empty = forge_git.snapshot(self.root, "valid-name-2", "", "")
        self.assertEqual(([], [], [], "main", None, False),
                         tuple(empty[k] for k in ("branches", "entries", "commits", "branch", "text", "binary")))
        for bad in ("", "MiXeD", "../outside", "x/y", "x.git", "x%2fy", "x_", "x-", "é", "x"*64):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                forge_git.create(self.root, bad)
        for bad in ("/", "dir/", "a//b", "../", ".Git", "a/.git", "a\\b", "a\x00b", "x"*256):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                forge_git.snapshot(self.root, "valid-name-2", "", bad)
        for bad in ("master//main", "../main", "main.lock", "é"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                forge_git.snapshot(self.root, "valid-name-2", bad)
        with self.assertRaises(FileNotFoundError):
            forge_git.snapshot(self.root, "valid-name-2", "missing")
        with self.assertRaises(FileNotFoundError):
            forge_git.snapshot(self.root, "valid-name-2", "", "missing")

    def test_refuses_symlinks(self):
        old = forge_git.create(self.root, "old")
        clone = self.root / "repos" / "clone.git"
        clone.symlink_to(old, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            forge_git.create(self.root, "clone")
        with self.assertRaises(ValueError):
            forge_git.snapshot(self.root, "clone")
        vault = self.work / "vault"
        (self.root / "repos").rename(vault)
        (self.root / "repos").symlink_to(vault, target_is_directory=True)
        with self.assertRaises(ValueError):
            forge_git.create(self.root, "new")
        with self.assertRaises(ValueError):
            forge_git.snapshot(self.root, "old")
        self.assertFalse((vault / "new.git").exists())

        (self.root / "repos").unlink()
        vault.rename(self.root / "repos")
        secret = self.work / "secret"
        secret.write_bytes(b"f"*40 + b"\n")
        ref = old / "refs" / "heads" / "main"
        ref.symlink_to(secret)
        with self.assertRaises(OSError):
            forge_git.snapshot(self.root, "old")
        ref.unlink()
        (old / "objects" / "info").rename(old / "objects" / "info-old")
        (old / "objects" / "info").symlink_to(old / "objects" / "info-old", target_is_directory=True)
        with self.assertRaises(ValueError):
            forge_git.snapshot(self.root, "old")

    def test_http_errors(self):
        forge_git.create(self.root, "first")
        with serve(self.root) as port:
            self.assertEqual(404, request(port, "/not-found.git/info/refs?service=git-upload-pack")[0])
            self.assertEqual(404, request(port, "/first.git/info/refs?service=git-invalid")[0])
            self.assertEqual(404, request(port, "/first.git/info/refs?service=git-upload-pack&a=b")[0])
            self.assertEqual(415, request(port, "/first.git/git-upload-pack", "POST", b"0000")[0])
            for service in ("git-upload-pack", "git-receive-pack"):
                headers = {"Content-Type": "application/x-" + service + "-request"}
                self.assertEqual(400, request(port, "/first.git/" + service, "POST", b"", headers)[0])
                status, content_type, body = request(port, "/first.git/" + service, "POST", b"xxx!", headers)
                self.assertEqual((200, "application/x-" + service + "-result"), (status, content_type))
                self.assertIn(b"ERR invalid Git request\n", body)

    def test_guard_after_body_before_storage_and_reply(self):
        forge_git.create(self.root, "first")
        for slug, expected in (("first", 200), ("missing", 404)):
            with self.subTest(slug=slug):
                events = []

                class Body(io.BytesIO):
                    def read1(self, size):
                        events.append("body")
                        return super().read1(size)

                def reply(status, body, mime):
                    self.assertEqual(expected, status)
                    events.append("reply")

                def lookup(root, key):
                    events.append("lookup")
                    return repo_path(root, key)

                @contextmanager
                def guard():
                    events.append("enter")
                    try:
                        yield
                    finally:
                        events.append("exit")

                hdr = Message()
                hdr["Content-Type"] = "application/x-git-upload-pack-request"
                hdr["Content-Length"] = "4"
                fake = SimpleNamespace(command="POST", headers=hdr, rfile=Body(b"xxx!"), reply=reply,
                                       connection=SimpleNamespace(settimeout=lambda _: None))
                repo_path = forge_git.repo_path
                with mock.patch.object(forge_git, "repo_path", side_effect=lookup):
                    forge_git.serve_git(fake, self.root, slug, "/git-upload-pack", guard=guard)
                self.assertEqual(["body", "enter", "lookup", "exit", "reply"], events)

    @unittest.skipUnless(TEST_GIT, "System Git is required for the external-client test")
    def test_clone_push_browse_isolation(self):
        one = forge_git.create(self.root, "first")
        two = forge_git.create(self.root, "second")
        local = self.work / "local"
        local.mkdir()
        git(local, "init", "-q", "--initial-branch=main")
        folder = local / "folder"
        folder.mkdir()
        text = folder / "Привет & more.txt"
        text.write_text("Русский текст <script>\n", encoding="utf-8")
        (local / "bin.dat").write_bytes(b"test\x00binary")
        (local / "big.txt").write_bytes(b"a" * (forge_git.MAX_TEXT + 1))
        first = commit(local, "Начало")
        # First push lands in loose storage, the next flushes a genuine pack.
        with serve(self.root) as port:
            base = f"http://127.0.0.1:{port}"
            url = base + "/first.git"
            self.assertEqual(b"", git(local, "ls-remote", url))
            git(local, "push", url, "main")
            self.assertEqual((first + "\n").encode(), (one / "refs" / "heads" / "main").read_bytes())
            self.assertFalse(list((one / "objects" / "pack").iterdir()))
            view = forge_git.snapshot(self.root, "first", "", "folder")
            self.assertEqual([{"name": text.name, "kind": "blob", "path": "folder/" + text.name}], view["entries"])
            self.assertEqual([{"oid": first, "subject": "Начало"}], view["commits"])
            self.assertEqual(view["branches"], ["main"])
            view = forge_git.snapshot(self.root, "first", "main", "folder/" + text.name)
            self.assertEqual(text.read_text(encoding="utf-8"), view["text"])
            self.assertFalse(view["binary"])
            self.assertTrue(forge_git.snapshot(self.root, "first", "", "bin.dat")["binary"])
            large = forge_git.snapshot(self.root, "first", "", "big.txt")
            self.assertEqual("blob", large["kind"])
            self.assertTrue(large["preview_limited"])
            self.assertIsNone(large["text"])
            with self.assertRaises(FileNotFoundError):
                forge_git.snapshot(self.root, "first", "", "bin.dat/subpath")
            for i in range(35):
                (folder / f"part-{i}.txt").write_text(f"part {i}\n")
            second = commit(local, "packed follow-up")
            git(local, "push", url, "main")
            self.assertEqual(1, len(list((one / "objects" / "pack").glob("*.pack"))))
            self.assertEqual([second, first], [row["oid"] for row in forge_git.snapshot(self.root, "first")["commits"]])
            self.assertEqual("part 0\n", forge_git.snapshot(self.root, "first", "main", "folder/part-0.txt")["text"])
            self.assertEqual(b"", git(local, "ls-remote", base + "/second.git"))
            self.assertFalse((two / "refs" / "heads" / "main").exists())

            git(self.work, "clone", "-q", url, "checkout")
            checkout = self.work / "checkout"
            self.assertEqual(second.encode("ascii"), git(checkout, "rev-parse", "HEAD"))
            self.assertEqual(b"test\x00binary", (checkout / "bin.dat").read_bytes())
            self.assertEqual("part 34\n", (checkout / "folder" / "part-34.txt").read_text())
            git(checkout, "fsck", "--strict")
            git(checkout, "branch", "unsupported")
            git(checkout, "push", url, "unsupported", fail=True)
            git(checkout, "push", url, ":main", fail=True)
            git(checkout, "push", url, "+" + first + ":refs/heads/main", fail=True)
            self.assertEqual((second + "\n").encode(), (one / "refs" / "heads" / "main").read_bytes())
            self.assertEqual(second.encode(), git(checkout, "-c", "protocol.version=1", "ls-remote", url, "main").split()[0])

            # Read-only support for an operator's additional flat branch, including packed refs.
            (one / "packed-refs").write_text(f"# pack-refs with: sorted\n{first} refs/heads/archive\n")
            self.assertEqual(["archive", "main"], forge_git.snapshot(self.root, "first")["branches"])
            self.assertEqual(first, forge_git.snapshot(self.root, "first", "archive")["commits"][0]["oid"])
            self.assertEqual(first.encode(), git(checkout, "ls-remote", url, "archive").split()[0])

        with serve(self.root) as port:
            git(self.work, "clone", "-q", f"http://127.0.0.1:{port}/first.git", "again")
            self.assertEqual(second.encode(), git(self.work / "again", "rev-parse", "HEAD"))


if __name__ == "__main__":
    unittest.main()
