"""Opt-in Large Git named-branch wire checks and real loopback stock Git."""
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
from pathlib import Path
import shutil
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import forge_large_graph as graph
import forge_large_http as http
import forge_large_multi as multi
import forge_large_objects as objects
import receive_pack
import smart_http

from test_forge_large_http import Handler, command
from test_forge_roundtrip import Client, ORIGIN, basic, commit, git, password

A, B, C = "a" * 40, "b" * 40, "c" * 40
NAME = "review/drawing"
REF = b"refs/heads/" + NAME.encode("ascii")
PACK = b"PACK" + b"\x00" * 32  # Shape only; real packs below are never stubbed.


def upload(wants, ready=True):
    return b"".join(smart_http.pkt(("want " + value + "\n").encode("ascii")) for value in wants) + b"0000" + (
        smart_http.pkt(b"done\n") if ready else b"")


def empty_pack():
    header = b"PACK\0\0\0\x02\0\0\0\0"
    return header + hashlib.sha1(header).digest()


class MultirefPolicy(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-refs-wire-")))
        self.current = {"main": A, NAME: B}
        self.slots = threading.BoundedSemaphore(1)
        self.exports, self.publications = [], []
        self.after_export = lambda: None
        self.allow = True

        self.limits = graph._classic_limits()
        self.enterContext(patch.object(graph, "profile_limits", return_value=self.limits))
        self.enterContext(patch.object(multi, "heads", self.heads))
        self.enterContext(patch.object(multi, "export_wants", self.export))
        self.enterContext(patch.object(multi, "receive_branch", self.receive))
        self.staged = self.enterContext(patch.object(objects, "stage_pack", return_value={"staged": True}))

    @contextmanager
    def guard(self):
        self.assertFalse(self.handler.guard_open)
        self.handler.guard_open = True
        try:
            yield
        finally:
            self.handler.guard_open = False

    def request(self, service, body=None, *, branches=True):
        if body is None:
            method, tail, headers = "GET", "/info/refs?service=" + service, [("Git-Protocol", "version=1")]
        else:
            method, tail = "POST", "/" + service
            headers = [("Content-Type", "application/x-" + service + "-request"),
                       ("Content-Length", str(len(body)))]
        self.handler = Handler(body if body is not None else b"", method=method, headers=headers)
        self.handler.server = SimpleNamespace(branch_enabled=branches)
        http.serve(self.handler, self.repo, tail, guard=self.guard, reauthorize=lambda: self.allow, slots=self.slots)
        return self.handler.status, self.handler.wfile.getvalue()

    def heads(self, repo, *, deadline=None):
        self.assertEqual(repo, self.repo)
        self.assertTrue(self.handler.guard_open)
        self.assertGreater(deadline, time.monotonic())
        return self.current.copy()

    def export(self, repo, expected, wants, *, deadline, expected_limits):
        self.assertEqual(repo, self.repo)
        self.assertTrue(self.handler.guard_open)
        self.assertEqual(expected, self.current)
        self.assertIs(expected_limits, self.limits)
        self.assertGreater(deadline, time.monotonic())
        f = tempfile.TemporaryFile(dir=repo, mode="w+b", buffering=0)
        f.write(PACK)
        self.exports.append((wants, f))
        self.after_export()
        return f, len(PACK)

    def receive(self, repo, branch, old, new, staged, *, deadline, authorize, expected_limits):
        self.assertEqual(repo, self.repo)
        self.assertTrue(self.handler.guard_open)
        self.assertIs(expected_limits, self.limits)
        self.assertGreater(deadline, time.monotonic())
        authorize()
        self.publications.append((branch, old, new, staged))

    def test_exact_ref_inventory_and_multiple_wants(self):
        status, wire = self.request(smart_http.UPLOAD)
        self.assertEqual(status, [200])
        self.assertEqual(list(smart_http.packets(wire)), [
            b"# service=git-upload-pack\n", None, b"version 1\n",
            A.encode() + b" HEAD\0symref=HEAD:refs/heads/main\n",
            A.encode() + b" refs/heads/main\n", B.encode() + b" " + REF + b"\n", None,
        ])
        status, wire = self.request(smart_http.RECEIVE)
        self.assertEqual(status, [200])
        self.assertEqual(list(smart_http.packets(wire)), [
            b"# service=git-receive-pack\n", None,
            A.encode() + b" refs/heads/main\0report-status no-thin object-format=sha1\n",
            B.encode() + b" " + REF + b"\n", None,
        ])
        status, wire = self.request(smart_http.UPLOAD, upload((B, A), ready=False))
        self.assertEqual((status, wire), ([200], smart_http.pkt(b"NAK\n")))
        self.assertEqual(self.exports, [])
        status, wire = self.request(smart_http.UPLOAD, upload((B, A)))
        self.assertEqual((status, wire), ([200], smart_http.pkt(b"NAK\n") + PACK))
        self.assertEqual(self.exports[0][0], (B, A))
        self.assertTrue(self.exports[0][1].closed)
        for missing in ((C,), (A, C)):
            _, wire = self.request(smart_http.UPLOAD, upload(missing))
            self.assertIn(b"requested object is not advertised", wire)
        self.assertEqual(len(self.exports), 1)

    def test_stale_snapshot_and_revoked_fetch_never_release_pack(self):
        self.after_export = lambda: self.current.update({"other": C})
        _, wire = self.request(smart_http.UPLOAD, upload((A, B)))
        self.assertIn(b"branch changed; retry fetch", wire)
        self.assertNotIn(PACK, wire)
        self.assertTrue(self.exports[-1][1].closed)
        self.after_export = lambda: setattr(self, "allow", False)
        with self.assertRaises(PermissionError):
            self.request(smart_http.UPLOAD, upload((A, B)))
        self.assertEqual(self.handler.status, [])
        self.assertTrue(self.exports[-1][1].closed)
        self.assertEqual(self.handler.wfile.getvalue(), b"")
        self.assertTrue(self.slots.acquire(False))
        self.slots.release()

    def test_packless_creation_only_and_one_canonical_ref(self):
        create = command(new=B.encode(), ref=b"refs/heads/another/nested")
        status, wire = self.request(smart_http.RECEIVE, create)
        self.assertEqual(status, [200])
        self.assertIn(b"ok refs/heads/another/nested", wire)
        self.assertEqual(self.publications, [("another/nested", "0" * 40, B, {})])
        self.staged.assert_not_called()
        for bad, detail in (
            (command(old=B.encode(), new=C.encode(), ref=REF), b"missing PACK"),
            (command(old=A.encode(), new=C.encode(), ref=REF) + PACK, b"stale branch"),
            (command(old=B.encode(), new=receive_pack.ZERO, ref=REF), b"deletion"),
            (command(ref=b"refs/tags/ordinary") + PACK, b"expected one supported branch"),
            (command(ref=b"refs/heads/HEAD") + PACK, b"expected one supported branch"),
            (command(ref=b"refs/heads/name.ext") + PACK, b"expected one supported branch"),
            (command(ref=b"refs/heads/one")[:-4] + command(ref=b"refs/heads/two") + PACK,
             b"expected one supported branch"),
        ):
            with self.subTest(detail=detail):
                _, wire = self.request(smart_http.RECEIVE, bad)
                self.assertIn(detail, wire)
        self.staged.assert_not_called()
        self.assertEqual(len(self.publications), 1)
        self.staged.side_effect = lambda *a, **k: setattr(self, "allow", False)
        with self.assertRaises(PermissionError):
            self.request(smart_http.RECEIVE, command(old=B.encode(), new=C.encode(), ref=REF) + PACK)
        self.assertEqual(self.handler.status, [])
        self.assertEqual(len(self.publications), 1)


@unittest.skipUnless(shutil.which("git"), "stock Git needed for transport interoperability")
class StockMultiref(unittest.TestCase):
    def test_stock_create_and_advance_nested_branch_clone_selectively_and_refuse_writes(self):
        from forge_auth import Store
        from forge_git import create
        from forge_large_mode import activate
        from forge_server import make_server

        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-refs-stock-")))
        volume, client = root / "forge", root / "stock"
        volume.mkdir(mode=0o700)
        client.mkdir(mode=0o700)
        owner, reader = ("owner", password()), ("reader", password())
        db = Store(volume / "auth")
        db.bootstrap(*owner)
        db.add_user(*reader, "reader")
        db.register_repo("project")
        db.register_repo("isolated")
        primary, isolated = (create(volume, slug) for slug in ("project", "isolated"))
        self.assertTrue(activate(primary))
        self.assertTrue(activate(isolated))
        db.grant("project", reader[0], "viewer")
        _, key = db.issue_pat(reader[0], "project", "read", 1, "read-only fixture")
        read_pat = (reader[0], key)

        server = make_server(volume, ("127.0.0.1", 0), ORIGIN, stream_enabled=True, branch_enabled=True)
        loop = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        loop.start()

        def shutdown():
            server.shutdown()
            loop.join(timeout=3)
            server.server_close()
            self.assertFalse(loop.is_alive())

        self.addCleanup(shutdown)
        edge = Client(server.server_port)
        url = edge.git_url("project")
        git(client, "init", "--object-format=sha1", "-b", "main", "-q")

        def push(*refspecs, failure=False, account=owner, remote=url, flags=()):
            return git(client, "-c", "pack.window=0", "push", *flags, remote, *refspecs,
                       account=account, expect_failure=failure)

        base = commit(client, "drawing.txt", b"base drawing\n")
        push("main:refs/heads/too-early", failure=True)
        self.assertEqual(multi.heads(primary), {})
        push("main")
        self.assertEqual(multi.heads(primary), {"main": base.decode()})
        before = {p.relative_to(primary) for p in (primary / "objects").rglob("*") if p.is_file()}
        # An ordinary stock push can create a ref from committed objects
        # without sending new objects.
        push("main:" + REF.decode())
        after = {p.relative_to(primary) for p in (primary / "objects").rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertEqual(multi.heads(primary), {"main": base.decode(), NAME: base.decode()})

        git(client, "switch", "-c", NAME)
        draft = commit(client, "draft.txt", b"draft first\n")
        push("HEAD:" + REF.decode())
        tip = commit(client, "draft.txt", b"draft second\n")
        push("HEAD:" + REF.decode())
        git(client, "switch", "main")
        main = commit(client, "drawing.txt", b"main independent\n")
        push("main")
        stock_refs = git(client, "-c", "protocol.version=1", "ls-remote", "--symref", url, account=read_pat)
        self.assertIn(b"ref: refs/heads/main\tHEAD", stock_refs)
        self.assertIn(main + b"\trefs/heads/main", stock_refs)
        self.assertIn(tip + b"\t" + REF, stock_refs)

        all_clone = root / "complete"
        git(root, "clone", "-q", url, str(all_clone), account=reader)
        self.assertEqual(git(all_clone, "rev-parse", "HEAD"), main)
        self.assertEqual(git(all_clone, "rev-parse", "refs/remotes/origin/" + NAME), tip)
        self.assertEqual(git(all_clone, "show", "refs/remotes/origin/" + NAME + ":draft.txt"), b"draft second")
        git(all_clone, "fsck", "--strict", "--no-dangling")

        just_branch = root / "selected"
        git(root, "clone", "-q", "--single-branch", "--branch", NAME, url, str(just_branch), account=read_pat)
        self.assertEqual(git(just_branch, "rev-parse", "HEAD"), tip)
        self.assertEqual((just_branch / "draft.txt").read_bytes(), b"draft second\n")
        git(just_branch, "cat-file", "-e", main.decode() + "^{commit}", expect_failure=True)
        git(just_branch, "fetch", url, "refs/heads/main:refs/remotes/select/main", account=read_pat)
        self.assertEqual(git(just_branch, "rev-parse", "refs/remotes/select/main"), main)
        git(just_branch, "fsck", "--strict", "--no-dangling")

        push(draft.decode() + ":" + REF.decode(), failure=True, flags=("--force",))
        push(":" + REF.decode(), failure=True)
        push("main:refs/heads/sibling", "main:refs/heads/also", failure=True)
        push("main:refs/tags/synthetic", failure=True)
        push("main:refs/heads/review", failure=True)  # D/F namespace conflict.
        push("main:refs/heads/readonly", account=read_pat, failure=True)
        self.assertEqual(multi.heads(primary), {"main": main.decode(), NAME: tip.decode()})

        # An authorized client's exact OID still cannot select any non-tip,
        # object in another repository, or persist it without a legitimate PACK.
        for slug, oid in (("project", draft), ("isolated", tip)):
            conn = HTTPConnection("127.0.0.1", edge.port, timeout=10)
            try:
                conn.request("POST", f"/git/{slug}.git/git-upload-pack", body=upload((oid.decode(),)),
                             headers={"Authorization": basic(*owner),
                                      "Content-Type": "application/x-git-upload-pack-request"})
                with conn.getresponse() as result:
                    self.assertEqual(result.status, 200)
                    self.assertIn(b"requested object is not advertised", result.read())
            finally:
                conn.close()

        # Stock Git has already confirmed its zero-object branch path. Give
        # the server an independently framed exact empty pack and no-pack
        # command; both must derive origin only from its own committed graph.
        for branch, pack, slug, oid, allowed in (
            ("copied-tip", empty_pack(), "project", tip, True),
            ("copied-main", b"", "project", main, True),
            ("main", b"", "isolated", tip, False),
        ):
            ref = ("refs/heads/" + branch).encode()
            conn = HTTPConnection("127.0.0.1", edge.port, timeout=10)
            try:
                conn.request("POST", f"/git/{slug}.git/git-receive-pack", body=command(new=oid, ref=ref) + pack,
                             headers={"Authorization": basic(*owner),
                                      "Content-Type": "application/x-git-receive-pack-request"})
                with conn.getresponse() as result:
                    self.assertEqual(result.status, 200)
                    payload = result.read()
                    self.assertIn((b"ok " if allowed else b"ng ") + ref, payload)
            finally:
                conn.close()
        self.assertEqual((primary / "HEAD").read_bytes(), b"ref: refs/heads/main\n")
        self.assertEqual(multi.heads(primary), {"main": main.decode(), NAME: tip.decode(),
                                               "copied-main": main.decode(), "copied-tip": tip.decode()})
        self.assertEqual(multi.heads(isolated), {})


if __name__ == "__main__":
    unittest.main()
