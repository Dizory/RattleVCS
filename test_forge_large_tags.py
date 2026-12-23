"""Offline stock Git and native/Rattle interoperability for immutable tags."""
from contextlib import contextmanager, closing
import os
from pathlib import Path
import shutil
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_catalogue as catalogue
import forge_git as git_backend
import forge_history_profile as history
import forge_large_graph as graph
import forge_large_http as http
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_tag_profile as profile
import forge_large_tags as tags
import receive_pack
import smart_http
from test_forge_large_http import Handler, command
from test_forge_roundtrip import Client, ORIGIN, git, password

SLUG = "tags-target"


def until():
    return time.monotonic() + 40


def fetch(wants):
    return b"".join(smart_http.pkt(b"want " + oid.encode("ascii") + b"\n") for oid in wants) + b"0000" + (
        smart_http.pkt(b"done\n"))


@unittest.skipUnless(shutil.which("git"), "stock Git needed to generate release tag fixtures")
class LargeTagsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-tag-fixture-")))
        self.volume, self.stock = self.root / "volume", self.root / "source"
        for path in (self.volume, self.volume / "repos", self.stock):
            path.mkdir(mode=0o700)
        self.store = auth.Store(self.volume / "auth")
        self.owner, self.reader = ("owner", password()), ("reader", password())
        self.store.bootstrap(*self.owner)
        self.store.add_user(*self.reader, "reader")
        self.repo = self.make_repo(SLUG)
        self.store.grant(SLUG, self.reader[0], "viewer")
        _, key = self.store.issue_pat(self.reader[0], SLUG, "read", 1, "read-only tag fixture")
        self.read_pat = self.reader[0], key
        git(self.stock, "init", "--object-format=sha1", "-b", "main", "-q")
        git(self.stock, "config", "user.name", "Forge tag fixture")
        git(self.stock, "config", "user.email", "fixture@example.invalid")
        git(self.stock, "config", "gc.auto", "0")

    def make_repo(self, slug):
        catalogue.create(self.volume, self.store, slug)
        repo = git_backend.repo_path(self.volume, slug)
        mode.activate(repo)
        return repo

    def commit(self, text):
        (self.stock / "drawing.txt").write_text(text, encoding="utf-8")
        git(self.stock, "add", "drawing.txt")
        git(self.stock, "commit", "-qm", text)
        return git(self.stock, "rev-parse", "HEAD").decode("ascii")

    @contextmanager
    def server(self, *, extended=False, enabled=True):
        from forge_server import make_server

        server = make_server(self.volume, ("127.0.0.1", 0), ORIGIN, stream_enabled=True,
                             branch_enabled=True, history_enabled=extended, large_tags_enabled=enabled)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        thread.start()
        try:
            yield Client(server.server_port)
        finally:
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()
            self.assertFalse(thread.is_alive())

    def push(self, edge, *refspecs, failure=False, account=None, slug=SLUG, options=()):
        return git(self.stock, "-c", "pack.window=0", "push", *options, edge.git_url(slug), *refspecs,
                   account=account or self.owner, expect_failure=failure)

    def packet(self, service, *, body=None, enabled=True, reauth=lambda: True):
        if body is None:
            method, tail, headers = "GET", "/info/refs?service=" + service, [("Git-Protocol", "version=1")]
        else:
            method, tail = "POST", "/" + service
            headers = [("Content-Type", "application/x-" + service + "-request"),
                       ("Content-Length", str(len(body)))]
        handler = Handler(body if body is not None else b"", method=method, headers=headers)
        handler.server = SimpleNamespace(branch_enabled=True, large_tags_enabled=enabled)
        slots = threading.BoundedSemaphore(1)

        @contextmanager
        def guard():
            self.assertFalse(handler.guard_open)
            handler.guard_open = True
            try:
                yield
            finally:
                handler.guard_open = False

        return handler, lambda: http.serve(handler, self.repo, tail, guard=guard, reauthorize=reauth, slots=slots)

    def test_real_stock_http_ancestor_lightweight_tag_namespaces_clone_and_fetch(self):
        self.assertTrue(profile.enable(self.repo))
        plain = self.make_repo("plain-large")
        old = self.commit("published ancestor")
        mid = self.commit("unadvertised ordinary intermediate commit")
        latest = self.commit("current committed model")
        self.assertNotEqual(old, latest)

        with self.server() as edge:
            self.push(edge, "main")
            self.push(edge, "main", slug="plain-large")
            self.push(edge, "main:refs/heads/milestone")
            git(self.stock, "tag", "milestone", old)
            git(self.stock, "tag", "historic", old)
            git(self.stock, "tag", "tip", latest)
            git(self.stock, "tag", "-a", "-m", "annotated is not this profile", "annotated", old)
            self.push(edge, "refs/tags/historic", slug="plain-large", failure=True)
            self.assertEqual(list((plain / "refs" / "tags").iterdir()), [])
            self.push(edge, "refs/tags/milestone")
            self.push(edge, "refs/tags/historic")
            self.push(edge, "refs/tags/tip")
            self.assertEqual(tags.snapshot(self.repo), {"milestone": old, "historic": old, "tip": latest})
            with graph._repo(self.repo, multiref=True) as state:
                expected_paths = (self.repo, self.repo / "objects", self.repo / "refs/heads", self.repo / "refs/tags")
                fds = (state.root, state.objects, state.heads, state.tags)
                actual = [(info.st_dev, info.st_ino) for info in map(os.fstat, fds)]
                self.assertEqual(len(set(actual)), len(fds))
                self.assertEqual(actual, [(info.st_dev, info.st_ino) for info in (path.stat() for path in expected_paths)])
            report = git(self.stock, "-c", "protocol.version=1", "ls-remote", "--symref",
                         edge.git_url(SLUG), account=self.read_pat)
            expected = (f"ref: refs/heads/main\tHEAD", f"{latest}\trefs/heads/milestone",
                        f"{old}\trefs/tags/milestone", f"{latest}\trefs/tags/tip")
            for row in expected:
                self.assertIn(row.encode("ascii"), report)
            self.assertNotIn(b"^{}", report)

            clone = self.root / "branch-default"
            git(self.root, "clone", "-q", edge.git_url(SLUG), str(clone), account=self.read_pat)
            self.assertEqual(git(clone, "rev-parse", "HEAD").decode(), latest)
            self.assertEqual(git(clone, "rev-parse", "refs/remotes/origin/milestone").decode(), latest)
            self.assertEqual(git(clone, "rev-parse", "refs/tags/milestone").decode(), old)
            git(clone, "fsck", "--strict", "--no-dangling")

            tag_clone = self.root / "tag-selected"
            git(self.root, "clone", "-q", "--single-branch", "--branch", "historic",
                edge.git_url(SLUG), str(tag_clone), account=self.read_pat)
            self.assertEqual(git(tag_clone, "rev-parse", "HEAD").decode(), old)
            self.assertEqual((tag_clone / "drawing.txt").read_text(), "published ancestor")
            git(tag_clone, "cat-file", "-e", latest, expect_failure=True)
            git(tag_clone, "fetch", edge.git_url(SLUG), "refs/tags/tip:refs/tags/tip", account=self.read_pat)
            self.assertEqual(git(tag_clone, "rev-parse", "refs/tags/tip").decode(), latest)
            git(tag_clone, "fsck", "--strict", "--no-dangling")

            self.push(edge, "refs/tags/annotated", failure=True)
            self.push(edge, ":refs/tags/historic", failure=True)
            git(self.stock, "tag", "-f", "historic", latest)
            self.push(edge, "refs/tags/historic", options=("--force",), failure=True)
            git(self.stock, "tag", "readonly", old)
            self.push(edge, "refs/tags/readonly", account=self.read_pat, failure=True)
            git(self.stock, "tag", "multi-one", old)
            git(self.stock, "tag", "multi-two", latest)
            self.push(edge, "refs/tags/multi-one", "refs/tags/multi-two", failure=True)
            git(self.stock, "tag", "nested/no", latest)
            self.push(edge, "refs/tags/nested/no", failure=True)
            self.assertEqual(tags.snapshot(self.repo), {"milestone": old, "historic": old, "tip": latest})
            self.assertEqual(multi.heads(self.repo), {"main": latest, "milestone": latest})

        for enabled, expected_status in ((False, [503]), (True, [200])):
            request, run = self.packet(smart_http.UPLOAD, enabled=enabled)
            run()
            self.assertEqual(request.status, expected_status)
            self.assertEqual(b"refs/tags/milestone" in request.wfile.getvalue(), enabled)
        request, run = self.packet(smart_http.UPLOAD, body=fetch((mid,)))
        run()
        self.assertIn(b"requested object is not advertised", request.wfile.getvalue())
        git(self.repo, "fsck", "--strict", "--no-dangling")

    def test_authorization_guard_before_link_and_invalid_inputs_leave_no_new_tags(self):
        self.assertTrue(profile.enable(self.repo))
        tip = self.commit("approved branch")
        with self.server() as edge:
            self.push(edge, "main")
        seen = []

        def reauth():
            return True

        @contextmanager
        def deny_at_publication():
            staged = self.repo / "refs" / "tags" / "revoked.lock"
            self.assertTrue(staged.is_file())
            self.assertFalse(staged.with_name("revoked").exists())
            seen.append(staged.read_text().strip())
            raise PermissionError("test authorization revoked before tag link")
            yield

        reauth.publication_guard = deny_at_publication
        ref = b"refs/tags/revoked"
        request, run = self.packet(smart_http.RECEIVE, body=command(new=tip.encode(), ref=ref) + tags.EMPTY_PACK,
                                   reauth=reauth)
        with self.assertRaises(PermissionError):
            run()
        self.assertEqual((request.status, request.wfile.getvalue(), seen), ([], b"", [tip]))
        self.assertEqual(list((self.repo / "refs" / "tags").iterdir()), [])

        fixtures = (
            (command(new=tip.encode(), ref=b"refs/tags/invalid-pack") + tags.EMPTY_PACK[:-1] + b"\0",
             b"no new objects"),
            (command(new=b"1" * 40, ref=b"refs/tags/unreachable") + tags.EMPTY_PACK, b"not created"),
            (command(ref=b"refs/tags/bad~name") + tags.EMPTY_PACK, b"expected one"),
        )
        for body, error in fixtures:
            request, run = self.packet(smart_http.RECEIVE, body=body)
            run()
            self.assertEqual(request.status, [200])
            self.assertIn(error, request.wfile.getvalue())
        self.assertEqual(tags.snapshot(self.repo), {})
        self.assertEqual(multi.heads(self.repo), {"main": tip})

        # A lightweight ref-only update may also omit the empty PACK.
        request, run = self.packet(smart_http.RECEIVE, body=command(new=tip.encode(), ref=b"refs/tags/prefix-only"))
        run()
        self.assertIn(b"ok refs/tags/prefix-only", request.wfile.getvalue())
        self.assertEqual(tags.snapshot(self.repo), {"prefix-only": tip})

    def test_combined_32_distinct_wants_exact_namespace_caps_and_extended_profile(self):
        self.assertTrue(history.enable(self.repo))
        self.assertTrue(profile.enable(self.repo))
        self.assertTrue(graph.profile_limits(self.repo).extended)
        self.assertTrue(graph.profile_limits(self.repo).tags_enabled)
        commits = [self.commit(f"release fixture revision {i}") for i in range(32)]
        with self.server(extended=True) as edge:
            self.push(edge, "main")

        # Stock Git constructs exact 16+16 standard loose refs over the
        # existing checked history; one request must accept all 32 distinct
        # advertised commit IDs without broadening the OID selector.
        for i in range(15):
            git(self.repo, "update-ref", f"refs/heads/branch-{i}", commits[i])
        for i in range(16):
            git(self.repo, "update-ref", f"refs/tags/mark-{i}", commits[15+i])
        heads, marked = tags.ref_inventory(self.repo, deadline=until())
        self.assertEqual((len(heads), len(marked)), (16, 16))
        self.assertEqual(len(set(heads.values()) | set(marked.values())), 32)
        request, run = self.packet(smart_http.UPLOAD, body=fetch(commits))
        run()
        reply = request.wfile.getvalue()
        self.assertEqual(request.status, [200])
        self.assertTrue(reply.startswith(smart_http.pkt(b"NAK\n") + b"PACK"))
        # Determine that the resulting PACK is valid for an independent stock
        # receiver with no knowledge of the fixture history or its tags.
        stock_bare = self.root / "stock-union.git"
        git(self.root, "init", "--bare", "--object-format=sha1", "-b", "main", "-q", str(stock_bare))
        wire = self.root / "all-wants.pack"
        wire.write_bytes(reply[len(smart_http.pkt(b"NAK\n")):])
        git(stock_bare, "index-pack", "--strict", str(wire))
        with self.assertRaises(graph.GraphError):
            multi.export_wants(self.repo, heads, (commits[0],), deadline=until())  # missing tag-mode pin
        with self.assertRaises(graph.GraphError):
            multi.export_wants(self.repo, heads, (commits[0],), deadline=until(), expected_tags={})
        with self.assertRaises(tags.TagError):
            tags.create(self.repo, "over-limit", commits[-1], deadline=until(), authorize=lambda: True)
        self.assertEqual(tags.snapshot(self.repo), marked)

    def test_immutable_tag_churn_rejected_before_fetch_send_and_locks_preserved(self):
        self.assertTrue(profile.enable(self.repo))
        first = self.commit("first reachable")
        second = self.commit("second reachable")
        with self.server() as edge:
            self.push(edge, "main")
        tags.create(self.repo, "existing", first, deadline=until(), authorize=lambda: True)
        tagdir = self.repo / "refs" / "tags"
        lock = tagdir / "busy.lock"
        lock.write_text(second + "\n")
        lock.chmod(0o600)
        self.assertEqual(tags.snapshot(self.repo), {"existing": first})
        with self.assertRaises(tags.TagError):
            tags.create(self.repo, "busy", second, deadline=until(), authorize=lambda: True)
        self.assertEqual(lock.read_text(), second + "\n")
        # A prepared response is provisional until the exact advertised
        # tag+head inventory is rechecked just before the socket receives bytes.
        original = multi.export_wants
        spools = []

        def later(repo, expected, wants, **kwargs):
            result = original(repo, expected, wants, **kwargs)
            spools.append(result[0])
            tags.create(repo, "late", second, deadline=until(), authorize=lambda: True)
            return result

        request, run = self.packet(smart_http.UPLOAD, body=fetch((first,)))
        with patch.object(multi, "export_wants", side_effect=later):
            run()
        self.assertEqual(request.status, [200])
        self.assertIn(b"refs changed; retry fetch", request.wfile.getvalue())
        self.assertNotIn(b"PACK", request.wfile.getvalue())
        self.assertTrue(spools[0].closed)

    def test_post_link_fsync_failure_is_uncertain_not_overwriteable(self):
        self.assertTrue(profile.enable(self.repo))
        tip = self.commit("published before tag attempt")
        with self.server() as edge:
            self.push(edge, "main")
        where = self.repo / "refs" / "tags"
        parent = where.stat()
        real_sync = os.fsync
        failures = []

        def fail_final(fd):
            attrs = os.fstat(fd)
            if (attrs.st_dev, attrs.st_ino) == (parent.st_dev, parent.st_ino) and (where / "attempt").is_file():
                failures.append(True)
                raise OSError("fixture: tag visible, containing directory not yet synced")
            return real_sync(fd)

        with patch.object(tags.os, "fsync", side_effect=fail_final):
            with self.assertRaises(graph.PublicationUncertain):
                tags.create(self.repo, "attempt", tip, deadline=until(), authorize=lambda: True)
        self.assertEqual(failures, [True])
        self.assertEqual(tags.snapshot(self.repo), {"attempt": tip})
        self.assertEqual([path.name for path in where.iterdir()], ["attempt"])
        with self.assertRaises(tags.TagError):
            tags.create(self.repo, "attempt", tip, deadline=until(), authorize=lambda: True)


if __name__ == "__main__":
    unittest.main()
