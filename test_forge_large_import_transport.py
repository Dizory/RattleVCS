"""Opt-in 512 incoming members: real stock Git HTTP and both graph publishers."""
from contextlib import contextmanager
import os
import random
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
import forge_large_objects as objects
from test_forge_large_graph import _git
from test_forge_roundtrip import Client, ORIGIN, git, password

MIB = 1024 * 1024
TOPIC = "review/solutions"


def deadline():
    return time.monotonic() + 90


@unittest.skipUnless(shutil.which("git"), "stock Git needed for real many-file PACK fixtures")
class ImportTransportTests(unittest.TestCase):
    def setUp(self):
        parent = Path(os.environ.get("RV_HISTORY_WORK_ROOT", Path.cwd().parent)).resolve()
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-import-wire-", dir=parent)))
        self.volume, self.stock = self.root / "volume", self.root / "source"
        for path in (self.volume, self.volume / "repos", self.stock):
            path.mkdir(mode=0o700)
        self.store = auth.Store(self.volume / "auth")
        self.owner = ("owner", password())
        self.store.bootstrap(*self.owner)
        git(self.stock, "init", "--object-format=sha1", "-b", "main", "-q")
        git(self.stock, "config", "user.name", "Import fixture")
        git(self.stock, "config", "user.email", "fixture@example.invalid")
        git(self.stock, "config", "gc.auto", "0")

    def repo(self, slug, extended=True):
        catalogue.create(self.volume, self.store, slug)
        repo = git_backend.repo_path(self.volume, slug)
        mode.activate(repo)
        if extended:
            self.assertTrue(history.enable(repo))
        return repo

    def commit(self, title, *, amend=False):
        git(self.stock, "add", "-A")
        git(self.stock, "commit", "-q", *(["--amend", "--no-edit"] if amend else ["-m", title]))
        return git(self.stock, "rev-parse", "HEAD").decode("ascii")

    def files(self, count):
        for i in range(count):
            (self.stock / f"Model{i:03d}.cs").write_text(
                f"namespace Forge.Fixtures; public sealed class Model{i:03d} {{ public int Id => {i}; }}\n",
                encoding="utf-8",
            )

    @contextmanager
    def server(self, *, enabled, delta=False):
        from forge_server import make_server

        server = make_server(self.volume, ("127.0.0.1", 0), ORIGIN, stream_enabled=True, branch_enabled=True,
                             history_enabled=True, import_512_enabled=enabled, delta_enabled=delta)
        loop = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        loop.start()
        try:
            yield Client(server.server_port)
        finally:
            server.shutdown()
            loop.join(timeout=3)
            server.server_close()
            self.assertFalse(loop.is_alive())

    @contextmanager
    def stage(self, new, *, old=None, larger=False):
        with tempfile.TemporaryDirectory(dir=self.root) as area, tempfile.TemporaryFile(dir=self.root) as spool:
            revisions = new + "\n" + ("^" + old + "\n" if old else "")
            _git(self.stock, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=revisions.encode("ascii"), out=spool)
            spool.seek(0)
            yield objects.stage_pack(spool, Path(area), deadline=deadline(),
                                     max_objects=objects.EXTENDED_MAX_OBJECTS if larger else None)

    def push(self, edge, slug, *, failure=False, full=True):
        opts = ("-c", "pack.window=0") if full else ()
        return git(self.stock, *opts, "push", edge.git_url(slug), "refs/heads/main",
                   account=self.owner, expect_failure=failure)

    def names(self, repo):
        return {p.relative_to(repo) for p in (repo / "objects").rglob("*") if p.is_file()}

    def fresh(self, repo):
        self.assertEqual(multi.heads(repo), {})
        self.assertEqual(self.names(repo), set())

    def test_exact_512_stock_http_only_operator_plus_extended_and_clean_513_refusal(self):
        ext = self.repo("extended")
        classic = self.repo("classic", extended=False)
        self.files(511)
        excessive = self.commit("exactly one too many ordinary incoming objects")
        self.assertEqual(len(git(self.stock, "rev-list", "--objects", excessive).splitlines()), 513)
        with self.server(enabled=True) as edge:
            self.push(edge, "extended", failure=True)
            self.fresh(ext)
        self.stock.joinpath("Model510.cs").unlink()
        expected = self.commit("", amend=True)
        self.assertEqual(len(git(self.stock, "rev-list", "--objects", expected).splitlines()), 512)
        with self.server(enabled=False) as edge:
            self.push(edge, "extended", failure=True)
            self.fresh(ext)

        events = []
        originally = multi.receive_branch

        def pinned(repo, branch, old, new, staged, **kw):
            events.append((len(staged), kw["expected_limits"].extended, kw.get("incoming_limit"),
                           callable(kw.get("publication_guard"))))
            return originally(repo, branch, old, new, staged, **kw)

        with patch.object(multi, "receive_branch", side_effect=pinned), self.server(enabled=True) as edge:
            self.push(edge, "classic", failure=True)
            self.fresh(classic)
            self.push(edge, "extended")
            self.assertEqual(multi.heads(ext), {"main": expected})
            out = self.root / "clone"
            git(self.root, "clone", "-q", edge.git_url("extended"), str(out), account=self.owner)
        self.assertEqual(events, [(512, True, 512, True)])
        self.assertEqual(git(out, "rev-parse", "HEAD").decode("ascii"), expected)
        for i in range(510):
            name = f"Model{i:03d}.cs"
            self.assertEqual((out / name).read_bytes(), (self.stock / name).read_bytes())
        git(out, "fsck", "--strict", "--no-dangling")
        git(ext, "fsck", "--strict", "--no-dangling")

    def test_delta_enabled_transport_passes_same_extended_budget_to_stager_and_publisher(self):
        from forge_large_delta import MAX_TEMP_BYTES, _native_delta as apply_rattle, stage_pack as real_stage
        ext = self.repo("delta-mode")
        self.files(146)
        # Shared nontrivial contents make independent compressions far less
        # attractive to Git than real delta entries; each file still unique.
        shared = random.Random(23148).randbytes(8192).hex()
        for path in self.stock.glob("*.cs"):
            with path.open("a", encoding="utf-8") as file:
                file.write("\n/* " + shared + " */\n")
        tip = self.commit("ordinary client generates a delta-capable many-file PACK")
        self.assertEqual(len(git(self.stock, "rev-list", "--objects", tip).splitlines()), 148)
        seen, reservations = [], []
        reserve = http._reserve

        def measured(path, size, **kw):
            if path == tempfile.gettempdir():
                reservations.append((size, kw.get("inodes", 0)))
            return reserve(path, size, **kw)

        def observe(file, quarantine, **kw):
            staged = real_stage(file, quarantine, **kw)
            seen.append((kw.get("max_objects"), len(staged)))
            return staged

        with (patch("forge_large_delta.stage_pack", side_effect=observe),
              patch("forge_large_delta._native_delta", wraps=apply_rattle) as real_deltas,
              patch.object(http, "_reserve", side_effect=measured)):
            with self.server(enabled=False, delta=True) as edge:
                self.push(edge, "delta-mode", failure=True, full=False)
                self.fresh(ext)
            with self.server(enabled=True, delta=True) as edge:
                self.push(edge, "delta-mode", full=False)
        self.assertEqual(seen, [(512, 148)])
        self.assertGreater(real_deltas.call_count, 0)
        byte_reserve = objects.MAX_PAYLOAD + MIB + MAX_TEMP_BYTES
        self.assertEqual(byte_reserve, 93 * MIB)
        self.assertEqual(reservations, [(byte_reserve, 0), (byte_reserve, 528)])
        self.assertEqual(multi.heads(ext), {"main": tip})
        git(ext, "fsck", "--strict", "--no-dangling")

    def test_both_publishers_reject_unpinned_count_mismatched_profile_and_inode_shortfall(self):
        main, named, classic = self.repo("main-only"), self.repo("named-mode"), self.repo("classic", extended=False)
        self.files(127)
        tip = self.commit("129 records counted independently of stager")
        with self.stage(tip, larger=True) as staged:
            self.assertEqual(len(staged), 129)
            for repo, receive in (
                (main, graph.receive),
                (named, lambda repo, old, new, stage, **kw: multi.receive_branch(repo, "main", old, new, stage, **kw)),
            ):
                options = {"deadline": deadline(), "authorize": lambda: True}
                with self.subTest(repo=repo.name):
                    with self.assertRaisesRegex(graph.GraphError, "incoming object count"):
                        receive(repo, graph.ZERO, tip, staged, **options)
                    with self.assertRaisesRegex(graph.GraphError, "pinned extended"):
                        receive(repo, graph.ZERO, tip, staged, incoming_limit=512, **options)
                    with self.assertRaisesRegex(graph.GraphError, "profile changed"):
                        receive(repo, graph.ZERO, tip, staged, incoming_limit=512,
                                expected_limits=graph.profile_limits(classic), **options)
                    self.fresh(repo)

                    capability = graph.profile_limits(repo)
                    fixed = {**options, "expected_limits": capability, "incoming_limit": 512}
                    with patch.object(graph.os, "fstatvfs", return_value=SimpleNamespace(
                            f_bavail=2**20, f_frsize=4096, f_favail=0)):
                        with self.assertRaisesRegex(graph.GraphError, "free inodes"):
                            receive(repo, graph.ZERO, tip, staged, **fixed)
                    self.fresh(repo)
                    receive(repo, graph.ZERO, tip, staged, **fixed)
                    self.assertEqual(multi.heads(repo), {"main": tip})
            with self.assertRaisesRegex(graph.GraphError, "pinned extended"):
                graph.receive(classic, graph.ZERO, tip, staged, deadline=deadline(), authorize=lambda: True,
                              expected_limits=graph.profile_limits(classic), incoming_limit=512)
            self.fresh(classic)

    def test_both_publishers_ref_and_profile_cas_keep_nonselected_writes_out(self):
        main, named = self.repo("main-cas"), self.repo("named-cas")
        (self.stock / "base.txt").write_text("unchanged work\n")
        old = self.commit("common stable base")
        self.files(127)
        candidate = self.commit("129 candidate records")
        git(self.stock, "switch", "-c", "peer", old)
        (self.stock / "peer.txt").write_text("a competing trusted update\n")
        peer = self.commit("competing ref publication")

        with self.stage(old) as first, self.stage(candidate, old=old, larger=True) as proposed, (
                self.stage(peer, old=old)) as competing:
            for repo, branch, receive in (
                (main, "main", graph.receive),
                (named, TOPIC, lambda repo, old, new, stage, **kw: multi.receive_branch(repo, TOPIC, old, new, stage, **kw)),
            ):
                options = {"deadline": deadline(), "authorize": lambda: True}
                graph.receive(repo, graph.ZERO, old, first, **options)
                if branch != "main":
                    multi.receive_branch(repo, branch, graph.ZERO, old, {}, **options)
                inserted = []
                real_pack = graph._pack

                def moved(nodes, limit, **kw):
                    packed = real_pack(nodes, limit, **kw)
                    if not inserted:
                        inserted.append(True)
                        receive(repo, old, peer, competing, **options)
                    return packed

                with self.subTest(repo=repo.name), patch.object(graph, "_pack", side_effect=moved):
                    with self.assertRaisesRegex(graph.GraphError, "Stale|stale"):
                        receive(repo, old, candidate, proposed, **options, incoming_limit=512,
                                expected_limits=graph.profile_limits(repo, multiref=(branch != "main")))
                self.assertEqual(multi.heads(repo), ({"main": peer} if branch == "main" else {"main": old, branch: peer}))
                self.assertEqual(inserted, [True])
                visible = {p.parts[1] + p.parts[2] for p in self.names(repo)}
                self.assertTrue(set(competing).issubset(visible))
                self.assertTrue(set(proposed).isdisjoint(visible))

    def test_final_live_guard_denial_and_transport_scratch_inode_admission(self):
        ext = self.repo("guarded")
        self.files(127)
        tip = self.commit("requires the extended object count")
        observed = []

        @contextmanager
        def deny():
            observed.append(multi.heads(ext))
            self.assertTrue((ext / "refs/heads/main.lock").is_file())
            raise PermissionError("fixture revoked before actual publication")
            yield

        with self.stage(tip, larger=True) as staged:
            with self.assertRaises(PermissionError):
                multi.receive_branch(ext, "main", graph.ZERO, tip, staged, deadline=deadline(),
                                     authorize=lambda: True, expected_limits=graph.profile_limits(ext),
                                     incoming_limit=512, publication_guard=deny)
        self.assertEqual(observed, [{}])
        self.assertEqual(multi.heads(ext), {})
        self.assertFalse((ext / "refs/heads/main.lock").exists())
        # Already verified immutable loose objects may remain unreachable
        # after late authorization failure; no ref advertises any of them.
        self.assertTrue(self.names(ext))
        self.assertEqual(multi.heads(ext), {})

        with patch.object(http.os, "statvfs", return_value=SimpleNamespace(
                f_bavail=2**20, f_frsize=4096, f_favail=0)):
            with self.assertRaises(http.SpaceError):
                http._reserve(self.root, 49 * MIB, inodes=528)
            http._reserve(self.root, 49 * MIB)  # Existing traffic's byte-only check is unchanged.

        block, needed, count = 4096, 49 * MIB, 528
        required = (http.FREE_FLOOR_BYTES + needed) // block + count
        status = SimpleNamespace(f_bavail=required - 1, f_frsize=0, f_bsize=block, f_favail=count)
        with patch.object(http.os, "statvfs", return_value=status), patch.object(graph.os, "fstatvfs", return_value=status):
            http._reserve(self.root, needed)
            graph._space(None, needed)
            with self.assertRaisesRegex(http.SpaceError, "space budget"):
                http._reserve(self.root, needed, inodes=count)
            with self.assertRaisesRegex(graph.GraphError, "free-space floor"):
                graph._space(None, needed, inodes=count)
            status.f_bavail += 1
            http._reserve(self.root, needed, inodes=count)
            graph._space(None, needed, inodes=count)


if __name__ == "__main__":
    unittest.main()
