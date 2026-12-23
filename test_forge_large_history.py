"""Offline extended Large Git budgets with stock Git and real shipped guests."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import random
import shutil
import stat
import tempfile
import threading
import time
import unittest
import zlib
from unittest.mock import patch

import forge_auth as auth
import forge_catalogue as catalogue
import forge_git
import forge_history_profile as profile
import forge_large_bases as bases
import forge_large_graph as graph
import forge_large_http as http
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_objects as objects
from test_forge_roundtrip import Client, ORIGIN, git, password
from test_forge_large_graph import _git

MIB = 1024 * 1024
STOCK = shutil.which("git")


def deadline():
    return time.monotonic() + 90


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").digest()


@unittest.skipUnless(STOCK, "stock Git needed to generate release profile fixtures")
class HistoryTest(unittest.TestCase):
    def setUp(self):
        # Put actual 192 MiB histories on the scratch filesystem, not machine
        # default /tmp, which may be tmpfs. Point this at the tested volume
        # explicitly via RV_HISTORY_WORK_ROOT.
        parent = Path(os.environ.get("RV_HISTORY_WORK_ROOT", Path.cwd().parent)).resolve()
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-history-", dir=parent)))
        self.volume, self.stock = self.root / "forge", self.root / "client"
        self.volume.mkdir(mode=0o700)
        (self.volume / "repos").mkdir(mode=0o700)
        self.stock.mkdir(mode=0o700)
        git(self.stock, "init", "--object-format=sha1", "-b", "main", "-q")
        git(self.stock, "config", "user.name", "Large history fixture")
        git(self.stock, "config", "user.email", "fixture@example.invalid")
        git(self.stock, "config", "gc.auto", "0")
        self.owner = ("owner", password())
        self.store = auth.Store(self.volume / "auth")
        self.store.bootstrap(*self.owner)

    def repo(self, slug, *, extended=False):
        catalogue.create(self.volume, self.store, slug)
        repo = forge_git.repo_path(self.volume, slug)
        self.assertTrue(mode.activate(repo))
        if extended:
            self.assertTrue(profile.enable(repo))
        return repo

    def env_server(self, *, branches=True):
        from forge_server import make_server

        server = make_server(self.volume, ("127.0.0.1", 0), ORIGIN, stream_enabled=True,
                             branch_enabled=branches, history_enabled=branches)
        loop = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        loop.start()

        def shutdown():
            server.shutdown()
            loop.join(timeout=3)
            server.server_close()
            self.assertFalse(loop.is_alive())

        self.addCleanup(shutdown)
        return Client(server.server_port)

    def commit(self, title, *, amend=False):
        git(self.stock, "add", "-A")
        git(self.stock, "commit", "-q", *(["--amend", "--no-edit"] if amend else ["-m", title]))
        return git(self.stock, "rev-parse", "HEAD").decode("ascii")

    @contextmanager
    def stage(self, new, *, old=None):
        with tempfile.TemporaryDirectory(dir=self.root) as area, tempfile.TemporaryFile(dir=self.root) as spool:
            revisions = new + "\n" + ("^" + old + "\n" if old else "")
            _git(self.stock, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=revisions.encode("ascii"), out=spool)
            spool.seek(0)
            yield objects.stage_pack(spool, Path(area), deadline=deadline())

    def test_exact_192mib_stock_http_push_clone_and_unchanged_classic_neighbor(self):
        ext = self.repo("extended", extended=True)
        old = self.repo("classic")
        edge = self.env_server()
        source_digests = {}
        timings = []

        def push(slug, *, failure=False, refspec="main"):
            t = time.monotonic()
            output = git(self.stock, "-c", "pack.window=0", "push", edge.git_url(slug), refspec,
                         account=self.owner, expect_failure=failure)
            timings.append((slug, round(time.monotonic() - t, 3), failure))
            return output

        first = None
        for index in range(6):
            name = f"history-{index}.dat"
            rng = random.Random(190200 + index)
            digest = hashlib.sha256()
            with (self.stock / name).open("wb") as file:
                for _ in range(31):
                    raw = rng.randbytes(MIB)
                    file.write(raw)
                    digest.update(raw)
            source_digests[name] = digest.digest()
            tip = self.commit(f"31 MiB independent ordinary Git asset {index}")
            push("extended")
            if index == 0:
                first = tip
                push("classic")
            elif index == 1:
                push("classic", failure=True)
                self.assertEqual(graph.tip(old), first)
            self.assertEqual(multi.heads(ext), {"main": tip})
        previous = tip
        filler = self.stock / "budget.dat"
        filler.write_bytes(b"x")
        new = self.commit("tests one byte above and exactly at the history cap")

        def closure_size(ref):
            names = git(self.stock, "rev-list", "--objects", ref).splitlines()
            as_ids = b"".join(row.split(b" ", 1)[0] + b"\n" for row in names)
            with tempfile.TemporaryFile(dir=self.root) as name_list:
                name_list.write(as_ids)
                name_list.seek(0)
                data = _git(self.stock, "cat-file", "--batch-check=%(objectsize)", source=name_list)
            return sum(int(size) for size in data.splitlines())

        size = 1 + (192 * MIB - closure_size(new))
        self.assertGreater(size, 5 * MIB)
        self.assertLess(size, 6 * MIB)
        rng = random.Random(20192)
        filler.write_bytes(rng.randbytes(size + 1))
        above = self.commit("", amend=True)
        self.assertEqual(closure_size(above), 192 * MIB + 1)
        before = {p.relative_to(ext) for p in (ext / "objects").rglob("*") if p.is_file()}
        push("extended", failure=True)
        self.assertEqual(multi.heads(ext), {"main": previous})
        self.assertEqual({p.relative_to(ext) for p in (ext / "objects").rglob("*") if p.is_file()}, before)

        with filler.open("r+b") as file:
            file.truncate(size)
        source_digests[filler.name] = sha(filler)
        exact = self.commit("", amend=True)
        self.assertEqual(closure_size(exact), 192 * MIB)
        push("extended")
        push("extended", refspec="main:refs/heads/review/exact")
        self.assertEqual(multi.heads(ext), {"main": exact, "review/exact": exact})
        self.assertEqual(graph.tip(old), first)

        # Thin-base provenance traversal must use the same extended profile (the
        # selected history already exceeds classic by a factor of three).
        oid = git(self.stock, "rev-parse", exact + ":history-0.dat").decode("ascii")
        with bases.verified_bases(ext, branches=True, deadline=deadline(), authorize=lambda: True) as lookup:
            expected = lookup(oid)
            self.assertEqual((expected.oid, expected.typ, expected.size), (oid, b"blob", 31 * MIB))
            self.assertIsNone(lookup("1" * 40))

        sent = []
        send_pack = http._send_pack

        def observe(handler, file, size, **kwargs):
            info = os.fstat(file.fileno())
            sent.append((size, info.st_nlink, info.st_dev, kwargs.get("write_seconds")))
            return send_pack(handler, file, size, **kwargs)

        started = time.monotonic()
        client = self.root / "clone"
        with patch.object(http, "_send_pack", side_effect=observe):
            git(self.root, "clone", "-q", edge.git_url("extended"), str(client), account=self.owner)
        clone_seconds = time.monotonic() - started
        self.assertEqual(git(client, "rev-parse", "HEAD").decode(), exact)
        self.assertEqual(git(client, "rev-parse", "refs/remotes/origin/review/exact").decode(), exact)
        self.assertEqual(len(sent), 1)
        pack, nlink, device, transfer_limit = sent[0]
        self.assertGreater(pack, 192 * MIB)
        self.assertLessEqual(pack, 196 * MIB)
        self.assertEqual((nlink, device, transfer_limit), (0, ext.stat().st_dev, 360))
        for name, digest in source_digests.items():
            self.assertEqual(sha(client / name), digest)
        git(client, "fsck", "--strict", "--no-dangling")
        git(ext, "fsck", "--strict", "--no-dangling")
        if os.environ.get("RV_REPORT_HISTORY"):
            print(f"history_exact_bytes={192*MIB} outgoing_bytes={pack} clone_s={clone_seconds:.3f} pushes={timings}",
                  flush=True)

    def test_exact_8192_graph_links_and_profile_incoming_limits(self):
        repo = self.repo("link-history", extended=True)
        raw_blob = _git(self.stock, "hash-object", "-w", "--stdin", data=b"canonical shared content")

        def candidate(rows):
            prefix = b"100644 blob " + raw_blob + b"\t"
            tree = _git(self.stock, "mktree",
                        data=b"".join(prefix + format(i, "04x").encode() + b"\n" for i in range(rows)))
            return _git(self.stock, "commit-tree", tree.decode(), "-m", "graph link boundary").decode()

        # 8192 file entries plus the commit-to-tree edge is one too many.
        # All members fit in one 256 KiB tree, with only 3 supplied objects.
        over = candidate(8192)
        with self.stage(over) as staged:
            self.assertEqual(len(staged), 3)
            with self.assertRaisesRegex(graph.GraphError, "byte or link budget"):
                graph.receive(repo, graph.ZERO, over, staged, deadline=deadline(), authorize=lambda: True)
        self.assertIsNone(graph.tip(repo))
        good = candidate(8191)
        with self.stage(good) as staged:
            graph.receive(repo, graph.ZERO, good, staged, deadline=deadline(), authorize=lambda: True)
        self.assertEqual(graph.tip(repo), good)
        self.assertEqual(graph.profile_limits(repo).graph_links, 8192)
        self.assertEqual((objects.MAX_WIRE, objects.MAX_OBJECTS, objects.MAX_BLOB), (40*MIB, 128, 32*MIB))
        self.assertEqual((http.MAX_PACK_BYTES, http.MAX_REQUEST_BYTES), (40*MIB, 40*MIB+4096))
        git(repo, "fsck", "--strict", "--no-dangling")

    def test_exact_512_reachable_and_1024_retained_object_counts(self):
        repo = self.repo("count-history", extended=True)
        old = None
        for group in range(4):
            for i in range(126):
                (self.stock / f"part-{group}-{i:03}.txt").write_bytes(f"fixture {group} / {i}\n".encode())
            latest = self.commit(f"126 unique blobs, one tree and one commit ({group})")
            with self.stage(latest, old=old) as staged:
                self.assertEqual(len(staged), 128)
                graph.receive(repo, old or graph.ZERO, latest, staged, deadline=deadline(), authorize=lambda: True)
            old = latest
        with graph._repo(repo) as state:
            disk, _, retained = graph._inventory(state, deadline())
            nodes = graph._walk(old, disk.get, deadline(), limits=state.limits)
            self.assertEqual((len(nodes), retained), (512, 512))
        # One more commit uses the exact same root tree: 513 reachable total.
        ahead = _git(self.stock, "commit-tree", git(self.stock, "rev-parse", old + "^{tree}").decode(),
                     "-p", old, "-m", "exact one-object overflow").decode()
        with self.stage(ahead, old=old) as staged:
            self.assertEqual(len(staged), 1)
            with self.assertRaisesRegex(graph.GraphError, "object count"):
                graph.receive(repo, old, ahead, staged, deadline=deadline(), authorize=lambda: True)
        self.assertEqual(graph.tip(repo), old)

        # Simulate unreferenced retained objects (possible after interrupted
        # publication) without making them reachable or adopting any orphan.
        for i in range(513):
            body = f"synthetic retained object {i}\n".encode()
            canonical = b"blob " + str(len(body)).encode() + b"\0" + body
            oid = hashlib.sha1(canonical, usedforsecurity=False).hexdigest()
            path = repo / "objects" / oid[:2] / oid[2:]
            path.parent.mkdir(mode=0o700, exist_ok=True)
            with path.open("xb") as file:
                file.write(zlib.compress(canonical))
            path.chmod(0o400)
            if i == 511:
                with graph._repo(repo) as state:
                    self.assertEqual(graph._inventory(state, deadline())[2], 1024)
        with graph._repo(repo) as state, self.assertRaisesRegex(graph.GraphError, "Retained object storage"):
            graph._inventory(state, deadline())
        self.assertEqual(graph.tip(repo), old)
        path.unlink()
        git(repo, "fsck", "--strict", "--no-dangling")

    def test_caps_isolated_per_thread_and_profile_cas_durable_ref_not_moved(self):
        ext = self.repo("ext", extended=True)
        normal = self.repo("normal")
        classic = graph._classic_limits()
        bigger = graph.profile_limits(ext, multiref=True)
        self.assertEqual((bigger.graph_bytes, bigger.pack_bytes, bigger.retained_bytes,
                          bigger.graph_objects, bigger.retained_files, bigger.graph_links),
                         (192*MIB, 196*MIB, 240*MIB, 512, 1024, 8192))
        barrier = threading.Barrier(2, timeout=5)

        def inspect(left, right, left_settings, right_settings):
            with graph._repo(left, multiref=True) as state:
                barrier.wait()
                self.assertEqual(state.limits, left_settings)
                self.assertEqual(graph.profile_limits(right), right_settings)
                self.assertEqual(state.limits, left_settings)

        with ThreadPoolExecutor(2) as pool:
            a = pool.submit(inspect, ext, normal, bigger, classic)
            b = pool.submit(inspect, normal, ext, classic, bigger)
            a.result()
            b.result()

        (self.stock / "note").write_bytes(b"fixture\n")
        tip = self.commit("before")
        with self.stage(tip) as staged:
            with self.assertRaisesRegex(graph.GraphError, "profile changed"):
                multi.receive_branch(ext, "main", graph.ZERO, tip, staged, deadline=deadline(),
                                     authorize=lambda: True, expected_limits=classic)
            self.assertEqual(multi.heads(ext), {})
            for limits, detail in ((replace(bigger, graph_objects=2), "object count"),
                                   (replace(bigger, retained_files=2), "Retained object storage"),
                                   (replace(bigger, retained_bytes=20), "Retained object storage"),
                                   (replace(bigger, pack_bytes=32), "Pack output")):
                with self.subTest(detail=detail), patch.object(graph, "_EXTENDED", limits):
                    with self.assertRaisesRegex(graph.GraphError, detail):
                        multi.receive_branch(ext, "main", graph.ZERO, tip, staged, deadline=deadline(),
                                             authorize=lambda: True)
                    self.assertEqual(multi.heads(ext), {})
            multi.receive_branch(ext, "main", graph.ZERO, tip, staged, deadline=deadline(),
                                 authorize=lambda: True, expected_limits=bigger)
        with self.assertRaisesRegex(graph.GraphError, "profile changed"):
            multi.export_wants(ext, {"main": tip}, (tip,), deadline=deadline(), expected_limits=classic)
        with self.assertRaises(bases.BaseError):
            with bases.verified_bases(ext, branches=True, deadline=deadline(), authorize=lambda: True,
                                      expected_limits=classic):
                self.fail("Scoped resolver accepted another configured profile")
        self.assertEqual(multi.heads(ext), {"main": tip})
        self.assertEqual(graph.profile_limits(normal), classic)
        self.assertTrue(stat.S_ISREG((ext / "config").stat().st_mode))


if __name__ == "__main__":
    unittest.main()
