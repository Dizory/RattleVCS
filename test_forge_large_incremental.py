"""Pinned Large Git incremental export against real Rattle and stock Git."""
from contextlib import contextmanager, closing
from pathlib import Path
import random
import shutil
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_catalogue as catalogue
import forge_git as git_backend
import forge_large_browse as browse
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_objects as objects
import forge_large_tag_profile as profile
import forge_large_tags as tags
import smart_http
from test_forge_large_graph import _git
from test_forge_large_objects import indexed_crcs

MIB = 1024 * 1024
AUX = "aux/review"


def deadline():
    return time.monotonic() + 40


@unittest.skipUnless(shutil.which("git"), "stock Git needed to independently verify negotiated object closure")
class IncrementalTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-large-incremental-")))
        self.volume, self.stock = self.root / "volume", self.root / "source"
        for path in (self.volume, self.volume / "repos", self.stock):
            path.mkdir(mode=0o700)
        store = auth.Store(self.volume / "auth")
        store.bootstrap("owner", "disposable local integrity verification credential")
        catalogue.create(self.volume, store, "project")
        self.repo = git_backend.repo_path(self.volume, "project")
        mode.activate(self.repo)
        profile.enable(self.repo)
        _git(self.stock, "init", "--object-format=sha1", "-b", "main", "-q")
        _git(self.stock, "config", "user.name", "Forge negotiation fixture")
        _git(self.stock, "config", "user.email", "fixture@example.invalid")
        _git(self.stock, "config", "gc.auto", "0")

        (self.stock / "base.txt").write_bytes(b"common base\n")
        self.base = self.commit("published base")
        self.publish("main", self.base)
        shared = random.Random(2401).randbytes(MIB)

        _git(self.stock, "switch", "-c", AUX, self.base)
        (self.stock / "shared").mkdir()
        (self.stock / "shared" / "same.step").write_bytes(shared)
        (self.stock / "aux.txt").write_bytes(b"only the auxiliary branch\n")
        self.aux = self.commit("independent branch with shared subtree")
        self.publish(AUX, self.aux)
        self.shared_tree = _git(self.stock, "rev-parse", self.aux + ":shared").decode()
        self.shared_blob = _git(self.stock, "rev-parse", self.aux + ":shared/same.step").decode()

        _git(self.stock, "switch", "-c", "side", self.base)
        (self.stock / "shared").mkdir()
        (self.stock / "shared" / "same.step").write_bytes(shared)
        (self.stock / "side.txt").write_bytes(b"merged second parent\n")
        self.side = self.commit("side of merge")
        _git(self.stock, "switch", "main")
        (self.stock / "main.txt").write_bytes(b"main path\n")
        self.main_parent = self.commit("first parent")
        _git(self.stock, "merge", "--no-ff", "-m", "verified two-parent merge", "side")
        self.main = _git(self.stock, "rev-parse", "HEAD").decode("ascii")
        self.assertEqual(_git(self.stock, "rev-list", "--parents", "-1", self.main).split(),
                         [x.encode() for x in (self.main, self.main_parent, self.side)])
        self.assertEqual(_git(self.stock, "rev-parse", self.main + ":shared").decode(), self.shared_tree)
        self.publish("main", self.main)
        tags.create(self.repo, "baseline", self.base, deadline=deadline(), authorize=lambda: True)
        self.heads, self.tags = tags.ref_inventory(self.repo, deadline=deadline())
        self.limits = graph.profile_limits(self.repo, multiref=True)
        self.unknown = "1" * 40
        tree = _git(self.stock, "rev-parse", self.aux + "^{tree}")
        self.orphan = _git(self.stock, "commit-tree", tree.decode(), "-m", "not a branch tip or its ancestor")
        payload = _git(self.stock, "cat-file", "commit", self.orphan.decode())
        # Preserve stock canonical line endings while copying the retained
        # test object into the target without publishing a ref to it.
        self.orphan = _git(self.repo, "hash-object", "-t", "commit", "-w", "--stdin",
                           data=payload + b"\n").decode()
        self.assertTrue((self.repo / "objects" / self.orphan[:2] / self.orphan[2:]).is_file())

    def commit(self, title):
        _git(self.stock, "add", "-A")
        _git(self.stock, "commit", "-qm", title)
        return _git(self.stock, "rev-parse", "HEAD").decode()

    def publish(self, branch, candidate):
        prior = multi.heads(self.repo)
        revisions = "\n".join([candidate, *("^" + oid for oid in sorted(set(prior.values())))]) + "\n"
        with tempfile.TemporaryDirectory(dir=self.root) as area, tempfile.TemporaryFile(dir=self.root) as wire:
            _git(self.stock, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=revisions.encode("ascii"), out=wire)
            wire.seek(0)
            staged = objects.stage_pack(wire, Path(area), deadline=deadline())
            multi.receive_branch(self.repo, branch, prior.get(branch, graph.ZERO), candidate, staged,
                                 deadline=deadline(), authorize=lambda: True)

    def objects(self, roots):
        return {row.split(b" ", 1)[0].decode("ascii") for row in _git(self.stock, "rev-list", "--objects", *roots).splitlines()}

    def export(self, wants, haves, *, early=False):
        return multi.export_incremental_wants(self.repo, self.heads, wants, haves, deadline=deadline(),
                                              expected_limits=self.limits, expected_tags=self.tags,
                                              negotiation_only=early)

    def verify_pack(self, pack, size, wanted, *, common=(), name):
        # Seed an independent stock repo with only truly ACKed commit
        # closures. Use its strict indexer and fsck rather than our readers.
        consumer = self.root / name
        _git(self.root, "init", "--bare", "--object-format=sha1", "-b", "main", "-q", str(consumer))
        if common:
            with tempfile.TemporaryFile(dir=self.root) as original:
                _git(self.stock, "pack-objects", "--stdout", "--revs", "--window=0",
                     data=("\n".join(common) + "\n").encode("ascii"), out=original)
                original.seek(0)
                _git(consumer, "index-pack", "--strict", "--stdin", source=original)
        with closing(pack):
            self.assertEqual(pack.tell(), 0)
            header = pack.read(12)
            self.assertEqual(len(header), 12)
            magic, version, count = struct.unpack("!4sII", header)
            self.assertEqual((magic, version), (b"PACK", 2))
            self.assertEqual(pack.seek(0, 2), size)
            pack.seek(0)
            result = _git(consumer, "index-pack", "--strict", "--stdin", source=pack).split()
        index_name = "pack-" + result[-1].decode("ascii") + ".idx"
        actual = set(indexed_crcs(consumer / "objects" / "pack" / index_name))
        expected = self.objects(wanted) - (self.objects(common) if common else set())
        self.assertEqual(actual, expected)
        self.assertEqual(count, len(expected))
        for index, oid in enumerate(wanted):
            _git(consumer, "update-ref", "refs/heads/main" if index == 0 else f"refs/heads/wanted-{index}", oid)
        _git(consumer, "fsck", "--strict", "--no-dangling")
        return actual

    def test_merge_second_parent_and_one_certified_ack_produces_exact_set(self):
        pack, size, common = self.export((self.main,), (self.aux, self.unknown, self.side, self.base))
        self.assertEqual(common, (self.side,))
        actual = self.verify_pack(pack, size, (self.main,), common=common, name="merge-verified")
        self.assertIn(self.main, actual)
        self.assertIn(self.main_parent, actual)
        self.assertNotIn(self.side, actual)
        self.assertNotIn(self.shared_tree, actual)
        self.assertNotIn(self.shared_blob, actual)

    def test_cross_ref_ack_shared_tree_can_be_omitted_but_not_unrelated_members(self):
        self.assertNotIn(self.aux, self.objects((self.main,)))
        self.assertIn(self.shared_tree, self.objects((self.aux,)))
        self.assertIn(self.shared_tree, self.objects((self.main,)))

        pack, size, common = self.export((self.main,), (self.unknown, self.aux))
        self.assertEqual(common, (self.aux,))
        actual = self.verify_pack(pack, size, (self.main,), common=common, name="cross-ref")
        self.assertNotIn(self.shared_tree, actual)
        self.assertNotIn(self.shared_blob, actual)
        self.assertNotIn(self.aux, actual)
        self.assertIn(self.side, actual)
        self.assertLess(size, 16 * 1024)
        legacy, full_size = multi.export_wants(self.repo, self.heads, (self.main,), deadline=deadline(),
                                               expected_limits=self.limits, expected_tags=self.tags)
        with closing(legacy):
            self.assertGreater(full_size, MIB)

    def test_weighted_cross_ref_beats_old_tag_and_early_picks_nearest_parent(self):
        # The client offers neither a useful direct nested tip nor the true
        # shared subtree OID. Its sibling commit includes bytes the old tag
        # does not; final weighting must ACK the sibling, not the old tag.
        pack, size, common = self.export((self.main,), (self.base, self.aux))
        self.assertEqual(common, (self.aux,))
        actual = self.verify_pack(pack, size, (self.main,), common=common, name="weighted-cross-ref")
        self.assertNotIn(self.shared_tree, actual)
        self.assertLess(size, 16 * 1024)
        # Both parents are one edge from the wanted merge. An older tag
        # offered first cannot outrank either, and client order breaks ties.
        for first, second in ((self.side, self.main_parent), (self.main_parent, self.side)):
            offers = (self.base, first, second)
            self.assertEqual(self.export((self.main,), offers, early=True), (None, 0, (first,)))

        # A stock client may offer only the new main and an old tag while
        # fetching a nested branch forked from main's prior commit. Early
        # must see that main contains the nearer common ancestor, even
        # though the newer main commit itself is not a wanted ancestor.
        _git(self.stock, "switch", "-c", "review/nested", self.main_parent)
        (self.stock / "nested.txt").write_bytes(b"nested branch-only change\n")
        nested = self.commit("nested branch forked from the previous main tip")
        self.publish("review/nested", nested)
        self.heads, self.tags = tags.ref_inventory(self.repo, deadline=deadline())
        self.assertNotIn(self.main, self.objects((nested,)))
        self.assertIn(self.main_parent, self.objects((nested,)))
        self.assertEqual(self.export((nested,), (self.base, self.main), early=True), (None, 0, (self.main,)))
        pack, size, common = self.export((nested,), (self.base, self.main))
        self.assertEqual(common, (self.main,))
        self.assertEqual(len(self.verify_pack(pack, size, (nested,), common=common, name="nested-sibling")), 3)

    def test_unknown_retained_commit_and_blob_haves_fall_back_to_full(self):
        # Retained orphan is a real commit and shared_blob is reachable.
        # Neither can be certified as a have; an unrelated hash is equivalent.
        haves = (self.unknown, self.orphan, self.shared_blob, self.shared_tree)
        pack, size, common = self.export((self.main, self.aux), haves)
        self.assertEqual(common, ())
        actual = self.verify_pack(pack, size, (self.main, self.aux), name="full-fallback")
        self.assertIn(self.shared_blob, actual)
        self.assertNotIn(self.orphan, actual)
        self.assertGreater(size, MIB)
        with self.assertRaisesRegex(graph.GraphError, "advertised"):
            self.export((self.orphan,), (self.main,))
        with self.assertRaisesRegex(graph.GraphError, "haves"):
            self.export((self.main,), (self.unknown,) * (smart_http.MAX_HAVES + 1))

    def test_nonfinal_round_certifies_commit_links_only_and_acks_tag_target(self):
        checked = []
        inspect = objects._read_loose

        def bounded(path, expected, *, header, accept, deadline):
            def observe(kind, size):
                checked.append(kind)
                header(kind, size)
            return inspect(path, expected, header=observe, accept=accept, deadline=deadline)

        with (patch.object(graph, "_pack", side_effect=AssertionError("early round made a spool")),
              patch.object(graph, "_inventory", side_effect=AssertionError("early round scanned loose inventory")),
              patch.object(objects, "_read_loose", side_effect=bounded)):
            self.assertEqual(self.export((self.main,), (self.unknown, self.side), early=True),
                             (None, 0, (self.side,)))
            self.assertEqual(self.export((self.main,), (self.aux,), early=True), (None, 0, (self.aux,)))
            self.assertEqual(self.export((self.main,), (self.shared_blob, self.orphan), early=True), (None, 0, ()))
            self.assertEqual(self.export((self.base,), (self.base,), early=True), (None, 0, (self.base,)))
        self.assertTrue(checked)
        self.assertEqual(set(checked), {b"commit"})
        pack, size, common = self.export((self.base,), (self.base,))
        self.assertEqual((size, common), (32, (self.base,)))
        self.assertEqual(self.verify_pack(pack, size, (self.base,), common=common, name="tag-already-present"), set())

    def test_early_refs_change_and_final_tag_change_refuse_and_close_spool(self):
        original_commit = browse._commit
        moved = []

        def advance(state, oid, deadline):
            result = original_commit(state, oid, deadline)
            if not moved:
                moved.append(True)
                _git(self.repo, "update-ref", "refs/heads/" + AUX, self.base, self.aux)
            return result

        with patch.object(browse, "_commit", side_effect=advance):
            with self.assertRaisesRegex(graph.GraphError, "branch snapshot is stale"):
                self.export((self.main,), (self.side,), early=True)
        self.heads, self.tags = tags.ref_inventory(self.repo, deadline=deadline())
        pack_files = []
        real_pack = graph._pack

        def late(nodes, deadline_, **kw):
            result = real_pack(nodes, deadline_, **kw)
            pack_files.append(result[0])
            tags.create(self.repo, "late", self.side, deadline=deadline(), authorize=lambda: True)
            return result

        with patch.object(graph, "_pack", side_effect=late):
            with self.assertRaisesRegex(graph.GraphError, "tag snapshot is stale"):
                self.export((self.main,), (self.side,))
        self.assertTrue(pack_files[0].closed)


if __name__ == "__main__":
    unittest.main()
