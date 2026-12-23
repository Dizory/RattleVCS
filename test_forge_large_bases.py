"""Offline Rattle/stock Git fixtures for current, authorized loose delta bases."""
from contextlib import contextmanager
import io
import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

import forge_auth
import forge_git
import forge_large_bases as bases
import forge_large_delta as delta
import forge_large_graph as graph
import forge_large_mode
import forge_large_multi as multi
import forge_large_objects as full
from test_forge_large_delta import _literal_program, _member
from test_forge_large_graph import STOCK_GIT, _deadline, _git
from test_forge_large_objects import fixture_pack


@unittest.skipUnless(STOCK_GIT, "stock Git needed to independently verify local Git fixtures")
class VerifiedBaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="rv-large-bases-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self._repo("alpha")
        self.work = self._work("source")
        self.payload = b"This ordinary synthetic Git content belongs to alpha.\n"
        self.main = self._commit(self.work, "file.txt", self.payload)
        self.blob = self._oid(self.work, "HEAD:file.txt")
        self._push(self.repo, self.work, self.main)

    def _repo(self, slug):
        repo = forge_git.create(self.root, slug)
        forge_large_mode.activate(repo)
        return repo

    def _work(self, name):
        work = self.root / name
        work.mkdir(mode=0o700)
        _git(work, "init", "--object-format=sha1", "-b", "main", "-q")
        return work

    @staticmethod
    def _commit(work, name, content):
        (work / name).write_bytes(content)
        _git(work, "add", name)
        _git(work, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "commit", "-qm", "Synthetic " + name)
        return _git(work, "rev-parse", "HEAD").decode("ascii")

    @staticmethod
    def _oid(work, rev):
        return _git(work, "rev-parse", rev).decode("ascii")

    @staticmethod
    def _object(repo, oid):
        return repo / "objects" / oid[:2] / oid[2:]

    @contextmanager
    def _staged(self, work, *rev):
        with tempfile.TemporaryDirectory(dir=self.root) as q, tempfile.TemporaryFile(mode="w+b") as incoming:
            _git(work, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=("\n".join(rev) + "\n").encode("ascii"), out=incoming)
            incoming.seek(0)
            yield full.stage_pack(incoming, Path(q), deadline=_deadline())

    def _push(self, repo, work, new, *, old=graph.ZERO, branch="main", branches=False):
        rev = (new,) if old == graph.ZERO else (new, "^" + old)
        with self._staged(work, *rev) as stage:
            if branches:
                # The receiver allows stock Git to omit already-known main
                # history, but a full stage is equally valid in these fixtures.
                multi.receive_branch(repo, branch, old, new, stage,
                                     deadline=_deadline(), authorize=lambda: True)
            else:
                graph.receive(repo, old, new, stage, deadline=_deadline(), authorize=lambda: True)

    def _scope(self, *, branches=False, authorize=lambda: True):
        return bases.verified_bases(self.repo, branches=branches, deadline=_deadline(), authorize=authorize)

    def _auth(self):
        with patch.object(forge_auth, "_KDF_ITERATIONS", 1000):
            store = forge_auth.Store(self.root / "auth")
            store.bootstrap("owner", "synthetic owner's fixture password")
            store.add_user("writer", "synthetic writer fixture password", "writer")
            store.register_repo("alpha")
            store.register_repo("beta")
            store.grant("alpha", "writer", "contributor")
            token_id, token = store.issue_pat("writer", "alpha", "write", 2, "Fixture scoped write")
            witness = store.authenticate_git("writer", token, "alpha")
        self.assertIsNotNone(witness)
        self.assertFalse(store.git_access("writer", witness, "beta", True))
        return store, token_id, lambda: store.git_access("writer", witness, "alpha", True)

    def test_exact_authorized_stock_git_blob_commit_tree_and_graph_built_once(self):
        tree = self._oid(self.work, "HEAD^{tree}")
        with patch.object(graph, "_walk", wraps=graph._walk) as walk:
            with self._scope() as lookup:
                self.assertEqual(walk.call_count, 0)
                hit = lookup(self.blob)
                self.assertEqual(walk.call_count, 1)
                self.assertEqual(hit, full.Object(self.blob, b"blob", len(self.payload),
                                                  self._object(self.repo, self.blob), 0))
                self.assertEqual(full.inspect_loose(hit.path, hit.oid, metadata=True, deadline=_deadline()),
                                 (b"blob", len(self.payload), self.payload))
                self.assertEqual(lookup(self.main).typ, b"commit")
                self.assertEqual(lookup(tree).typ, b"tree")
                self.assertEqual(lookup(self.blob), hit)
                self.assertEqual(walk.call_count, 1)
            with self.assertRaisesRegex(bases.BaseError, "scope is closed"):
                lookup(self.blob)

    def test_foreign_only_orphan_unknown_and_future_are_indistinguishable(self):
        other, foreign = self._repo("beta"), self._work("other")
        self._commit(foreign, "unused.txt", b"Retained but never authorized in alpha.\n")
        foreign_tip = self._commit(foreign, "private.txt", b"Foreign beta content.\n")
        self._push(other, foreign, foreign_tip)
        alien_only = self._oid(foreign, "HEAD:private.txt")
        orphan = self._oid(foreign, "HEAD:unused.txt")
        path = self._object(self.repo, orphan)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(self._object(other, orphan), path)
        path.chmod(0o400)
        untouched = path.stat().st_ino
        future = self._commit(self.work, "future.txt", b"Not yet pushed to alpha.\n")
        with self._scope() as lookup:
            self.assertEqual(tuple(lookup(oid) for oid in ("12"*20, alien_only, orphan, future)),
                             (None, None, None, None))
            self.assertEqual(lookup(self.blob).oid, self.blob)
        self.assertEqual(path.stat().st_ino, untouched)
        self.assertEqual(graph.tip(self.repo), self.main)

    def test_multibranch_checked_reachability_and_strict_previous_mode(self):
        _git(self.work, "switch", "-c", "fixture", self.main)
        side = self._commit(self.work, "side.txt", b"Exclusive to a named alpha branch.")
        side_blob = self._oid(self.work, "HEAD:side.txt")
        self._push(self.repo, self.work, side, branch="topic/nested", branches=True)
        self.assertEqual(multi.heads(self.repo), {"main": self.main, "topic/nested": side})
        with self.assertRaisesRegex(bases.BaseError, "scope unavailable"):
            with self._scope(branches=False):
                self.fail("main-only strict mode must not open a multi-branch graph")
        with self._scope(branches=True) as lookup:
            picked = lookup(side_blob)
            self.assertEqual(picked.path, self._object(self.repo, side_blob))
            self.assertEqual(lookup(self.blob).oid, self.blob)

        # The old/default full-only or self-contained stagers still do not
        # borrow from storage by guessing an OID in an input PACK.
        program = _literal_program(self.payload, b"new synthetic target")
        thin = fixture_pack([_member(7, bytes.fromhex(self.blob), program)])
        with tempfile.TemporaryDirectory(dir=self.root) as q:
            for stage in (full.stage_pack, delta.stage_pack):
                with self.assertRaises(full.UnsupportedDelta):
                    stage(io.BytesIO(thin), Path(q), deadline=_deadline())
                self.assertEqual(list(Path(q).iterdir()), [])

    def test_auth_checked_before_disk_and_pat_revoke_checked_after_lookup(self):
        with patch.object(graph, "_repo", side_effect=AssertionError("unauthorized repo inspected")):
            with self.assertRaises(PermissionError):
                with self._scope(authorize=lambda: False):
                    pass
        store, token_id, authorize = self._auth()
        walk = graph._walk

        def revoke_during_walk(*args, **kwargs):
            result = walk(*args, **kwargs)
            store.revoke_pat("writer", token_id)
            return result

        with patch.object(graph, "_walk", side_effect=revoke_during_walk):
            with self._scope(authorize=authorize) as lookup:
                with self.assertRaises(PermissionError):
                    lookup(self.blob)
                with self.assertRaisesRegex(bases.BaseError, "scope is closed"):
                    lookup(self.blob)
        self.assertFalse(authorize())
        self.assertEqual(graph.tip(self.repo), self.main)

    def test_revocation_at_last_candidate_check_prevents_return(self):
        store, _, authorize = self._auth()
        witness = bases._witness
        occurrences = 0

        def revoke_on_final_file_check(state, oid, compressed, deadline):
            nonlocal occurrences
            result = witness(state, oid, compressed, deadline)
            if oid == self.blob:
                occurrences += 1
                if occurrences == 2:
                    store.grant("alpha", "writer", "none")
            return result

        with patch.object(bases, "_witness", side_effect=revoke_on_final_file_check), self._scope(
                authorize=authorize) as lookup:
            with self.assertRaises(PermissionError):
                lookup(self.blob)
        self.assertEqual(occurrences, 2)

    def test_acl_rechecked_even_for_unknown_oid(self):
        store, _, authorize = self._auth()
        with self._scope(authorize=authorize) as lookup:
            self.assertEqual(lookup(self.blob).oid, self.blob)
            store.grant("alpha", "writer", "none")
            with self.assertRaises(PermissionError):
                lookup("12" * 20)

    def test_stale_tip_fails_even_before_first_base_lookup(self):
        update = self._commit(self.work, "new.txt", b"Fast-forward that invalidates the pinned main.\n")
        with self._scope() as lookup:
            self._push(self.repo, self.work, update, old=self.main)
            with self.assertRaisesRegex(bases.BaseError, "snapshot changed"):
                lookup(self.blob)
        self.assertEqual(graph.tip(self.repo), update)

    def test_additional_branch_change_invalidates_multibranch_base_scope(self):
        first = self.main
        multi.receive_branch(self.repo, "feature/a", graph.ZERO, first, {},
                             deadline=_deadline(), authorize=lambda: True)
        _git(self.work, "switch", "-c", "feature", first)
        later = self._commit(self.work, "feature.txt", b"Independent update on non-main.\n")
        with self._scope(branches=True) as lookup:
            self.assertEqual(lookup(self.blob).oid, self.blob)
            self._push(self.repo, self.work, later, old=first, branch="feature/a", branches=True)
            with self.assertRaisesRegex(bases.BaseError, "snapshot changed"):
                lookup(self.blob)
        self.assertEqual(multi.heads(self.repo), {"main": first, "feature/a": later})

    def test_candidate_replacement_and_noncanonical_oid_are_refused(self):
        victim = self._object(self.repo, self.blob)
        with self._scope() as lookup:
            record = lookup(self.blob)
            self.assertEqual(record.path, victim)
            alternate = self.root / "same-bytes-new-inode"
            shutil.copyfile(victim, alternate)
            alternate.chmod(0o400)
            os.replace(alternate, victim)
            with self.assertRaisesRegex(bases.BaseError, "Verified Git base changed") as exc:
                lookup(self.blob)
            self.assertNotIn(str(victim), str(exc.exception))
            self.assertNotIn(self.blob, str(exc.exception))
        for spelling in (self.blob.upper(), graph.ZERO, "a" * 39, "../outside"):
            with self.subTest(spelling=spelling), self._scope() as lookup:
                with self.assertRaises(bases.BaseError):
                    lookup(spelling)

    def test_root_rebinding_and_operating_system_denial_are_generic(self):
        witness = self.root / "shadow-repo"
        with self._scope() as lookup:
            moved = self.root / "prior-repo"
            self.repo.rename(moved)
            shutil.copytree(moved, self.repo)
            with self.assertRaisesRegex(bases.BaseError, "snapshot changed"):
                lookup(self.blob)
        with patch.object(graph, "_repo", side_effect=PermissionError(13, "permission fixture", str(witness))):
            with self.assertRaisesRegex(bases.BaseError, "scope unavailable") as refused:
                with self._scope():
                    pass
            self.assertNotIn(str(witness), str(refused.exception))

    def test_alternate_or_symbolic_layout_rejected_and_old_head_kept(self):
        info = self.repo / "objects" / "info" / "alternates"
        info.write_text(str(self.root / "other") + "\n")
        with self.assertRaises(bases.BaseError):
            with self._scope():
                pass
        info.unlink()
        ref = self.repo / "refs" / "heads" / "main"
        old = ref.read_bytes()
        ref.write_text("ref: refs/heads/another\n")
        with self.assertRaises(bases.BaseError):
            with self._scope():
                pass
        ref.write_bytes(old)
        self.assertEqual(graph.tip(self.repo), self.main)

    def test_distinct_size_attempt_and_deadline_limits_are_separate(self):
        tree = self._oid(self.work, "HEAD^{tree}")
        with patch.object(bases, "MAX_EXTERNAL_BASES", 1), self._scope() as lookup:
            self.assertEqual(lookup(self.blob), lookup(self.blob))  # repeated use not charged as new
            with self.assertRaisesRegex(bases.BaseError, "external base budget"):
                lookup(tree)
        with patch.object(bases, "MAX_EXTERNAL_BYTES", len(self.payload) - 1), self._scope() as lookup:
            with self.assertRaisesRegex(bases.BaseError, "external base budget"):
                lookup(self.blob)
        with patch.object(bases, "MAX_LOOKUPS", 2), self._scope() as lookup:
            self.assertIsNone(lookup("12"*20))
            self.assertIsNone(lookup("12"*20))
            with self.assertRaisesRegex(bases.BaseError, "lookup budget"):
                lookup(self.blob)
        with self.assertRaises(graph.GraphError):
            with bases.verified_bases(self.repo, branches=False, deadline=time.monotonic() - 0.1,
                                      authorize=lambda: True):
                pass


if __name__ == "__main__":
    unittest.main()
