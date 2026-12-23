"""Offline v4->v5 fixture. Set RV_TEST_V024_ZIP and run python3 -B -m unittest -v test_schema5_volume."""
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_boot
import forge_lfs_boot
import forge_lfs_store
import forge_migrate
import schema5_volume as volume

HERE = Path(__file__).resolve().parent
SLUG = "synthetic-project"

SEED = r"""
import hashlib,io,json,os,subprocess as sp,sys
from pathlib import Path
import domain_boot,forge_auth,forge_boot,forge_catalogue,forge_issues,pilot
import forge_large_mode,forge_history_profile,forge_large_tag_profile,forge_large_tags
import forge_lfs_boot,forge_lfs_store
root=Path(sys.argv[1])
data,forge,lfs=(root/x for x in ('data','old','lfs'))
os.umask(0o077)
data.mkdir(0o700); forge.mkdir(0o700)
_,bootstrap=pilot.private_boot.setup(data)
def git(repo,*args,inp=None):
    cmd=['git']+(['--git-dir',str(repo)] if repo is not None else [])+list(args)
    env={'PATH':os.environ['PATH'],'HOME':str(root), 'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
    for variable in ('GIT_AUTHOR','GIT_COMMITTER'):
        env[variable+'_NAME']='Synthetic';env[variable+'_EMAIL']='local@example.invalid'
    return sp.run(cmd,input=inp,env=env,capture_output=True,check=True).stdout.strip().decode()
def commit(repo,text,base=None):
    blob=git(repo,'hash-object','-w','--stdin',inp=text)
    tree=git(repo,'mktree',inp=f'100644 blob {blob}\tREADME.md\n'.encode())
    return git(repo,'commit-tree',tree,*(['-p',base] if base else []),inp=b'Fixture\n')
fd=pilot.prep_repo(data,lambda p:git(None,'init','--bare','-b','main',str(p)),True)
domain_boot.setup(data,bootstrap)
legacy=commit(data/'repo.git',b'Legacy fixture\n')
git(data/'repo.git','update-ref','refs/heads/main',legacy)
lease=forge_boot.prepare(forge,bootstrap['pilot-ca.pem'])
store=forge_auth.Store(forge/'auth')
store.bootstrap('fixture-owner','synthetic owner password')
store.add_user('fixture-writer','synthetic writer password','writer')
forge_catalogue.create(forge,store,'synthetic-project')
repo=forge/'repos'/'synthetic-project.git'
store.grant('synthetic-project','fixture-writer','contributor')
actor=store.login('fixture-owner','synthetic owner password')
ident,token=store.issue_pat('fixture-writer','synthetic-project','write',1,'synthetic Git')
assert forge_issues.IssueStore(store).create('synthetic-project',actor=actor,title='Old issue',body='Old body')['number']==1
forge_large_mode.activate(repo)
forge_history_profile.enable(repo)
first=commit(repo,b'Old Forge files\n')
second=commit(repo,b'Newer Forge files\n',first)
git(repo,'update-ref','refs/heads/main',second)
git(repo,'update-ref','refs/heads/feature/work',first)
forge_large_tag_profile.enable(repo)
forge_large_tags.create(repo,'v-025-fixture',first,authorize=lambda: True,deadline=__import__('time').monotonic()+3)
oid=None
if sys.argv[2]=='lfs':
    lfs.mkdir(0o700)
    lfsroot=forge_lfs_boot.prepare(lfs,forge,'fresh')
    payload=b'Synthetic LFS storage\n'*1234
    oid=hashlib.sha256(payload).hexdigest()
    forge_lfs_store.LFSStore(lfsroot).upload('synthetic-project',oid,len(payload),io.BytesIO(payload))
(root/'evidence.json').write_text(json.dumps(dict(actor=actor,pat=token,pat_id=ident,main=second,first=first,lfs_oid=oid)))
os.close(lease);os.close(fd)
"""


def git_bare(path, *args, inp=None):
    return sp.run(["git", "--git-dir", str(path), *args], input=inp, capture_output=True, check=True).stdout.strip()


class OfflineSchema5(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() == 0:
            raise unittest.SkipTest("fixture requires non-root matching volume owner")
        assert auth._SCHEMA_VERSION == 5
        from qa_release_base import exact_schema4
        old = exact_schema4()
        holder = tempfile.TemporaryDirectory(prefix="rv025-old-")
        cls.addClassCleanup(holder.cleanup)
        cls.seeds = {}
        for profile in ("lfs", "plain"):
            root = Path(holder.name) / profile
            root.mkdir(mode=0o700)
            r = sp.run([sys.executable, "-B", "-c", SEED, str(root), profile], cwd=old,
                       env={**os.environ, "PYTHONPATH": str(old), "PYTHONDONTWRITEBYTECODE": "1"},
                       capture_output=True, timeout=100)
            if r.returncode:
                raise RuntimeError(r.stderr.decode())
            cls.seeds[profile] = root

    def roots(self, *, lfs=True):
        holder = tempfile.TemporaryDirectory(prefix="rv025-test-")
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        seed = self.seeds["lfs" if lfs else "plain"]
        for name in ("data", "old", "lfs") if lfs else ("data", "old"):
            shutil.copytree(seed / name, root / name)
        dest = root / "new"
        dest.mkdir(mode=0o700)
        key = json.loads((seed / "evidence.json").read_bytes())
        return root / "data", root / "old", dest, root / "lfs" if lfs else None, key

    def job(self, which, data, old, dest, lfs):
        pairs = [(data, True), (old, True), (dest, which != volume.copy)] + ([(lfs, True)] if lfs else [])
        roles = dict(pairs)
        which(data, old, dest, source_lfs=lfs, uid=os.geteuid(),
              mount=lambda path, *, readonly: self.assertEqual(roles[path], readonly))

    def test_exact_old_to_schema5_with_lfs_and_idle_rollback(self):
        data, old, dest, lfs, key = self.roots()
        snapshotter = volume._backup()
        before = tuple(snapshotter.tree(path) for path in (data, old, lfs))
        self.job(volume.copy, data, old, dest, lfs)
        self.assertEqual(before, tuple(snapshotter.tree(path) for path in (data, old, lfs)))
        self.assertEqual((old / "auth" / volume.NONCE).read_bytes(), (dest / "auth" / volume.NONCE).read_bytes())
        self.assertEqual((old / forge_migrate.ORIGIN).read_bytes(), (dest / forge_migrate.ORIGIN).read_bytes())
        self.assertTrue((old / forge_migrate.V4).is_file() and (dest / volume.SCHEMA5).is_file())
        self.assertFalse((dest / forge_migrate.V4).exists())
        identity = snapshotter.validate_legacy(data)
        with self.assertRaises((ValueError, auth.StoreError)):
            forge_boot.prepare(old, identity)
        lease = forge_boot.prepare(dest, identity)
        try:
            self.assertEqual(lfs / "store", forge_lfs_boot.prepare(lfs, dest, "existing"))
        finally:
            os.close(lease)
        store = auth.Store(dest / "auth")
        self.assertEqual(store.access("fixture-writer", SLUG), "contributor")
        self.assertEqual(store.session(key["actor"][0]), ("fixture-owner", "owner", key["actor"][1]))
        identity = store.authenticate_git("fixture-writer", key["pat"], SLUG)
        self.assertTrue(store.git_access("fixture-writer", identity, SLUG, True))
        with store._connection(snapshot=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (5,))
            self.assertEqual(db.execute("SELECT title,body FROM issues").fetchall(), [("Old issue", "Old body")])
        bare = dest / "repos" / (SLUG + ".git")
        for ref, target in (("refs/heads/main", "main"), ("refs/heads/feature/work", "first"),
                            ("refs/tags/v-025-fixture", "first")):
            self.assertEqual(git_bare(bare, "rev-parse", ref).decode(), key[target])
        git_bare(bare, "fsck", "--strict")
        with forge_lfs_store.LFSStore(lfs / "store").open(SLUG, key["lfs_oid"]) as (stream, size):
            self.assertGreater(size, 0)
            self.assertEqual(hashlib.sha256(stream.read()).hexdigest(), key["lfs_oid"])
        after = tuple(snapshotter.tree(path) for path in (data, old, dest, lfs))
        self.job(volume.preflight, data, old, dest, lfs)
        self.assertEqual(after, tuple(snapshotter.tree(path) for path in (data, old, dest, lfs)))

    def test_no_lfs_pair_and_missing_bound_mount_refusal(self):
        data, old, dest, _, _ = self.roots(lfs=False)
        self.job(volume.copy, data, old, dest, None)
        self.job(volume.preflight, data, old, dest, None)
        data, old, dest, lfs, _ = self.roots(lfs=True)
        with self.assertRaises(volume.Refused):
            self.job(volume.copy, data, old, dest, None)
        self.assertEqual(tuple(dest.iterdir()), ())
        self.job(volume.copy, data, old, dest, lfs)
        with self.assertRaises(volume.Refused):
            self.job(volume.preflight, data, old, dest, None)

    def test_revocation_refuses_stale_acl_rollback(self):
        data, old, dest, lfs, key = self.roots(lfs=False)
        self.job(volume.copy, data, old, dest, lfs)
        store = auth.Store(dest / "auth")
        self.assertTrue(store.revoke_pat("fixture-writer", key["pat_id"]))
        self.assertIsNone(store.authenticate_git("fixture-writer", key["pat"], SLUG))
        with self.assertRaises(volume.Diverged):
            self.job(volume.preflight, data, old, dest, lfs)

    def test_real_discussion_and_queued_wake_job_block_downgrade(self):
        from forge_agent_identity import issue
        from forge_discussions import DiscussionStore
        from forge_events import subscribe
        data, old, dest, lfs, key = self.roots(lfs=False)
        self.job(volume.copy, data, old, dest, lfs)
        store = auth.Store(dest / "auth")
        actor = tuple(key["actor"])
        with store._connection(write=True) as conn:
            agent = issue(conn, actor=actor, audience="forge-api", slug=SLUG,
                          scopes=("wake.consume",), label="Synthetic wake fixture")
            subscribe(conn, slug=SLUG, actor=actor, agent_id=agent.principal.credential_id,
                      kinds=("discussion.reply.created",), audience="forge-api")
        discussions = DiscussionStore(store)
        cat = discussions.create_category(SLUG, actor=actor, name="Synthetic discussion", kind="discussion")
        topic = discussions.create_topic(SLUG, actor=actor, category_number=cat["number"],
                                          title="Schema 5 only", body="A new topic must not disappear")
        discussions.reply(SLUG, topic["number"], "Retain the scoped comment", actor=actor)
        with store._connection(snapshot=True) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM discussion_replies").fetchone(), (1,))
            self.assertEqual(conn.execute("SELECT count(*) FROM forge_wake_jobs").fetchone(), (1,))
        with self.assertRaises(volume.Diverged):
            self.job(volume.preflight, data, old, dest, lfs)

    def test_postactivation_v5_triple_snapshot_preserves_jobs_acl_and_lfs(self):
        from forge_agent_identity import issue
        from forge_discussions import DiscussionStore
        from forge_events import subscribe
        data, old, dest, lfs, key = self.roots()
        self.job(volume.copy, data, old, dest, lfs)
        store = auth.Store(dest / "auth")
        actor = tuple(key["actor"])
        self.assertTrue(store.revoke_pat("fixture-writer", key["pat_id"]))
        with store._connection(write=True) as conn:
            agent = issue(conn, actor=actor, audience="forge-api", slug=SLUG,
                          scopes=("wake.consume",), label="Synthetic snapshot job")
            subscribe(conn, slug=SLUG, actor=actor, agent_id=agent.principal.credential_id,
                      kinds=("discussion.reply.created",), audience="forge-api")
        discussion = DiscussionStore(store)
        cat = discussion.create_category(SLUG, actor=actor, name="Comments", kind="discussion")
        topic = discussion.create_topic(SLUG, actor=actor, category_number=cat["number"],
                                        title="Current snapshot", body="A coherent stopped snapshot")
        discussion.reply(SLUG, topic["number"], "Retain the activated v5 comment", actor=actor)
        out = tuple(data.parent / n for n in ("post-data", "post-forge", "post-lfs"))
        for path in out:
            path.mkdir(mode=0o700)
        helper = volume._backup()
        source = (data, dest, lfs)
        expected = tuple(helper.tree(path) for path in source)
        roles = {**{p: True for p in source}, **{p: False for p in out}}
        volume.backup(data, dest, out[0], out[1], source_lfs=lfs, dest_lfs=out[2],
                      uid=os.geteuid(), mount=lambda path, *, readonly: self.assertEqual(roles[path], readonly))
        self.assertEqual(expected, tuple(helper.tree(p) for p in source))
        self.assertEqual(expected, tuple(helper.tree(p) for p in out))
        restored = auth.Store(out[1] / "auth")
        self.assertIsNone(restored.authenticate_git("fixture-writer", key["pat"], SLUG))
        with restored._connection(snapshot=True) as conn:
            self.assertEqual(conn.execute("SELECT body FROM discussion_replies").fetchone(),
                             ("Retain the activated v5 comment",))
            self.assertEqual(conn.execute("SELECT state FROM forge_wake_jobs").fetchone(), ("pending",))
        self.assertEqual(out[2] / "store", forge_lfs_boot.prepare(out[2], out[1], "existing"))
        with forge_lfs_store.LFSStore(out[2] / "store").open(SLUG, key["lfs_oid"]) as (stream, size):
            self.assertEqual(hashlib.sha256(stream.read()).hexdigest(), key["lfs_oid"])
        with self.assertRaises(volume.Diverged):
            self.job(volume.preflight, out[0], old, out[1], out[2])

    def test_interrupted_conversion_leaves_target_unbootable(self):
        data, old, dest, lfs, _ = self.roots(lfs=False)
        source_image = volume._backup().tree(old)
        with patch.object(auth.Store, "_upgrade_v4_offline", side_effect=RuntimeError("test marker before commit")):
            with self.assertRaises(RuntimeError):
                self.job(volume.copy, data, old, dest, lfs)
        self.assertTrue((dest / volume.COPY_GUARD).is_dir())
        self.assertEqual(volume._backup().tree(old), source_image)
        with self.assertRaises(ValueError):
            forge_boot.prepare(dest, volume._backup().validate_legacy(data))

    def test_new_git_legacy_lfs_or_old_snapshot_changes_refuse_rollback(self):
        for kind in ("forge", "legacy", "lfs", "old"):
            with self.subTest(kind=kind):
                data, old, dest, lfs, _ = self.roots()
                self.job(volume.copy, data, old, dest, lfs)
                if kind in ("forge", "legacy", "old"):
                    bare = data / "repo.git" if kind == "legacy" else (dest if kind == "forge" else old) / "repos" / (SLUG + ".git")
                    git_bare(bare, "hash-object", "-w", "--stdin", inp=b"new offline fixture bytes")
                else:
                    blob = b"new LFS bytes in the known local fixture"
                    forge_lfs_store.LFSStore(lfs / "store").upload(SLUG, hashlib.sha256(blob).hexdigest(),
                                                                   len(blob), io.BytesIO(blob))
                with self.assertRaises(volume.Diverged):
                    self.job(volume.preflight, data, old, dest, lfs)

    def test_nonempty_dest_alias_active_write_and_unknown_source_refuse(self):
        data, old, dest, lfs, _ = self.roots(lfs=False)
        with self.assertRaises(volume.Refused):
            volume.copy(data, old, old, uid=os.geteuid(), mount=lambda *_a, **_kw: None)
        blocked = dest / "private-unknown"
        blocked.write_bytes(b"fixture bytes")
        with self.assertRaises(volume.Refused):
            self.job(volume.copy, data, old, dest, lfs)
        blocked.unlink()
        with (old / forge_migrate.LOCK).open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.job(volume.copy, data, old, dest, lfs)
        self.assertEqual(tuple(dest.iterdir()), ())
        path = old / "repos" / (SLUG + ".git") / "config.lock"
        path.write_bytes(b"synthetic unpublished lock\n")
        with self.assertRaises(volume.Refused):
            self.job(volume.copy, data, old, dest, lfs)
        self.assertEqual(tuple(dest.iterdir()), ())

    def test_reject_sqlite_extra_object_without_touching_input_or_target(self):
        data, old, dest, lfs, _ = self.roots(lfs=False)
        path = old / "auth" / volume.DB
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE unexpected_table(value TEXT)")
        before = hashlib.sha256(path.read_bytes()).digest()
        with self.assertRaises(volume.Refused):
            self.job(volume.copy, data, old, dest, lfs)
        self.assertEqual(before, hashlib.sha256(path.read_bytes()).digest())
        self.assertEqual(tuple(dest.iterdir()), ())

    def test_recipes_have_read_only_inputs_and_isolated_local_images(self):
        self.skipTest("Operator-specific Compose recipe intentionally omitted from the public source export")


if __name__ == "__main__":
    unittest.main()

def load_tests(loader, tests, pattern):
    if auth._SCHEMA_VERSION == 5:
        return tests
    def old_schema_gate():
        from test_rollout027 import exact_predecessor, SHA, NAME
        source=Path(os.environ.get("RV_TEST_V026_ZIP",str(HERE.parent/NAME))).resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="rv027-historical-v5-") as temp:
            app=Path(temp)/"exact-v026"
            exact_predecessor(source,app)
            run=sp.run([sys.executable,"-B","-m","unittest","-v","test_schema5_volume"],
                       cwd=app,env={**os.environ,"PYTHONPATH":str(app)},capture_output=True,timeout=150)
        # No skips and no absent tests; preserve exact historical assertions.
        words=run.stderr.decode("utf-8","replace")
        import re
        if run.returncode or not re.search(r"Ran [1-9]\d* tests? in .*\n\nOK\s*$",words):
            raise AssertionError(words)
    return unittest.TestSuite([unittest.FunctionTestCase(old_schema_gate,
                                 description="test_schema5_volume against exact 0.26")])
