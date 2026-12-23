"""One-shot job checks with temporary stores; Linux mounts are simulated."""
from contextlib import closing
import fcntl
import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import yaml
import domain_boot
import forge_auth
import forge_copy_job as job
import forge_git
import forge_migrate
import pilot
import private_boot
import rv


class CopyFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        oldmask = os.umask(0o077)
        self.addCleanup(os.umask, oldmask)
        self.root = Path(temporary.name)
        self.data, self.source, self.target = (self.root / p for p in ("data010", "forge010", "forge011"))
        for path in (self.data, self.source, self.target):
            path.mkdir(mode=0o700)
        _, values = private_boot.setup(self.data)
        self.identity = values["pilot-ca.pem"]
        repo = self.data / "repo.git"
        rv.init("main", repo)
        private_boot.write(repo / pilot.MARKER, pilot.MARK)
        (self.data / pilot.LOCK).touch(mode=0o600)
        domain_boot.setup(self.data, values)
        self.db = self.source / "auth" / "auth.sqlite3"
        self.db.parent.mkdir(mode=0o700)
        kdf = patch.object(forge_auth, "_KDF_ITERATIONS", 1000)
        kdf.start()
        self.addCleanup(kdf.stop)
        self.password = "synthetic migration password"
        self.cookie = "t" * 43
        self.pat = "rvp_" + "p" * 43
        self.pat_id = "i" * 22
        now = int(time.time())
        with closing(sqlite3.connect(self.db)) as conn:
            conn.executescript(forge_auth._schema_sql(3))
            with conn:
                for name in ("owner", "writer"):
                    salt = b"a" * 16 if name == "owner" else b"b" * 16
                    conn.execute("INSERT INTO users(username,role,salt,password_digest) VALUES(?,?,?,?)",
                                 (name, name, salt, forge_auth._kdf(self.password.encode(), salt)))
                conn.execute("INSERT INTO repositories(slug) VALUES ('project')")
                conn.execute("INSERT INTO repo_grants VALUES ('project', 'writer', 'contributor')")
                conn.execute("""INSERT INTO sessions(digest,username,session_revision,csrf,expires_at)
                             VALUES (?,'writer',0,?,?)""",
                             (forge_auth._token_digest(self.cookie), "c" * 43, now+2000))
                conn.execute("""INSERT INTO personal_tokens VALUES (?, 'writer', 'project', ?,
                             'write', 'fixture', ?, ?)""",
                             (self.pat_id,forge_auth._pat_hash(self.pat),now-10,now+2000))
                for number, status in ((1, "open"), (2, "closed"), (3, "merged"), (4, "open")):
                    source_oid, target_oid = "a" * 40, "b" * 40
                    conn.execute(
                        """INSERT INTO pull_requests (slug,number,title,body,author,source,target,source_oid,target_oid,
                               status,created_at,updated_at,merged_oid,merged_by,closed_by)
                           VALUES ('project',?,'Title','Description','writer',?,'main',?,?,?,0,1,?,?,?)""",
                        (number,"topic"+str(number),source_oid,target_oid,status,
                         source_oid if status=="merged" else None,"writer" if status=="merged" else None,
                         "writer" if status=="closed" else None),
                    )
                    conn.execute("INSERT INTO pull_request_comments VALUES ('project',?,1,'writer','PR discussion',0)",(number,))
                conn.execute(
                    "INSERT INTO pull_request_merges VALUES ('project',4,'main',?,'writer',5,'blocked','12','345')",
                    ("a" * 22,),
                )
                conn.execute("INSERT INTO issues VALUES ('project',1,'Open issue','body','writer','open',1,2,NULL,NULL)")
                conn.execute("INSERT INTO issues VALUES ('project',2,'Closed issue','body','writer','closed',1,3,'owner',3)")
                conn.execute("INSERT INTO issue_comments VALUES ('project',2,1,'writer','Issue discussion',1)")
        (self.source / "repos").mkdir(mode=0o700)
        project = forge_git.create(self.source, "project")
        (project / "refs" / "heads" / "test-branch").write_text("a" * 40 + "\n")
        private_boot.write(self.source / forge_migrate.V3, forge_migrate.V3MARK)
        private_boot.write(self.source / forge_migrate.V3_ORIGIN, b"fresh-v010\n")
        (self.source / forge_migrate.LOCK).touch(mode=0o600)
        private_boot.write(self.source / forge_migrate.MARKER,
                           b"RattleVCS Forge v1\n" + hashlib.sha256(self.identity).hexdigest().encode() + b"\n")
        self.table = self.root / "mountinfo"
        self.mock_mounts()
        actual_mount = job.mount
        mount_patch = patch.object(job, "mount", side_effect=lambda p, *, readonly:
                                   actual_mount(p, readonly=readonly, table=self.table))
        self.mount = mount_patch.start()
        self.addCleanup(mount_patch.stop)

    def mock_mounts(self, *, permissions=("ro", "ro", "rw"), extra=""):
        rows = [f"{i} 1 0:25 /named {path} {mode},relatime - ext4 /dev/example rw\n"
                for i, (path, mode) in enumerate(zip((self.data,self.source,self.target),permissions), start=2)]
        self.table.write_text("".join(rows) + extra)

    def run_copy(self):
        job.run(self.data, self.source, self.target, uid=os.geteuid())

    def assert_no_destination_writes(self):
        self.assertFalse(any(self.target.iterdir()))

    def test_quiesced_pair_copies_once_and_preserves_originals(self):
        before_data, before_source = (forge_migrate.tree(path) for path in (self.data, self.source))
        self.run_copy()
        self.assertEqual(self.mount.call_count, 3)
        store = forge_auth.Store(self.target / "auth")
        self.assertEqual(store.repos(), ["project"])
        self.assertEqual(store.users(), [{"username": "owner", "role": "owner"},
                                         {"username": "writer", "role": "writer"}])
        self.assertEqual(store.verify("writer", self.password), "writer")
        self.assertEqual(store.session(self.cookie), ("writer", "writer", "c" * 43))
        self.assertEqual(store.access("writer", "project"), "contributor")
        self.assertEqual(store.list_pats("writer")[0]["id"], self.pat_id)
        identity = store.authenticate_git("writer", self.pat, "project")
        self.assertTrue(store.git_access("writer", identity, "project", write=True))
        with store._connection(snapshot=True) as conn:
            states = conn.execute("SELECT number,status,merged_oid FROM pull_requests ORDER BY number").fetchall()
            self.assertEqual(states, [(1,"open",None),(2,"closed",None),(3,"merged","a"*40),(4,"open",None)])
            self.assertEqual(conn.execute("SELECT count(*) FROM pull_request_comments").fetchone(), (4,))
            self.assertEqual(conn.execute("SELECT number,status FROM issues ORDER BY number").fetchall(),
                             [(1,"open"),(2,"closed")])
            self.assertEqual(conn.execute("SELECT body FROM issue_comments").fetchone(), ("Issue discussion",))
            self.assertEqual(conn.execute("SELECT state,device,inode,result_oid FROM pull_request_merges").fetchone(),
                             ("blocked",None,None,None))
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (4,))
        self.assertEqual((self.target / "repos" / "project.git" / "refs" / "heads" / "test-branch").read_text(),
                         "a" * 40 + "\n")
        self.assertTrue((self.target / "repos" / "project.git" / "HEAD").exists())
        self.assertEqual(before_data, forge_migrate.tree(self.data))
        self.assertEqual(before_source, forge_migrate.tree(self.source))
        self.assertTrue((self.source / forge_migrate.V3).exists())
        self.assertFalse((self.source / forge_migrate.V4).exists())
        self.assertFalse((self.target / forge_migrate.V3).exists())
        self.assertTrue((self.target / forge_migrate.V4).exists())
        with self.assertRaises(ValueError):
            self.run_copy()

    def test_requires_both_app_locks_to_be_free(self):
        for path in (self.data / pilot.LOCK, self.source / forge_migrate.LOCK):
            with path.open("rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    self.run_copy()
            self.assert_no_destination_writes()

    def test_wrong_root_or_nested_mount_modes_refused(self):
        for modes in (("rw","ro","rw"), ("ro","rw","rw"), ("ro","ro","ro")):
            self.mock_mounts(permissions=modes)
            with self.assertRaises(ValueError):
                self.run_copy()
            self.assert_no_destination_writes()
        for path in (self.source, self.target / "nested"):
            self.mock_mounts(extra=f"99 1 0:39 / {path} rw - ext4 /dev/example rw\n")
            with self.assertRaises(ValueError):
                self.run_copy()
            self.assert_no_destination_writes()

    def test_bad_legacy_and_wrong_forge_identity_refused(self):
        for path in (self.data / "repo.git" / pilot.MARKER, self.source / forge_migrate.MARKER):
            before = path.read_bytes()
            path.write_bytes(b"fixture wrong marker")
            with self.assertRaises(ValueError):
                self.run_copy()
            self.assert_no_destination_writes()
            path.write_bytes(before)

    def test_refuses_any_nonempty_target_or_alias_without_copying(self):
        sentinel = self.target / "keep"
        sentinel.write_bytes(b"private test fixture")
        with self.assertRaises(ValueError):
            self.run_copy()
        self.assertEqual(sentinel.read_bytes(), b"private test fixture")
        original = forge_migrate.tree(self.source)
        with patch.object(job, "mount"):
            with self.assertRaises(ValueError):
                job.run(self.data, self.source, self.source, uid=os.geteuid())
        self.assertEqual(original, forge_migrate.tree(self.source))

    def test_unknown_database_schema_never_becomes_migrated(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("CREATE TABLE unexpected(value TEXT)")
        before = self.db.read_bytes()
        with self.assertRaises(forge_auth.StoreError):
            self.run_copy()
        self.assertEqual(self.db.read_bytes(), before)
        self.assertFalse((self.target / forge_migrate.V4).exists())

    def test_incomplete_same_version_active_schema_refused(self):
        self.run_copy()
        with closing(sqlite3.connect(self.target / "auth" / "auth.sqlite3")) as conn:
            conn.execute("DROP TABLE issue_comments")
        with self.assertRaises(forge_auth.StoreError):
            forge_auth.Store(self.target / "auth")

    def test_pending_receipt_and_stale_ref_lock_refused_before_copy(self):
        for witnessed in (False, True):
            with closing(sqlite3.connect(self.db)) as conn:
                with conn:
                    conn.execute("DELETE FROM pull_request_merges")
                    conn.execute(
                        """INSERT INTO pull_request_merges VALUES
                           ('project',1,'main',?,'writer',3,'pending',?,?)""",
                        ("a"*22,"12" if witnessed else None,"345" if witnessed else None),
                    )
            before = self.db.read_bytes()
            with self.assertRaises(forge_auth.StoreError):
                self.run_copy()
            self.assertEqual(self.db.read_bytes(), before)
            self.assert_no_destination_writes()
        with closing(sqlite3.connect(self.db)) as conn:
            with conn:
                conn.execute("DELETE FROM pull_request_merges")
        old_lock = self.source / "repos" / "project.git" / "refs" / "heads" / "test-branch.lock"
        old_lock.write_bytes(b"synthetic stale lock")
        with self.assertRaises(ValueError):
            self.run_copy()
        self.assertEqual(old_lock.read_bytes(), b"synthetic stale lock")
        self.assert_no_destination_writes()

    def test_in_place_migration_and_wrong_version_are_refused(self):
        before = self.db.read_bytes()
        with self.assertRaises(forge_auth.StoreError):
            forge_auth.Store.upgrade_v3(self.source / "auth")
        self.assertEqual(self.db.read_bytes(), before)
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("PRAGMA user_version=1")
        before = self.db.read_bytes()
        with self.assertRaises(forge_auth.StoreError):
            self.run_copy()
        self.assertEqual(self.db.read_bytes(), before)
        self.assertFalse((self.target / forge_migrate.V4).exists())


class ComposeTemplate(unittest.TestCase):
    def test_exact_private_job_compose(self):
        self.skipTest("Operator-specific Compose recipe intentionally omitted from the public source export")


if __name__ == "__main__":
    unittest.main()

# This historical job speaks the sealed schema 4 format, not a serving 0.25 DB.
def load_tests(loader, tests, pattern):
    from qa_release_base import legacy_suite
    return legacy_suite(__name__, tests)
