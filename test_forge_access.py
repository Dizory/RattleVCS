from contextlib import closing
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_boot
import forge_migrate

PASSWORD = "simple local test secret"
WRONG = "another local test secret"
NOW = 1_800_000_000

# Exact v0.8 layout, independent from the v0.9 runtime schema.
V1_SCHEMA = """
PRAGMA application_id = 1381385799;
PRAGMA user_version = 1;
CREATE TABLE users (
    username TEXT PRIMARY KEY NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'writer', 'reader')),
    salt BLOB NOT NULL CHECK (length(salt) = 16),
    password_digest BLOB NOT NULL CHECK (length(password_digest) = 32),
    session_revision INTEGER NOT NULL DEFAULT 0 CHECK (session_revision >= 0)
);
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    digest BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    session_revision INTEGER NOT NULL,
    csrf TEXT NOT NULL CHECK (length(csrf) = 43),
    expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions(username, id);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);
CREATE TABLE repositories (slug TEXT PRIMARY KEY NOT NULL);
"""


class AccessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.addCleanup(patch.stopall)
        patch.object(auth.time, "time", return_value=NOW).start()

    def create_store(self):
        store = auth.Store(self.root / "auth")
        store.bootstrap("owner", PASSWORD)
        store.add_user("writer", PASSWORD, "writer")
        store.add_user("reader", PASSWORD, "reader")
        for slug in ("alpha", "beta"):
            store.register_repo(slug)
        return store

    def make_v1(self):
        source = self.root / "v1"
        source.mkdir(mode=0o700)
        path = source / "auth.sqlite3"
        token, csrf = "t" * 43, "c" * 43
        with closing(sqlite3.connect(path)) as conn:
            conn.executescript(V1_SCHEMA)
            with conn:
                for name in ("owner", "writer", "reader"):
                    salt = os.urandom(16)
                    conn.execute(
                        "INSERT INTO users(username,role,salt,password_digest) VALUES (?,?,?,?)",
                        (name, name, salt, auth._kdf(PASSWORD.encode(), salt)),
                    )
                conn.execute("INSERT INTO repositories(slug) VALUES ('old-repo')")
                conn.execute(
                    "INSERT INTO sessions(digest,username,session_revision,csrf,expires_at) VALUES (?,?,?,?,?)",
                    (hashlib.sha256(token.encode()).digest(), "writer", 0, csrf, NOW + 1000),
                )
        path.chmod(0o600)
        return source, token, csrf

    def test_default_deny_access_and_global_role_ceiling(self):
        s = self.create_store()
        self.assertEqual(s.visible("owner"), ["alpha", "beta"])
        self.assertEqual(s.visible("writer"), [])
        self.assertEqual(s.visible("reader"), [])
        self.assertEqual(s.visible("missing"), [])
        self.assertEqual(s.access("owner", "alpha"), "owner")
        self.assertEqual(s.access("owner", "nonexistent"), "none")
        self.assertEqual(s.access("writer", "alpha"), "none")
        s.grant("alpha", "writer", "contributor")
        s.grant("alpha", "reader", "contributor")
        self.assertEqual(s.visible("writer"), ["alpha"])
        self.assertEqual(s.visible("reader"), ["alpha"])
        self.assertEqual(s.grants("alpha"), [
            {"username": "reader", "level": "contributor"},
            {"username": "writer", "level": "contributor"},
        ])
        self.assertEqual(s.access("writer", "alpha"), "contributor")
        self.assertEqual(s.access("reader", "alpha"), "viewer")
        self.assertEqual(s.access("writer", "beta"), "none")
        s.grant("alpha", "reader", "none")
        self.assertEqual(s.visible("reader"), [])
        with self.assertRaises(auth.InputError):
            s.grant("alpha", "owner", "viewer")
        with self.assertRaises(auth.InputError):
            s.grant("not-registered", "reader", "viewer")

    def test_basic_rechecks_grant_role_and_password_before_git_use(self):
        s = self.create_store()
        identity = s.authenticate_git("writer", PASSWORD, "alpha")
        self.assertIsNotNone(identity)
        self.assertFalse(s.git_access("writer", identity, "alpha", False))
        s.grant("alpha", "writer", "viewer")
        self.assertTrue(s.git_access("writer", identity, "alpha", False))
        self.assertFalse(s.git_access("writer", identity, "alpha", True))
        s.grant("alpha", "writer", "contributor")
        self.assertTrue(s.git_access("writer", identity, "alpha", True))
        self.assertFalse(s.git_access("writer", identity, "beta", True))
        self.assertFalse(s.git_access("owner", identity, "alpha", True))
        s.grant("alpha", "writer", "none")
        self.assertFalse(s.git_access("writer", identity, "alpha", False))
        s.grant("alpha", "writer", "contributor")
        s.set_role("writer", "reader")
        self.assertFalse(s.git_access("writer", identity, "alpha", True))
        current = s.authenticate_git("writer", PASSWORD, "alpha")
        self.assertTrue(s.git_access("writer", current, "alpha", False))
        self.assertFalse(s.git_access("writer", current, "alpha", True))
        s.reset_password("writer", WRONG)
        self.assertFalse(s.git_access("writer", current, "alpha", False))

    def test_pat_scope_repo_username_digest_and_expiry(self):
        s = self.create_store()
        s.grant("alpha", "writer", "contributor")
        s.grant("alpha", "reader", "contributor")
        s.grant("beta", "writer", "contributor")
        token_id, token = s.issue_pat("writer", "alpha", "read", 1, "CI")
        write_id, write_token = s.issue_pat("writer", "alpha", "write", 90, "Build push")
        meta = {item["id"]: item for item in s.list_pats("writer")}
        self.assertEqual(meta[token_id], {
            "id": token_id, "slug": "alpha", "scope": "read", "label": "CI",
            "created_at": NOW, "expires_at": NOW + 86400,
        })
        self.assertEqual(meta[write_id]["expires_at"], NOW + 90 * 86400)
        self.assertNotIn(token, repr(meta))
        self.assertNotIn(write_token, repr(meta))
        self.assertNotIn(token.encode(), s.path.read_bytes())
        with closing(sqlite3.connect(s.path)) as conn:
            self.assertEqual(conn.execute("SELECT digest FROM personal_tokens WHERE id = ?", (token_id,)).fetchone(),
                             (hashlib.sha256(token.encode()).digest(),))
        self.assertTrue(token.startswith("rvp_"))
        read_identity = s.authenticate_git("writer", token, "alpha")
        self.assertTrue(s.git_access("writer", read_identity, "alpha", False))
        self.assertFalse(s.git_access("writer", read_identity, "alpha", True))
        write_identity = s.authenticate_git("writer", write_token, "alpha")
        self.assertTrue(s.git_access("writer", write_identity, "alpha", True))
        self.assertTrue(s.git_access("writer", write_identity, "alpha", False))
        self.assertIsNone(s.authenticate_git("writer", token, "beta"))
        self.assertIsNone(s.authenticate_git("reader", token, "alpha"))
        self.assertIsNone(s.login("writer", token))
        with self.assertRaises(auth.InputError):
            s.reset_password("writer", token)
        with self.assertRaises(auth.InputError):
            s.issue_pat("reader", "alpha", "write", 1, "Disabled by global ceiling")
        with patch.object(auth.time, "time", return_value=NOW + 86400):
            self.assertIsNone(s.authenticate_git("writer", token, "alpha"))
            self.assertFalse(s.git_access("writer", read_identity, "alpha", False))

    def test_pat_revocation_cannot_be_undone_by_regrant(self):
        s = self.create_store()
        s.grant("alpha", "writer", "contributor")
        read_id, read_token = s.issue_pat("writer", "alpha", "read", 1, "Read")
        _, write_token = s.issue_pat("writer", "alpha", "write", 1, "Write")
        read_identity = s.authenticate_git("writer", read_token, "alpha")
        write_identity = s.authenticate_git("writer", write_token, "alpha")
        self.assertFalse(s.revoke_pat("reader", read_id))
        self.assertTrue(s.git_access("writer", read_identity, "alpha", False))
        s.grant("alpha", "writer", "viewer")
        self.assertTrue(s.git_access("writer", read_identity, "alpha", False))
        self.assertFalse(s.git_access("writer", write_identity, "alpha", True))
        s.grant("alpha", "writer", "contributor")
        self.assertIsNone(s.authenticate_git("writer", write_token, "alpha"))
        self.assertTrue(s.revoke_pat("writer", read_id))
        self.assertFalse(s.git_access("writer", read_identity, "alpha", False))
        _, token = s.issue_pat("writer", "alpha", "write", 1, "Another")
        identity = s.authenticate_git("writer", token, "alpha")
        s.grant("alpha", "writer", "none")
        s.grant("alpha", "writer", "contributor")
        self.assertFalse(s.git_access("writer", identity, "alpha", True))
        self.assertEqual(s.list_pats("writer"), [])

    def test_pat_bounds_and_lifecycle(self):
        s = self.create_store()
        s.grant("alpha", "writer", "contributor")
        for bad in (0, 91, True, "12", 1.5):
            with self.assertRaises(auth.InputError):
                s.issue_pat("writer", "alpha", "write", bad, "CLI")
        for bad in ("", " ", "a" * 81, "newline\n", "surrogate\udfff"):
            with self.assertRaises(auth.InputError):
                s.issue_pat("writer", "alpha", "write", 1, bad)
        with self.assertRaises(auth.InputError):
            s.issue_pat("writer", "beta", "read", 1, "CLI")
        with patch.object(auth, "MAX_PATS_PER_USER", 1):
            _, secret = s.issue_pat("writer", "alpha", "write", 1, "Первый токен")
            with self.assertRaises(auth.InputError):
                s.issue_pat("writer", "alpha", "read", 2, "Over cap")
        s.reset_password("writer", WRONG)
        self.assertIsNone(s.authenticate_git("writer", secret, "alpha"))
        _, replacement = s.issue_pat("writer", "alpha", "read", 1, "Reset token")
        s.revoke("writer")
        self.assertIsNone(s.authenticate_git("writer", replacement, "alpha"))
        self.assertEqual(s.grants("alpha"), [])
        self.assertEqual(s.repos(), ["alpha", "beta"])
        s.add_user("writer", WRONG, "writer")
        self.assertEqual(s.list_pats("writer"), [])
        self.assertEqual(s.visible("writer"), [])

    def test_explicit_migration_preserves_accounts_repos_and_sessions_on_copy_only(self):
        old, token, csrf = self.make_v1()
        source_db = old / "auth.sqlite3"
        original = source_db.read_bytes()
        with self.assertRaises(auth.StoreError):
            auth.Store(old)
        volume = self.root / "copy"
        volume.mkdir(mode=0o700)
        copy = volume / "auth"
        copy.mkdir(mode=0o700)
        shutil.copy2(source_db, copy / "auth.sqlite3")
        auth.Store.upgrade_v1(copy)
        # Prove each historical intermediate, then convert the isolated schema 4 copy to active schema 5.
        stage = copy.parent / forge_migrate.V3_IN_PROGRESS
        stage.mkdir(mode=0o700)
        auth.Store.upgrade_v2(copy)
        stage.rmdir()
        stage = copy.parent / forge_migrate.IN_PROGRESS
        stage.mkdir(mode=0o700)
        auth.Store.upgrade_v3(copy)
        stage.rmdir()
        from schema5_volume import COPY_GUARD
        stage = copy.parent / COPY_GUARD
        stage.mkdir(mode=0o700)
        auth.Store._upgrade_v4_offline(copy)
        stage.rmdir()
        self.assertEqual(source_db.read_bytes(), original)
        migrated = auth.Store(copy)
        self.assertEqual(migrated.visible("owner"), ["old-repo"])
        self.assertEqual(migrated.visible("writer"), [])
        self.assertEqual(migrated.access("reader", "old-repo"), "none")
        self.assertEqual(migrated.grants("old-repo"), [])
        self.assertEqual(migrated.session(token), ("writer", "writer", csrf))
        self.assertEqual(migrated.verify("reader", PASSWORD), "reader")
        self.assertEqual(migrated.list_pats("owner"), [])
        with self.assertRaises(auth.StoreError):
            auth.Store.upgrade_v1(copy)
        self.assertEqual(migrated.visible("owner"), ["old-repo"])

    def test_local_cli_refuses_incomplete_upgrade_or_missing_schema_marker(self):
        prepared = self.root / "volume"
        prepared.mkdir(mode=0o700)
        fd = forge_boot.prepare(prepared, b"unit test identity")
        self.addCleanup(os.close, fd)
        self.assertEqual(auth._prepared_store(prepared).users(), [])
        guard = prepared / forge_migrate.IN_PROGRESS
        guard.mkdir(mode=0o700)
        with self.assertRaises(auth.StoreError):
            auth._prepared_store(prepared)
        guard.rmdir()
        from schema5_volume import SCHEMA5
        (prepared / SCHEMA5).unlink()
        with self.assertRaises(auth.StoreError):
            auth._prepared_store(prepared)

    def test_unknown_version_nonempty_and_linked_copies_are_refused(self):
        old, _, _ = self.make_v1()
        path = old / "auth.sqlite3"
        linkdir = self.root / "link"
        linkdir.mkdir(mode=0o700)
        os.link(path, linkdir / path.name)
        with self.assertRaises(auth.StoreError):
            auth.Store.upgrade_v1(linkdir)
        with closing(sqlite3.connect(path)) as conn:
            conn.execute("PRAGMA user_version = 77")
        (linkdir / path.name).unlink()
        with self.assertRaises(auth.StoreError):
            auth.Store.upgrade_v1(old)
        with closing(sqlite3.connect(path)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 77)
        (linkdir / "unknown").touch()
        with self.assertRaises(auth.StoreError):
            auth.Store(linkdir)
        self.assertFalse((linkdir / path.name).exists())


if __name__ == "__main__":
    unittest.main()
