"""Defensive checks for fresh/expired Web actors at SQLite write boundaries."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import forge_auth as auth
from test_forge_access import V1_SCHEMA


class LiveActorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        iterations = patch.object(auth, "_KDF_ITERATIONS", 1000)
        iterations.start()
        self.addCleanup(iterations.stop)
        self.password = "synthetic password fixture"
        self.s = auth.Store(self.root / "auth")
        self.s.bootstrap("owner", self.password)
        self.s.add_user("writer", self.password, "writer")
        self.s.register_repo("project")
        self.s.grant("project", "writer", "contributor")

    def login(self, name):
        actor = self.s.login(name, self.password)
        self.assertIsNotNone(actor)
        return actor

    def test_valid_owner_and_own_pat(self):
        owner = self.login("owner")
        self.s.add_user("reader", self.password, "reader", actor=owner)
        self.s.set_role("reader", "writer", actor=owner)
        self.s.grant("project", "reader", "contributor", actor=owner)
        writer = self.login("writer")
        token_id, _ = self.s.issue_pat("writer", "project", "write", 1, "fixture", actor=writer)
        self.assertTrue(self.s.revoke_pat("writer", token_id, actor=writer))
        self.assertEqual(self.s.access("reader", "project"), "contributor")

    def test_logout_blocks_pending_pat_mint_and_revocation(self):
        writer = self.login("writer")
        token_id, _ = self.s.issue_pat("writer", "project", "read", 1, "retained", actor=writer)
        self.s.logout(writer[0])
        with self.assertRaises(PermissionError):
            self.s.issue_pat("writer", "project", "read", 1, "fixture", actor=writer)
        with self.assertRaises(PermissionError):
            self.s.revoke_pat("writer", token_id, actor=writer)
        self.assertEqual([row["id"] for row in self.s.list_pats("writer")], [token_id])

    def test_password_reset_and_role_revision_refuse_old_actors(self):
        writer = self.login("writer")
        self.s.reset_password("writer", self.password)
        with self.assertRaises(PermissionError):
            self.s.issue_pat("writer", "project", "read", 1, "fixture", actor=writer)
        writer = self.login("writer")
        self.s.set_role("writer", "reader")
        self.assertEqual(self.s.access("writer", "project"), "viewer")
        with self.assertRaises(PermissionError):
            self.s.issue_pat("writer", "project", "read", 1, "fixture", actor=writer)
        self.assertEqual(self.s.list_pats("writer"), [])

    def assert_owner_mutations_denied(self, actor):
        with self.assertRaises(PermissionError):
            self.s.add_user("different", self.password, "reader", actor=actor)
        with self.assertRaises(PermissionError):
            self.s.set_role("writer", "reader", actor=actor)
        with self.assertRaises(PermissionError):
            self.s.grant("project", "writer", "none", actor=actor)
        self.assertEqual(self.s.access("writer", "project"), "contributor")
        self.assertNotIn("different", {row["username"] for row in self.s.users()})

    def test_stale_expired_and_non_owner_web_actors(self):
        writer = self.login("writer")
        self.assert_owner_mutations_denied(writer)
        owner = self.login("owner")
        self.assert_owner_mutations_denied((owner[0], writer[1]))
        self.s.logout(owner[0])
        self.assert_owner_mutations_denied(owner)
        with patch.object(auth.time, "time", return_value=100):
            owner = self.login("owner")
        with patch.object(auth.time, "time", return_value=100 + auth.SESSION_SECONDS + 1):
            self.assert_owner_mutations_denied(owner)

    def test_owner_session_cannot_issue_or_revoke_for_another_account(self):
        owner = self.login("owner")
        writer = self.login("writer")
        token_id, _ = self.s.issue_pat("writer", "project", "read", 1, "retained", actor=writer)
        with self.assertRaises(PermissionError):
            self.s.issue_pat("writer", "project", "read", 1, "fixture", actor=owner)
        with self.assertRaises(PermissionError):
            self.s.revoke_pat("writer", token_id, actor=owner)
        self.assertEqual([row["id"] for row in self.s.list_pats("writer")], [token_id])


class MigrationFingerprintTests(unittest.TestCase):
    def test_unknown_application_version_or_same_name_changed_schema_refused(self):
        variations = (
            V1_SCHEMA.replace("1381385799", "1800", 1),
            V1_SCHEMA.replace("user_version = 1", "user_version = 2", 1),
            V1_SCHEMA.replace("sessions_user_idx ON sessions(username, id)",
                              "sessions_user_idx ON sessions(id, username)", 1),
        )
        with tempfile.TemporaryDirectory() as temporary:
            for index, schema in enumerate(variations):
                directory = Path(temporary) / str(index)
                directory.mkdir(mode=0o700)
                db = directory / "auth.sqlite3"
                with closing(sqlite3.connect(db)) as conn:
                    conn.executescript(schema)
                db.chmod(0o600)
                before = db.read_bytes()
                with self.assertRaises(auth.StoreError):
                    auth.Store.upgrade_v1(directory)
                self.assertEqual(db.read_bytes(), before)
                self.assertEqual({entry.name for entry in directory.iterdir()}, {db.name})


if __name__ == "__main__":
    unittest.main()
