"""Private service identity tests on disposable real Forge schema 5 storage."""
from contextlib import closing
import os
from pathlib import Path
import pickle
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
APP = Path(os.environ.get("RV_TEST_FORGE_APP", str(HERE / "fixtures" / "releases" / "0.24"))).resolve()
if str(APP) not in sys.path:
    sys.path.append(str(APP))  # lab modules win; real Forge source is read-only
import forge_auth as auth
import forge_agent_identity as agent


TEST_PASSWORD = "Local disposable service identity fixture password"
T0 = 1_786_000_000


class ServiceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-agent-identity-fixture-")))
        self.store = auth.Store(self.home/"auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", TEST_PASSWORD)
            self.store.add_user("another-owner", TEST_PASSWORD, "owner")
            self.store.add_user("writer", TEST_PASSWORD, "writer")
            self.store.add_user("reader", TEST_PASSWORD, "reader")
            self.actors = {name: self._login(name) for name in ("owner", "another-owner", "writer", "reader")}
        for slug in ("alpha", "other"):
            self.store.register_repo(slug)
        self.store.grant("alpha", "writer", "contributor")
        self.store.grant("alpha", "reader", "viewer")
        with self.store._connection(write=True) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (5,))
            self.assertEqual(conn.execute("SELECT name FROM sqlite_master WHERE name='agent_credentials'").fetchone(),
                             ("agent_credentials",))
            self.assertEqual(conn.execute("SELECT count(*) FROM agent_credentials").fetchone(), (0,))
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])

    def _login(self, name):
        token, csrf = self.store.login(name, TEST_PASSWORD)
        return token, csrf

    def _issue(self, *, actor=None, slug="alpha", audience="forge-api", scopes=("repo.read",), days=30, label="Local checks"):
        actor = self.actors["owner"] if actor is None else actor
        with self.store._connection(write=True) as conn:
            result = agent.issue(conn, actor=actor, audience=audience, slug=slug, scopes=scopes, days=days, label=label)
        return result

    def _authenticate(self, token, *, audience="forge-api", slug="alpha", scope="repo.read"):
        with self.store._connection(snapshot=True) as conn:
            result = agent.authenticate(conn, token, audience=audience, slug=slug, scope=scope)
        return result

    def _list(self, slug="alpha", *, actor=None):
        with self.store._connection(snapshot=True) as conn:
            return agent.list_credentials(conn, actor=self.actors["owner"] if actor is None else actor, slug=slug)

    def test_exact_repo_audience_scopes_and_agent_author_no_role(self):
        record = self._issue(scopes=("repo.read", "discussion.read"))
        token = record.take_token()
        principal = self._authenticate(token)
        self.assertEqual(principal, record.principal)
        self.assertEqual(principal.author, "agent:" + principal.credential_id)
        self.assertFalse(hasattr(principal, "role"))
        self.assertEqual(principal.audience, "forge-api")
        self.assertEqual(principal.slug, "alpha")
        self.assertEqual(principal.scopes, frozenset(("repo.read", "discussion.read")))
        self.assertEqual(self._authenticate(token, scope="discussion.read"), principal)
        for kwargs in (
            {"audience":"forge-mcp"}, {"audience":"forge-ui"}, {"slug":"other"}, {"slug":"unknown"},
            {"scope":"discussion.write"}, {"scope":"discussion.moderate"}, {"scope":"agent.admin"},
            {"scope":"repo.write"}, {"scope":"webhook.emit"}, {"scope":"shell"}, {"scope":"job.claim"},
        ):
            with self.subTest(kwargs=kwargs):
                self.assertIsNone(self._authenticate(token, **kwargs))
        changed_prefix = token.replace("rva_api_", "rva_mcp_", 1)
        self.assertIsNone(self._authenticate(changed_prefix, audience="forge-mcp"))
        for candidate in (False, None, b"rva_api_invalid", "rva_api_"+"a"*43, token+"\n", token[:-1]):
            self.assertIsNone(self._authenticate(candidate))
        self.assertIsNone(self.store.authenticate_git("owner", token, "alpha"))
        mcp = self._issue(audience="forge-mcp", scopes=("discussion.moderate",))
        mcp_token = mcp.token
        self.assertEqual(self._authenticate(mcp_token, audience="forge-mcp", scope="discussion.moderate"), mcp.principal)
        for scope in ("discussion.read", "discussion.write", "repo.read"):
            self.assertIsNone(self._authenticate(mcp_token, audience="forge-mcp", scope=scope))

    def test_one_time_token_no_raw_sql_repr_serialization_or_metadata(self):
        trace = []
        with self.store._connection(write=True) as conn:
            conn.set_trace_callback(trace.append)
            issued = agent.issue(conn, actor=self.actors["owner"], slug="alpha", audience="forge-api",
                                 scopes=["repo.read"], label="Disposable agent")
        plaintext = issued.take_token()
        self.assertNotIn(plaintext, repr(issued))
        self.assertNotIn(plaintext, repr(self._list()))
        self.assertEqual(self._list()[0].label, "Disposable agent")
        self.assertNotIn(plaintext, "\n".join(trace))
        self.assertNotIn(plaintext.encode(), self.store.path.read_bytes())
        with closing(auth._sqlite(self.store.path)) as conn:
            row = conn.execute("SELECT typeof(digest),length(digest),expires_at FROM agent_credentials").fetchone()
            self.assertEqual(row, ("blob", 32, issued.principal.expires_at))
        with self.assertRaises(agent.IdentityError):
            issued.take_token()
        with self.assertRaises(TypeError):
            pickle.dumps(issued)
        with self.assertRaises(agent.IdentityError):
            self._issue(label="copy " + plaintext)

    def test_only_live_owner_session_and_real_csrf_inside_write_transaction(self):
        caller = self.actors["owner"]
        no_owner = (None, (), self.actors["writer"], self.actors["reader"],
                    (caller[0], "A"*43), ("not a session", caller[1]))
        for candidate in no_owner:
            with self.subTest(kind=type(candidate).__name__), self.store._connection(write=True) as conn:
                with self.assertRaises(auth.ActorDenied):
                    agent.issue(conn, actor=candidate, slug="alpha", audience="forge-api",
                                scopes=("repo.read",), label="Fixture owner denied")
        service = self._issue()
        raw = service.token
        with self.store._connection(write=True) as conn:
            for action in (agent.revoke,agent.rotate):
                with self.assertRaises(auth.ActorDenied):
                    action(conn, actor=(raw, caller[1]), slug="alpha", credential_id=service.principal.credential_id)
        self.store.logout(caller[0])
        with self.store._connection(write=True) as conn:
            with self.assertRaises(auth.ActorDenied):
                agent.revoke(conn, actor=caller, slug="alpha", credential_id=service.principal.credential_id)
        self.assertIsNotNone(self._authenticate(raw))  # service is not the owner's browser login

    def test_issue_transaction_mandatory_rollback_and_foreign_key_protection(self):
        with self.store._connection() as conn:
            with self.assertRaises(agent.IdentityStoreError):
                agent.issue(conn, actor=self.actors["owner"], slug="alpha", audience="forge-api",
                            scopes=("repo.read",), label="Missing tx")
        rolled = []
        with self.assertRaises(RuntimeError):
            with self.store._connection(write=True) as conn:
                rolled.append(agent.issue(conn, actor=self.actors["owner"], slug="alpha", audience="forge-api",
                                          scopes=("repo.read",), label="Roll back this issue"))
                raise RuntimeError("fixture caller fails")
        self.assertIsNone(self._authenticate(rolled[0].token))
        self.assertEqual(self._list(), ())
        with closing(auth._sqlite(self.store.path)) as conn:
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.execute("BEGIN")
            with self.assertRaises(agent.IdentityStoreError):
                agent.issue(conn, actor=self.actors["owner"], slug="alpha", audience="forge-api",
                            scopes=("repo.read",), label="Not a protected connection")

    def test_rotation_keeps_identity_changes_secret_and_revoke_is_exact_repo(self):
        record = self._issue(audience="forge-mcp", scopes=("discussion.write",), label="Discussion writer")
        old, p = record.token, record.principal
        with self.store._connection(write=True) as conn:
            self.assertFalse(agent.revoke(conn, actor=self.actors["owner"], slug="other",
                                          credential_id=p.credential_id))
            with self.assertRaises(agent.IdentityError):
                agent.rotate(conn, actor=self.actors["owner"], slug="other", credential_id=p.credential_id)
            next_ = agent.rotate(conn, actor=self.actors["another-owner"], slug="alpha",
                                 credential_id=p.credential_id, days=7)
            self.assertIsNone(agent.authenticate(conn, old, audience="forge-mcp", slug="alpha", scope="discussion.write"))
        token = next_.take_token()
        self.assertNotEqual(token, old)
        self.assertEqual(next_.principal.credential_id, p.credential_id)
        self.assertEqual(next_.principal.author, p.author)
        self.assertEqual(next_.principal.generation, p.generation+1)
        self.assertEqual(next_.principal.scopes,p.scopes)
        self.assertEqual(self._list()[0].issued_by, "another-owner")
        self.assertIsNone(self._authenticate(old, audience="forge-mcp", scope="discussion.write"))
        self.assertEqual(self._authenticate(token, audience="forge-mcp", scope="discussion.write"), next_.principal)
        with self.store._connection(write=True) as conn:
            self.assertTrue(agent.revoke(conn, actor=self.actors["owner"], slug="alpha",
                                         credential_id=p.credential_id))
            self.assertFalse(agent.revoke(conn, actor=self.actors["owner"], slug="alpha",
                                          credential_id=p.credential_id))
        self.assertIsNone(self._authenticate(token, audience="forge-mcp", scope="discussion.write"))

    def test_owner_demotion_repromotion_does_not_restore_and_other_owner_can_rotate(self):
        record = self._issue()
        token, pid = record.token, record.principal.credential_id
        owner = self.actors["another-owner"]
        self.store.set_role("owner", "writer", actor=owner)
        self.assertIsNone(self._authenticate(token))
        self.assertFalse(self._list(actor=owner)[0].active)
        self.store.set_role("owner", "owner", actor=owner)
        self.assertIsNone(self._authenticate(token))
        with self.store._connection(write=True) as conn:
            fresh = agent.rotate(conn, actor=owner, slug="alpha", credential_id=pid)
        self.assertIsNone(self._authenticate(token))
        self.assertEqual(self._authenticate(fresh.token), fresh.principal)

    def test_expiry_boundary_and_repository_fk_cascade(self):
        with patch.object(time, "time", return_value=T0):
            with patch.object(auth, "_KDF_ITERATIONS", 1000):
                self.actors["owner"] = self._login("owner")
            issued = self._issue(days=1)
        plaintext = issued.token
        with patch.object(time, "time", return_value=T0+86400-1):
            self.assertIsNotNone(self._authenticate(plaintext))
        with patch.object(time, "time", return_value=T0+86400):
            self.assertIsNone(self._authenticate(plaintext))
            with patch.object(auth, "_KDF_ITERATIONS", 1000):
                actor = self._login("owner")
            with self.store._connection(write=True) as conn:
                with self.assertRaises(agent.IdentityError):
                    agent.rotate(conn, actor=actor, slug="alpha", credential_id=issued.principal.credential_id)
            self.assertFalse(self._list(actor=actor)[0].active)
            other = self._issue(actor=actor, slug="other")
            token = other.token
            self.assertIsNotNone(self._authenticate(token, slug="other"))
            with self.store._connection(write=True) as conn:
                conn.execute("DELETE FROM repositories WHERE slug='other'")
                self.assertEqual(conn.execute("SELECT count(*) FROM agent_credentials WHERE slug='other'").fetchone()[0], 0)
                self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertIsNone(self._authenticate(token, slug="other"))

    def test_issue_pr_bits_exact_independent_and_sqlite_bounds(self):
        stable = {"repo.read": 1, "discussion.read": 2, "discussion.write": 4,
                  "discussion.moderate": 8, "wake.consume": 16, "issue.read": 32,
                  "issue.write": 64, "pr.read": 128, "pr.write": 256, "pr.merge": 512}
        self.assertEqual(agent.SCOPES, frozenset(stable))
        for scope, bit in stable.items():
            row = self._issue(scopes=(scope,))
            raw = row.take_token()
            with self.store._connection(snapshot=True) as conn:
                self.assertEqual(conn.execute(
                    "SELECT scope_mask FROM agent_credentials WHERE id=?",
                    (row.principal.credential_id,)).fetchone()[0], bit)
                for requested in stable:
                    with self.subTest(granted=scope, requested=requested):
                        self.assertEqual(agent.authenticate(conn, raw, audience="forge-api", slug="alpha",
                                                            scope=requested),
                                         row.principal if requested == scope else None)
        all_bits = self._issue(scopes=tuple(stable)).principal.credential_id
        with self.store._connection(write=True) as conn:
            self.assertEqual(conn.execute(
                "SELECT scope_mask FROM agent_credentials WHERE id=?", (all_bits,)).fetchone()[0], 1023)
            for invalid in (-1, 0, 1024, 2047, 1.5, "invalid"):
                with self.subTest(invalid=invalid), self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE agent_credentials SET scope_mask=? WHERE id=?", (invalid, all_bits))
            self.assertEqual(conn.execute(
                "SELECT scope_mask FROM agent_credentials WHERE id=?", (all_bits,)).fetchone()[0], 1023)

    def test_wake_scope_and_active_recipient_lookup_never_authenticate_as_bearer(self):
        record = self._issue(audience="forge-mcp", scopes=("wake.consume",))
        ident = record.principal.credential_id
        with self.store._connection(snapshot=True) as conn:
            active = agent.active_principal(conn, slug="alpha", credential_id=ident,
                                            scope="wake.consume", audience="forge-mcp")
            self.assertEqual(active, record.principal)
            for reason in ({"scope":"repo.read"}, {"scope":"discussion.read"}, {"audience":"forge-api"},
                           {"slug":"other"}, {"credential_id":"x"*22}):
                inputs = dict(slug="alpha",credential_id=ident,scope="wake.consume",audience="forge-mcp")
                self.assertIsNone(agent.active_principal(conn, **(inputs | reason)))
            self.assertIsNone(agent.authenticate(conn, active, slug="alpha",
                                                 audience="forge-mcp", scope="wake.consume"))
        self.assertEqual(self._authenticate(record.token,audience="forge-mcp",scope="wake.consume"),active)
        with self.store._connection(write=True) as conn:
            self.assertTrue(agent.revoke(conn, actor=self.actors["owner"], slug="alpha", credential_id=ident))
        with self.store._connection(snapshot=True) as conn:
            self.assertIsNone(agent.active_principal(conn, slug="alpha", credential_id=ident,
                                                      scope="wake.consume", audience="forge-mcp"))

    def test_unapproved_scope_and_bounded_inventory_without_implied_rights(self):
        for opts in ({"scope": "repo.write"}, {"scopes": []}, {"scopes":["repo.read","repo.read"]},
                     {"days": True}, {"days": 0}, {"days": 91}, {"label":"nonprint\0able"},
                     {"label":" "}, {"label":"x"*81}, {"audience":"mcp"}, {"slug":"outside"}):
            filtered = dict(opts)
            if "scope" in filtered:
                filtered["scopes"] = (filtered.pop("scope"),)
            with self.subTest(opts=filtered), self.assertRaises(agent.IdentityError):
                self._issue(**filtered)
        with patch.object(agent, "MAX_PER_REPO", 1):
            self._issue()
            with self.assertRaisesRegex(agent.IdentityError, "limit reached"):
                self._issue()
            with patch.object(agent, "MAX_TOTAL", 1):
                with self.assertRaisesRegex(agent.IdentityError, "limit reached"):
                    self._issue(slug="other")
            self._issue(slug="other")
        self.assertEqual(len(self._list()), 1)
        with self.store._connection(snapshot=True) as conn:
            with self.assertRaises(auth.ActorDenied):
                agent.list_credentials(conn, actor=self.actors["writer"], slug="alpha")


if __name__ == "__main__":
    unittest.main()
