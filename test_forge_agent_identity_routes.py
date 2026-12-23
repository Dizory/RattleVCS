"""Owner settings tests using real disposable Forge SQLite, no listener."""
from contextlib import contextmanager
from email.message import Message
import io
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import test_forge_agent_identity as identity_fixture  # add real read-only Forge source
import forge_auth as auth
import forge_agent_identity as agent
import forge_agent_identity_routes as route


ORIGIN = "https://git.example.invalid"
BASE = "/r/alpha/settings/agents"
SECRET_PATTERN = re.compile(rb'<code id="service-token">(rva_(?:api|mcp)_[A-Za-z0-9_-]{43})</code>')


class Capture:
    def __init__(self, server, method, path, *, fields=None, body=None, origin=ORIGIN, raw_path=None):
        self.server, self.command, self.path = server, method, path
        self.requestline = f"{method} {raw_path or path} HTTP/1.1"
        self.headers = Message()
        raw = body if body is not None else urlencode(fields).encode("ascii") if fields is not None else b""
        self.rfile = io.BytesIO(raw)
        if method == "POST":
            self.headers["Content-Type"] = "application/x-www-form-urlencoded"
            self.headers["Content-Length"] = str(len(raw))
            if origin is not None:
                self.headers["Origin"] = origin
        self.wfile = io.BytesIO()
        self.connection = self
        self._timeout = 8.0
        self.statuses = []
        self.response_headers = {}

    def gettimeout(self):
        return self._timeout

    def settimeout(self, value):
        self._timeout = value

    def send_response(self, code):
        self.statuses.append(code)

    def send_header(self, key, value):
        assert key.lower() not in self.response_headers
        self.response_headers[key.lower()] = value

    def end_headers(self):
        pass


class AgentRouteTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-agent-owner-ui-")))
        self.store = auth.Store(root/"auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", identity_fixture.TEST_PASSWORD)
            self.store.add_user("writer", identity_fixture.TEST_PASSWORD, "writer")
            self.store.add_user("unrelated", identity_fixture.TEST_PASSWORD, "reader")
            identities = {name: self.store.login(name, identity_fixture.TEST_PASSWORD)
                          for name in ("owner", "writer", "unrelated")}
        self.tokens = {name: pair[0] for name,pair in identities.items()}
        self.csrf = {name: pair[1] for name,pair in identities.items()}
        self.sessions = {name: self.store.session(token) for name,token in self.tokens.items()}
        for slug in ("alpha","beta"):
            self.store.register_repo(slug)
        self.store.grant("alpha","writer","contributor")
        with self.store._connection(write=True) as conn:
            assert conn.execute("PRAGMA user_version").fetchone() == (6,)
            assert conn.execute("SELECT 1 FROM sqlite_master WHERE name='agent_credentials'").fetchone() == (1,)
        from types import SimpleNamespace
        self.server = SimpleNamespace(store=self.store, origin=ORIGIN)

    def _invoke(self, method="GET", action=None, *, slug="alpha", who="owner",
                status=200, fields=None, path=None, **kw):
        base = f"/r/{slug}/settings/agents"
        handler = Capture(self.server, method, path or (base+"/"+action if action else base), fields=fields, **kw)
        result = route.serve(handler, slug, action, self.sessions.get(who), self.tokens.get(who))
        self.assertEqual((handler.statuses,result), ([status],status))
        self.assertEqual(handler.response_headers["cache-control"],"private, no-store")
        self.assertEqual(handler.response_headers["referrer-policy"],"same-origin")
        self.assertEqual(handler.response_headers["x-content-type-options"],"nosniff")
        self.assertTrue(handler.close_connection)
        if method == "HEAD":
            self.assertEqual(handler.wfile.getvalue(), b"")
        else:
            self.assertEqual(int(handler.response_headers["content-length"]),len(handler.wfile.getvalue()))
        return handler.response_headers, handler.wfile.getvalue()

    def _fields(self, *, csrf=None, **kw):
        return {"csrf": self.csrf["owner"] if csrf is None else csrf, "label": "Fixture & safety",
                "audience": "forge-mcp", "days":"3", "scope_discussion_read":"1", **kw}

    def _token(self, headers, body):
        matches = SECRET_PATTERN.findall(body)
        self.assertEqual(len(matches), 1)
        plaintext = matches[0]
        self.assertEqual(body.count(plaintext),1)
        self.assertFalse(any(plaintext in value.encode() for value in headers.values()))
        self.assertNotIn("location",headers)
        return plaintext.decode("ascii")

    def _lookup(self, token, scope="discussion.read", slug="alpha", audience="forge-mcp"):
        with self.store._connection(snapshot=True) as conn:
            return agent.authenticate(conn,token,audience=audience,slug=slug,scope=scope)

    def test_owner_only_get_head_exact_repo_forms_without_credentials(self):
        headers, body = self._invoke()
        repeated, absent = self._invoke("HEAD")
        self.assertEqual(headers, repeated)
        self.assertEqual(absent, b"")
        self.assertIn(b'action="/r/alpha/settings/agents/create"',body)
        self.assertIn(b'name="scope_repo_read"',body)
        self.assertIn(b'name="scope_discussion_moderate"',body)
        self.assertIn(b'name="scope_wake_consume"',body)
        for field in ("issue_read", "issue_write", "pr_read", "pr_write", "pr_merge"):
            self.assertIn(f'name="scope_{field}"'.encode(),body)
        self.assertIn(b'name="audience" required',body)
        self.assertNotIn(b"/r/beta/",body)
        self.assertNotIn(b"checked",body)
        self.assertNotIn(b"rva_",body)
        for who in ("writer","unrelated",None):
            _, denied = self._invoke(who=who,status=403)
            self.assertNotIn(b"/r/alpha/",denied)
            self.assertNotIn(b"credential_id",denied)

    def test_create_once_exact_permission_and_metadata_only_on_get_then_rotate_revoke(self):
        heads, one_view = self._invoke("POST","create",status=201,fields=self._fields())
        first = self._token(heads,one_view)
        principal = self._lookup(first)
        self.assertIsNotNone(principal)
        self.assertEqual(principal.scopes,frozenset({"discussion.read"}))
        for scope in ("discussion.write","discussion.moderate","wake.consume","repo.read"):
            self.assertIsNone(self._lookup(first,scope=scope))
        self.assertIsNone(self._lookup(first,slug="beta"))
        self.assertIsNone(self._lookup(first,audience="forge-api"))
        _, listing = self._invoke()
        self.assertIn(b"Fixture &amp; safety",listing)
        self.assertNotIn(first.encode(),listing)
        self.assertIn(principal.credential_id.encode(),listing)

        heads, rotated = self._invoke("POST","rotate",fields=dict(csrf=self.csrf["owner"],
                                                 credential_id=principal.credential_id,days="7"))
        second = self._token(heads,rotated)
        self.assertNotEqual(first,second)
        self.assertIsNone(self._lookup(first))
        fresh = self._lookup(second)
        self.assertEqual(fresh.author,principal.author)
        self.assertEqual(fresh.scopes,principal.scopes)
        self.assertEqual(fresh.audience,principal.audience)
        _, listing = self._invoke()
        self.assertNotIn(second.encode(),listing)
        # A valid credential ID from a different target is ignored/rejected.
        self._invoke("POST","rotate",slug="beta",status=400,fields=dict(csrf=self.csrf["owner"],
                                                 credential_id=principal.credential_id,days="3"))
        self._invoke("POST","revoke",slug="beta",status=303,fields=dict(csrf=self.csrf["owner"],
                                                 credential_id=principal.credential_id))
        self.assertIsNotNone(self._lookup(second))
        heads, body = self._invoke("POST","revoke",status=303,fields=dict(csrf=self.csrf["owner"],
                                                      credential_id=principal.credential_id))
        self.assertEqual(heads["location"],BASE)
        self.assertEqual(body,b"")
        self.assertIsNone(self._lookup(second))
        _, listing = self._invoke()
        self.assertNotIn(principal.credential_id.encode(),listing)

    def test_origin_csrf_invalid_scope_legacy_session_expiry_and_routes_deny(self):
        denied_forms = (
            ({"origin":"https://other.invalid","fields":self._fields()},403),
            ({"origin":None,"fields":self._fields()},403),
            ({"fields":self._fields(csrf=self.csrf["writer"])},403),
            ({"fields":self._fields(csrf="wrong")},403),
            ({"who":"writer","fields":self._fields(csrf=self.csrf["writer"])},403),
            ({"fields":self._fields(scope_shell="1")},400),
            ({"fields":self._fields(scope_wake_consume="no")},400),
            ({"fields":self._fields(audience="webhook")},400),
            ({"fields":self._fields(days="0")},400),
            ({"body":urlencode(self._fields()).encode()+b"&audience=forge-api"},400),
            ({"body":urlencode(self._fields()).encode()+b"&label=%GG"},400),
            ({"body":b"x=" + b"Y"*4097},400),
            ({"path":BASE+"/create?scope=repo.read","fields":self._fields()},404),
            ({"raw_path":"/"+BASE+"/create","fields":self._fields()},404),
        )
        for params,status in denied_forms:
            with self.subTest(params=tuple(params),status=status):
                _, body = self._invoke("POST","create",status=status,**params)
                self.assertIsNone(SECRET_PATTERN.search(body))
        self._invoke("GET","rotate",status=405)
        self._invoke("POST",status=405,fields=self._fields())
        self.store.logout(self.tokens["owner"])
        self._invoke(status=403)
        self._invoke("POST","create",status=403,fields=self._fields())
        with self.store._connection(snapshot=True) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM agent_credentials").fetchone()[0],0)

    def test_issue_commit_failure_never_shows_a_staged_secret_or_persists_identity(self):
        open_forge = self.store._connection
        captured = []

        @contextmanager
        def fail_commit(*args, **kwargs):
            with open_forge(*args, **kwargs) as conn:
                yield conn
                captured.append(conn.execute("SELECT count(*) FROM agent_credentials").fetchone()[0])
                raise auth.StoreError("synthetic commit failure")

        with patch.object(self.store,"_connection",side_effect=fail_commit):
            heads, body = self._invoke("POST","create",status=503,fields=self._fields())
        self.assertEqual(captured,[1])
        self.assertNotIn("location",heads)
        self.assertIsNone(SECRET_PATTERN.search(body))
        with open_forge(snapshot=True) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM agent_credentials").fetchone()[0],0)

    def test_wake_grant_in_ui_is_explicit_and_never_grants_discussion(self):
        fields=self._fields(scope_wake_consume="1")
        del fields["scope_discussion_read"]
        headers, body = self._invoke("POST","create",status=201,fields=fields)
        raw = self._token(headers,body)
        self.assertIsNone(self._lookup(raw))
        result = self._lookup(raw,scope="wake.consume")
        self.assertEqual(result.scopes,frozenset({"wake.consume"}))
        _, listed = self._invoke()
        self.assertNotIn(raw.encode(),listed)
        self.assertIn(b"wake.consume",listed)


if __name__ == "__main__":
    unittest.main()
