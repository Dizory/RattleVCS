"""Official MCP clients and real Forge schema-5 routes in isolated fixtures."""
import asyncio
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import httpx
from mcp import ClientSession
from mcp.client.stdio import stdio_client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

import forge_catalogue
import forge_git as git
import forge_server
import forge_agent_http as wire
from forge_agent_domain import Domain, OP_SCOPES
from forge_agent_identity import issue, revoke
from forge_discussions import DiscussionStore
from test_forge_git import git as rg, commit


class WireTests(unittest.TestCase):
    def setUp(self):
        workdir = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-agent-wire-")))
        root = workdir / "forge"
        root.mkdir(mode=0o700)
        service = self.svc = forge_server.make_server(
            root, ("127.0.0.1", 0), "https://rattle.example", discussions_enabled=True)
        self.addCleanup(service.server_close)
        self.url = service.origin = "http://127.0.0.1:" + str(service.server_address[1])
        self.mcp = self.url + "/repos/paper/mcp"
        self.api = self.url + "/repos/paper/api/v1"
        db = service.store
        password = "Local synthetic test phrase for disposable wire"
        db.bootstrap("owner", password)
        db.add_user("second-owner", password, "owner")
        self.actor = db.login("owner", password)
        self.second_owner = db.login("second-owner", password)
        for slug in ("paper", "other"):
            forge_catalogue.create(root, db, slug)
        work = workdir / "work"
        work.mkdir()
        rg(work, "init", "-b", "main")
        (work / "source.txt").write_text("only reachable fixture\n")
        self.main = commit(work, "synthetic")
        rg(work, "checkout", "-b", "feature")
        (work / "source.txt").write_text("additional synthetic line\n")
        self.feature = commit(work, "synthetic feature")
        rg(work, "push", str(git.repo_path(root, "paper")), "main", "feature")
        with db._connection(write=True) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (6,))
            self.assertIsNone(conn.execute("PRAGMA foreign_key_check").fetchone())
            entries = (
                ("agent", "paper", "forge-mcp", ("repo.read", "discussion.read", "discussion.write")),
                ("external", "paper", "forge-api", ("repo.read", "discussion.read", "discussion.write")),
                ("foreign", "other", "forge-mcp", ("repo.read",)),
                ("reader", "paper", "forge-mcp", ("repo.read",)),
                ("discussion_reader", "paper", "forge-mcp", ("discussion.read",)),
                ("discussion_writer", "paper", "forge-mcp", ("discussion.write",)),
                ("issue_reader", "paper", "forge-api", ("issue.read",)),
                ("issue_writer", "paper", "forge-api", ("issue.write",)),
                ("pr_reader", "paper", "forge-api", ("pr.read",)),
                ("pr_writer", "paper", "forge-api", ("pr.write",)),
                ("pr_merger", "paper", "forge-mcp", ("pr.merge",)),
                ("wake_consumer", "paper", "forge-mcp", ("wake.consume",)),
            )
            for attr, slug, audience, scopes in entries:
                cred = issue(conn, actor=self.actor, slug=slug, audience=audience, scopes=scopes, label=attr)
                setattr(self, attr, cred.take_token())
                setattr(self, attr + "_id", cred.principal.credential_id)
        self.cat = DiscussionStore(db).create_category("paper", actor=self.actor, name="QA", kind="qa")
        th = threading.Thread(target=service.serve_forever, kwargs={"poll_interval": .03}, daemon=True)
        th.start()
        self.addCleanup(lambda: (service.shutdown(), th.join(2)))

    @staticmethod
    def _headers(token, *, mcp=False, **extra):
        value = {"Authorization": "Bearer " + token, **extra}
        if mcp:
            value.update({"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": wire.VERSION})
        return value

    def _rpc(self, client, token, method, params=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        return client.post(self.mcp, headers=self._headers(token, mcp=True), json=body)

    async def session(self, client):
        init = await client.initialize()
        self.assertEqual(init.protocolVersion, wire.VERSION)
        names = {x.name for x in (await client.list_tools()).tools}
        self.assertIn("repo_browse", names)
        branches = await client.call_tool("repo_branches", {})
        self.assertFalse(branches.isError, branches.content)
        oid = branches.structuredContent["branches"]["main"]
        view = await client.call_tool("repo_browse", {
            "section": "file", "branch": "main", "path": "source.txt", "expected_tip": oid,
        })
        self.assertFalse(view.isError, view.content)
        self.assertEqual(view.structuredContent["text"], "only reachable fixture\n")
        for path in ("../source.txt", "/etc/passwd"):
            self.assertTrue((await client.call_tool("repo_browse", {"section": "file", "path": path})).isError)

    def test_wire_sdk_real_push_topic_and_negative(self):
        async def run():
            async with httpx.AsyncClient(headers=self._headers(self.agent), trust_env=False) as hc:
                async with streamable_http_client(self.mcp, http_client=hc) as (r, w, _):
                    async with ClientSession(r, w) as c:
                        await self.session(c)
                        res = await c.call_tool("discussion_create", {
                            "category_number": 1, "title": "Test thread", "body": "Синтетическое обсуждение",
                        })
                        self.assertFalse(res.isError, res.content)
                        self.assertEqual(res.structuredContent["number"], 1)
            async with httpx.AsyncClient(headers=self._headers(self.reader), trust_env=False) as hc:
                async with streamable_http_client(self.mcp, http_client=hc) as (r, w, _):
                    async with ClientSession(r, w) as c:
                        await c.initialize()
                        self.assertNotIn("discussion_create", {t.name for t in (await c.list_tools()).tools})
                        denied = await c.call_tool("discussion_create",
                                                   {"category_number": 1, "title": "x", "body": "x"})
                        self.assertTrue(denied.isError)
        asyncio.run(run())
        with httpx.Client(trust_env=False) as c:
            r = c.post(self.api + "/discussion_reply", json={"number": 1, "body": "answer"},
                       headers=self._headers(self.external))
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["author"], "agent:" + self.external_id)
            self.assertEqual(c.get(self.api, headers=self._headers(
                self.external, Origin="http://elsewhere.invalid")).status_code, 403)

    def test_stdio_sdk_native(self):
        async def run():
            p = StdioServerParameters(
                command=sys.executable, args=["-B", str(Path(__file__).with_name("forge_agent_stdio.py"))],
                env={"RATTLE_MCP_URL": self.mcp, "RATTLE_MCP_TOKEN": self.agent, "RATTLE_TEST_LOOPBACK": "1"})
            async with stdio_client(p) as (r, w):
                async with ClientSession(r, w) as c:
                    await self.session(c)
        asyncio.run(run())

    def test_independent_minimum_scopes_live_issuer_and_private_masking(self):
        self.assertEqual(OP_SCOPES, {name: field[0] for name, field in wire.FIELDS.items()})
        with httpx.Client(trust_env=False) as client:
            for cred, names in (
                    (self.discussion_reader, {"discussion_list", "discussion_get"}),
                    (self.discussion_writer, {"discussion_create", "discussion_reply", "discussion_answer"}),
                    (self.wake_consumer, {"wake_claim", "wake_status", "wake_finish"}),
                    (self.pr_merger, set())):
                discovery = self._rpc(client, cred, "tools/list")
                self.assertEqual(discovery.status_code, 200)
                self.assertEqual({tool["name"] for tool in discovery.json()["result"]["tools"]}, names)
                denied = self._rpc(client, cred, "tools/call", {"name": "repo_branches", "arguments": {}})
                self.assertTrue(denied.json()["result"]["isError"])
            for cred, name, args in (
                    (self.discussion_reader, "discussion_list", {}),
                    (self.discussion_writer, "discussion_create",
                     {"category_number": 1, "title": "Minimum scope", "body": "synthetic"}),
                    (self.wake_consumer, "wake_claim", {})):
                reply = self._rpc(client, cred, "tools/call", {"name": name, "arguments": args}).json()["result"]
                self.assertFalse(reply["isError"], reply)
            denied = self._rpc(client, self.discussion_writer, "tools/call",
                               {"name": "discussion_list", "arguments": {}})
            self.assertTrue(denied.json()["result"]["isError"])
            self.assertEqual(client.get(self.api, headers=self._headers(self.issue_reader)).status_code, 403)

            for prefix, reader, writer, create, payload in (
                    ("issue", self.issue_reader, self.issue_writer, "issue_create",
                     {"title": "Fixture issue", "body": "synthetic"}),
                    ("pr", self.pr_reader, self.pr_writer, "pr_open",
                     {"title": "Fixture PR", "body": "synthetic", "source": "feature", "target": "main",
                      "expected_source": self.feature, "expected_target": self.main})):
                listed = client.post(self.api + "/" + prefix + "_list", json={}, headers=self._headers(reader))
                self.assertEqual(listed.status_code, 200, listed.text)
                self.assertEqual(client.post(self.api + "/" + create, json=payload,
                                             headers=self._headers(reader)).status_code, 403)
                made = client.post(self.api + "/" + create, json=payload, headers=self._headers(writer))
                self.assertEqual(made.status_code, 200, made.text)
                self.assertEqual(made.json()["number"], 1)
                self.assertEqual(client.post(self.api + "/" + prefix + "_list", json={},
                                             headers=self._headers(writer)).status_code, 403)
            masked = self._rpc(client, self.foreign, "tools/list")
            missing = client.post(self.url + "/repos/missing/mcp",
                                  headers=self._headers(self.discussion_reader, mcp=True), json={})
            wrong_audience = self._rpc(client, self.issue_reader, "tools/list")
            for reply in (masked, missing, wrong_audience):
                self.assertEqual((reply.status_code, reply.json(), reply.headers["www-authenticate"]),
                                 (401, {"error": "authentication required"}, "Bearer"))
            with self.svc.store._connection(write=True) as conn:
                self.assertTrue(revoke(conn, actor=self.actor, slug="paper",
                                       credential_id=self.discussion_reader_id))
            stale = self._rpc(client, self.discussion_reader, "tools/list")
            self.assertEqual((stale.status_code, stale.json()), (401, masked.json()))
            self.svc.store.set_role("owner", "writer", actor=self.second_owner)
            stale = self._rpc(client, self.discussion_writer, "tools/list")
            self.assertEqual((stale.status_code, stale.json()), (401, masked.json()))

    def test_direct_handler_bounded_request_payload_and_headers(self):
        headers = self._headers(self.discussion_reader, mcp=True, **{"Content-Type": "application/json"})
        valid = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
        with httpx.Client(trust_env=False) as client:
            self.assertEqual(client.post(self.mcp, headers=headers, content=valid).status_code, 200)
            for label, raw, expected in (
                    ("length", b" " * (wire.MAX + 1), 413),
                    ("depth", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"nested":'
                     + b"[" * 18 + b"0" + b"]" * 18 + b"}}", 400),
                    ("surrogate", br'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"text":"\ud800"}}', 400),
                    ("too many members", b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"list":['
                     + b"0," * 2048 + b"0]}}", 400)):
                with self.subTest(case=label):
                    reply = client.post(self.mcp, headers=headers, content=raw)
                    self.assertEqual(reply.status_code, expected)
                    self.assertEqual(reply.headers["cache-control"], "no-store")
                    self.assertLess(len(reply.content), 256)
            large_header = client.post(self.mcp, content=valid,
                                       headers={**headers, "X-Fixture-Header": "a" * 16400})
            self.assertEqual(large_header.status_code, 431)
            duplicate_origin = client.post(self.mcp, content=valid, headers=[
                *headers.items(), ("Origin", self.url), ("Origin", self.url),
            ])
            self.assertEqual(duplicate_origin.status_code, 403)
            allowed = client.post(self.mcp, headers={**headers, "Origin": self.url}, content=valid)
            self.assertEqual(allowed.status_code, 200)

    def test_direct_handler_bounded_responses_report_reads_and_committed_writes_distinctly(self):
        real_call = Domain.call

        def exaggerated(domain, op, token, audience, **args):
            result = real_call(domain, op, token, audience, **args)
            # Inject excess synthetic output after each real scoped operation.
            return {**result, "fixture": "x" * (wire.MAX_REPLY + 1)}

        with httpx.Client(trust_env=False) as client, patch.object(Domain, "call", exaggerated):
            read = client.post(self.api + "/issue_list", headers=self._headers(self.issue_reader), json={})
            self.assertEqual(read.status_code, 422)
            self.assertIn("smaller", read.json()["error"])
            mcp_read = self._rpc(client, self.discussion_reader, "tools/call",
                                 {"name": "discussion_list", "arguments": {}}).json()["result"]
            self.assertTrue(mcp_read["isError"])
            self.assertIn("smaller", mcp_read["content"][0]["text"].lower())
            write = client.post(self.api + "/issue_create", headers=self._headers(self.issue_writer),
                                json={"title": "Persisted issue", "body": "synthetic"})
            self.assertEqual(write.status_code, 200)
            self.assertEqual(write.json(), {"operation_completed": True, "result_omitted": "response limit"})
            mcp_write = self._rpc(client, self.discussion_writer, "tools/call", {
                "name": "discussion_create",
                "arguments": {"title": "Persisted discussion", "body": "synthetic", "category_number": 1},
            }).json()["result"]
            self.assertFalse(mcp_write["isError"])
            self.assertEqual(mcp_write["structuredContent"], write.json())
        with self.svc.store._connection(snapshot=True) as conn:
            self.assertEqual(conn.execute("SELECT title FROM issues WHERE slug='paper'").fetchall(),
                             [("Persisted issue",)])
            self.assertEqual(conn.execute("SELECT title FROM discussion_topics WHERE slug='paper'").fetchall(),
                             [("Persisted discussion",)])


if __name__ == "__main__":
    unittest.main()
