"""Offline native HTTP and ASGI wire checks: localhost socketpair only, no listener.

    python3 -B -m unittest -v test_forge_wake_routes
"""
import asyncio
from email.parser import BytesParser
import json
from pathlib import Path
import socket
import tempfile
from threading import Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import forge_agent_identity as identity
import forge_auth as auth
import forge_events as events
from forge_server import Handler
import forge_wake_routes as routes


ORIGIN = "https://forge.example.test"
HOST = "forge.example.test"
SLUG = "alpha"
OTHER = "other"
PASSWORD = "local disposable wake wire fixture password"


class WireTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-wake-wire-")))
        self.store = auth.Store(self.home/"auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", PASSWORD)
            self.store.add_user("reader", PASSWORD, "reader")
            self.owner = self.store.login("owner", PASSWORD)
            self.reader = self.store.login("reader", PASSWORD)
        for slug in (SLUG, OTHER):
            self.store.register_repo(slug)
        self.store.grant(SLUG, "reader", "viewer")
        with self.store._connection(write=True) as db:
            if auth._SCHEMA_VERSION == 4:
                for stmt in identity.AGENT_SCHEMA_SQL+events.EVENT_SCHEMA_SQL:
                    db.execute(stmt)
            provisioned = identity.issue(db, slug=SLUG, actor=self.owner, audience="forge-api",
                                         scopes=("wake.consume",), label="Offline runner")
            viewer = identity.issue(db, slug=SLUG, actor=self.owner, audience="forge-api",
                                     scopes=("repo.read",), label="Read only")
        self.agent = provisioned.principal.credential_id, provisioned.take_token()
        self.viewer = viewer.principal.credential_id, viewer.take_token()
        self.fake_server = SimpleNamespace(store=self.store, origin=ORIGIN, wake_enabled=True)

    def publish(self, *, slug=SLUG, issue=1):
        with self.store._connection(write=True) as conn:
            return events.emit(conn, slug=slug, kind="issue.opened", actor="reader",
                               entity=f"issue:{issue}", payload={"issue":issue})

    def headers(self, key, *, origin=ORIGIN):
        if type(key) is tuple:
            return [("Origin", origin), ("Cookie", "__Host-rvsession="+key[0]), ("X-RV-CSRF", key[1])]
        return [("Authorization", "Bearer "+key)]

    def http(self, action, data=None, *, authz=None, slug=SLUG, method="POST", host=HOST, raw=None, extra=()):
        """Send a literal HTTP request to the actual inherited Forge handler."""
        class Live(Handler):
            def do_POST(self):
                return routes.serve(self, routes.ROUTE.fullmatch(self.path))
            do_GET = do_POST

        path = f"/repos/{slug}/api/v1/wake/{action}"
        data = {} if data is None else data
        raw = json.dumps(data).encode("ascii") if raw is None else raw
        fields = [("Host",host),("Content-Type","application/json"),("Content-Length",str(len(raw)))]
        if authz is not None:
            fields += self.headers(authz)
        fields += list(extra)
        head = (f"{method} {path} HTTP/1.1\r\n" + "".join(f"{key}: {value}\r\n" for key,value in fields)
                + "\r\n").encode("ascii")
        client, server = socket.socketpair()
        client.settimeout(4)
        server.settimeout(4)
        failures = []
        def run():
            try:
                with server:
                    Live(server, ("local", 1), self.fake_server)
            except Exception as exc:
                failures.append(exc)
        worker = Thread(target=run, daemon=True)
        worker.start()
        with client:
            client.sendall(head+raw)
            client.shutdown(socket.SHUT_WR)
            output = b""
            while len(output) < 32768:
                block = client.recv(4096)
                if not block:
                    break
                output += block
        worker.join(timeout=4)
        self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [])
        head, body = output.split(b"\r\n\r\n", 1)
        status, headers = head.split(b"\r\n", 1)
        decoded = BytesParser().parsebytes(headers+b"\r\n\r\n")
        self.assertEqual(decoded["Cache-Control"], "no-store")
        self.assertEqual(int(decoded["Content-Length"]), len(body))
        return int(status.split()[1]), json.loads(body), decoded

    def subscribe(self, *, actor=None):
        code, result, _ = self.http("admin/subscriptions/create",
                                   {"agent_id":self.agent[0],"kinds":["issue.opened"]},
                                   authz=self.owner if actor is None else actor)
        self.assertEqual(code, 200)
        return result["subscription_id"]

    def pick(self, **kw):
        return self.http("claim", {"agent_id":self.agent[0],**kw}, authz=self.agent[1])

    def test_native_wire_fake_runner_crash_reconnect_and_idempotent_ack(self):
        self.subscribe()
        event_id = self.publish(issue=22)
        now = int(time.time())
        with patch.object(events.time, "time", return_value=now):
            code, first, _ = self.pick(lease_seconds=5)
        self.assertEqual(code, 200)
        first = first["job"]
        self.assertEqual(first["wake"],
                         {"event_id":event_id,"slug":SLUG,"kind":"issue.opened","entity":"issue:22"})
        if auth._SCHEMA_VERSION >= 5:
            self.fake_server = SimpleNamespace(store=auth.Store(self.home/"auth"), origin=ORIGIN, wake_enabled=True)
        with patch.object(events.time, "time", return_value=now+5):
            code, second, _ = self.pick()
            self.assertEqual(code, 200)
            second = second["job"]
            self.assertEqual((second["job_id"],second["attempt"],second["wake"]),
                             (first["job_id"],2,first["wake"]))
            self.assertNotEqual(second["lease_token"], first["lease_token"])
            state_args = {"agent_id":self.agent[0],"job_id":second["job_id"]}
            _, status, _ = self.http("status", state_args, authz=self.agent[1])
            self.assertEqual(status["state"], "leased")
            self.assertNotIn("lease_token", status)
            finish = {**state_args,"outcome":"completed"}
            self.assertEqual(self.http("finish", {**finish,"lease_token":first["lease_token"]}, authz=self.agent[1])[0],409)
            self.assertEqual(self.http("finish", {**finish,"lease_token":second["lease_token"]}, authz=self.agent[1])[:2],
                             (200,{"state":"completed"}))
            self.assertEqual(self.http("finish", {**finish,"lease_token":second["lease_token"]}, authz=self.agent[1])[:2],
                             (200,{"state":"completed"}))
        self.assertEqual(self.pick()[:2], (200,{"job":None}))

    def test_native_routes_owner_csrf_cancel_revocation_and_exact_repo(self):
        params = {"agent_id":self.agent[0],"kinds":["issue.opened"]}
        self.assertEqual(self.http("admin/subscriptions/create", params, authz=self.reader)[0],403)
        self.assertEqual(self.http("admin/subscriptions/create", params, authz=self.agent[1])[0],403)
        self.assertEqual(self.http("admin/subscriptions/create", params, authz=(self.owner[0],"A"*43))[0],403)
        self.assertEqual(self.http("admin/subscriptions/create", params, authz=self.owner, slug=OTHER)[0],403)
        sid = self.subscribe()
        event_id = self.publish()
        self.publish(slug=OTHER)
        self.assertEqual(self.http("claim", {"agent_id":self.agent[0]}, authz=self.agent[1], slug=OTHER)[0],403)
        self.assertEqual(self.http("claim", {"agent_id":self.viewer[0]}, authz=self.viewer[1])[0],403)
        c = self.pick()[1]["job"]
        self.assertEqual(c["wake"]["event_id"],event_id)
        jid = c["job_id"]
        self.assertEqual(self.http("admin/jobs/cancel", {"job_id":jid}, authz=self.owner)[:2],(200,{"state":"cancelled"}))
        self.assertEqual(self.http("status", {"agent_id":self.agent[0],"job_id":jid}, authz=self.agent[1])[1]["state"],"cancelled")
        self.assertEqual(self.http("admin/subscriptions/cancel", {"subscription_id":sid}, authz=self.owner)[:2],
                         (200,{"cancelled":True}))
        self.publish(issue=2)
        self.assertEqual(self.pick()[:2], (200,{"job":None}))
        with self.store._connection(write=True) as conn:
            identity.revoke(conn, actor=self.owner, slug=SLUG, credential_id=self.agent[0])
        self.assertEqual(self.pick()[0],403)

    def test_limits_strict_origin_headers_body_flag_and_never_any_execution_route(self):
        base = {"agent_id":self.agent[0]}
        for kwargs, expected in (
                ({"host":"wrong.example.test"},403),
                ({"extra":[("Origin","https://wrong.example.test")]},403),
                ({"extra":[("Transfer-Encoding","chunked")]},415),
                ({"raw":b"x"*(routes.MAX_BODY+1)},413),
                ({"method":"GET"},405),
                ({"raw":b'{"agent_id":1,"agent_id":2}'},400),
                ({"raw":b'{"agent_id":NaN}'},400),
                ({"extra":[("Content-Length","5")]},400),
        ):
            with self.subTest(kwargs=tuple(kwargs)):
                self.assertEqual(self.http("claim", base, authz=self.agent[1], **kwargs)[0],expected)
        self.assertEqual(self.http("claim",base)[0],401)
        self.assertEqual(self.http("claim", {**base,"command":"anything"},authz=self.agent[1])[0],400)
        self.assertEqual(self.http("run",{},authz=self.agent[1])[0],404)
        self.fake_server.wake_enabled=False
        self.assertEqual(self.pick()[0],404)

    def test_native_public_subscription_catalog_matches_owner_html(self):
        from forge_wake_ui import _LABELS
        self.assertEqual(routes.SUPPORTED_SUBSCRIPTION_KINDS, frozenset(_LABELS))
        success,subscription,_=self.http("admin/subscriptions/create",{"agent_id":self.agent[0],
                             "kinds":["pr.merged"]},authz=self.owner)
        self.assertEqual(success,200)
        self.assertEqual(self.http("admin/subscriptions/cancel",
                         {"subscription_id":subscription["subscription_id"]},authz=self.owner)[:2],
                         (200,{"cancelled":True}))
        for unimplemented in ("issue.mention.created", "discussion.mention.created",
                              "pr.mention.created", "git.ref.updated"):
            with self.subTest(unimplemented=unimplemented):
                code,_,_=self.http("admin/subscriptions/create",{"agent_id":self.agent[0],
                                   "kinds":["issue.opened",unimplemented]},authz=self.owner)
                self.assertEqual(code,400)
        self.assertGreater(self.subscribe(),0)

    def test_same_dispatch_contract_on_asgi_in_process(self):
        mount = routes.application(self.store, SLUG, ORIGIN)
        async def drive():
            sent=[]
            async def receive():
                return {"type":"http.request","body":json.dumps({"agent_id":self.agent[0]}).encode(),
                        "more_body":False}
            async def send(message):
                sent.append(message)
            await mount({"type":"http","path":"/repos/alpha/api/v1/wake/claim","method":"POST",
                         "headers":[(b"host",HOST.encode()),(b"content-type",b"application/json"),
                                    (b"authorization", ("Bearer "+self.agent[1]).encode())]},receive,send)
            self.assertEqual(sent[0]["status"],200)
            self.assertEqual(json.loads(sent[1]["body"]),{"job":None})
        asyncio.run(drive())


if __name__ == "__main__":
    unittest.main()
