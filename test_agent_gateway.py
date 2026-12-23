"""Loopback-only real MCP SDK client/server. No model or existing data involved."""
import asyncio, sys, os, socket, tempfile, threading, time, unittest
from pathlib import Path
import forge_auth as auth
from forge_agent_identity import issue,revoke,AGENT_SCHEMA_SQL
from forge_discussions import DISCUSSION_SCHEMA_SQL,DiscussionStore
from forge_agent_gateway import application
from forge_events import EVENT_SCHEMA_SQL
import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

class GatewayTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        s=self.s=auth.Store(Path(tmp.name)/"auth");s.bootstrap("owner","test only phrase 1234567")
        s.register_repo("paper");s.register_repo("other"); self.owner=s.login("owner","test only phrase 1234567")
        with s._connection(write=True) as db:
            assert db.execute("PRAGMA user_version").fetchone() == (6,)
            assert db.execute("SELECT 1 FROM sqlite_master WHERE name='agent_credentials'").fetchone() == (1,)
            for name,audience,slug,scope in [("manual","forge-api","paper",("repo.read","discussion.read","discussion.write")),("agent","forge-mcp","paper",("repo.read","discussion.read","discussion.write")),("limited","forge-mcp","paper",("repo.read",)),("other","forge-mcp","other",("repo.read",))]:
                item=issue(db,actor=self.owner,audience=audience,slug=slug,scopes=scope,label=name)
                setattr(self,name,item.take_token());setattr(self,name+"_id",item.principal.credential_id)
        sock=socket.socket();sock.bind(("127.0.0.1",0)); self.url="http://127.0.0.1:"+str(sock.getsockname()[1])
        self.addCleanup(sock.close)
        app=application(s,"paper",self.url,allow_loopback_http=True)
        srv=uvicorn.Server(uvicorn.Config(app,log_level="critical",access_log=False))
        thread=threading.Thread(target=srv.run,kwargs={"sockets":[sock]},daemon=True);thread.start()
        self.addCleanup(lambda:(setattr(srv,"should_exit",True),thread.join(6)))
        for _ in range(500):
            if srv.started:break
            time.sleep(.01)
        self.assertTrue(srv.started)
    def test_api(self):
        api=self.url+"/repos/paper/api/v1"
        with httpx.Client(trust_env=False) as c:
            self.assertEqual(c.get(api).status_code,401)
            self.assertEqual(c.get(api,headers={"Authorization":"Bearer "+self.agent}).status_code,401)
            headers={"Authorization":"Bearer "+self.manual}
            response=c.get(api,headers=headers)
            self.assertEqual(response.status_code,200);self.assertEqual(response.json()["actor"],"agent:"+self.manual_id)
            self.assertEqual(c.post(api+"/discussions/list",headers=headers,json={}).json()["items"],[])
            self.assertEqual(c.get(api,headers={**headers,"Origin":"https://other.invalid"}).status_code,403)
            self.assertEqual(c.get(api,headers=[("Authorization",headers["Authorization"])]*2).status_code,401)
            self.assertEqual(c.post(api+"/discussions/list",content='{"limit":1,"limit":5}',headers={**headers,"Content-Type":"application/json"}).status_code,400)
            self.assertEqual(c.post(api+"/discussions/list",headers=headers,json={"extra":"a"*40000}).status_code,413)
    async def session(self,token,fn):
        async with httpx.AsyncClient(headers={"Authorization":"Bearer "+token},trust_env=False,follow_redirects=False) as hc:
            async with streamable_http_client(self.url+"/repos/paper/mcp",http_client=hc) as (read,write,_):
                async with ClientSession(read,write) as client:
                    result=await client.initialize()
                    assert result.serverInfo.name=="RattleVCS"
                    await fn(client)
    def test_official_mcp_sdk(self):
        async def test(client):
            self.assertTrue({"repo_info","discussion_create","discussion_reply"} <= {t.name for t in (await client.list_tools()).tools})
            result=await client.call_tool("repo_info",{})
            self.assertFalse(result.isError,result.content)
            self.assertEqual(result.structuredContent["actor"],"agent:"+self.agent_id)
            result=await client.call_tool("discussion_list",{})
            self.assertFalse(result.isError);self.assertEqual(result.structuredContent["items"],[])
        asyncio.run(self.session(self.agent,test))
        async def limited(client):
            self.assertTrue((await client.call_tool("discussion_list",{})).isError)
            self.assertFalse((await client.call_tool("repo_info",{})).isError)
        asyncio.run(self.session(self.limited,limited))
        with self.s._connection(write=True) as db:revoke(db,actor=self.owner,slug="paper",credential_id=self.agent_id)
        for token in (self.agent,self.other,self.manual):
            result=httpx.post(self.url+"/repos/paper/mcp",headers={"Authorization":"Bearer "+token},json={},trust_env=False)
            self.assertEqual(result.status_code,401)
    def test_real_discussion_across_transports(self):
        cats=DiscussionStore(self.s)
        cat=cats.create_category("paper",actor=self.owner,name="Вопросы",kind="qa")
        with httpx.Client(trust_env=False,headers={"Authorization":"Bearer "+self.manual}) as api:
            r=api.post(self.url+"/repos/paper/api/v1/discussions",json={"category_number":cat["number"],"title":"Проверка","body":"Частный тест"})
            self.assertEqual(r.status_code,200,r.text);topic=r.json();self.assertEqual(topic["author"],"agent:"+self.manual_id)
            async def answer(c):
                r=await c.call_tool("discussion_get",{"number":topic["number"]})
                self.assertEqual(r.structuredContent["body"],"Частный тест")
                r=await c.call_tool("discussion_reply",{"number":topic["number"],"body":"Отдельный реальный ответ"})
                self.assertFalse(r.isError,r.content);self.assertEqual(r.structuredContent["author"],"agent:"+self.agent_id)
                return r.structuredContent["number"]
            asyncio.run(self.session(self.agent,answer))
            detail=api.post(self.url+"/repos/paper/api/v1/discussions/get",json={"number":topic["number"]}).json()
            r=api.post(self.url+"/repos/paper/api/v1/discussions/answer",json={"number":topic["number"],"reply_number":detail["replies"][0]["number"]});self.assertEqual(r.status_code,200,r.text)
            self.assertEqual(r.json()["accepted_reply"],1)
        with self.s._connection(snapshot=True) as db:
            events=db.execute("select kind,payload from forge_events order by sequence").fetchall()
            self.assertEqual([x[0] for x in events],["discussion.category.created","discussion.topic.created","discussion.reply.created","discussion.answer.changed"])
            self.assertNotIn("Частный",str(events));self.assertNotIn(self.manual,str(events))
    def test_stdio_bridge(self):
        from mcp.client.stdio import stdio_client,StdioServerParameters
        import forge_agent_stdio
        for bad in ("http://remote.invalid/repos/paper/mcp","https://user@site.invalid/repos/paper/mcp","https://site.invalid/repos/paper/mcp?token=oops"):
            with self.assertRaises(ValueError): forge_agent_stdio.target(bad,True)
        async def test():
            params=StdioServerParameters(command=sys.executable,args=["-B",str(Path(__file__).with_name("forge_agent_stdio.py"))],env={"RATTLE_MCP_URL":self.url+"/repos/paper/mcp","RATTLE_MCP_TOKEN":self.agent,"RATTLE_TEST_LOOPBACK":"1"})
            async with stdio_client(params) as (r,w):
                async with ClientSession(r,w) as c:
                    init=await c.initialize();self.assertEqual(init.serverInfo.name,"RattleVCS stdio")
                    self.assertIn("discussion_create",{v.name for v in (await c.list_tools()).tools})
                    info=await c.call_tool("repo_info",{})
                    self.assertFalse(info.isError);self.assertEqual(info.structuredContent["actor"],"agent:"+self.agent_id)
        asyncio.run(test())
if __name__=="__main__":unittest.main()
