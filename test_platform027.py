"""Real official MCP SDK -> Nginx TLS -> Forge + Rattle; no real service or provider.
Run from this 0.27 checkout with rebuilt helpers with --qemu /path/to/qemu-x86_64 if desired.
"""
import argparse,asyncio,json,os,secrets,sys,tempfile
from pathlib import Path
from unittest.mock import patch
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from forge_auth import Store
import forge_agent_identity as ids
import forge_events as events
import forge_catalogue
from forge_discussions import DiscussionStore
import test_large_git014 as base
from test_forge_roundtrip import require
import private_boot

def run(app,nginx,qemu=None):
    with tempfile.TemporaryDirectory(prefix="rv025-platform-") as temp:
        t=Path(temp);root=t/"forge";root.mkdir(0o700);(root/"repos").mkdir(0o700)
        if qemu:app=base._qemu_checkout(app,t/"shadow",qemu)
        store=Store(root/"auth");pw=secrets.token_urlsafe(27);store.bootstrap("owner",pw);actor=store.login("owner",pw)
        for slug in ("paper","other"):forge_catalogue.create(root,store,slug)
        redactor=base.Redactor();redactor.account(("owner",pw))
        with store._connection(write=True) as db:
            require(db.execute("pragma user_version").fetchone()==(6,),"not schema6")
            def add(aud,slug,scope):
                item=ids.issue(db,actor=actor,slug=slug,audience=aud,scopes=scope,label="fixture")
                tok=item.take_token();redactor.secret(tok);return tok,item.principal.credential_id
            writer,wid=add("forge-mcp","paper",["repo.read","issue.read","issue.write","pr.read","pr.write","discussion.write","discussion.read"])
            runner,rid=add("forge-mcp","paper",["repo.read","wake.consume","pr.read","pr.write","discussion.read","discussion.write"])
            api,aid=add("forge-api","paper",["repo.read","discussion.read","issue.read"])
            other,_=add("forge-mcp","other",["repo.read"])
            events.subscribe(db,slug="paper",actor=actor,agent_id=rid,audience="forge-mcp",kinds=["pr.opened","pr.reply.created","discussion.reply.created"])
        DiscussionStore(store).create_category("paper",actor=actor,name="Общие вопросы",kind="qa")
        cert,key=base.certpair(t);g=base.StockGit(t,cert,redactor)
        envcode=base.APP_CHILD.replace('server.serve_forever','server.origin="https://"+__import__("private_boot").HOST\n    server.serve_forever')
        with patch.object(base,"APP_CHILD",envcode),patch.object(base,"app_options",return_value=({"discussions_enabled":True},{})),base.serve(t/"edge",root,app,nginx,cert,key,"disabled") as edge:
            work=t/"working";work.mkdir();g.cmd(work,"init","-b","main","-q")
            (work/"source.txt").write_text("untrusted sample in reachable tree\n");a=g.commit(work,"synthetic base").decode()
            g.cmd(work,"push",edge.url("paper"),"HEAD:refs/heads/main",account=("owner",pw))
            (work/"source.txt").write_text("synthetic feature B\n");b=g.commit(work,"synthetic next").decode()
            g.cmd(work,"push",edge.url("paper"),"HEAD:refs/heads/feature/b",account=("owner",pw))
            async def mcp(token,fn):
                async with httpx.AsyncClient(headers={"Authorization":"Bearer "+token},verify=edge.tls,trust_env=False,follow_redirects=False) as hc:
                    async with streamable_http_client(edge.origin+"/repos/paper/mcp",http_client=hc) as (r,w,_):
                        async with ClientSession(r,w) as c:
                            init=await c.initialize();require(init.protocolVersion=="2025-11-25","MCP negotiation")
                            return await fn(c)
            async def work1(c):
                catalog={x.name for x in (await c.list_tools()).tools};require("wake_claim" not in catalog and "pr_open" in catalog,"scoped discovery")
                async def ok(n,params):
                    data=await c.call_tool(n,params);require(not data.isError,"failed "+n);return data.structuredContent
                require((await ok("repo_branches",{}))["branches"]=={"main":a,"feature/b":b},"actual named refs")
                require((await ok("repo_browse",{"section":"file","branch":"feature/b","path":"source.txt","expected_tip":b}))["text"]=="synthetic feature B\n","Rattle file content")
                stale=await c.call_tool("pr_open",{"title":"t","body":"b","source":"feature/b","target":"main","expected_source":a,"expected_target":b});require(stale.isError,"stale PR should not open")
                require((await ok("pr_open",{"title":"Review","body":"private fixture content","source":"feature/b","target":"main","expected_source":b,"expected_target":a}))["number"]==1,"PR creation")
                require((await ok("issue_create",{"title":"Fixture issue","body":"fixture"}))["number"]==1,"issue creation")
                require((await ok("issue_comment",{"number":1,"body":"Проверено"}))["author"]=="agent:"+wid,"issue comment")
                require((await ok("discussion_create",{"category_number":1,"title":"Q","body":"Question"}))["number"]==1,"discussion create")
                require((await ok("discussion_reply",{"number":1,"body":"A"}))["number"]==1,"discussion reply")
            async def work2(c):
                async def ok(n,params):
                    response=await c.call_tool(n,params);require(not response.isError,"failed "+n);return response.structuredContent
                j=(await ok("wake_claim",{}))["job"];require(j["wake"]["kind"]=="pr.opened","expected first wake")
                require(set(j["wake"])=={"event_id","slug","kind","entity"} and j["wake"]["entity"]=="pr:1","wake leak or location")
                require((await c.call_tool("pr_comment",{"number":1,"body":"no lease"})).isError,"no lease")
                related={"wake_job_id":j["job_id"],"wake_lease_token":j["lease_token"]}
                require((await c.call_tool("discussion_reply",{"number":1,"body":"wrong entity",**related})).isError,"cross entity lease")
                require((await ok("pr_comment",{"number":1,"body":"Checked from external fixture",**related}))["author"]=="agent:"+rid,"proper agent author")
                require((await ok("wake_finish",{"job_id":j["job_id"],"lease_token":j["lease_token"],"outcome":"completed"}))["state"]=="completed","finishing")
                j2=(await ok("wake_claim",{}))["job"];require(j2["wake"]["kind"]=="discussion.reply.created","self wake or wrong ordering")
                await ok("wake_finish",{"job_id":j2["job_id"],"lease_token":j2["lease_token"],"outcome":"completed"})
                require((await ok("wake_claim",{}))["job"] is None,"self-trigger")
            asyncio.run(mcp(writer,work1));asyncio.run(mcp(runner,work2))
            with httpx.Client(verify=edge.tls,trust_env=False) as hc:
                url=edge.origin+"/repos/paper/api/v1";r=hc.post(url+"/issue_get",headers={"Authorization":"Bearer "+api},json={"number":1});require(r.status_code==200 and r.json()["comments"][0]["body"]=="Проверено","REST read")
                for bad in (writer,other):require(hc.get(url,headers={"Authorization":"Bearer "+bad}).status_code==401,"wrong audience")
                require(hc.post(edge.origin+"/repos/paper/mcp",headers={"Authorization":"Bearer "+other},json={}).status_code==401,"cross repo")
                with store._connection(write=True) as db:ids.revoke(db,actor=actor,slug="paper",credential_id=wid)
                require(hc.post(edge.origin+"/repos/paper/mcp",headers={"Authorization":"Bearer "+writer},json={}).status_code==401,"revoked bearer")
            clone=t/"clone";g.cmd(t,"clone",edge.url("paper"),str(clone),account=("owner",pw));g.cmd(clone,"fsck","--strict");require(g.tip(clone).decode()==a,"Git tip changed unexpectedly")
            for f in (edge.access,*edge.logs):
                if f.exists():redactor.check(f.read_bytes())
        with store._connection(snapshot=True) as db:
            require(db.execute("pragma quick_check").fetchall()==[("ok",)],"integrity");require(db.execute("pragma foreign_key_check").fetchone() is None,"FK")
            rows=db.execute("select kind,payload from forge_events").fetchall();assert "private fixture content" not in str(rows)
        print("RATTLE_027_PLATFORM_QA_PASS backend="+("qemu" if qemu else "native")+" transport=official_sdk_nginx_tls schema=6 pr_wake=leased_verified discussion_wake=delivered self_loop=blocked cross_repo=denied revoked=denied git_fsck=ok events="+str(len(rows)))
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--nginx",type=Path,required=True);p.add_argument("--qemu",type=Path);cfg=p.parse_args()
    run(Path(__file__).resolve().parent,cfg.nginx.resolve(),cfg.qemu.resolve() if cfg.qemu else None)
