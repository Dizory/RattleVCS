# SPDX-License-Identifier: MIT
"""Actual SDK + HTTP parity for separate read-only MCP subset, no off-host network."""
from argparse import ArgumentParser
import asyncio
from contextlib import closing
from datetime import timedelta
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
import json
import os
import re
import secrets
import selectors
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import McpError
from public_oracle import copy_baseline
from nine_fixtures import fixtures, HIDDEN_TOPIC, HIDDEN_REPLY
from races import cases

SDK="1.29.0"
VERSION="2025-11-25"
NATIVE_PATH="/repos/alpha/mcp-read-v2"
BASE_PATH="/repos/alpha/mcp"
WANTED=("repo_info","repo_branches","repo_browse","discussion_list","discussion_get",
        "issue_list","issue_get","pr_list","pr_get")
SCOPES={"all":WANTED,"repo":WANTED[:3],"disc":WANTED[3:5],"issue":WANTED[5:7],
        "pr":WANTED[7:9],"write":()}
MIMES="application/json, text/event-stream"
HARDENED=("Content-Type","Cache-Control","Content-Security-Policy","Referrer-Policy",
          "X-Frame-Options","X-Content-Type-Options","WWW-Authenticate","Allow","MCP-Session-Id")
INPUT_CAP=32768


def require(ok,why):
    if not ok:raise AssertionError(why)


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


def port():
    with closing(socket.socket()) as s:
        s.bind(("127.0.0.1",0));return s.getsockname()[1]


def stop(proc):
    if proc is None:return
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(4)
        except sp.TimeoutExpired:proc.kill();proc.wait(4)
    if proc.stdout:proc.stdout.close()


def file600(p,data):
    with open(p,"xb",opener=lambda name,flags:os.open(name,flags,0o600)) as f:f.write(data)


def rpc(method,params=None,ident=1):
    doc={"jsonrpc":"2.0","method":method}
    if ident is not NO_ID:doc["id"]=ident
    if params is not None:doc["params"]=params
    return doc


NO_ID=object()


def normalize(body):
    if body is None:return None
    if "result" not in body:return body
    result=body["result"]
    answer=dict(body)
    if isinstance(result,dict) and "protocolVersion" in result:
        # Intentionally distinct name/version/instructions: do not claim the full reference service.
        answer["result"]={key:result[key] for key in ("protocolVersion","capabilities")}
    elif isinstance(result,dict) and "structuredContent" in result:
        parsed=json.loads(result["content"][0]["text"])
        require(parsed==result["structuredContent"] and result["isError"] is False,"Wire content differs from structured content")
        answer["result"]={**result,"content":[{"type":"text","text":parsed}]}
    return answer


def watched(r,hidden):
    b=r.content
    require(len(b)<=2*1024*1024,"Response cap")
    require(not any(t.encode() in b for t in hidden),"Unexpected credential in response (suppressed)")
    require(not r.headers.get("MCP-Session-Id"),"Stateless endpoint unexpectedly issued session key")
    return (r.status_code,{name:r.headers.get(name) for name in HARDENED},normalize(r.json() if b else None))


def corpus(f):
    tip=f["repo"]["current"]
    return [
        ("repo_info",{}),("repo_branches",{}),
        ("repo_browse",{"expected_tip":tip,"section":"tree"}),
        ("repo_browse",{"expected_tip":tip,"section":"tree","path":"docs"}),
        ("repo_browse",{"expected_tip":tip,"section":"file","path":"docs/текст.txt"}),
        ("repo_browse",{"expected_tip":tip,"section":"file","path":"binary.bin"}),
        ("repo_browse",{"expected_tip":tip,"section":"file","path":"oversize.txt"}),
        ("repo_browse",{"expected_tip":tip,"section":"history"}),
        ("repo_browse",{"branch":"feature/cam","section":"history","expected_tip":f["repo"]["feature"]}),
        ("issue_list",{"limit":2}),("issue_list",{"before":2,"limit":1}),
        ("issue_get",{"number":2,"limit":1}),("issue_get",{"number":2,"after":1,"limit":1}),
        ("pr_list",{"limit":2}),("pr_list",{"before":2,"limit":1}),
        ("pr_get",{"number":2,"limit":1}),("pr_get",{"number":f["published_pr"],"limit":1}),
        ("discussion_list",{"limit":2}),("discussion_list",{"category_number":f["qa_category"],"limit":2}),
        ("discussion_list",{"category_number":f["discuss_category"],"limit":2}),
        ("discussion_get",{"number":f["hidden_topic"]}),
        ("discussion_get",{"number":f["visible"],"limit":2}),
        ("discussion_get",{"number":f["visible"],"after":1,"limit":1}),
    ]

def semantic_oracles(rows,f):
    # This catches empty/canned equality and validates independent stock Git
    # parents and specialized result shapes, not just transport status.
    for invocation,row in rows.items():
        tool,arguments=invocation.split("/",1)
        arg=json.loads(arguments)
        if tool=="repo_branches":
            require(row["branches"]=={"main":f["repo"]["current"],"archive":f["repo"]["current"],
                                      "feature/cam":f["repo"]["feature"]},"Wrong advertised ordinary refs")
        if tool=="repo_browse" and arg.get("section")=="history":
            expected=[f["repo"][k] for k in (("feature","initial") if arg.get("branch") else ("current","middle","initial"))]
            require([x["oid"] for x in row["commits"]]==expected and row["bounded_first_parent"],"History must follow real first parent")
        if tool=="repo_browse" and arg.get("section")=="file":
            wanted=arg["path"]
            if wanted=="binary.bin":require(row["text"] is None and row["binary"] and not row["preview_limited"],"Binary body disclosed")
            elif wanted=="oversize.txt":require(row["text"] is None and row["preview_limited"],"Bounded preview ignored cap")
            else:require(row["text"]=="known α synthetic preview\nsecond line\n","Wrong UTF-8 file bytes")
        if tool=="pr_get" and arg["number"]==f["published_pr"]:
            require(row["status"]=="merged" and row["merged_oid"]==f["repo"]["current"] and row["merged_by"]=="owner" and row["merge_state"]!="pending",
                    "PR receipt was not the actual reference's completed FF")
        if tool=="discussion_get" and arg["number"]==f["hidden_topic"]:
            require(row["hidden"] and row["body"] is None and row["title"] is None and row["author"] is None and not row["replies"],
                    "Hidden discussion exposed a body/title/author or child replies")
        if tool.startswith("discussion_"):
            encoded=json.dumps(row,ensure_ascii=False)
            require(HIDDEN_TOPIC not in encoded and HIDDEN_REPLY not in encoded,"Moderation redaction did not survive MCP result")


async def official(url,tls,token,scope,native,fixtures):
    events=[]
    async def collect(r):
        # Only method and status are retained; no headers or request values.
        if r.request.method=="POST":
            body=json.loads(r.request.content)
            events.append((body.get("method"),r.status_code,len(await r.aread()),r.request.headers.get("MCP-Protocol-Version")))
    async with httpx.AsyncClient(verify=tls,trust_env=False,follow_redirects=False,
                                 headers={"Authorization":"Bearer "+token},event_hooks={"response":[collect]},
                                 timeout=5) as http:
        async with streamable_http_client(url,http_client=http,terminate_on_close=False) as (reader,writer,session_id):
            async with ClientSession(reader,writer,read_timeout_seconds=timedelta(seconds=6)) as client:
                info=await client.initialize()
                require(info.protocolVersion==VERSION and session_id() is None,"Official SDK negotiation/session mismatch")
                if native:
                    require(info.serverInfo.name=="RattleVCS Read Lab","Lab must be distinct to official SDK")
                await client.send_ping()
                listed=await client.list_tools()
                names=[x.name for x in listed.tools]
                expected=list(SCOPES[scope])
                active=[x.name for x in listed.tools if x.name in WANTED]
                require(active==expected,"SDK scope-dependent advertised read tools mismatch")
                if native:require(names==expected,"Native advertised an unsupported or out-of-scope tool")
                data={}
                for tool,parameters in corpus(fixtures):
                    if tool not in expected:continue
                    result=await client.call_tool(tool,parameters)
                    parsed=json.loads(result.content[0].text)
                    require(not result.isError and parsed==result.structuredContent,"Official SDK did not decode real tool result")
                    data[tool+"/"+json.dumps(parameters,sort_keys=True)]=parsed
                if scope!="all":
                    forbidden="issue_list" if scope=="repo" else "repo_info"
                    denied=await client.call_tool(forbidden,{})
                    require(denied.isError and denied.content[0].text=="Not permitted, invalid arguments or object unavailable.",
                            "SDK disclosure across absent scope")
                try:
                    await client.call_tool("not_a_real_tool",{})
                    raise AssertionError("Unimplemented tool unexpectedly completed")
                except McpError as e:
                    require(e.error.code==-32602,"SDK unknown tool JSON-RPC error changed")
                definitions=[t.model_dump(exclude_none=True) for t in listed.tools if t.name in WANTED]
    require(any(m=="notifications/initialized" and c==202 and n==0 and v==VERSION for m,c,n,v in events),
            "Official SDK did not finish lifecycle via actual empty initialized HTTP response")
    for method,status,_,protocol in events:
        if method!="initialize":
            require(protocol==VERSION,"Official SDK follow-on version header missing")
    return {"successful":data,"definitions":definitions,"sdk_notifications_202":True,"total_reference_tools":len(names)}


def nginx_config(shell,cert,key,bport,nport,bapp,napp,edge_key):
    return f"""pid {shell}/nginx.pid;
worker_processes 1;
error_log stderr warn;
events {{ worker_connections 64; }}
http {{
 access_log off;
 client_body_temp_path {shell}/client;
 proxy_temp_path {shell}/proxy;
 fastcgi_temp_path {shell}/fastcgi;
 uwsgi_temp_path {shell}/uwsgi;
 scgi_temp_path {shell}/scgi;
 server {{
  listen 127.0.0.1:{bport} ssl;
  ssl_certificate {cert};
  ssl_certificate_key {key};
  location / {{
   proxy_pass http://127.0.0.1:{bapp};
   proxy_http_version 1.1;
   proxy_set_header Host $http_host;
   proxy_set_header Connection close;
   proxy_next_upstream off;
   proxy_read_timeout 5s;
  }}
 }}
 server {{
  listen 127.0.0.1:{nport} ssl;
  ssl_certificate {cert};
  ssl_certificate_key {key};
  location = {NATIVE_PATH} {{
   proxy_pass http://127.0.0.1:{napp};
   proxy_http_version 1.1;
   proxy_set_header Host $http_host;
   proxy_set_header X-Rattle-Mcp-Edge-Key {edge_key};
   proxy_set_header Connection close;
   proxy_next_upstream off;
   proxy_read_timeout 5s;
  }}
  location / {{ return 404; }}
 }}
}}
"""


BASIC=rpc("ping")

def matrix(base,urlr,urln,tokens,hidden,fixture):
    both=0
    candidate_only=0
    def pair(label,message=BASIC,*,token="full",status=200,headers=(),method="POST",accept=MIMES,
             raw=None,ctype="application/json",revision=VERSION,expect_rpc=None,origin=None):
        nonlocal both
        header=[]
        if token is not None:
            header.append(("Authorization","Bearer "+tokens[token][1]))
        if accept is not None:header.append(("Accept",accept))
        if revision is not None:header.append(("MCP-Protocol-Version",revision))
        if raw is not None or message is not None:
            if ctype is not None:header.append(("Content-Type",ctype))
            body=raw if raw is not None else json.dumps(message,separators=(",",":"),ensure_ascii=False).encode()
        else:body=None
        header.extend(headers)
        # In a valid same-origin pair, each real TLS endpoint asserts its
        # own exact authority. A supplied foreign Origin is never rewritten.
        reference_header=header + ([("Origin",urlr.rsplit("/repos/",1)[0])] if origin=="same" else [])
        native_header=header + ([("Origin",urln.rsplit("/repos/",1)[0])] if origin=="same" else [])
        a=base.request(method,urlr,content=body,headers=reference_header)
        b=base.request(method,urln,content=body,headers=native_header)
        aa=watched(a,hidden);bb=watched(b,hidden)
        require(aa==bb and b.status_code==status,
                f"HTTP parity failed [{label}] baseline={a.status_code} native={b.status_code} headers={aa[1]==bb[1]}")
        if expect_rpc is not None:require(bb[2]["error"]["code"]==expect_rpc,"Wrong JSON-RPC code")
        both+=1
        return bb
    initial=rpc("initialize",{"protocolVersion":VERSION,"capabilities":{},"clientInfo":{"name":"Synthetic raw","version":"1"}})
    pair("initialize",initial)
    pair("initialize compatible negotiated version",rpc("initialize",{**initial["params"],"protocolVersion":"2025-06-18"}))
    pair("initialize invalid client",rpc("initialize",{"protocolVersion":VERSION,"capabilities":{},"clientInfo":{"name":""}}),expect_rpc=-32602)
    pair("notification",rpc("notifications/initialized",ident=NO_ID),status=202)
    for ident in (0,-1,"unicode-№"):
        reply=pair("stable request ID",rpc("ping",ident=ident))
        require(reply[2]["id"]==ident,"JSON-RPC id changed")
    pair("ping without old client header",revision=None)
    pair("ping unknown version header",revision="2025-06-18",status=400)
    pair("duplicate version",headers=(("MCP-Protocol-Version",VERSION),),status=400)
    pair("GET SSE not available",None,method="GET",status=405)
    pair("GET SSE requires bearer first",None,method="GET",token=None,status=401)
    pair("opaque invalid JSON",raw=b'{"jsonrpc":',status=400,expect_rpc=-32700)
    pair("bad payload Content-Type",ctype="text/plain",status=400,expect_rpc=-32700)
    pair("legal Content-Type case and charset",ctype="Application/JSON; charset=utf-8")
    pair("required accept",accept="application/json",status=406)
    pair("explicit unacceptable SSE",accept="application/json, text/event-stream; q=0",status=406)
    pair("two simultaneous accepted MIME headers",accept="application/json",headers=(("Accept","TEXT/EVENT-STREAM"),))
    pair("invalid JSON-RPC id null",rpc("ping",ident=None),status=400,expect_rpc=-32600)
    pair("invalid JSON-RPC id bool",rpc("ping",ident=True),status=400,expect_rpc=-32600)
    pair("invalid JSON-RPC high id",rpc("ping",ident=9007199254740992),status=400,expect_rpc=-32700)
    pair("invalid JSON-RPC version",{**BASIC,"jsonrpc":"1.0"},status=400,expect_rpc=-32600)
    pair("unknown method",rpc("resources/list",{}),expect_rpc=-32601)
    pair("invalid params type",{**BASIC,"params":[]},expect_rpc=-32602)
    pair("list no pagination cursor",rpc("tools/list",{"cursor":"synthetic"}),expect_rpc=-32602)
    pair("nonexistent tool",rpc("tools/call",{"name":"nonexistent","arguments":{}}),expect_rpc=-32602)
    pair("missing read scope generic tool error",rpc("tools/call",{"name":"repo_info","arguments":{}}),token="issue")
    pair("unknown issue generic without object",rpc("tools/call",{"name":"issue_get","arguments":{"number":999}}))
    pair("known basic issue call",rpc("tools/call",{"name":"issue_get","arguments":{"number":2,"limit":2,"after":None}}))
    pair("known Issue list paging tool",rpc("tools/call",{"name":"issue_list","arguments":{"limit":1,"before":2}}))
    pair("invalid lower issue count",rpc("tools/call",{"name":"issue_list","arguments":{"limit":0}}))
    pair("invalid type boolean issue number",rpc("tools/call",{"name":"issue_get","arguments":{"number":True}}))
    for tool,bad in (
        ("repo_branches",{"extra":1}),("repo_browse",{"expected_tip":fixture["repo"]["initial"]}),
        ("repo_browse",{"branch":"feature/unknown","section":"history"}),
        ("repo_browse",{"path":"missing.csv","section":"file"}),
        ("repo_browse",{"path":"docs","section":"file"}),
        ("repo_browse",{"path":"README.md","section":"tree"}),
        ("repo_browse",{"branch":"main","path":"docs","section":"history"}),
        ("pr_list",{"limit":51}),("pr_get",{"number":500}),
        ("discussion_list",{"category_number":500}),("discussion_get",{"number":500}),
    ):
        outcome=pair("repository or record bounded refusal",rpc("tools/call",{"name":tool,"arguments":bad}))
        require(outcome[2]["result"]["isError"],"Invalid selection unexpectedly resolved")
    for tool,scope in (("discussion_list","pr"),("pr_list","disc"),("repo_branches","issue"),("issue_list","repo")):
        outcome=pair("scope does not imply another read grant",rpc("tools/call",{"name":tool,"arguments":{}}),token=scope)
        require(outcome[2]["result"]["isError"],"Out-of-scope tool unexpectedly resolved")

    for t in (None,"api","other","pat"):
        pair("credential audience or repository exclusion",token=t,status=401)
    pair("trusted exact Origin",origin="same")
    pair("unexpected Host denied",headers=(("Host","127.0.0.1:9"),),status=403)
    pair("external Origin denied",headers=(("Origin","https://untrusted.invalid"),),status=403)
    pair("empty Origin denied",headers=(("Origin",""),),status=403)
    pair("duplicate Origin denied",headers=(("Origin","https://untrusted.invalid"),("Origin","https://untrusted.invalid")),status=403)
    pair("declared large read-only body",raw=b" "* (INPUT_CAP+1),status=413)

    # Application differences are asserted, not normalized away as full parity.
    hdr={"Authorization":"Bearer "+tokens["full"][1],"Accept":MIMES,"MCP-Protocol-Version":VERSION}
    for name in ("issue_create","pr_open","pr_merge","discussion_reply","wake_claim"):
        candidate=base.post(urln,headers=hdr,json=rpc("tools/call",{"name":name,"arguments":{}}))
        require(watched(candidate,hidden)[2]["error"]["code"]==-32602,"Candidate must not expose write or agent execution")
        candidate_only+=1
    unsupported=base.post(urln,headers=hdr,json=rpc("notifications/something_else",ident=NO_ID))
    require(watched(unsupported,hidden)[0]==400,"Unimplemented notification should not pretend success")
    candidate_only+=1
    wrong=base.post(urln.replace(NATIVE_PATH,BASE_PATH),headers=hdr,json=BASIC)
    require(wrong.status_code==404,"Separate experiment endpoint is not an automatic production replacement")
    candidate_only+=1
    proxied=base.post(urln,headers={**hdr,"X-Rattle-Mcp-Edge-Key":"wrong-client-pin"},json=BASIC)
    require(watched(proxied,hidden)[0]==200,"TLS edge must overwrite all caller-supplied pin headers")
    candidate_only+=1
    rest=base.get(urlr.replace(BASE_PATH,"/repos/alpha/api/v1"),headers={"Authorization":"Bearer "+tokens["api"][1]})
    require(rest.status_code==200,"API-audience token should work in its separately authorized reference API")
    return both,candidate_only,pair


def run(args):
    require(version("mcp")==SDK,"Use the same pinned official Python MCP SDK 1.29.0 as historical QA")
    with tempfile.TemporaryDirectory(prefix="rv-mcp-read-isolated-") as d:
        w=Path(d);app=w/"exact029";app.mkdir(mode=0o700)
        copy_baseline(args.reference,args.guests,app)
        sys.path.insert(0,str(app))
        import forge_catalogue
        import forge_agent_identity as identity
        import forge_server
        from test_large_git014 import certpair
        require(all(Path(m.__file__).resolve().parent==app for m in (forge_catalogue,identity,forge_server)),
                "Wrong baseline implementation selected")
        cert,key=certpair(w);tls=ssl.create_default_context(cafile=str(cert))
        bport=port();nport=port()
        require(bport!=nport,"Loopback fixture port collision")
        borg=f"https://127.0.0.1:{bport}";norg=f"https://127.0.0.1:{nport}"
        v=w/"private-synthetic-forge";v.mkdir(mode=0o700)
        native_proc=None;edge_proc=None
        with forge_server.make_server(v,("127.0.0.1",0),borg,discussions_enabled=True) as reference:
            store=reference.store
            password=secrets.token_urlsafe(32);store.bootstrap("owner",password)
            owner=store.login("owner",password)
            for slug in ("alpha","beta"):forge_catalogue.create(v,store,slug)
            fixture=fixtures(w,v,reference,store,owner,cert)
            def mint(slug,audience,*scopes):
                with store._connection(write=True) as sql:
                    a=identity.issue(sql,slug=slug,actor=owner,audience=audience,scopes=list(scopes),label="Synthetic MCP interoperability")
                return a.principal.credential_id,a.take_token()
            tokens={
              "full":mint("alpha","forge-mcp","repo.read","issue.read","issue.write","pr.read","discussion.read"),
              "repo":mint("alpha","forge-mcp","repo.read"),
              "issue":mint("alpha","forge-mcp","issue.read"),
              "disc":mint("alpha","forge-mcp","discussion.read"),
              "pr":mint("alpha","forge-mcp","pr.read"),
              "write":mint("alpha","forge-mcp","issue.write","pr.write","discussion.write","discussion.moderate","wake.consume"),
              "other":mint("beta","forge-mcp","repo.read","issue.read"),
              "api":mint("alpha","forge-api","repo.read","issue.read"),
              "pat":store.issue_pat("owner","alpha","read",1,"Synthetic Git-only token"),
            }
            hidden={t[1] for t in tokens.values()}|{password,owner[0]}
            auth=v/"auth"
            file600(auth/".rv-native-mcp-read9",b"Rattle standalone MCP read9 fixture v2\nalpha\n")
            edge_key=secrets.token_hex(32);hidden.add(edge_key)
            file600(auth/".rv-native-mcp-edge-key",(edge_key+"\n").encode())
            args_native=[str(args.rattle),"--serve-fixture","alpha","188",norg]
            if args.qemu:args_native.insert(0,str(args.qemu))
            th=threading.Thread(target=reference.serve_forever,kwargs={"poll_interval":.03},daemon=True)
            th.start()
            try:
                native_proc=sp.Popen(args_native,cwd=auth,stdout=sp.PIPE,stderr=sp.DEVNULL,text=True,
                                     env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
                with selectors.DefaultSelector() as sel:
                    sel.register(native_proc.stdout,selectors.EVENT_READ)
                    require(sel.select(10),"Rattle fixture readiness timed out")
                msg=native_proc.stdout.readline().strip()
                listen=re.fullmatch(r"LISTEN 127\.0\.0\.1:([0-9]+)",msg)
                require(listen is not None,"Rattle fixture did not start")
                nested=int(listen[1])
                edge=w/"nginx";edge.mkdir(mode=0o700); (edge/"client").mkdir(mode=0o700);(edge/"proxy").mkdir(mode=0o700)
                conf=edge/"nginx.conf"
                file600(conf,nginx_config(edge,cert,key,bport,nport,reference.server_port,nested,edge_key).encode())
                command=[str(args.nginx),"-p",str(edge)+"/","-c",str(conf)]
                require(sp.run([*command,"-t","-q"],capture_output=True,timeout=8).returncode==0,"Nginx config invalid")
                edge_proc=sp.Popen([*command,"-g","daemon off;"],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
                urlr=borg+BASE_PATH;urln=norg+NATIVE_PATH
                with httpx.Client(verify=tls,follow_redirects=False,trust_env=False,timeout=5) as http:
                    for _ in range(120):
                        require(edge_proc.poll() is None and native_proc.poll() is None,"Fixture service exited before readiness")
                        try:
                            # Static test-only nonexistent route to prove local TLS listener without native DB work.
                            if http.get(norg+"/fixture-health-only").status_code==404:break
                        except httpx.TransportError:pass
                        time.sleep(.04)
                    else:raise AssertionError("Nginx fixture TLS not ready")
                    digest_before=digest(auth/"auth.sqlite3")
                    sdk_scope_pairs={}
                    for scope in ("full","repo","disc","issue","pr","write"):
                        label="all" if scope=="full" else scope
                        a=asyncio.run(official(urlr,tls,tokens[scope][1],label,False,fixture))
                        b=asyncio.run(official(urln,tls,tokens[scope][1],label,True,fixture))
                        for attr in ("successful","definitions","sdk_notifications_202"):
                            require(a[attr]==b[attr],"Official SDK result or projected tool schema differs")
                        sdk_scope_pairs[scope]={"reference_tools":a["total_reference_tools"],"native_tools":b["total_reference_tools"],
                                                "verified_calls":len(b["successful"])}
                        semantic_oracles(b["successful"],fixture)
                    total,extra,check=matrix(http,urlr,urln,tokens,hidden,fixture)
                    require(digest(auth/"auth.sqlite3")==digest_before,"Native MCP or read-only baseline touched database bytes")
                    require(http.get(f"http://127.0.0.1:{nested}"+NATIVE_PATH,
                                     headers={"Host":f"127.0.0.1:{nport}","Authorization":"Bearer "+tokens["full"][1]}).status_code==403,
                            "Private listener accepted bypass of synthetic authenticated TLS edge")
                    extra+=1
                    with store._connection(write=True) as sql:
                        rotation=identity.rotate(sql,actor=owner,slug="alpha",credential_id=tokens["issue"][0])
                    rotated=rotation.take_token();hidden.add(rotated)
                    tokens["rotated"]=(rotation.principal.credential_id,rotated)
                    check("old rotated token refuses",token="issue",status=401)
                    check("fresh rotated token",token="rotated",status=200)
                    with store._connection(write=True) as sql:
                        require(identity.revoke(sql,actor=owner,slug="alpha",credential_id=tokens["rotated"][0]),"Synthetic revoke not applied")
                    check("new token after live revoke",token="rotated",status=401)
                    deterministic=cases(args,auth,fixture,http,urlr,tokens,hidden,store,identity,owner,
                                        mint,rpc,watched,stop,require,MIMES,VERSION,NATIVE_PATH)
                    check("owner issuer generation change",token="full",status=401)
                    total+=4
                return {"native_route":NATIVE_PATH,"reference_route":BASE_PATH,
                        "mcp_protocol":VERSION,"official_sdk_version":SDK,"sdk_scope_pairs":sdk_scope_pairs,
                        "http_parity_cases":total,"intentional_subset_isolation_checks":extra,
                        "readonly_sqlite_bytes_observed_unchanged":True,"production_run":False,
                        "deterministic_race_results":deterministic,
                        "application_framework":"Rattle native; Python official client and exact old reference only",
                        "real_nginx_tls":True,"system":"x86-64 Linux-user QEMU" if args.qemu else "native x86-64"}
            finally:
                stop(edge_proc);stop(native_proc);reference.shutdown();th.join(3)


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--reference",type=Path,required=True)
    p.add_argument("--guests",type=Path,required=True)
    p.add_argument("--nginx",type=Path,required=True)
    p.add_argument("--rattle",type=Path,required=True)
    p.add_argument("--qemu",type=Path)
    p.add_argument("--report",type=Path)
    a=p.parse_args();os.umask(0o077)
    for key in ("reference","guests","nginx","rattle","qemu"):
        path=getattr(a,key)
        if path:setattr(a,key,path.resolve(strict=True))
    evidence=run(a)
    evidence["native_binary_sha256"]=digest(a.rattle)
    if a.report:
        with a.report.open("x") as out:json.dump(evidence,out,indent=2,sort_keys=True);out.write("\n")
    print("RATTLE_NATIVE_MCP_NINE_OFFICIAL_SDK_029_SUBSET_PASS",evidence["http_parity_cases"],evidence["system"])


if __name__=="__main__":main()
