# SPDX-License-Identifier: MIT
"""Deterministically move a synthetic ref, moderation state, or grant after read."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import re
import selectors
import subprocess as sp
import httpx


def cases(args, auth, fixture, ref_http, ref_url, tokens, hidden, store, identity, owner,
          mint, rpc, watched, stop, require, mime, revision, native_path):
    def one(tool,params,token,action,kind,check):
        argv=[str(args.rattle),"--serve-race-fixture","alpha"]
        if args.qemu:argv.insert(0,str(args.qemu))
        process=sp.Popen(argv,cwd=auth,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL,text=True,
                           env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        def line():
            with selectors.DefaultSelector() as s:
                s.register(process.stdout,selectors.EVENT_READ)
                require(s.select(7),"Synthetic read barrier timed out")
            return process.stdout.readline().strip()
        try:
            ready=re.fullmatch(r"LISTEN 127\.0\.0\.1:([0-9]+)",line())
            require(ready is not None,"Race fixture refused before listen")
            hdr={"Authorization":"Bearer "+token,"Accept":mime,"MCP-Protocol-Version":revision}
            request=rpc("tools/call",{"name":tool,"arguments":params},ident="probe-not-secret")
            url=f"http://127.0.0.1:{ready[1]}{native_path}"
            def query():
                with httpx.Client(trust_env=False,follow_redirects=False,timeout=6) as c:
                    return c.post(url,headers=hdr,json=request)
            with ThreadPoolExecutor(max_workers=1) as e:
                pending=e.submit(query)
                require(line()==f"DOMAIN READY {kind}","Wrong candidate read/final-check boundary")
                action()
                process.stdin.write("G")
                process.stdin.flush()
                result=pending.result(timeout=7)
            reference=ref_http.post(ref_url,headers=hdr,json=request)
            expected,actual=watched(reference,hidden),watched(result,hidden)
            require(actual==expected,"Synthetic in-flight change did not match latest .29 state")
            check(result,actual[2])
            require(process.wait(timeout=4)==0,"Race fixture did not finish cleanly")
        finally:
            if process.stdin:process.stdin.close()
            stop(process)
    expected_tip=fixture["repo"]["current"]
    after=fixture["repo"]["later"]
    def move():
        for path in (fixture["real"],fixture["mirror"]):
            fixture["git"](path,"update-ref","refs/heads/main",after,expected_tip)
    def stale(response,reply):
        require(response.status_code==200 and reply["result"]["isError"] and expected_tip.encode() not in response.content,
                "Stale pinned ref emitted the previous tree/file")
    one("repo_browse",{"section":"file","path":"README.md","expected_tip":expected_tip},tokens["repo"][1],move,"git",stale)

    ds=fixture["ds"]
    def hide_reply():
        ds.hide_reply("alpha",fixture["visible"],fixture["race_reply"],actor=owner,reason="not exposed by MCP")
    def reply_gone(response,reply):
        require(response.status_code==200 and not reply["result"]["isError"] and b"RACE_REPLY_HIDE_AFTER_READ" not in response.content,
                "Moderated reply was emitted from old snapshot")
        rows=reply["result"]["structuredContent"]["replies"]
        target=[row for row in rows if row["number"]==fixture["race_reply"]]
        require(len(target)==1 and target[0]["hidden"] and target[0]["body"] is None and target[0]["author"] is None,
                "Moderated reply fields not redacted")
    one("discussion_get",{"number":fixture["visible"]},tokens["disc"][1],hide_reply,"record",reply_gone)

    def hide_topic():
        ds.hide_topic("alpha",fixture["race_topic"],actor=owner,reason="not exposed to read-only tools")
    def topic_gone(response,reply):
        value=reply["result"]["structuredContent"]
        require(response.status_code==200 and not reply["result"]["isError"] and value["hidden"] and
                all(value[k] is None for k in ("title","body","author")) and not value["replies"] and
                b"RACE_TOPIC_HIDE_AFTER_READ" not in response.content,"Moderated topic result not recaptured")
    one("discussion_get",{"number":fixture["race_topic"]},tokens["disc"][1],hide_topic,"record",topic_gone)

    rid,rtok=mint("alpha","forge-mcp","pr.read");hidden.add(rtok)
    def revoke():
        with store._connection(write=True) as db:
            require(identity.revoke(db,actor=owner,slug="alpha",credential_id=rid),"Source persisted revoke failed")
    def forbid(response,reply):
        require(response.status_code==401 and response.headers.get("WWW-Authenticate")=="Bearer" and
                reply=={"error":"authentication required"},"In-flight stale grant should not disclose a record")
    one("pr_get",{"number":fixture["published_pr"]},rtok,revoke,"record",forbid)

    def bump():
        store.reset_password("owner","Synthetic-Rotated-"+__import__("secrets").token_urlsafe(31))
    one("issue_get",{"number":2},tokens["full"][1],bump,"record",forbid)
    return ["pinned ref moved: reject without earlier content",
            "moderate reply: reread with body and author redacted",
            "moderate topic: reread with hidden title/body/author and no replies",
            "revocation after prepared PR record: 401 without record",
            "issuer revision changes after prepared Issue: 401 without record"]
