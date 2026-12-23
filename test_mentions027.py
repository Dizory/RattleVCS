"""Structured mention integration: frozen .26 base, synthetic SQL/Git/TLS only."""
from argparse import ArgumentParser
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess as sp
import sys
import tempfile
from threading import Thread
from urllib.parse import urlencode
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
CHROMIUM = Path(os.environ.get("RV_TEST_CHROMIUM", "/usr/bin/chromium"))
SLUG, OTHER = "fixture-mentions", "private-neighbor"
KINDS = tuple(name+".mention.created" for name in ("issue","pr","discussion"))


def check(value, label):
    if not value:
        raise AssertionError(label)


@contextmanager
def server(root, cert, key, enabled):
    from forge_server import make_server
    with make_server(root,("127.0.0.1",0),"https://127.0.0.1",
                     discussions_enabled=True,mentions_enabled=enabled) as svc:
        svc.origin = f"https://127.0.0.1:{svc.server_address[1]}"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert,key)
        svc.socket = ctx.wrap_socket(svc.socket, server_side=True)
        thread = Thread(target=svc.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        thread.start()
        try:
            yield svc
        finally:
            svc.shutdown()
            thread.join(5)


def call(svc, cert, url, *, obj=None, form=None, token=None, session=None):
    conn = http.client.HTTPSConnection("127.0.0.1",svc.server_address[1],timeout=10,
                                      context=ssl.create_default_context(cafile=str(cert)))
    fields = {"Host": f"127.0.0.1:{svc.server_address[1]}"}
    body = None
    if session:
        fields["Cookie"] = "__Host-rvsession="+session[0]
    if token:
        fields["Authorization"] = "Bearer "+token
    if obj is not None:
        fields.update({"Content-Type":"application/json","Accept":"application/json, text/event-stream"})
        body = json.dumps(obj).encode()
    if form is not None:
        fields.update({"Content-Type":"application/x-www-form-urlencoded","Origin":svc.origin})
        body = urlencode(form).encode()
    try:
        conn.request("POST" if body is not None else "GET",url,headers=fields,body=body)
        with conn.getresponse() as reply:
            data = reply.read(2*1024*1024)
            if reply.getheader("Content-Type","").startswith("application/json"):
                data = json.loads(data)
            else:
                data = data.decode("utf-8")
            return reply.status, data
    finally:
        conn.close()


def rpc(svc, cert, token, method, args):
    return call(svc,cert,f"/repos/{SLUG}/mcp",token=token,
                obj={"jsonrpc":"2.0","id":2,"method":method,"params":args})


def rest(svc, cert, token, action, **args):
    return call(svc,cert,f"/repos/{SLUG}/api/v1/{action}",token=token,obj=args)


def work(path, chrome, shots):
    from forge_auth import Store
    import forge_agent_identity as identity
    import forge_agent_mentions as mentions
    import forge_catalogue
    import forge_discussions as discussion
    import forge_events as events
    from forge_pr import PRStore
    from forge_issues import IssueStore
    from test_large_git014 import Redactor, StockGit, certpair
    from test_source_archive_browser import _spki_pin

    root = path / "forge"
    root.mkdir(mode=0o700)
    (root/"repos").mkdir(mode=0o700)
    cert,key = certpair(path)
    users = {name:secrets.token_urlsafe(27) for name in ("owner","writer","reader","outsider")}
    store = Store(root/"auth")
    store.bootstrap("owner",users["owner"])
    for role in ("writer","reader","outsider"):
        store.add_user(role,users[role],"writer" if role=="writer" else "reader")
    for slug in (SLUG,OTHER):
        forge_catalogue.create(root,store,slug)
    store.grant(SLUG,"writer","contributor")
    store.grant(SLUG,"reader","viewer")
    signed = {who:store.login(who,secret) for who,secret in users.items()}
    owner = signed["owner"]; writer = signed["writer"]; reader = signed["reader"]
    redact = Redactor()
    for who,password in users.items():
        redact.account((who,password))
    for browser_session in signed.values():
        for value in browser_session:
            redact.secret(value)

    def issue_agent(scope, *, slug=SLUG, audience="forge-api"):
        with store._connection(write=True) as db:
            fresh = identity.issue(db, actor=owner,audience=audience,slug=slug,scopes=scope,
                                   label="Owner-only fixture alias")
        ident, plaintext = fresh.principal.credential_id, fresh.take_token()
        redact.secret(plaintext)
        return ident, plaintext

    a = issue_agent(("wake.consume","issue.write"))
    b = issue_agent(("wake.consume","issue.write"))
    only_wake = issue_agent(("wake.consume",), audience="forge-mcp")
    foreign = issue_agent(("wake.consume",),slug=OTHER)
    inactive = issue_agent(("wake.consume",))
    ordinary_service = issue_agent(("issue.write","issue.read","repo.read"))
    machine_mcp = issue_agent(("discussion.write","discussion.read","repo.read"),audience="forge-mcp")

    def sub(agent, kinds, slug=SLUG, audience="forge-api", entity=None):
        with store._connection(write=True) as db:
            return events.subscribe(db,slug=slug,actor=owner,agent_id=agent[0],kinds=kinds,audience=audience,entity=entity)
    # A and B are used only for machine causation, not default UI targets in
    # the Discussion and PR fixture pages; the wake-only MCP agent sees those.
    for item in (a,b):
        sub(item,("issue.mention.created",))
    sub(only_wake,KINDS,audience="forge-mcp")
    sub(foreign,KINDS,slug=OTHER)
    ordinary_sub = sub(inactive,("issue.reply.created",))

    def rows(query, values=()):
        with store._connection(snapshot=True) as db:
            return db.execute(query,values).fetchall()

    def counts():
        return tuple(rows("SELECT count(*) FROM "+table)[0][0] for table in
                     ("issue_comments","pull_request_comments","discussion_replies","forge_events","forge_wake_jobs"))

    def newest(ident):
        items=rows("""SELECT e.kind,e.entity,e.event_id,j.agent_id,e.payload,e.hop FROM forge_wake_jobs j
                      JOIN forge_events e USING(event_id) WHERE j.slug=? AND j.agent_id=? ORDER BY j.id DESC LIMIT 1""",
                   (SLUG,ident))
        return items[0] if items else None

    def claim(agent):
        with store._connection(write=True) as db:
            result=events.claim(db,slug=SLUG,agent_id=agent[0],token=agent[1],audience="forge-api")
        if result:
            redact.secret(result.lease_token)
        return result

    def finish(agent, lease):
        with store._connection(write=True) as db:
            events.finish(db,slug=SLUG,agent_id=agent[0],token=agent[1],audience="forge-api",
                          job_id=lease.job_id,lease_token=lease.lease_token,outcome="completed")

    git=StockGit(path,cert,redact)
    source=path/"source"
    source.mkdir()
    git.cmd(source,"init","--object-format=sha1","-q","-b","main")
    (source/"README.md").write_text("Synthetic mentions fixture.\n")
    head=git.commit(source,"Initial specimen").decode()
    git.cmd(source,"switch","-c","feature/mentions")
    (source/"Other.txt").write_text("One small change.\n")
    tip=git.commit(source,"Synthetic proposal").decode()

    issues = IssueStore(store)
    issue = issues.create(SLUG,actor=writer,title="Synthetic issue",body="Fixture")[ "number"]
    discuss=discussion.DiscussionStore(store)
    cat=discuss.create_category(SLUG,actor=owner,name="Synthetic category",kind="discussion")["number"]
    topic=discuss.create_topic(SLUG,actor=writer,category_number=cat,title="Synthetic topic",body="Fixture")["number"]

    with server(root,cert,key,False) as svc:
        for branch in ("main","feature/mentions"):
            git.cmd(source,"-c","pack.window=0","push","--no-thin",svc.origin+f"/git/{SLUG}.git",
                    f"refs/heads/{branch}:refs/heads/{branch}",account=("writer",users["writer"]))
        _, page=call(svc,cert,f"/r/{SLUG}/issues/{issue}",session=reader)
        check('name="mention_agent"' not in page,"a disabled picker was offered")
        code,page=call(svc,cert,f"/r/{SLUG}/settings/wake",session=owner)
        check(code==200 and all(f'value="{kind}"' not in page for kind in KINDS),"disabled owner mention selector")
        code,result=rest(svc,cert,ordinary_service[1],"issue_comment",number=issue,body="disabled",
                         mention_agent=only_wake[0])
        check(code==400 and "error" in result,"disabled API accepted explicit mention")

    pr=PRStore(store).open(SLUG,actor=writer,title="Synthetic PR",body="Fixture",
                            source="feature/mentions",target="main",source_oid=tip,target_oid=head)["number"]
    with server(root,cert,key,True) as svc:
        # Owner-only labels and bearer parts never reach the contributor/mobile HTML.
        code,page=call(svc,cert,f"/r/{SLUG}/discussions/{topic}",session=reader)
        check(code==200 and mentions.alias(only_wake[0]) in page and 'name="mention_agent"' in page
              and "Owner-only fixture alias" not in page and foreign[0] not in page and inactive[0] not in page,
              "no true valid private picker")
        redact.check(page.replace(reader[1], "<csrf>").encode())
        # Provide one unused wake-capable credential to make the creation form real.
        issue_agent(("wake.consume",))
        code,wakepage=call(svc,cert,f"/r/{SLUG}/settings/wake",session=owner)
        check(code==200 and all(f'value="{kind}"' in wakepage for kind in KINDS)
              and 'value="pr.review.requested"' not in wakepage,"enabled owner mention selector is not exact")
        check(call(svc,cert,f"/r/{SLUG}/discussions/{topic}",session=signed["outsider"])[0]==404,
              "outsider got private thread")
        code,data=rest(svc,cert,ordinary_service[1],"mention_targets",family="issue",number=issue)
        check(code==200 and {r["agent_id"] for r in data.get("targets",[])}=={a[0],b[0],only_wake[0]},
              "scoped target discovery did not match explicit subscriptions")
        check(rest(svc,cert,ordinary_service[1],"mention_targets",family="pr",number=pr)[0]==403,
              "agent without PR scope discovered targets")
        check(rest(svc,cert,foreign[1],"mention_targets",family="issue",number=issue)[0]==401,
              "sibling bearer entered private repo")
        before=counts()
        code,data=rest(svc,cert,ordinary_service[1],"issue_comment",number=issue,
                       body="Cross-repo participant",mention_agent=foreign[0])
        check(code==409 and counts()==before,"cross-repo target created state")
        code,data=rest(svc,cert,ordinary_service[1],"issue_comment",number=issue,
                       body="Wake grant without mention subscription",mention_agent=inactive[0])
        check(code==409 and counts()==before,"non-mention subscription of another type accepted")

        # Paste a syntactically correct alias and public ID into code/quote/URL.
        # There is still only the ordinary .reply.created event.
        pasted=f"> {mentions.alias(only_wake[0])}\n```sh\n@{only_wake[0]}\n```\nhttps://example.invalid/@{only_wake[0]}"
        code,data=rest(svc,cert,ordinary_service[1],"issue_comment",number=issue,body=pasted)
        check(code==200 and "mentioned_agent" not in data and newest(only_wake[0]) is None,
              "pasted source text triggered a wake")
        check(rows("SELECT count(*) FROM forge_events WHERE kind='issue.mention.created'")==[(0,)],
              "text was parsed as explicit selection")

        with store._connection(write=True) as db:
            events.unsubscribe(db, slug=SLUG, actor=owner, subscription_id=ordinary_sub)

        result=issues.comment(SLUG,issue,"Human selected A; this body must not be delivered.",
                              actor=reader,mention_agent=a[0])
        check(result["mentioned_agent"]==a[0] and newest(b[0]) is None and newest(only_wake[0]) is None,
              "human mention did not target exactly A")
        original=newest(a[0])
        check(original[0]=="issue.mention.created" and json.loads(original[4])==
              {"issue":issue,"reply":result["number"],"mentioned_agent":a[0]},"wrong minimal mention kind")
        with store._connection(write=True) as db:
            event_id=mentions.publish(db,slug=SLUG,family="issue",number=issue,reply=result["number"],
                                     author="reader",target=a[0],causation=None)
        check(event_id==a[0] and rows("SELECT count(*) FROM forge_wake_jobs WHERE event_id=?", (original[2],))==[(1,)],
              "same accepted reply emitted a duplicate targeted wake")
        before=counts()
        with patch.object(events,"MAX_PENDING_AGENT",1):
            try:
                issues.comment(SLUG,issue,"quota should roll back",actor=reader,mention_agent=a[0])
            except mentions.MentionConflict:
                pass
            else:
                raise AssertionError("recipient queue cap accepted")
        check(counts()==before,"quota failure left comment or events")

        lease_a=claim(a)
        expected={"event_id":original[2],"slug":SLUG,"kind":"issue.mention.created","entity":f"issue:{issue}"}
        check(lease_a.wake==expected,"wake exposed payload, author or body")
        kwargs=dict(number=issue,wake_job_id=lease_a.job_id,wake_lease_token=lease_a.lease_token)
        before=counts()
        code,_=rest(svc,cert,a[1],"issue_comment",**kwargs,body="self",mention_agent=a[0])
        check(code==409 and counts()==before,"self notification accepted or comment not rolled back")
        code,data=rest(svc,cert,a[1],"issue_comment",**kwargs,body="A explicitly calls B",mention_agent=b[0])
        check(code==200 and data.get("mentioned_agent")==b[0] and newest(b[0])[5]==1
              and newest(a[0])[2]==original[2],"authorized agent did not dispatch exactly one causal notification")
        lease_b=claim(b)
        before=counts()
        code,_=rest(svc,cert,b[1],"issue_comment",number=issue,wake_job_id=lease_b.job_id,
                    wake_lease_token=lease_b.lease_token,body="B tries A again",mention_agent=a[0])
        check(code==409 and counts()==before,"causal ancestor loop not atomically suppressed")
        finish(a,lease_a); finish(b,lease_b)

        # Authorized machine MCP discussion comment, and genuine web PR form.
        code,data=rpc(svc,cert,machine_mcp[1],"tools/call",{"name":"discussion_reply",
                    "arguments":{"number":topic,"body":"Machine discussion comment","mention_agent":only_wake[0]}})
        check(code==200 and data["result"]["structuredContent"]["mentioned_agent"]==only_wake[0],
              "MCP structured mention did not queue")
        event=newest(only_wake[0])
        check(event[0]=="discussion.mention.created" and event[1]==f"reply:{topic}:1",
              "Discussion event does not target concrete reply")
        code,_=call(svc,cert,"/pulls/comment",session=reader,
                    form={"slug":SLUG,"id":pr,"csrf":reader[1],"body":"Synthetic PR reader comment",
                          "mention_agent":only_wake[0]})
        check(code==303 and newest(only_wake[0])[0]=="pr.mention.created","PR HTML form does not name its target")
        code,page=call(svc,cert,f"/r/{SLUG}/pulls/{pr}",session=reader)
        check(code==200 and "Позван "+mentions.alias(only_wake[0]) in page and "Synthetic PR reader comment" in page,
              "queued PR mention badge or committed comment missing")
        redact.check(page.replace(reader[1], "<csrf>").encode())

        if chrome:
            cfg=path/"browser.json"
            cfg.touch(mode=0o600)
            cfg.write_text(json.dumps(dict(origin=svc.origin,chrome=str(chrome),shots=str(shots),
                                           secret=users["reader"],alias=mentions.alias(only_wake[0]),
                                           slug=SLUG,topic=topic,spki=_spki_pin(cert))))
            proc=sp.run(["node","-e",_BROWSER],cwd=HERE,timeout=75,check=False,
                        env={**os.environ,"RV_MENTIONS_BROWSER":str(cfg)})
            check(proc.returncode==0,"real Chromium mentions path")
            check(newest(only_wake[0])[0]=="discussion.mention.created","Chromium did not enqueue targeted wake")
    print("PASS actual stock Git, HTTPS, HTML/REST/MCP, same-repo recipient, one minimal durable wake, dedupe, quota rollback, self/ancestor guard.")


_BROWSER = r"""
const assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path');
const cfg=JSON.parse(fs.readFileSync(process.env.RV_MENTIONS_BROWSER,'utf8'));
const {chromium}=require('playwright');
(async()=>{
 const browser=await chromium.launch({executablePath:cfg.chrome,args:[
    '--ignore-certificate-errors-spki-list='+cfg.spki,'--disable-dev-shm-usage']});
 let outside=0,errors=0;
 try {
    const c=await browser.newContext({viewport:{width:360,height:820},colorScheme:'light',isMobile:true,hasTouch:true});
    await c.route('**/*',r=>new URL(r.request().url()).origin===cfg.origin?r.continue():(outside++,r.abort()));
    const p=await c.newPage();
    p.on('pageerror',()=>errors++);
    await p.goto(cfg.origin);
    await p.getByLabel('Имя пользователя').fill('reader');
    await p.getByLabel('Пароль').fill(cfg.secret);
    await p.getByRole('button',{name:'Войти',exact:true}).click();
    await p.getByRole('heading',{name:'Репозитории',exact:true}).waitFor();
    const thread='/r/'+cfg.slug+'/discussions/'+cfg.topic;
    await p.goto(cfg.origin+thread);
    const form=p.locator('#discussion-reply');
    const picker=form.getByLabel('Позвать агента');
    assert.equal(await picker.inputValue(),'');
    assert.equal(await picker.locator('option').count(),2);
    await picker.selectOption({index:1});
    const sample='Настоящий ответ с выбранным агентом. Строка <b>остаётся текстом</b>.';
    await form.getByRole('textbox',{name:/^Текст ответа/}).fill(sample);
    const posted=p.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname==='/discussions/reply');
    await form.getByRole('button',{name:'Опубликовать ответ'}).click();
    assert.equal((await posted).status(),303);
    const row=p.locator('#discussion-reply-2');
    await row.getByText(sample,{exact:true}).waitFor();
    assert.equal(await row.locator('b').count(),0);
    assert.equal(await row.getByText('Позван '+cfg.alias,{exact:true}).count(),1);
    await p.evaluate(()=>document.fonts.ready);
    assert.deepEqual(await p.evaluate(()=>[innerWidth,document.documentElement.scrollWidth]),[360,360]);
    await p.screenshot({path:path.join(cfg.shots,'mobile-light-explicit-agent-mention.png'),fullPage:true});
    assert.equal(outside,0);assert.equal(errors,0);
    await c.close();
 } finally {await browser.close();}
})().catch(err=>{const msg=String(err.message||'').split('Call log')[0].split('\n').slice(0,6).join('\n');
 console.error(msg.replace(/[A-Za-z0-9_-]{40,}/g,'[fixture-value]'));process.exitCode=1;});
"""


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--no-browser",action="store_true")
    parser.add_argument("--chromium",type=Path,default=CHROMIUM)
    parser.add_argument("--screenshots",type=Path,default=Path(__file__).resolve().parent / "build" / "screenshots" / "mentions027-qa")
    parser.add_argument("--stage",type=Path)
    parser.add_argument("--work",type=Path)
    args=parser.parse_args()
    chrome=None if args.no_browser else args.chromium.resolve(strict=True)
    if args.stage:
        sys.path.insert(0,str(args.stage.resolve(strict=True)))
        work(args.work,chrome,args.screenshots)
        return
    with tempfile.TemporaryDirectory(prefix="rv-mentions027-") as directory:
        temp=Path(directory).resolve()
        target=HERE
        extra=["--chromium",str(chrome)] if chrome else ["--no-browser"]
        if chrome:
            args.screenshots.mkdir(parents=True,exist_ok=True)
        sp.run([sys.executable,"-B",__file__,"--stage",str(target),"--work",str(temp),
                "--screenshots",str(args.screenshots.resolve()),*extra],cwd=target,check=True,timeout=160)


if __name__=="__main__":
    main()
