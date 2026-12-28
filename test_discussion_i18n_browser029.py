"""Real Chromium bilingual Discussions, roles and metadata-only wakes over local TLS."""
from argparse import ArgumentParser
from contextlib import contextmanager
import json
from pathlib import Path
from test_i18n_browser028 import CHROME
import secrets
import ssl
import subprocess
import tempfile
from threading import Thread
from unittest.mock import patch

import forge_agent_identity as identity
import forge_auth
import forge_catalogue
import forge_events
from forge_server import make_server
from test_large_git014 import certpair
from test_source_archive_browser import _spki_pin


@contextmanager
def server_at(root, cert, key, enabled=True):
    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", discussions_enabled=enabled,
                     mentions_enabled=enabled, ui_i18n_enabled=True, ui_default_locale="en") as service:
        service.origin += ":" + str(service.server_port)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        service.socket = tls.wrap_socket(service.socket, server_side=True)
        thread = Thread(target=service.serve_forever, kwargs={"poll_interval": .04}, daemon=True)
        thread.start()
        try:
            yield service
        finally:
            service.shutdown()
            thread.join(4)


BROWSER = r"""
const assert=require('node:assert/strict'), fs=require('node:fs'), {chromium}=require('playwright');
const c=JSON.parse(fs.readFileSync(0,'utf8'));
const title='<b data-test="opaque">Тема & original</b>', note='Материал <mark>plain</mark> & original';
const one='First <em>literal</em> & original', two='Nested reply without wake';
const reason='Reason <mark>not markup</mark>';
const settings={owner:[1280,false,'dark'],writer:[1280,false,'dark'],
  viewer:[360,true,'light'],outsider:[360,true,'light'],anon:[360,true,'light']};
let unexpected=0, errors=0;
const path='/r/discussionsqa/discussions', root=c.origin+path;
const choose=async (s,target,useBefore)=>{
 const {p,mobile}=s;
 if(await p.locator('.forge-account').getAttribute('open')===null) await p.locator('.forge-account > summary').click();
 const f=p.locator('.forge-account .language-picker');
 await f.locator('select').selectOption(target);
 await f.getByRole('button',{name:useBefore==='en'?'Apply language':'Применить язык',exact:true}).click();
 await p.locator('html[lang='+target+']').waitFor();
};
const text=(p,name)=>p.getByText(name,{exact:true});
const submit=async (s,f,label,action,status=303)=>{
 const done=s.p.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname==='/discussions/'+action);
 await f.getByRole('button',{name:label,exact:true}).click();
 assert.equal((await done).status(),status);
};
const moderate=async (s,scope,label,op)=>{
 const f=scope.locator('form[action="/discussions/'+op+'"]').first();
 await f.locator('..').locator('summary').click();
 await f.locator('input[name=reason]').fill(reason);
 await submit(s,f,label,op);
};
const fit=async (s)=>{
 const w=await s.p.evaluate(async()=>{await document.fonts.ready;return [innerWidth,document.documentElement.scrollWidth]});
 assert.deepEqual(w,[s.width,s.width]);
 assert.equal(await s.p.locator('[data-ui-partial]').count(),0);
};
const stale=async (s,action,fields,status)=>{
 const pending=s.p.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname==='/discussions/'+action);
 const navigation=s.p.waitForURL(c.origin+'/discussions/'+action,{waitUntil:'domcontentloaded'});
 await s.p.locator('input[name=csrf]').first().evaluate((csrf,[action,fields])=>{
  const f=document.createElement('form'); f.method='POST';f.action='/discussions/'+action;
  for(const [name,value] of Object.entries({slug:'discussionsqa',csrf:csrf.value,...fields})){
   const i=document.createElement('input');i.name=name;i.value=value;f.append(i);
  }
  document.body.append(f);f.submit();
 },[action,fields]);
 assert.equal((await pending).status(),status);await navigation;
};

(async()=>{
 const browser=await chromium.launch({executablePath:c.chrome,args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+c.spki]});
 try {
  const opened=[];
  const open=async user=>{
   const [width,mobile,theme]=settings[user];
   const ctx=await browser.newContext({viewport:{width,height:850},locale:'de-DE',isMobile:mobile,hasTouch:mobile,colorScheme:theme});
   await ctx.route('**/*',r=>{
    if(new URL(r.request().url()).origin===c.origin) return r.continue();
    unexpected++;return r.abort();
   });
   const p=await ctx.newPage();p.setDefaultTimeout(10000);
   p.on('pageerror',()=>errors++);
   if(user!=='anon'){
    await p.goto(c.origin+'/login');await p.getByLabel('Username').fill(user);await p.getByLabel('Password').fill(c.users[user]);
    await p.getByRole('button',{name:'Sign in',exact:true}).click();
   }
   opened.push(ctx);return {p,ctx,mobile,width};
  };
  const owner=await open('owner');
  if(!c.enabled){
   assert.equal((await owner.p.goto(root)).status(),404);
   await owner.p.goto(c.origin+'/r/discussionsqa');
   assert.equal(await owner.p.locator('.repo-subnav a[href$="/discussions"]').count(),0);
   return;
  }
  const anon=await open('anon');
  assert.ok([403,404].includes((await anon.p.goto(root)).status()));
  await owner.p.goto(root);
  await owner.p.getByRole('heading',{name:'Discussions',exact:true}).waitFor();
  await text(owner.p,'No topics yet').waitFor();
  await text(owner.p,'The owner needs to add a category first.').waitFor();
  await owner.p.goto(root+'/audit');await text(owner.p,'No log entries yet').waitFor();
  await choose(owner,'ru','en');
  assert.equal(new URL(owner.p.url()).pathname,path+'/audit');
  await text(owner.p,'Записей пока нет').waitFor();
  await owner.p.getByRole('link',{name:'К обсуждениям',exact:true}).click();
  const category=owner.p.locator('#discussion-category-create');
  await category.getByLabel('Название категории').fill('Fixture category');
  await category.getByLabel('Тип категории').selectOption({label:'Вопросы и ответы'});
  await submit(owner,category,'Добавить категорию','category');
  assert.equal(new URL(owner.p.url()).search,'?category=1');
  await owner.p.getByRole('navigation',{name:'Категории обсуждений'}).getByRole('link',{name:'Fixture category'}).waitFor();
  await choose(owner,'en','ru');
  assert.equal(new URL(owner.p.url()).search,'');
  await text(owner.p,'Topics in the selected category will appear here.').waitFor();

  const writer=await open('writer');await writer.p.goto(root);
  assert.equal(await writer.p.locator('#discussion-category-create').count(),0);
  assert.equal(await writer.p.getByRole('link',{name:'Moderation log'}).count(),0);
  const create=writer.p.locator('#discussion-create');
  await writer.p.locator('.discussion-create > summary').click();
  await create.getByLabel('Title').fill(title);await create.getByLabel('Topic text').fill(note);
  await submit(writer,create,'Start discussion','create');
  await writer.p.waitForURL(root+'/1');await text(writer.p,'No replies yet').waitFor();
  assert.equal(await writer.p.locator('h1').innerText(),title);
  assert.equal(await writer.p.title(),title+' | RattleVCS Forge');
  assert.equal(await writer.p.locator('.pull-description .pr-text.comment-markdown').innerText(),note);
  assert.equal(await writer.p.locator('[data-test=opaque],.pull-description mark').count(),0);
  await fit(writer);

  const viewer=await open('viewer');await viewer.p.goto(root);
  assert.equal(await viewer.p.locator('#discussion-create,#discussion-category-create').count(),0);
  await viewer.p.locator('.discussion-row').click();
  for(const [op,fields] of [['create',{category:'1',title:'not authorized',body:'not authorized'}],
                           ['lock',{id:'1'}],['hide-topic',{id:'1'}]]) {
   await stale(viewer,op,fields,403);
   await viewer.p.goto(root+'/1');
  }
  assert.equal((await viewer.p.goto(c.origin+'/r/discussionssibling/discussions')).status(),404);
  assert.equal((await viewer.p.goto(root+'/audit')).status(),404);
  await viewer.p.goto(root+'/1');
  await choose(viewer,'ru','en');
  await viewer.p.getByRole('heading',{name:'Ответы'}).waitFor();
  const form=viewer.p.locator('#discussion-reply');
  await form.locator('textarea[name=body]').fill(one);
  await text(viewer.p,'Поставит сигнал в очередь для выбранного агента. Текст ответа не отправляется.').waitFor();
  assert.equal(await form.locator('select[name=mention_agent] option').count(),2);
  await form.locator('select[name=mention_agent]').selectOption({index:1});
  await submit(viewer,form,'Опубликовать ответ','reply');
  await viewer.p.locator('#discussion-reply-1 .state-chip').waitFor();
  assert.match(await viewer.p.locator('#discussion-reply-1 .state-chip').innerText(),/^Позван @agent-/);
  await choose(viewer,'en','ru');
  assert.equal(new URL(viewer.p.url()).pathname,path+'/1');
  assert.match(await viewer.p.locator('#discussion-reply-1 .state-chip').innerText(),/^Signal queued for @agent-/);
  assert.equal(await viewer.p.locator('#discussion-reply-1 .pr-text.comment-markdown').innerText(),one);
  assert.equal(await viewer.p.locator('#discussion-reply-1 em').count(),0);
  assert.equal(await viewer.p.getByRole('button',{name:'Accept answer',exact:true}).count(),0);
  await stale(viewer,'answer',{id:'1',reply:'1'},403);
  await viewer.p.goto(root+'/1');await fit(viewer);

  await writer.p.reload();const first=writer.p.locator('#discussion-reply-1');
  await text(writer.p,'Reply to #1').click();const child=writer.p.locator('#discussion-reply-to-1');
  await child.locator('textarea[name=body]').fill(two);
  await submit(writer,child,'Post reply','reply');
  const backlink=writer.p.locator('#discussion-reply-2').getByRole('link',{name:'In reply to #1',exact:true});
  assert.equal(await backlink.getAttribute('href'),path+'/1#discussion-reply-1');
  await submit(writer,first.locator('form[action="/discussions/answer"]'),'Accept answer','answer');
  await first.getByText('Accepted answer',{exact:true}).waitFor();
  await choose(writer,'ru','en');
  await text(writer.p,'Принятый ответ').waitFor();
  await submit(writer,writer.p.locator('.pull-actions form[action="/discussions/answer"]'),'Снять отметку ответа','answer');
  assert.equal(await writer.p.locator('.discussion-accepted').count(),0);
  await choose(writer,'en','ru');

  const outsider=await open('outsider');
  assert.equal((await outsider.p.goto(root+'/1')).status(),404);
  assert.equal(await text(outsider.p,note).count(),0);
  await owner.p.goto(root+'/1');
  await moderate(owner,owner.p.locator('main'),'Lock replies','lock');
  await text(owner.p,'Locked for replies').waitFor();
  await viewer.p.reload();
  assert.equal(await viewer.p.locator('form[action="/discussions/reply"]').count(),0);
  await stale(writer,'reply',{id:'1',body:'stale text'},409);
  await text(writer.p,'The discussion was not updated: its state changed or a limit was reached. Reload the page and try again.').waitFor();
  await writer.p.goto(root+'/1');await choose(writer,'ru','en');
  await stale(writer,'reply',{id:'1',body:'stale text'},409);
  await text(writer.p,'Обсуждение не изменилось: состояние обновилось или достигнут лимит. Откройте страницу заново.').waitFor();
  await choose(owner,'ru','en');
  await moderate(owner,owner.p.locator('main'),'Открыть для ответов','unlock');
  await moderate(owner,owner.p.locator('#discussion-reply-1'),'Скрыть ответ','hide-reply');
  await text(owner.p,'Ответ скрыт модератором.').waitFor();
  await viewer.p.reload();await text(viewer.p,'A moderator hid this reply.').waitFor();
  assert.equal(await text(viewer.p,one).count(),0);
  assert.equal(await viewer.p.locator('#discussion-reply-1 .state-chip').count(),0);
  await text(viewer.p,two).waitFor();
  await choose(owner,'en','ru');
  await moderate(owner,owner.p.locator('main'),'Hide topic','hide-topic');
  await text(owner.p,'A moderator hid this topic.').waitFor();
  assert.equal(await owner.p.locator('form[action^="/discussions/"]').count(),0);
  await viewer.p.reload();await text(viewer.p,'A moderator hid this topic.').waitFor();
  assert.equal(await text(viewer.p,note).count(),0);
  assert.equal(await text(viewer.p,two).count(),0);
  await owner.p.goto(root+'/audit');
  await text(owner.p,'Moderation log').first().waitFor();
  assert.equal(await text(owner.p,reason).count(),4);
  assert.equal(await owner.p.locator('.comment-list mark').count(),0);
  await choose(owner,'ru','en');
  assert.equal(new URL(owner.p.url()).pathname,path+'/audit');
  await text(owner.p,'Тема скрыта').waitFor();
  await fit(owner);
  await viewer.p.goto(c.origin+'/r/discussionsqa');
  assert.equal(await viewer.p.locator('[data-ui-partial]').count(),0);  // Code translated by this layer.
  for(const ctx of opened) await ctx.close();
 } finally {
  await browser.close();
  assert.equal(unexpected,0);assert.equal(errors,0);
 }
})().catch(e=>{console.error(String(e.message).split('Call log:')[0].split('\n').slice(0,5).join('\n').replace(/[A-Za-z0-9_-]{40,}/g,'[fixture-value]'));process.exitCode=1});
"""


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--chromium",type=Path,default=CHROME)
    args = p.parse_args()
    if args.chromium is None: p.error('install Chromium or specify --chromium')
    with tempfile.TemporaryDirectory(prefix="forge-discussion-i18n-synthetic-") as temp:
        work = Path(temp)
        root = work / "forge"
        root.mkdir(mode=0o700)
        cert, key = certpair(work)
        users = {name: secrets.token_urlsafe(22) for name in ("owner", "writer", "viewer", "outsider")}

        def browser(service, enabled):
            config = dict(chrome=str(args.chromium.resolve()), origin=service.origin, users=users,
                          spki=_spki_pin(cert), enabled=enabled)
            result = subprocess.run(["node", "-e", BROWSER], input=json.dumps(config), text=True, timeout=150)
            if result.returncode:
                raise SystemExit("Chromium Discussions fixture failed")

        with patch.object(forge_auth, "_KDF_ITERATIONS", 1200):
            with server_at(root, cert, key) as service:
                service.store.bootstrap("owner", users["owner"])
                for who, role in (("writer", "writer"), ("viewer", "reader"), ("outsider", "reader")):
                    service.store.add_user(who, users[who], role)
                actor = service.store.login("owner", users["owner"])
                for slug in ("discussionsqa", "discussionssibling"):
                    forge_catalogue.create(root, service.store, slug)
                    with service.store._connection(write=True) as conn:
                        agent = identity.issue(conn, actor=actor, slug=slug, audience="forge-api",
                                               scopes=("wake.consume",), label="Synthetic agent")
                        forge_events.subscribe(conn, slug=slug, actor=actor, agent_id=agent.principal.credential_id,
                                               kinds=("discussion.mention.created",))
                service.store.grant("discussionsqa", "writer", "contributor")
                service.store.grant("discussionsqa", "viewer", "viewer")
                browser(service, True)
                with service.store._connection(snapshot=True) as conn:
                    rows = conn.execute("""SELECT e.slug,e.kind,e.entity,e.payload,j.state FROM forge_events e
                                           JOIN forge_wake_jobs j USING(event_id)
                                           WHERE e.kind='discussion.mention.created'""").fetchall()
                    assert len(rows) == 1
                    slug, kind, entity, payload, state = rows[0]
                    assert (slug, kind, entity, state) == ("discussionsqa", "discussion.mention.created", "reply:1:1", "pending")
                    meta = json.loads(payload)
                    assert set(meta) == {"topic", "reply", "mentioned_agent"} and meta["topic"] == meta["reply"] == 1
                    event, = (e for e in forge_events.read_after(conn, slug=slug) if e.kind == kind)
                    expected = {"event_id": event.event_id, "slug": slug, "kind": kind, "entity": entity}
                    assert event.wake() == expected
                    assert not any(e.kind == kind for e in forge_events.read_after(conn, slug="discussionssibling"))
            with server_at(root, cert, key, enabled=False) as service:
                browser(service, False)
    print("PASS: Chromium Discussions EN/RU, moderation, answers, scoped metadata-only wake, ACL, 409, and disabled endpoints")


if __name__ == "__main__":
    main()
