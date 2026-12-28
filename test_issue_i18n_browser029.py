"""Real Chromium Issues EN/RU smoke on synthetic Forge repositories over local TLS."""
from argparse import ArgumentParser
import json
from pathlib import Path
from test_i18n_browser028 import CHROME
import secrets
import ssl
import subprocess
import tempfile
from contextlib import contextmanager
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
def server_at(root, cert, key):
    with make_server(root,("127.0.0.1",0),"https://127.0.0.1",discussions_enabled=True,
                     mentions_enabled=True,ui_i18n_enabled=True,ui_default_locale="en") as service:
        service.origin += ":" + str(service.server_port)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert,key)
        service.socket=tls.wrap_socket(service.socket,server_side=True)
        thread=Thread(target=service.serve_forever,kwargs={"poll_interval":.04},daemon=True)
        thread.start()
        try:
            yield service
        finally:
            service.shutdown()
            thread.join(4)


BROWSER=r"""
const assert=require('node:assert/strict'), fs=require('node:fs');
const {chromium}=require('playwright');
const c=JSON.parse(fs.readFileSync(0,'utf8'));
(async () => {
 const browser=await chromium.launch({executablePath:c.chrome,
  args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+c.spki]});
 try {
  for (const d of [{slug:'issues-wide',w:1280,mobile:false,mode:'dark'},
                   {slug:'issues-narrow',w:360,mobile:true,mode:'light'}]) {
   const ctx=await browser.newContext({viewport:{width:d.w,height:900},isMobile:d.mobile,
     hasTouch:d.mobile,colorScheme:d.mode,locale:'de-DE'});
   let ext=0,errors=0;
   await ctx.route('**/*',r => {
    if (new URL(r.request().url()).origin === c.origin) return r.continue();
    ext++;return r.abort();
   });
   const page=await ctx.newPage();
   page.setDefaultTimeout(12000);
   page.on('pageerror',()=>errors++);
   const base=c.origin+'/r/'+d.slug+'/issues';
   const name='<em data-fixture="x">Строка & literal</em>';
   const detail='<em data-fixture="body">Описание & literal</em>';
   const text='<em data-fixture="comment">Комментарий & literal</em>';
   await page.goto(c.origin+'/login');
   await page.getByLabel('Username').fill('owner');
   await page.getByLabel('Password').fill(c.password);
   await page.getByRole('button',{name:'Sign in',exact:true}).click();
   await page.goto(base);
   assert.equal(await page.locator('html').getAttribute('lang'),'en');
   await page.getByRole('heading',{name:'Issues',exact:true}).waitFor();
   await page.getByText('No issues yet',{exact:true}).waitFor();
   const create=page.locator('#issue-create');
   await page.locator('.issue-create > summary').click();
   await create.locator('input[name=title]').fill(name);
   await create.locator('textarea[name=description]').fill(detail);
   await create.getByRole('button',{name:'Create issue',exact:true}).click();
   await page.waitForURL(base+'/1');
   assert.equal(await page.locator('h1').innerText(),name);
   assert.equal(await page.title(),name+' | RattleVCS Forge');
   assert.equal(await page.locator('em[data-fixture]').count(),0);
   assert.equal(await page.locator('#issue-state').innerText(),'Open');
   assert.equal(await page.locator('.pull-description .pr-text.comment-markdown').innerText(),detail);
   assert.equal(await page.locator('[data-ui-partial]').count(),0);
   const comment=page.locator('#issue-comment');
   await comment.locator('textarea[name=body]').fill(text);
   await comment.getByText('Notify an agent',{exact:false}).first().waitFor();
   await comment.locator('select[name=mention_agent]').selectOption({index:1});
   await comment.getByRole('button',{name:'Add comment',exact:true}).click();
   await page.locator('.comment-list .state-chip').waitFor();
   assert.match(await page.locator('.comment-list .state-chip').innerText(),/^Signal queued for @agent-/);
   assert.equal(await page.locator('.comment-list .pr-text.comment-markdown').innerText(),text);
   assert.equal(await page.locator('em[data-fixture]').count(),0);
   await page.goto(base);
   await page.locator('span[aria-label="Comments: 1"]').waitFor();
   await page.locator('a.issue-row').click();
   const choose=async (code,current) => {
    if (await page.locator('.forge-account').getAttribute('open') === null)
      await page.locator('.forge-account > summary').click();
    const f=page.locator('.forge-account .language-picker');
    await f.locator('select').selectOption(code);
    await f.getByRole('button',{name:current==='en'?'Apply language':'Применить язык',exact:true}).click();
    assert.equal(await page.locator('html').getAttribute('lang'),code);
   };
   await choose('ru','en');
   assert.equal(new URL(page.url()).pathname,'/r/'+d.slug+'/issues/1');
   assert.equal(await page.locator('h1').innerText(),name);
   assert.equal(await page.locator('#issue-state').innerText(),'Открыта');
   await page.getByRole('heading',{name:'Комментарии',exact:true}).waitFor();
   await page.locator('#issue-close').getByRole('button',{name:'Закрыть задачу',exact:true}).click();
   assert.equal(await page.locator('#issue-state').innerText(),'Закрыта');
   assert.equal(await page.locator('#issue-comment').count(),0);
   await choose('en','ru');
   assert.equal(await page.locator('#issue-state').innerText(),'Closed');
   // Submit an ordinary same-origin stale form. Fetch/XHR are correctly
   // blocked by the UI CSP, so the browser exercises normal form semantics.
   const [invalid]=await Promise.all([
     page.waitForResponse(r => r.url()===c.origin+'/issues/close' && r.request().method()==='POST'),
     page.locator('#issue-reopen').evaluate(f=>{const stale=f.cloneNode(true);
       stale.removeAttribute('id'); stale.action='/issues/close'; document.body.appendChild(stale); stale.submit();})
   ]);
   assert.equal(invalid.status(),409);
   await page.getByText('Could not update the issue: its state changed or a limit was reached.',{exact:true}).waitFor();
   assert.equal(await page.getByText('Не удалось обновить задачу: её состояние изменилось или достигнут лимит.',{exact:true}).count(),0);
   await page.goto(base+'/1');
   await page.getByRole('button',{name:'Reopen issue',exact:true}).click();
   assert.equal(await page.locator('#issue-state').innerText(),'Open');
   const widths=await page.evaluate(async () => {await document.fonts.ready; return [innerWidth,document.documentElement.scrollWidth]});
   assert.deepEqual(widths,[d.w,d.w]);
   assert.equal(await page.locator('.comment-list .pr-text.comment-markdown').innerText(),text);
   await page.goto(c.origin+'/r/'+d.slug+'/discussions');
   await page.getByRole('heading',{name:'Discussions',exact:true}).waitFor();
   assert.equal(await page.locator('[data-ui-partial]').count(),0);
   assert.equal(ext,0);
   assert.equal(errors,0);
   await ctx.close();
  }
 } finally { await browser.close(); }
})().catch(e=>{console.error(String(e.message).split('\n').slice(0,8).join('\n'));process.exitCode=1});
"""


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--chromium",type=Path,default=CHROME)
    args=parser.parse_args()
    if args.chromium is None: parser.error('install Chromium or specify --chromium')
    with tempfile.TemporaryDirectory(prefix="forge-issue-i18n-synthetic-") as temp:
        work=Path(temp).resolve()
        root=work/"forge"
        root.mkdir(mode=0o700)
        cert,key=certpair(work)
        with server_at(root,cert,key) as service:
            password=secrets.token_urlsafe(21)
            with patch.object(forge_auth,"_KDF_ITERATIONS",1200):
                service.store.bootstrap("owner",password)
                actor=service.store.login("owner",password)
                for slug in ("issues-wide","issues-narrow"):
                    forge_catalogue.create(root,service.store,slug)
                    with service.store._connection(write=True) as conn:
                        agent=identity.issue(conn,actor=actor,slug=slug,audience="forge-api",
                                              scopes=("wake.consume",),label="Synthetic available agent")
                        forge_events.subscribe(conn,slug=slug,actor=actor,agent_id=agent.principal.credential_id,
                                               kinds=("issue.mention.created",))
                config={"chrome":str(args.chromium.resolve()),"origin":service.origin,
                        "password":password,"spki":_spki_pin(cert)}
                tried=subprocess.run(["node","-e",BROWSER],input=json.dumps(config),text=True,timeout=105)
                if tried.returncode:
                    raise SystemExit("Chromium Issues fixture failed")
            with service.store._connection(snapshot=True) as conn:
                rows=conn.execute("""SELECT e.slug,e.kind,e.entity,j.state FROM forge_events e
                                     JOIN forge_wake_jobs j USING(event_id)
                                     WHERE e.kind='issue.mention.created' ORDER BY e.slug""").fetchall()
                assert rows==[(slug,"issue.mention.created","issue:1","pending") for slug in ("issues-narrow","issues-wide")],rows
    print("PASS: real Chromium desktop/mobile Issues EN/RU, forms, escaped text, exact wake, 409, RU fallback elsewhere")


if __name__=="__main__":
    main()
