"""Actual Chromium login, private Discussions forms and state, isolated schema 5.

  python3 -B test_discussion_browser.py --chromium /path/to/chromium --screenshots /path/to/QA

Creates a new app copy and database, ephemeral HTTPS and fixture users only.
No release directory, existing DB, service or public host is changed.
"""

from argparse import ArgumentParser
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time

from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


LAB = Path(__file__).resolve().parent
SLUG = "synthetic-discussions"
OTHER = "private-controls"
CHROMIUM = Path(os.environ.get("RV_TEST_CHROMIUM", "/usr/bin/chromium"))


_APP = r"""
import json,ssl,sys
from pathlib import Path
import forge_server,forge_catalogue
work=Path(sys.argv[1])
root=work/"forge"
cfg=json.loads((work/"fixture.json").read_text())
with forge_server.make_server(root,("127.0.0.1",0),"https://127.0.0.1",discussions_enabled=sys.argv[2]=="on") as svc:
    if not svc.store.users():
        owner=cfg["users"]["owner"]
        svc.store.bootstrap("owner",owner)
        for name,role in (("writer","writer"),("viewer","reader"),("outsider","reader")):
            svc.store.add_user(name,cfg["users"][name],role)
        for slug in (cfg["slug"],cfg["other"]):
            forge_catalogue.create(root,svc.store,slug)
        svc.store.grant(cfg["slug"],"writer","contributor")
        svc.store.grant(cfg["slug"],"viewer","viewer")
    with svc.store._connection(snapshot=True) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()==(6,)
        assert conn.execute("PRAGMA foreign_key_check").fetchone() is None
    svc.origin="https://127.0.0.1:"+str(svc.server_address[1])
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cfg["cert"],cfg["key"])
    svc.socket=tls.wrap_socket(svc.socket,server_side=True)
    ready=work/("ready-"+sys.argv[2])
    ready.write_text(svc.origin)
    svc.serve_forever(poll_interval=.05)
"""

_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');
const conf = JSON.parse(fs.readFileSync(process.env.RV_DISCUSSION_TEST,'utf8'));
const base = '/r/'+conf.slug;
const root = base+'/discussions';
const title = 'Как оформить два варианта выпуска?';
const note = 'Сравниваем только синтетический текст. <b>Тег остаётся текстом.</b>';
const firstText = 'Первый ответ: <i>только текст</i>.';
const response = 'Вложенный ответ для теста.';
const desktop = {name:'desktop',w:1280,h:850,theme:'dark'};
const mobile = {name:'mobile',w:360,h:810,theme:'light'};

function section(page,label) {
    return page.locator('.repo-subnav').getByRole('link',{name:label,exact:true});
}
async function login(browser, username, layout, openRepo=true) {
    const external=[], broken=[];
    const context=await browser.newContext({
        viewport:{width:layout.w,height:layout.h},colorScheme:layout.theme,
        isMobile:layout.name==='mobile',hasTouch:layout.name==='mobile',
    });
    await context.route('**/*', req => {
        if(new URL(req.request().url()).origin===conf.origin) return req.continue();
        external.push('blocked non-local request');
        return req.abort();
    });
    const page=await context.newPage();
    page.on('pageerror',err=>broken.push(err.message));
    await page.goto(conf.origin);
    await page.getByLabel('Имя пользователя').fill(username);
    await page.getByLabel('Пароль').fill(conf.users[username]);
    await page.getByRole('button',{name:'Войти'}).click();
    await page.getByRole('heading',{name:'Репозитории',exact:true}).waitFor();
    if(openRepo) await page.getByRole('link',{name:conf.slug,exact:true}).click();
    return {context,page,layout,external,broken};
}
async function shot(session,file) {
    const {page,layout}=session;
    await page.evaluate(()=>document.fonts.ready);
    assert.deepEqual(await page.evaluate(()=>[
        innerWidth,document.documentElement.scrollWidth,
        parseFloat(getComputedStyle(document.body).fontSize),
    ]),[layout.w,layout.w,layout.name==='mobile'?15:14]);
    assert.equal(await page.evaluate(()=>getComputedStyle(document.body).backgroundColor),
                 layout.theme==='dark'?'rgb(21, 21, 21)':'rgb(246, 246, 246)');
    await page.screenshot({path:path.join(conf.screenshots,file),fullPage:true});
}
async function send(session,form,action,label) {
    const page=session.page;
    const pending=page.waitForResponse(r=>r.request().method()==='POST' &&
        new URL(r.url()).pathname==='/discussions/'+action);
    await form.getByRole('button',{name:label,exact:true}).click();
    assert.equal((await pending).status(),303);
}
async function toDiscussion(page) {
    await section(page,'Обсуждения').click();
    await page.getByRole('heading',{name:'Обсуждения',exact:true}).waitFor();
    assert.ok(new URL(page.url()).pathname===root);
    assert.equal(await section(page,'Задачи').getAttribute('href'),base+'/issues');
}
async function hideOrLock(session,action,label,replyNumber=null) {
    const page=session.page;
    const container=replyNumber===null ? page : page.locator('#discussion-reply-'+replyNumber);
    const opts=container.locator('details.discussion-action').filter({
        has:page.locator('form[action="/discussions/'+action+'"]')
    });
    await opts.locator('summary').click();
    const form=opts.locator('form');
    await form.locator('input[name=reason]').fill('Проверка журнала');
    await send(session,form,action,label);
}
const sessions=[];
const remember = async (...args) => {const s=await login(...args);sessions.push(s);return s;};
(async()=>{
    const browser=await chromium.launch({executablePath:conf.chromium,args:[
        '--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+conf.spki,
    ]});
    try {
        const owner=await remember(browser,'owner',desktop);
        if(conf.phase==='off') {
            assert.equal(await section(owner.page,'Обсуждения').count(),0);
            assert.equal((await owner.page.goto(conf.origin+root)).status(),404);
            console.log('PASS schema5 placeholder tab and routes absent when disabled');
            return;
        }
        const anon=await browser.newContext();
        const off=await anon.newPage();
        assert.ok([403,404].includes((await off.goto(conf.origin+root)).status()));
        assert.equal(await off.locator('#discussion-list-title').count(),0);
        await anon.close();
        await toDiscussion(owner.page);
        const category=owner.page.locator('#discussion-category-create');
        await category.getByLabel('Название категории').fill('Вопросы');
        await category.getByLabel('Тип категории').selectOption('qa');
        await send(owner,category,'category','Добавить категорию');
        await owner.page.getByRole('navigation',{name:'Категории обсуждений'}).getByRole('link',{name:'Вопросы',exact:true}).waitFor();
        assert.equal(new URL(owner.page.url()).searchParams.get('category'),'1');

        const writer=await remember(browser,'writer',desktop);
        await toDiscussion(writer.page);
        assert.equal(await writer.page.locator('#discussion-category-create').count(),0);
        await writer.page.locator('details.discussion-create > summary').click();
        const create=writer.page.locator('#discussion-create');
        await create.getByLabel('Заголовок').fill(title);
        await create.getByLabel('Текст темы').fill(note);
        await send(writer,create,'create','Начать обсуждение');
        await writer.page.getByRole('heading',{name:title,exact:true}).waitFor();
        assert.equal(new URL(writer.page.url()).pathname,root+'/1');
        await writer.page.getByText(note,{exact:true}).waitFor();
        assert.equal(await writer.page.locator('.pull-description b').count(),0);

        const viewer=await remember(browser,'viewer',mobile);
        await toDiscussion(viewer.page);
        assert.equal(await viewer.page.locator('#discussion-create').count(),0);
        const discussionLink=viewer.page.locator('.pull-list').getByRole('link',{name:new RegExp('два варианта')});
        await discussionLink.click();
        await viewer.page.getByRole('heading',{name:title,exact:true}).waitFor();
        const csrf=await viewer.page.locator('#discussion-reply input[name=csrf]').inputValue();
        const baseForm={slug:conf.slug,category:'1',title:'must not appear',body:'must not appear'};
        for(const [request,status] of [
            [{headers:{Origin:conf.origin},form:{...baseForm,csrf}},403],
            [{headers:{Origin:conf.origin},form:{slug:conf.slug,id:'1',body:'must not appear',csrf:'incorrect'}},403],
            [{headers:{Origin:'https://invalid.example'},form:{slug:conf.slug,id:'1',body:'must not appear',csrf}},403],
        ]) {
            const route=request.form.category ? 'create' : 'reply';
            const denied=await viewer.context.request.post(conf.origin+'/discussions/'+route,request);
            assert.equal(denied.status(),status);
        }
        assert.equal((await viewer.page.goto(conf.origin+'/r/'+conf.other+'/discussions')).status(),404);
        await viewer.page.goto(conf.origin+root+'/1');
        const reply=viewer.page.locator('#discussion-reply');
        await reply.getByLabel('Текст ответа').fill(firstText);
        await send(viewer,reply,'reply','Опубликовать ответ');
        await viewer.page.locator('#discussion-reply-1').getByText(firstText,{exact:true}).waitFor();
        assert.equal(await viewer.page.locator('#discussion-reply-1 i').count(),0);
        assert.equal(await viewer.page.getByRole('button',{name:'Принять ответ',exact:true}).count(),0);

        await writer.page.reload();
        const first=writer.page.locator('#discussion-reply-1');
        await first.getByText('Ответить на #1',{exact:true}).click();
        const child=writer.page.locator('#discussion-reply-to-1');
        await child.getByLabel('Текст ответа').fill(response);
        await send(writer,child,'reply','Опубликовать ответ');
        await writer.page.locator('#discussion-reply-2').getByText(response,{exact:true}).waitFor();
        assert.equal(await writer.page.locator('#discussion-reply-2').getByRole('link',{name:'Ответ на #1',exact:true})
                     .getAttribute('href'),root+'/1#discussion-reply-1');
        await send(writer,first.locator('form[action="/discussions/answer"]'),'answer','Принять ответ');
        await first.getByText('Принятый ответ',{exact:true}).waitFor();
        await viewer.page.goto(conf.origin+root+'/1');
        assert.match(await viewer.page.locator('#discussion-reply-1').innerText(),/Принятый ответ/);
        const discussionTab=await section(viewer.page,'Обсуждения').boundingBox();
        assert.ok(discussionTab.height>=44);
        await shot(viewer,'mobile-light-discussion.png');
        await writer.page.goto(conf.origin+root+'?category=1');
        await writer.page.getByText('Есть принятый ответ',{exact:true}).waitFor();
        await shot(writer,'desktop-dark-discussions.png');

        const outsider=await remember(browser,'outsider',mobile,false);
        assert.equal((await outsider.page.goto(conf.origin+root+'/1')).status(),404);
        assert.equal(await outsider.page.getByText(note,{exact:true}).count(),0);
        await owner.page.goto(conf.origin+root+'/1');
        await hideOrLock(owner,'lock','Закрыть для ответов');
        await owner.page.getByText('Закрыта для ответов',{exact:true}).waitFor();
        await viewer.page.reload();
        assert.equal(await viewer.page.locator('form[action="/discussions/reply"]').count(),0);
        await hideOrLock(owner,'unlock','Открыть для ответов');
        await hideOrLock(owner,'hide-reply','Скрыть ответ',1);
        await owner.page.locator('#discussion-reply-1').getByText('Ответ скрыт модератором.',{exact:true}).waitFor();
        await viewer.page.reload();
        assert.equal(await viewer.page.getByText(firstText,{exact:true}).count(),0);
        assert.equal(await viewer.page.getByText('Принятый ответ',{exact:true}).count(),0);
        assert.match(await viewer.page.locator('#discussion-reply-2').innerText(),/Вложенный ответ/);
        assert.equal((await viewer.page.goto(conf.origin+root+'/audit')).status(),404);
        await owner.page.goto(conf.origin+root+'/audit');
        await owner.page.getByRole('heading',{name:'Журнал модерации',exact:true}).waitFor();
        await owner.page.getByText('Ответ скрыт',{exact:true}).waitFor();
        assert.equal(await owner.page.getByText('Проверка журнала',{exact:true}).count(),3);
        assert.equal(await owner.page.getByText(firstText,{exact:true}).count(),0);
        await shot(owner,'desktop-dark-discussion-audit.png');
        console.log('PASS real Chromium: category, thread, scoped reply, nested reply, Q&A, moderation and private ACL/CSRF');
    } finally {
        for(const s of sessions) {
            assert.deepEqual(s.external,[]);
            assert.deepEqual(s.broken,[]);
            await s.context.close();
        }
        await browser.close();
    }
})().catch(err=>{
    // Playwright's own Call log can include fixture cookie headers. Never
    // print it, or assertion payloads that might contain credentials.
    const msg=String(err.message||'').split('Call log:')[0].split('Call log')[0].split('\n').slice(0,8).join('\n');
    console.error(String(err.name||'Error')+': '+msg.replace(/[a-zA-Z0-9_-]{40,}/g,'[fixture-value]'));
    process.exitCode=1;
});
"""


@contextmanager
def _app(work, app, phase):
    child = sp.Popen([sys.executable, "-B", "-c", _APP, str(work), phase], cwd=app,
                     env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")},
                     stdout=sp.DEVNULL, stderr=sp.PIPE)
    try:
        until = time.monotonic() + 15
        ready = work / ("ready-" + phase)
        while not ready.exists() and child.poll() is None and time.monotonic() < until:
            time.sleep(.04)
        if not ready.exists() or child.poll() is not None:
            # Child trace is intentionally not exposed; fixture config holds secrets.
            raise RuntimeError(f"Staged schema-5 browser app did not start ({phase}, code {child.poll()})")
        yield ready.read_text()
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except sp.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        child.stderr.close()


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-discussion-web-") as directory:
        import secrets
        work = Path(directory).resolve()
        app = LAB
        (work / "forge").mkdir(mode=0o700)
        cert, key = certpair(work)
        cfg = work / "fixture.json"
        cfg.touch(mode=0o600)
        config = dict(slug=SLUG, other=OTHER, chromium=str(chromium), screenshots=str(screenshots),
                      cert=str(cert), key=str(key), spki=_spki_pin(cert),
                      users={who:secrets.token_urlsafe(27) for who in ("owner", "writer", "viewer", "outsider")})
        cfg.write_text(json.dumps(config))
        for phase in ("off", "on"):
            with _app(work, app, phase) as origin:
                cfg.write_text(json.dumps(dict(config, origin=origin, phase=phase)))
                result = sp.run(["node", "-e", _BROWSER], check=False, timeout=100, cwd=LAB,
                                env={**os.environ, "RV_DISCUSSION_TEST": str(cfg), "NODE_EXTRA_CA_CERTS": str(cert)})
                if result.returncode:
                    raise RuntimeError(f"Local Discussions Chromium phase {phase} failed")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, default=CHROMIUM)
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "integration-discussion-qa")
    args = parser.parse_args()
    run(args.chromium.resolve(strict=True), args.screenshots.resolve())
