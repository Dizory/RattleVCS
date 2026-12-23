"""Actual Forge owner Wake UI through Chromium over disposable HTTPS.

python3 -B test_wake_browser.py
python3 -B test_wake_browser.py --app ./fixtures/releases/0.25

Uses the real staged Forge handler, browser forms and Issue emission, not a
mock endpoint or an external wake runner.
"""

from argparse import ArgumentParser
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile
import time

from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


HERE = Path(__file__).resolve().parent
CHROMIUM = Path(os.environ.get("RV_TEST_CHROMIUM", "/usr/bin/chromium"))
SLUG = "synthetic-wake-browser"
_APP = r"""
import json,ssl,sys
from pathlib import Path
import forge_server,forge_catalogue,forge_agent_identity
work=Path(sys.argv[1])
root=work/"forge"
cfg=json.loads((work/"fixture.json").read_text())
with forge_server.make_server(root,("127.0.0.1",0),"https://127.0.0.1",discussions_enabled=sys.argv[2]=="on") as svc:
    if not svc.store.users():
        svc.store.bootstrap("owner",cfg["users"]["owner"])
        for name,role in (("writer","writer"),("reader","reader")):
            svc.store.add_user(name,cfg["users"][name],role)
        forge_catalogue.create(root,svc.store,cfg["slug"])
        svc.store.grant(cfg["slug"],"writer","contributor")
        svc.store.grant(cfg["slug"],"reader","viewer")
        owner=svc.store.login("owner",cfg["users"]["owner"])
        with svc.store._connection(write=True) as conn:
            issued=forge_agent_identity.issue(conn,slug=cfg["slug"],actor=owner,audience="forge-mcp",
                                             scopes=("wake.consume",),label="Synthetic wake browser token")
            agent=issued.principal.credential_id
        del issued
        svc.store.logout(owner[0])
        (work/"agent-id").write_text(agent)
    svc.origin="https://127.0.0.1:"+str(svc.server_address[1])
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cfg["cert"],cfg["key"])
    svc.socket=tls.wrap_socket(svc.socket,server_side=True)
    (work/("ready-"+sys.argv[2])).write_text(svc.origin)
    svc.serve_forever(poll_interval=.05)
"""

_BROWSER = r"""
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {chromium}=require('playwright');
const cfg=JSON.parse(fs.readFileSync(process.env.RV_WAKE_BROWSER,'utf8'));
const base='/r/'+cfg.slug;
const url=base+'/settings/wake';
const title='Тестовая задача из браузера';
const body='Это содержимое задачи не попадает в карточку задания.';
const desk={theme:'dark',width:1280,height:850};
const mob={theme:'light',width:360,height:800};
const clients=[];

async function login(browser,who,layout){
    const external=[],broken=[];
    const context=await browser.newContext({viewport:{width:layout.width,height:layout.height},
        colorScheme:layout.theme,isMobile:layout.width===360,hasTouch:layout.width===360});
    clients.push({context,external,broken});
    await context.route('**/*',req=>{
        if(new URL(req.request().url()).origin===cfg.origin)return req.continue();
        external.push('blocked');return req.abort();
    });
    const page=await context.newPage();
    page.on('pageerror',()=>broken.push('error'));
    await page.goto(cfg.origin);
    await page.getByLabel('Имя пользователя').fill(who);
    await page.getByLabel('Пароль').fill(cfg.users[who]);
    await page.getByRole('button',{name:'Войти'}).click();
    await page.getByRole('heading',{name:'Репозитории',exact:true}).waitFor();
    await page.getByRole('link',{name:cfg.slug,exact:true}).click();
    return page;
}
function tab(page,label){return page.locator('.repo-subnav').getByRole('link',{name:label,exact:true});}
async function shot(page,layout,filename){
    await page.evaluate(()=>document.fonts.ready);
    assert.deepEqual(await page.evaluate(()=>[innerWidth,document.documentElement.scrollWidth,
        parseFloat(getComputedStyle(document.body).fontSize)]),
        [layout.width,layout.width,layout.width===360?15:14]);
    await page.screenshot({path:path.join(cfg.screenshots,filename),fullPage:true});
}
async function post(page,route,form,text){
    const pending=page.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname===route);
    await form.getByRole('button',{name:text,exact:true}).click();
    assert.equal((await pending).status(),303);
}
async function issue(page,n){
    await page.goto(cfg.origin+base+'/issues');
    const form=page.locator('#issue-create');
    if(!await form.isVisible())await page.getByText('Новая задача',{exact:true}).click();
    await form.getByLabel('Заголовок').fill(title+' '+n);
    await form.getByLabel('Описание').fill(body);
    await post(page,'/issues/create',form,'Создать задачу');
    await page.getByRole('heading',{name:title+' '+n,exact:true}).waitFor();
}
async function cancel(page,container,route,caption){
    const details=container.locator('details').filter({has:page.locator('form[action="'+route+'"]')});
    await details.locator('summary').click();
    const form=details.locator('form');
    await form.getByRole('checkbox').check();
    await post(page,route,form,caption);
}
(async()=>{
  const browser=await chromium.launch({executablePath:cfg.chromium,
    args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+cfg.spki]});
  try {
    const owner=await login(browser,'owner',desk);
    await tab(owner,'Настройки').click();
    const link=owner.getByRole('link',{name:'Подписки на события',exact:true});
    if(cfg.phase==='off'){
        assert.equal(await link.count(),0);
        assert.equal((await owner.goto(cfg.origin+url)).status(),404);
        console.log('PASS Wake settings hidden with platform off');
        return;
    }
    assert.equal(await link.getAttribute('href'),url);
    await link.click();
    await owner.getByRole('heading',{name:'Подписки на события',exact:true}).waitFor();
    const form=owner.locator('#wake-subscribe');
    await form.getByLabel('Идентификатор сервисного токена').selectOption(cfg.agent);
    await form.getByLabel('Интерфейс токена').selectOption('forge-mcp');
    await form.getByRole('checkbox',{name:'Открыта задача',exact:true}).check();
    await form.getByRole('checkbox',{name:'Запрос успешно слит',exact:true}).check();
    assert.equal(await form.locator('input[value="pr.merged"]').count(),1);
    assert.equal(await form.locator('input[value="git.push"],input[value$=".mention.created"]').count(),0);
    const consent=form.locator('input[name=confirm]');
    assert.equal(await consent.isChecked(),false);
    assert.equal(await consent.evaluate(node=>node.checkValidity()),false);
    await shot(owner,desk,'desktop-dark-wake-consent.png');
    await consent.check();
    await post(owner,url+'/subscribe',form,'Включить подписку');
    await owner.locator('#wake-bindings').getByText('Активна',{exact:true}).waitFor();
    assert.equal(await owner.locator('#wake-subscribe').count(),0);

    const reader=await login(browser,'reader',mob);
    assert.equal(await tab(reader,'Настройки').count(),0);
    assert.equal((await reader.goto(cfg.origin+url)).status(),403);
    const writer=await login(browser,'writer',desk);
    await issue(writer,1);
    const mobileOwner=await login(browser,'owner',mob);
    await mobileOwner.goto(cfg.origin+url);
    const first=mobileOwner.locator('#wake-job-1');
    await first.getByText('Ожидает',{exact:true}).waitFor();
    const meta=await first.locator('code').textContent();
    assert.match(meta,/^[a-f0-9]{32}$/);
    assert.equal(await mobileOwner.getByText(body,{exact:true}).count(),0);
    assert.equal(await mobileOwner.getByText(title+' 1',{exact:true}).count(),0);
    assert.doesNotMatch(await mobileOwner.locator('main').innerText(),/rva_(api|mcp)_|lease_token/);
    await shot(mobileOwner,mob,'mobile-light-wake-job.png');
    await cancel(mobileOwner,first,url+'/cancel-job','Отменить задание');
    await first.getByText('Отменено',{exact:true}).waitFor();

    await issue(writer,2);
    await owner.reload();
    await owner.locator('#wake-job-2').getByText('Ожидает',{exact:true}).waitFor();
    await cancel(owner,owner.locator('#wake-bindings'),url+'/unsubscribe','Отменить подписку');
    await owner.locator('#wake-bindings').getByText('Отменена',{exact:true}).waitFor();
    await owner.locator('#wake-job-2').getByText('Отменено',{exact:true}).waitFor();
    await issue(writer,3);
    await owner.reload();
    assert.equal(await owner.locator('#wake-jobs > li').count(),2);
    console.log('PASS actual Chromium: owner consent, real Issue wake, metadata only, cancel job and binding, private 403');
  } finally {
    for(const c of clients){assert.deepEqual(c.external,[]);assert.deepEqual(c.broken,[]);await c.context.close();}
    await browser.close();
  }
})().catch(err=>{
    const msg=String(err.message||'').split('Call log')[0].split('\n').slice(0,7).join('\n');
    console.error(String(err.name||'Error')+': '+msg.replace(/[a-zA-Z0-9_-]{40,}/g,'[fixture-value]'));
    process.exitCode=1;
});
"""


@contextmanager
def _service(work, app, phase):
    child = sp.Popen([sys.executable, "-B", "-c", _APP, str(work), phase], cwd=app,
                     env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")},
                     stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        until = time.monotonic() + 15
        marker = work / ("ready-" + phase)
        while not marker.exists() and child.poll() is None and time.monotonic() < until:
            time.sleep(.04)
        if not marker.exists() or child.poll() is not None:
            raise RuntimeError(f"Staged Wake fixture server did not start ({phase}, code {child.poll()})")
        yield marker.read_text()
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except sp.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def run(chromium, screenshots, app=None):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-wake-browser-") as directory:
        work = Path(directory).resolve()
        if app is None:
            app = HERE
        if "forge_wake_ui" not in (app / "forge_server.py").read_text():
            raise RuntimeError("The selected staging copy does not have the actual Wake web hook")
        (work / "forge").mkdir(mode=0o700)
        cert, key = certpair(work)
        cfg = work / "fixture.json"
        cfg.touch(mode=0o600)
        settings = dict(slug=SLUG, chromium=str(chromium), screenshots=str(screenshots), spki=_spki_pin(cert),
                        cert=str(cert), key=str(key),
                        users={who:secrets.token_urlsafe(27) for who in ("owner", "writer", "reader")})
        cfg.write_text(json.dumps(settings))
        for phase in ("off", "on"):
            with _service(work, app, phase) as origin:
                cfg.write_text(json.dumps(dict(settings, origin=origin, phase=phase,
                                               agent=(work / "agent-id").read_text())))
                proc = sp.run(["node", "-e", _BROWSER], check=False, timeout=100, cwd=HERE,
                              env={**os.environ, "RV_WAKE_BROWSER": str(cfg)})
                if proc.returncode:
                    raise RuntimeError(f"Wake UI test failed in phase {phase}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, default=CHROMIUM)
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "integration-wake-qa")
    parser.add_argument("--app", type=Path)
    args = parser.parse_args()
    run(args.chromium.resolve(strict=True), args.screenshots.resolve(),
        args.app.resolve(strict=True) if args.app else None)
