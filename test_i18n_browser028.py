"""Real HTTPS login/locale forms and pinned search over a fresh stock-Git fixture."""
from argparse import ArgumentParser
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
from threading import Thread
from types import SimpleNamespace
from urllib.parse import urlencode

import forge_auth
import forge_catalogue
from forge_server import make_server
from test_large_git014 import StockGit, Redactor, certpair
from test_source_archive_browser import _spki_pin

SLUG = "fixture-source"
MARK = "literal[.]CAM"
FILE = "src/Post.cs"
CHROME = os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium") or shutil.which("chromium-browser")


@contextmanager
def running(root, cert, key, *, active, default):
    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", repo_search_enabled=True,
                     ui_i18n_enabled=active, ui_default_locale=default) as server:
        server.origin += f":{server.server_address[1]}"
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(5)


def call(server, cert, path, *, form=None, origin=True, cookie=(), method=None):
    conn = http.client.HTTPSConnection("127.0.0.1", server.server_address[1], timeout=12,
                                      context=ssl.create_default_context(cafile=str(cert)))
    headers = {}
    body = None
    if origin:
        headers["Origin"] = server.origin if origin is True else origin
    if cookie:
        headers["Cookie"] = "; ".join(cookie)
    if form is not None:
        body = urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        conn.request(method or ("POST" if body is not None else "GET"), path, body=body, headers=headers)
        with conn.getresponse() as response:
            raw = response.read()
            return response.status, dict(response.getheaders()), raw.decode()
    finally:
        conn.close()


def verify_http(server, cert, store, accounts):
    query = dict(locale="ru", return_to="//external.invalid/a")
    code, fields, _ = call(server, cert, "/locale", form=query)
    assert code == 303 and fields["Location"] == "/"
    cookie = fields["Set-Cookie"]
    assert cookie.startswith("__Host-rvlocale=ru; Path=/; Secure; HttpOnly; SameSite=Strict;")
    assert "Domain" not in cookie and fields["Cache-Control"] == "no-store"
    assert code == 303 and "form-action 'self'" in fields["Content-Security-Policy"]
    assert call(server, cert, "/locale", form=query, origin="https://elsewhere.invalid")[0] == 403
    assert call(server, cert, "/locale", form=query, origin=False)[0] == 403
    assert call(server, cert, "/locale")[0] == 403
    assert call(server, cert, "/locale", form=dict(query, locale="fr"))[0] == 400
    assert call(server, cert, "/locale", form=dict(query, csrf="not an anonymous field"))[0] == 400
    assert call(server, cert, "/locale?extra=1", form=query)[0] == 404
    assert call(server, cert, "/locale", form={**query, "return_to":"a"*800})[0] == 400
    assert call(server, cert, "/locale", form=[*query.items(), ("locale", "en")])[0] == 400
    session = store.login("reader", accounts["reader"])
    cookies = ("__Host-rvsession=" + session[0], "__Host-rvlocale=ru")
    query = dict(locale="en", return_to=f"/r/{SLUG}/search?branch=main&query=NOT-KEPT")
    assert call(server, cert, "/locale", cookie=cookies, form=query)[0] == 403
    assert call(server, cert, "/locale", cookie=cookies, form=dict(query, csrf="unexpected"))[0] == 403
    code, fields, _ = call(server, cert, "/locale", cookie=cookies, form=dict(query, csrf=session[1]))
    assert code == 303 and fields["Location"] == f"/r/{SLUG}/search"
    assert fields["Set-Cookie"].startswith("__Host-rvlocale=en; ")
    assert store.session(session[0])[0] == "reader"
    assert call(server, cert, f"/r/private-elsewhere/search", cookie=cookies)[0] == 404
    assert call(server, cert, "/ui-locales/en.json", cookie=cookies)[0] == 404
    # Expired/logout session cookie cannot prevent the anonymous login preference.
    store.logout(session[0])
    assert call(server, cert, "/locale", cookie=cookies, form=query)[0] == 303
    assert '<html lang="en">' in call(server, cert, "/", cookie=("__Host-rvlocale=ru", "__Host-rvlocale=ru"))[2]
    assert '<html lang="ru">' in call(server, cert, "/", cookie=("__Host-rvlocale=ru",))[2]
    assert call(server, cert, "/login", method="HEAD")[2] == ""


BROWSER = r"""
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path');
const {chromium} = require('playwright');
const c = JSON.parse(fs.readFileSync(0, 'utf8'));
(async () => {
 const browser = await chromium.launch({executablePath:c.chrome,
   args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+c.spki]});
 try {
  for (const d of [{width:1280,height:850,mobile:false,mode:'dark'}, {width:360,height:800,mobile:true,mode:'light'}]) {
   const ctx = await browser.newContext({viewport:{width:d.width,height:d.height},isMobile:d.mobile,
      hasTouch:d.mobile,colorScheme:d.mode,locale:'de-DE'});
   let external = 0, errors = 0;
   await ctx.route('**/*', r => {
     if (new URL(r.request().url()).origin === c.origin) return r.continue();
     external++; return r.abort();
   });
   const p = await ctx.newPage();
   p.on('pageerror',()=>errors++);
   const chromeCheck = async () => {
     const widths = await p.evaluate(async () => {
       await document.fonts.ready;
       return [innerWidth,document.documentElement.scrollWidth];
     });
     assert.deepEqual(widths,[d.width,d.width]);
   };
   const lang = async (want) => assert.equal(await p.locator('html').getAttribute('lang'),want);
   const pick = async (want, isLogin, current) => {
     if (!isLogin && (await p.locator('.forge-account').getAttribute('open')) === null) {
       await p.locator('.forge-account > summary').click();
     }
     const selector = isLogin ? '.auth-card .language-picker' : '.forge-account .language-picker';
     const form = p.locator(selector);
     const visibleName = current === 'en' ? 'Interface language' : 'Язык интерфейса';
     const action = current === 'en' ? 'Apply language' : 'Применить язык';
     const select = form.getByLabel(visibleName);
     assert.equal(await select.inputValue(), current);
     const [box, btn] = await Promise.all([select.boundingBox(),form.getByRole('button',{name:action}).boundingBox()]);
     if (d.mobile) assert.ok(box.height >= 44 && btn.height >= 44);
     await select.selectOption(want);
     await form.getByRole('button',{name:action}).click();
     await lang(want);
   };
   await p.goto(c.origin+'/login');
   await lang('en');
   assert.equal(await p.getByRole('heading',{level:1}).innerText(),'Sign in to Forge');
   await p.keyboard.press('Tab');
   assert.equal(await p.evaluate(()=>document.activeElement.textContent),'Skip to content');
   await pick('ru',true,'en');
   assert.equal(await p.getByRole('heading',{level:1}).innerText(),'Вход в Forge');
   await chromeCheck();
   if (d.mobile) await p.screenshot({path:path.join(c.shots,'mobile-light-login-ru.png'),fullPage:true});
   await p.getByLabel('Имя пользователя').fill('reader');
   await p.getByLabel('Пароль').fill(c.pass);
   await p.getByRole('button',{name:'Войти',exact:true}).click();
   await p.getByRole('heading',{level:1,name:'Репозитории'}).waitFor();
   if (d.mobile) await p.locator('.gh-menu-button').click();
   const navSearch = p.locator(d.mobile ? '#workspace-drawer .global-search' : '.gh-appbar-inner .global-search');
   await navSearch.getByRole('searchbox').fill(c.slug);
   await navSearch.getByRole('button').click();
   assert.equal(new URL(p.url()).searchParams.get('q'),c.slug);
   await pick('en',false,'ru');
   assert.equal(new URL(p.url()).search,'');
   await p.getByRole('heading',{level:1,name:'Repositories'}).waitFor();
   await p.getByRole('link',{name:c.slug,exact:true}).click();
   await lang('en');
   assert.equal(await p.locator('[data-ui-partial]').count(),0);  // Code localized by the .29 layer.
   assert.equal(await p.locator('.language-fallback').count(),0);
   assert.equal(await p.locator('.repo-subnav').getAttribute('lang'),'en');
   await p.locator('.code-toolbar').getByRole('link',{name:'Search code',exact:true}).click();
   await p.getByRole('heading',{level:1,name:'Code search'}).waitFor();
   assert.equal(await p.locator('[data-ui-partial]').count(),0);
   const f = p.locator('#repo-search-form');
   await f.getByLabel('What to find').fill(c.mark);
   // Desktop and mobile share the existing 800 ms per-repository cooldown.
   await new Promise(resolve => setTimeout(resolve, 850));
   const outcome = p.waitForResponse(r => r.request().method() === 'POST' && r.url().endsWith('/search'));
   await f.getByRole('button',{name:'Find matches',exact:true}).click();
   assert.equal((await outcome).status(),200,'English pinned search status');
   const matches = p.locator('#repo-search-results');
   await matches.waitFor();
   assert.equal(await matches.locator('mark').innerText(),c.mark);
   assert.equal(await matches.locator('em').count(),0);
   assert.ok((await matches.innerText()).includes('<em>'+c.mark+'</em>'));
   assert.ok((await matches.innerText()).includes('Line 2'));
   const link = new URL(await matches.locator('a').getAttribute('href'),c.origin);
   assert.equal(link.searchParams.get('path'),c.file);
   assert.equal(link.searchParams.get('expected_tip'),c.tip);
   assert.equal(new URL(p.url()).search,'');
   await chromeCheck();
   await p.screenshot({path:path.join(c.shots,(d.mobile?'mobile-light':'desktop-dark')+'-search-en.png'),fullPage:true});
   await pick('ru',false,'en');
   assert.equal(new URL(p.url()).pathname,'/r/'+c.slug+'/search');
   await p.reload();
   await lang('ru');
   await p.getByRole('heading',{level:1,name:'Поиск по коду'}).waitFor();
   await f.getByLabel('Что найти').fill(c.mark);
   // Respect the existing 800 ms per-repository post cooldown.
   await new Promise(resolve => setTimeout(resolve, 850));
   const repeated = p.waitForResponse(r => r.request().method() === 'POST' && r.url().endsWith('/search'));
   await f.getByRole('button',{name:'Найти совпадения',exact:true}).click();
   assert.equal((await repeated).status(),200,'Russian pinned search status');
   await matches.waitFor();
   assert.ok((await matches.innerText()).includes('Строка 2'));
   await chromeCheck();
   if (d.mobile) await p.screenshot({path:path.join(c.shots,'mobile-light-search-ru.png'),fullPage:true});
   const locale = (await ctx.cookies()).find(x=>x.name==='__Host-rvlocale');
   assert.ok(locale && locale.value === 'ru' && locale.httpOnly && locale.secure &&
      locale.sameSite === 'Strict' && locale.path === '/');
   assert.ok(!await p.evaluate(()=>document.cookie.includes('__Host-rvlocale')));
   assert.equal(external,0);
   assert.equal(errors,0);
   await ctx.close();
  }
 } finally {await browser.close();}
})().catch(e => {
  console.error(String(e.message).split('Call log')[0].split('\n').slice(0,8).join('\n').replace(/[A-Za-z0-9_-]{40,}/g,'[fixture]'));
  process.exitCode=1;
});
"""


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, default=CHROME)
    parser.add_argument("--screenshots", type=Path, required=True)
    args = parser.parse_args()
    if args.chromium is None:
        parser.error("install Chromium or specify --chromium")
    args.screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-ui-i18n-") as tmp:
        work = Path(tmp).resolve()
        root = work / "forge"
        root.mkdir(mode=0o700)
        (root / "repos").mkdir(mode=0o700)
        cert, key = certpair(work)
        store = forge_auth.Store(root / "auth")
        accounts = {role: secrets.token_urlsafe(30) for role in ("owner", "reader")}
        store.bootstrap("owner", accounts["owner"])
        store.add_user("reader", accounts["reader"], "reader")
        for slug in (SLUG, "private-elsewhere"):
            forge_catalogue.create(root, store, slug)
        store.grant(SLUG, "reader", "viewer")
        with running(root, cert, key, active=False, default="en") as disabled:
            code, _, body = call(disabled, cert, "/login", cookie=("__Host-rvlocale=en",))
            assert code == 200 and '<html lang="ru">' in body and 'action="/locale"' not in body
            assert call(disabled, cert, "/locale", form={"locale":"en", "return_to":"/"})[0] == 404
        with running(root, cert, key, active=True, default="ru") as russian:
            assert '<html lang="ru">' in call(russian, cert, "/login")[2]
        with running(root, cert, key, active=True, default="en") as server:
            redact = Redactor()
            for account in accounts.items():
                redact.account(account)
            git = StockGit(work, cert, redact)
            source = work / "source"
            source.mkdir(mode=0o700)
            git.cmd(source, "init", "--object-format=sha1", "-q", "-b", "main")
            (source / "src").mkdir(mode=0o700)
            (source / FILE).write_text(f"namespace Fixture;\n// <em>{MARK}</em>\n", encoding="utf-8")
            tip = git.commit(source, "Synthetic source").decode()
            endpoint = SimpleNamespace(url=lambda slug: server.origin + "/git/" + slug + ".git")
            git.push(source, endpoint, ("owner", accounts["owner"]), slug=SLUG, branch="main", full=True)
            verify_http(server, cert, store, accounts)
            config = dict(chrome=str(args.chromium.resolve(strict=True)), shots=str(args.screenshots.resolve()),
                          spki=_spki_pin(cert), origin=server.origin, slug=SLUG, file=FILE,
                          mark=MARK, tip=tip, **{"pass": accounts["reader"]})
            browser = subprocess.run(["node", "-e", BROWSER], input=json.dumps(config), text=True, timeout=120)
            if browser.returncode:
                raise SystemExit(browser.returncode)
            print("PASS feature off/on, EN+RU defaults, bounded same-origin/CSRF cookie, "
                  "stock Git source, pinned search and local real Chromium 1280 dark / 360 light.")


if __name__ == "__main__":
    main()
