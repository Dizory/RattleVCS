"""Actual private Large Git release-tag UI and stock Git acceptance, loopback only.

    python3 -B test_large_git_browser022.py --chromium /path/to/chromium

Creates only disposable authenticated TLS repositories and synthetic QA shots.
"""

from argparse import ArgumentParser
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
from threading import Thread

import forge_catalogue
import forge_git
import forge_history_profile
import forge_large_mode
import forge_large_tag_profile
from forge_auth import Store
from forge_server import make_server
from test_forge_roundtrip import commit, git, password
from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


CLASSIC = "pilot-release-fixture"
EXTENDED = "pilot-release-extended"
RELEASE_BRANCH = "release/cam"
TAG = "v1.0"
RELEASE_BYTES = b"namespace Fixture;\n// Synthetic release contents.\n"


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_LARGE_TAG_BROWSER, 'utf8'));
const desktop = {name:'desktop',theme:'dark',w:1440,h:900};
const mobile = {name:'mobile',theme:'light',w:360,h:800};

async function session(browser, role, layout, exercise) {
    const external = [], errors = [];
    const context = await browser.newContext({
        viewport:{width:layout.w,height:layout.h}, colorScheme:layout.theme,
        isMobile:layout.name==='mobile', hasTouch:layout.name==='mobile',
    });
    try {
        await context.route('**/*', route => {
            if (new URL(route.request().url()).origin === conf.origin) return route.continue();
            external.push('unexpected non-loopback origin');
            return route.abort();
        });
        const page = await context.newPage();
        page.on('pageerror', err => errors.push(err.message));
        await page.goto(conf.origin);
        await page.getByLabel('Имя пользователя').fill(role);
        await page.getByLabel('Пароль').fill(conf.passwords[role]);
        await page.getByRole('button',{name:'Войти'}).click();
        await page.getByRole('heading',{name:'Репозитории',exact:true}).waitFor();
        await exercise(page,context);
        assert.deepEqual(external,[]);
        assert.deepEqual(errors,[]);
    } finally {await context.close();}
}

function tabs(page, name) {
    return page.locator('.repo-subnav').getByRole('link',{name,exact:true});
}

async function capture(page, layout, file) {
    await page.evaluate(() => document.fonts.ready);
    assert.deepEqual(await page.evaluate(() => [
        innerWidth,innerHeight,document.documentElement.scrollWidth,
        parseFloat(getComputedStyle(document.body).fontSize),
    ]),[layout.w,layout.h,layout.w,layout.name==='mobile'?15:14]);
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
                 layout.theme==='dark'?'rgb(21, 21, 21)':'rgb(246, 246, 246)');
    await page.screenshot({path:path.join(conf.screenshots,file),fullPage:true});
}

async function activate(page, slug, snap=false) {
    const route = '/r/'+slug;
    const code = await page.goto(conf.origin+route);
    assert.equal(code.status(),200);
    assert.equal(await tabs(page,'Теги').count(),0);
    await tabs(page,'Настройки').click();
    const settings = page.locator('#large-tags-settings');
    assert.equal(await settings.getAttribute('data-state'),'available');
    const form = page.locator('#large-tags-enable-form');
    await form.waitFor();
    assert.equal(await form.getAttribute('action'),'/large/tags/enable');
    assert.equal(await form.locator('input[name=slug]').inputValue(),slug);
    assert.match(await form.locator('input[name=csrf]').inputValue(),/[A-Za-z0-9_-]+/);
    const consent = form.getByRole('checkbox',{name:/старые версии Forge/});
    assert.equal(await consent.isChecked(),false);
    assert.equal(await consent.evaluate(node=>node.checkValidity()),false);
    assert.equal(await consent.getAttribute('value'),'tags');
    assert.match(await page.locator('#large-tags-warning').innerText(),/Старые версии Forge не смогут/);
    if (snap) await capture(page,desktop,'desktop-dark-tag-opt-in.png');
    await consent.focus();
    await page.keyboard.press('Space');
    assert.equal(await consent.isChecked(),true);
    const sent = page.waitForResponse(r=>r.request().method()==='POST' &&
                                         new URL(r.url()).pathname==='/large/tags/enable');
    await form.getByRole('button',{name:'Включить лёгкие теги',exact:true}).click();
    assert.equal((await sent).status(),303);
    assert.equal(new URL(page.url()).pathname,route+'/settings');
    assert.equal(await settings.getAttribute('data-state'),'enabled');
    assert.equal(await form.count(),0);
    await tabs(page,'Код').click();
    assert.equal(await tabs(page,'Теги').getAttribute('href'),route+'/large-tags');
    const [listed] = await Promise.all([
        page.waitForResponse(r=>r.request().isNavigationRequest() && new URL(r.url()).pathname===route+'/large-tags'),
        tabs(page,'Теги').click(),
    ]);
    if (listed.status()!==200) throw new Error('Tag inventory returned HTTP '+listed.status());
    await page.locator('#large-tags-list').getByText('Тегов пока нет',{exact:true}).waitFor();
    assert.match(await page.getByRole('region',{name:'Публикация через Git'}).innerText(),
                 /git tag v1.0 main[\s\S]+git push origin refs\/tags\/v1.0/);
    assert.equal(await page.locator('main#content form').count(),0);
}

(async () => {
    const browser = await chromium.launch({
        executablePath:conf.chromium,
        args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+conf.spki],
    });
    try {
        if (conf.phase==='default') {
            await session(browser,'owner',desktop,async page => {
                await page.getByRole('link',{name:conf.classic,exact:true}).click();
                assert.equal(await tabs(page,'Теги').count(),0);
                await tabs(page,'Настройки').click();
                assert.equal(await page.locator('#large-tags-enable-form').count(),0);
                const denied = await page.goto(conf.origin+'/r/'+conf.classic+'/large-tags');
                assert.ok([403,404,409].includes(denied.status()));
                assert.equal(await page.locator('#large-tags-list').count(),0);
            });
            console.log('PASS default tags OFF: no activation form or tag inventory.');
        } else if (conf.phase==='enable') {
            await session(browser,'viewer',mobile,async (page,context) => {
                await page.getByRole('link',{name:conf.classic,exact:true}).click();
                assert.equal(await tabs(page,'Теги').count(),0);
                assert.equal(await tabs(page,'Настройки').count(),0);
                const verify = await context.newPage();
                const denied = await verify.goto(conf.origin+'/r/'+conf.classic+'/settings');
                assert.ok([403,404].includes(denied.status()));
                assert.equal(await verify.locator('#large-tags-enable-form').count(),0);
                await verify.close();
            });
            await session(browser,'owner',desktop,async page => {
                await activate(page,conf.classic,true);
                await activate(page,conf.extended);
            });
            console.log('PASS actual owner-only checked consent and eligible Code→Tags empty state, standard and extended.');
        } else if (conf.phase==='published') {
            for (const [layout,role,slug] of [[desktop,'owner',conf.classic],[mobile,'viewer',conf.extended]]) {
                await session(browser,role,layout,async page => {
                    await page.getByRole('link',{name:slug,exact:true}).click();
                    assert.match(await page.getByRole('region',{name:'Границы пилота'}).innerText(),
                                 /Доступны неизменяемые лёгкие теги/);
                    await tabs(page,'Теги').click();
                    assert.equal(new URL(page.url()).pathname,'/r/'+slug+'/large-tags');
                    const list = page.locator('#large-tags-list');
                    const row = list.getByRole('listitem');
                    assert.equal(await row.count(),1);
                    assert.match(await row.innerText(),/v1\.0/);
                    const hash = conf.tips[slug];
                    assert.equal(await row.locator('.tag-oid').getAttribute('title'),hash);
                    assert.equal(await row.locator('.tag-oid').textContent(),hash.slice(0,12));
                    assert.equal(await list.locator('a,button,form').count(),0);
                    const help = page.getByRole('region',{name:'Публикация через Git'});
                    assert.equal(await help.count(),role==='owner'?1:0);
                    if (role==='owner') {
                        assert.match(await help.innerText(),/Аннотированные теги не поддерживаются/);
                    } else {
                        assert.equal(await tabs(page,'Настройки').count(),0);
                        const dims=await tabs(page,'Теги').boundingBox();
                        assert.ok(dims.width>=44&&dims.height>=44);
                    }
                    await capture(page,layout,layout.name+'-'+layout.theme+'-large-tags.png');
                });
            }
            console.log('PASS actual published immutable inventory only, desktop/dark owner and light/360px viewer.');
        } else {
            await session(browser,'owner',desktop,async page => {
                const code=await page.goto(conf.origin+'/r/'+conf.classic);
                assert.equal(code.status(),503);
                assert.equal(await tabs(page,'Теги').count(),0);
                const recovery=page.getByRole('link',{name:'Настройки репозитория',exact:true});
                assert.equal(await recovery.getAttribute('href',{timeout:4000}),'/r/'+conf.classic+'/settings');
                await recovery.click();
                const settings=page.locator('#large-tags-settings');
                assert.equal(await settings.getAttribute('data-state'),'paused');
                assert.match(await settings.innerText(),/RV_LARGETAGS022=1/);
                assert.equal(await settings.locator('form').count(),0);
                assert.equal(await page.locator('#large-history-form').count(),0);
                await capture(page,desktop,'desktop-dark-tag-paused.png');
            });
            await session(browser,'viewer',mobile,async page => {
                const code=await page.goto(conf.origin+'/r/'+conf.classic);
                assert.equal(code.status(),503);
                assert.equal(await page.getByRole('link',{name:'Настройки репозитория',exact:true}).count(),0);
            });
            console.log('PASS flag disable safely pauses marked repo; only owner gets Settings recovery.');

        }
    } finally {await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
"""


@contextmanager
def _server(root, cert, key, *, enabled):
    kwargs = {"large_tags_enabled": True} if enabled else {}
    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", stream_enabled=True,
                     branch_enabled=True, history_enabled=True, **kwargs) as server:
        server.origin = f"https://127.0.0.1:{server.server_address[1]}"
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        loop = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        loop.start()
        try:
            yield server
        finally:
            server.shutdown()
            loop.join(timeout=5)


def _browser(config, chromium, screenshots, cert, server, accounts, phase, **extra):
    config.write_text(json.dumps(dict(
        chromium=str(chromium), screenshots=str(screenshots), spki=_spki_pin(cert), origin=server.origin,
        classic=CLASSIC, extended=EXTENDED, passwords=accounts, phase=phase, **extra,
    )))
    config.chmod(0o600)
    subprocess.run(["node", "-e", _BROWSER],
                   env={**os.environ, "RV_LARGE_TAG_BROWSER": str(config)}, check=True, timeout=100)


def _seed(work, server, cert, slug, creds):
    author = work / (slug + "-author")
    author.mkdir()
    git(author,"init","--object-format=sha1","-b","main","-q")
    main = commit(author,"README.md",b"# Synthetic release fixture\n").decode("ascii")
    remote = server.origin+f"/git/{slug}.git"
    git(author,"-c",f"http.sslCAInfo={cert}","-c","pack.window=0","push",remote,"main",account=creds)
    git(author,"switch","-c",RELEASE_BRANCH)
    tip = commit(author,"Post.cs",RELEASE_BYTES).decode("ascii")
    git(author,"-c",f"http.sslCAInfo={cert}","-c","pack.window=0","push",remote,RELEASE_BRANCH,account=creds)
    return author,main,tip


def _tag_wire(author, server, cert, slug, creds, spec, *, reject=False, force=False):
    return git(author,"-c",f"http.sslCAInfo={cert}","-c","pack.window=0","push",
               *(["--force"] if force else []),
               server.origin+f"/git/{slug}.git",spec,account=creds,expect_failure=reject)


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-tag-browser-") as directory:
        work = Path(directory).resolve()
        root = work / "forge"
        root.mkdir(mode=0o700)
        (root / "repos").mkdir(mode=0o700)
        accounts = {role:password() for role in ("owner","writer","viewer")}
        store = Store(root / "auth")
        store.bootstrap("owner",accounts["owner"])
        store.add_user("writer",accounts["writer"],"writer")
        store.add_user("viewer",accounts["viewer"],"reader")
        repos = {}
        for slug in (CLASSIC,EXTENDED):
            forge_catalogue.create(root,store,slug)
            repo = repos[slug] = forge_git.repo_path(root,slug)
            assert forge_large_mode.activate(repo)
            if slug == EXTENDED:
                assert forge_history_profile.enable(repo)
            store.grant(slug,"writer","contributor")
            store.grant(slug,"viewer","viewer")
        cert,key = certpair(work)
        config = work / "fixture.json"
        owner = ("owner",accounts["owner"])
        writer = ("writer",accounts["writer"])
        viewer = ("viewer",accounts["viewer"])
        with _server(root,cert,key,enabled=False) as server:
            fixtures = {slug:_seed(work,server,cert,slug,owner) for slug in repos}
            _browser(config,chromium,screenshots,cert,server,accounts,"default")
        with _server(root,cert,key,enabled=True) as server:
            # Even with global support, marks are not silently enabled.
            assert not any(forge_large_tag_profile.tags_enabled(repo) for repo in repos.values())
            _browser(config,chromium,screenshots,cert,server,accounts,"enable")
            assert all(forge_large_tag_profile.tags_enabled(repo) for repo in repos.values())
            for slug,(author,main,tip) in fixtures.items():
                git(author,"tag",TAG,RELEASE_BRANCH)
                _tag_wire(author,server,cert,slug,writer,f"refs/tags/{TAG}")
                assert (repos[slug]/"refs/tags"/TAG).read_text() == tip + "\n"
                git(author,"tag","-f",TAG,"main")
                _tag_wire(author,server,cert,slug,writer,f"refs/tags/{TAG}",force=True,reject=True)
                _tag_wire(author,server,cert,slug,writer,f":refs/tags/{TAG}",reject=True)
                git(author,"-c","user.name=Tag Fixture","-c","user.email=fixture@example.invalid",
                    "tag","-a","v1.1","-m","Synthetic unsupported annotated tag",RELEASE_BRANCH)
                _tag_wire(author,server,cert,slug,writer,"refs/tags/v1.1",reject=True)
                assert [p.name for p in (repos[slug]/"refs/tags").iterdir()] == [TAG]
                assert (repos[slug]/"refs/tags"/TAG).read_text() == tip + "\n"
                assert (repos[slug]/"refs/heads/main").read_text() == main + "\n"
                remote = server.origin+f"/git/{slug}.git"
                assert git(work,"-c",f"http.sslCAInfo={cert}","ls-remote","--tags",remote,account=viewer) == (
                    f"{tip}\trefs/tags/{TAG}".encode("ascii")
                )
                clone = work / (slug+"-reader")
                git(work,"-c",f"http.sslCAInfo={cert}","clone","-q","--branch",TAG,"--single-branch",
                    remote,str(clone),account=viewer)
                assert git(clone,"rev-parse","HEAD").decode("ascii") == tip
                assert (clone/"Post.cs").read_bytes() == RELEASE_BYTES
            _browser(config,chromium,screenshots,cert,server,accounts,"published",
                     tips={slug:matrix[2] for slug,matrix in fixtures.items()})
        with _server(root,cert,key,enabled=False) as server:
            _browser(config,chromium,screenshots,cert,server,accounts,"paused")
            for slug,(_,_,tip) in fixtures.items():
                assert forge_large_tag_profile.tags_enabled(repos[slug])
                assert (repos[slug]/"refs/tags"/TAG).read_text() == tip + "\n"
        print("PASS stock Git lightweight tag creation, clone exact selected commit, refusal of annotated/move/delete and marker/ref preservation.")
        print(f"Screenshots: {screenshots}")


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium",type=Path,default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots",type=Path,default=Path(__file__).resolve().parent / "build" / "screenshots" / "v022-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(),args.screenshots.resolve())


if __name__=="__main__":
    main()
