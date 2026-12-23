"""Real owner opt-in and viewer browser smoke for the experimental Large Git mode.

    python3 -B test_large_git_browser014.py --chromium /path/to/chromium

Creates only disposable loopback TLS and stock Git fixtures, and two synthetic
screenshots. Requires Node Playwright and a local compatible Chromium binary.
"""

from argparse import ArgumentParser
import json
import os
from pathlib import Path
import random
import shutil
import ssl
import subprocess
import tempfile
from threading import Thread

import forge_catalogue
import forge_git
import forge_large_mode
from forge_auth import Store
from forge_server import make_server
from test_forge_roundtrip import commit, git, password
from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


SLUG = "pilot-cam-fixture"


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_LARGE_BROWSER_FIXTURE, 'utf8'));
const repo = '/r/' + conf.slug;

async function session(browser, role, {name, theme, w, h}, exercise) {
    const external = [];
    const critical = [];
    const context = await browser.newContext({
        viewport: {width: w, height: h}, colorScheme: theme,
        isMobile: name === 'mobile', hasTouch: name === 'mobile',
    });
    try {
        await context.route('**/*', route => {
            if (new URL(route.request().url()).origin === conf.origin) return route.continue();
            external.push('unexpected non-loopback origin');
            return route.abort();
        });
        const page = await context.newPage();
        page.on('pageerror', err => critical.push(err.message));
        page.on('console', msg => {
            if (['error', 'warning'].includes(msg.type()) && !msg.text().includes('favicon')) {
                critical.push(msg.text());
            }
        });
        const start = await page.goto(conf.origin);
        assert.equal(start.status(), 200);
        await page.getByLabel('Имя пользователя').fill(role);
        await page.getByLabel('Пароль').fill(conf.passwords[role]);
        await page.getByRole('button', {name:'Войти'}).click();
        await page.getByRole('heading', {name:'Репозитории', exact:true}).waitFor();
        await page.getByRole('link', {name:conf.slug, exact:true}).click();
        await page.getByRole('heading', {name:conf.slug, exact:true}).waitFor();
        await exercise(page, context);
        assert.deepEqual(external, []);
        assert.deepEqual(critical, []);
    } finally { await context.close(); }
}

const desktop = {name:'desktop', theme:'dark', w:1440, h:900};
const mobile = {name:'mobile', theme:'light', w:390, h:844};

(async () => {
    const browser = await chromium.launch({
        executablePath: conf.chromium,
        args: ['--disable-dev-shm-usage', '--ignore-certificate-errors-spki-list=' + conf.spki],
    });
    try {
        if (conf.phase === 'enable') {
            await session(browser, 'viewer', mobile, async (page, context) => {
                const tabs = page.locator('.repo-subnav');
                assert.equal(await tabs.getByRole('link', {name:'Настройки', exact:true}).count(), 0);
                assert.equal(await page.locator('#stream-enable-form').count(), 0);
                const verifier = await context.newPage();
                const denied = await verifier.goto(conf.origin + repo + '/settings');
                assert.ok([403, 404].includes(denied.status()));
                assert.doesNotMatch(await denied.text(), /stream-enable-form/);
                await verifier.close();
                // The normal repo is unchanged even on a globally enabled server.
                assert.equal(await tabs.getByRole('link', {name:'Запросы на слияние'}).count(), 1);
            });
            await session(browser, 'owner', desktop, async page => {
                const tabs = page.locator('.repo-subnav');
                await tabs.getByRole('link', {name:'Настройки', exact:true}).click();
                const form = page.locator('#stream-enable-form');
                await form.waitFor();
                assert.equal(await form.getAttribute('action'), '/stream/enable');
                assert.equal(await form.locator('input[name=slug]').inputValue(), conf.slug);
                assert.match(await form.locator('input[name=csrf]').inputValue(), /[A-Za-z0-9_-]+/);
                assert.match(await page.locator('#stream-enable-note').innerText(), /Только для пустого репозитория/);
                assert.match(await page.locator('#stream-enable-note').innerText(), /Вернуть стандартный режим из Forge нельзя/);
                const posted = page.waitForResponse(response => {
                    return new URL(response.url()).pathname === '/stream/enable' &&
                           response.request().method() === 'POST';
                });
                await form.getByRole('button', {name:'Включить пилотный режим'}).click();
                assert.equal((await posted).status(), 303);
                await page.getByText('Ветка main пока пуста', {exact:true}).waitFor();
                assert.equal(new URL(page.url()).pathname, repo);
                assert.match(await page.getByRole('region', {name:'Доступ по Git'}).innerText(),
                    /git -c pack.window=0 push origin HEAD:main/);
                const settings = tabs.getByRole('link', {name:'Настройки', exact:true});
                await settings.click();
                await page.getByText(/Режим включён/).waitFor();
                assert.equal(await page.locator('#stream-enable-form').count(), 0);
            });
            console.log('PASS real owner Settings consent/POST and viewer UI nondisclosure before activation.');
        } else {
            for (const [layout, role] of [[desktop,'owner'], [mobile,'viewer']]) {
                await session(browser, role, layout, async (page) => {
                    const {name, theme, w, h} = layout;
                    await page.locator('#stream-main-oid').waitFor();
                    const pinned = page.locator('#stream-main-oid');
                    assert.equal(await pinned.textContent(), conf.oid.slice(0, 12));
                    assert.equal(await pinned.getAttribute('title'), conf.oid);
                    const clone = page.locator('#clone-url');
                    assert.equal(await clone.textContent(), conf.clone);
                    assert.ok(await clone.evaluate(node => node.parentElement.scrollWidth <= node.parentElement.clientWidth),
                              'HTTPS clone URL must wrap without relying on inner scrolling');
                    assert.equal(await page.getByText('Приватный', {exact:true}).count(), 1);
                    assert.match(await page.locator('#stream-limits-title').locator('..').locator('..').innerText(),
                                 /32 МиБ[\s\S]+40 МиБ[\s\S]+48 МиБ[\s\S]+56 МиБ/);
                    for (const label of ['Запросы на слияние','Архив исходников','Скачать ZIP','Как создать тег']) {
                        assert.equal(await page.getByRole('link', {name:label}).count(), 0, label);
                        assert.equal(await page.getByRole('button', {name:label}).count(), 0, label);
                    }
                    assert.equal(await page.locator('#stream-enable-form, #branch, #files-title').count(), 0);
                    const tabs = page.locator('.repo-subnav');
                    assert.equal(await tabs.getByRole('link', {name:'Настройки', exact:true}).count(),
                                 role === 'owner' ? 1 : 0);
                    assert.equal(await tabs.getByRole('link', {name:'Задачи', exact:true}).count(), 1);
                    await page.evaluate(() => document.fonts.ready);
                    assert.deepEqual(await page.evaluate(() => [
                        innerWidth, innerHeight, document.documentElement.scrollWidth,
                        parseFloat(getComputedStyle(document.body).fontSize),
                    ]), [w, h, w, name === 'desktop' ? 14 : 15]);
                    assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
                                 theme === 'dark' ? 'rgb(21, 21, 21)' : 'rgb(246, 246, 246)');
                    if (name === 'mobile') {
                        const code = await tabs.getByRole('link', {name:'Код', exact:true}).boundingBox();
                        assert.ok(code.width >= 44 && code.height >= 44);
                    }
                    await page.screenshot({path: path.join(conf.screenshots, name + '-' + theme + '-large-git.png'),
                                           fullPage: name === 'mobile'});
                });
            }
            console.log('PASS real desktop/dark owner and mobile/light viewer, actual commit, clone URL, no dead features, no overflow.');
        }
    } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
"""


def _browser(config_path, options, phase, **results):
    config_path.write_text(json.dumps({**options, **results, "phase": phase}))
    config_path.chmod(0o600)
    subprocess.run(["node", "-e", _BROWSER],
                   env={**os.environ, "RV_LARGE_BROWSER_FIXTURE": str(config_path)},
                   check=True, timeout=100)


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-git-browser-") as directory:
        work = Path(directory).resolve()
        root, local = (work / name for name in ("forge", "local"))
        root.mkdir(mode=0o700)
        (root / "repos").mkdir(mode=0o700)
        local.mkdir(mode=0o700)
        accounts = {role: password() for role in ("owner", "viewer")}
        store = Store(root / "auth")
        store.bootstrap("owner", accounts["owner"])
        store.add_user("viewer", accounts["viewer"], "reader")
        forge_catalogue.create(root, store, SLUG)
        store.grant(SLUG, "viewer", "viewer")
        repo = forge_git.repo_path(root, SLUG)
        assert not forge_large_mode.mode(repo) and forge_large_mode.can_activate(repo)

        cert, key = certpair(work)
        with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", stream_enabled=True) as server:
            server.origin = f"https://127.0.0.1:{server.server_address[1]}"
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            loop = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
            loop.start()
            try:
                remote = server.origin + f"/git/{SLUG}.git"
                config = work / "fixture.json"
                options = dict(chromium=str(chromium), screenshots=str(screenshots), origin=server.origin,
                               spki=_spki_pin(cert), slug=SLUG, passwords=accounts, clone=remote)
                _browser(config, options, "enable")
                assert forge_large_mode.mode(repo)
                git(local, "init", "--object-format=sha1", "-b", "main", "-q")
                data = random.Random(2314).randbytes(1024 * 1024)
                oid = commit(local, "synthetic-cam.bin", data).decode("ascii")
                git(local, "remote", "add", "origin", remote)
                git(local, "-c", f"http.sslCAInfo={cert}", "-c", "pack.window=0",
                    "push", "origin", "HEAD:main", account=("owner", accounts["owner"]))
                assert (repo / "refs/heads/main").read_text() == oid + "\n"
                git(work, "-c", f"http.sslCAInfo={cert}", "clone", "-q", remote, "viewer-copy",
                    account=("viewer", accounts["viewer"]))
                assert git(work / "viewer-copy", "rev-parse", "HEAD").decode("ascii") == oid
                assert (work / "viewer-copy" / "synthetic-cam.bin").read_bytes() == data
                _browser(config, options, "view", oid=oid)
                print("PASS actual stock Git owner push and scoped viewer clone with exact SHA and bytes.")
                print(f"Screenshots: {screenshots}")
            finally:
                server.shutdown()
                loop.join(timeout=5)


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v014-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
