"""Real, local Chromium acceptance for the pinned read-only Large Git browser.

    python3 -B test_large_git_browser015.py --chromium /path/to/chromium

Creates a disposable loopback TLS Forge and pushes a synthetic repository with
stock Git. Node Playwright and a compatible Chromium are test dependencies only.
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


SLUG = "pilot-browser-fixture"
FOLDER = "CAM & детали"
TEXT_NAME = "Пост %.cs"
SMALL_BIN = "контур.bin"
LARGE_BIN = "модель.bin"
TEXT = "namespace Fixture;\n// Точный исходный текст: <em>пример</em> & проверка.\n"
BINARY = b"small-fixture-sentinel\x00\xff\n"
LARGE = b"large-fixture-sentinel:" + random.Random(2315).randbytes(1024 * 1024)


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_LARGE_BROWSE_FIXTURE, 'utf8'));
const base = '/r/' + conf.slug;

async function session(browser, role, layout, exercise) {
    const external = [], errors = [];
    const context = await browser.newContext({
        viewport: {width: layout.w, height: layout.h}, colorScheme: layout.theme,
        isMobile: layout.name === 'mobile', hasTouch: layout.name === 'mobile',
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
        await page.getByRole('button', {name:'Войти'}).click();
        await page.getByRole('heading', {name:'Репозитории', exact:true}).waitFor();
        await exercise(page, context);
        assert.deepEqual(external, []);
        assert.deepEqual(errors, []);
    } finally { await context.close(); }
}

function pinned(input, section, parts = []) {
    const actual = new URL(input, conf.origin);
    assert.equal(actual.origin, conf.origin);
    assert.equal(actual.pathname, base + '/large');
    assert.equal(actual.searchParams.get('view'), section);
    assert.equal(actual.searchParams.get('tip'), conf.tip);
    assert.equal(actual.searchParams.get('path'), parts.length ? parts.join('/') : null);
}

async function snapshot(page, layout, label) {
    await page.evaluate(() => document.fonts.ready);
    assert.deepEqual(await page.evaluate(() => [
        innerWidth, innerHeight, document.documentElement.scrollWidth,
        parseFloat(getComputedStyle(document.body).fontSize),
    ]), [layout.w, layout.h, layout.w, layout.name === 'mobile' ? 15 : 14]);
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
                 layout.theme === 'dark' ? 'rgb(21, 21, 21)' : 'rgb(246, 246, 246)');
    if (label) {
        await page.screenshot({
            path: path.join(conf.screenshots, layout.name + '-' + layout.theme + '-large-' + label + '.png'),
            fullPage: layout.name === 'mobile',
        });
    }
}

const desktop = {name:'desktop', theme:'dark', w:1440, h:900};
const mobile = {name:'mobile', theme:'light', w:360, h:780};

(async () => {
    const browser = await chromium.launch({
        executablePath: conf.chromium,
        args: ['--disable-dev-shm-usage', '--ignore-certificate-errors-spki-list=' + conf.spki],
    });
    try {
        for (const [layout, role] of [[desktop,'owner'], [mobile,'viewer']]) {
            await session(browser, role, layout, async (page, context) => {
                await page.getByRole('link', {name:conf.slug, exact:true}).click();
                await page.locator('#large-tree').waitFor();
                assert.equal(new URL(page.url()).pathname, base);
                assert.equal(await page.locator('#clone-url').textContent(), conf.clone);
                assert.equal(await page.locator('#stream-main-oid').getAttribute('title'), conf.tip);
                assert.equal(await page.locator('.repo-subnav').getByRole('link', {name:'Настройки', exact:true}).count(),
                             role === 'owner' ? 1 : 0);
                const readme = page.locator('#large-readme');
                await readme.getByRole('heading', {name:'Тестовый проект Forge', exact:true}).waitFor();
                pinned(await readme.getByRole('link', {name:'Открыть файл', exact:true}).getAttribute('href'),
                       'file', ['README.md']);
                const article = readme.locator('article');
                assert.match(await article.innerText(), /<em>Исходная разметка<\/em>/);
                assert.equal(await article.locator('em, img, a[href]').count(), 0);
                assert.doesNotMatch(await article.innerHTML(), /example\.invalid/);
                const folder = page.locator('#large-tree').getByRole('link', {name:conf.folder, exact:true});
                pinned(await folder.getAttribute('href'), 'tree', [conf.folder]);
                if (layout.name === 'desktop') await snapshot(page, layout, 'tree');
                else {
                    const target = await folder.boundingBox();
                    assert.ok(target.width >= 44 && target.height >= 44);
                }

                await folder.click();
                pinned(page.url(), 'tree', [conf.folder]);
                assert.equal(await page.locator('#large-breadcrumbs [aria-current]').textContent(), conf.folder);
                const file = page.locator('#large-tree').getByRole('link', {name:conf.textName, exact:true});
                pinned(await file.getAttribute('href'), 'file', [conf.folder, conf.textName]);
                await file.click();
                pinned(page.url(), 'file', [conf.folder, conf.textName]);
                const preview = page.locator('#large-file-preview > code');
                assert.equal(await preview.textContent(), conf.source);
                assert.equal(await preview.locator('em').count(), 0);
                assert.ok(await preview.evaluate(node => node.parentElement.scrollWidth <= node.parentElement.clientWidth),
                          'long source lines must wrap without relying on inner scrolling');
                assert.equal(await page.locator('#large-file-size').textContent(), Buffer.byteLength(conf.source) + ' байт');
                assert.equal(await page.locator('#large-breadcrumbs [aria-current]').textContent(), conf.textName);
                if (layout.name === 'mobile') await snapshot(page, layout, 'text');
                await page.goBack();
                pinned(page.url(), 'tree', [conf.folder]);

                await page.locator('#large-tree').getByRole('link', {name:conf.smallBin, exact:true}).click();
                pinned(page.url(), 'file', [conf.folder, conf.smallBin]);
                const filePanel = page.locator('#large-file');
                assert.match(await filePanel.innerText(), /Бинарный файл/);
                assert.equal(await filePanel.locator('#large-file-size').textContent(), conf.smallBytes + ' байт');
                assert.equal(await page.locator('#large-file-preview').count(), 0);
                assert.doesNotMatch(await page.content(), /small-fixture-sentinel/);
                await page.goBack();

                const largeLink = page.locator('#large-tree').getByRole('link', {name:conf.largeBin, exact:true});
                pinned(await largeLink.getAttribute('href'), 'file', [conf.folder, conf.largeBin]);
                const [fileResponse] = await Promise.all([
                    page.waitForResponse(r => r.url().includes('view=file') && r.request().isNavigationRequest()),
                    largeLink.click(),
                ]);
                assert.equal(fileResponse.status(), 200);
                assert.ok((await fileResponse.body()).length < 64 * 1024);
                assert.match(await filePanel.innerText(), /Большой файл/);
                const visibleSize = (await filePanel.locator('#large-file-size').textContent()).replace(/\D/g,'');
                assert.equal(Number(visibleSize), conf.largeBytes);
                assert.match(await filePanel.innerText(), /16 КиБ/);
                assert.equal(await page.locator('#large-file-preview, [download]').count(), 0);
                assert.doesNotMatch(await page.content(), /large-fixture-sentinel/);
                if (layout.name === 'mobile') await snapshot(page, layout, 'large-file');

                const root = page.locator('#large-breadcrumbs').getByRole('link', {name:'Корень', exact:true});
                pinned(await root.getAttribute('href'), 'tree');
                await root.click();
                pinned(page.url(), 'tree');
                const timeline = page.locator('#large-history-link');
                pinned(await timeline.getAttribute('href'), 'history');
                await timeline.click();
                pinned(page.url(), 'history');
                assert.deepEqual(await page.locator('#large-history .timeline code').evaluateAll(
                    nodes => nodes.map(node => node.title)), [conf.tip, conf.parent]);
                assert.equal(await page.locator('#large-history .timeline a').count(), 0);
                assert.equal(await page.locator('#large-history').getByText('Synthetic pinned fixture', {exact:true}).count(), 1);
                if (layout.name === 'desktop') await snapshot(page, layout, 'history');
                else await snapshot(page, layout);
                await page.locator('#large-code-link').click();
                pinned(page.url(), 'tree');

                // Old but reachable commit, with a genuine formerly current OID:
                // the viewer cannot silently switch snapshots by touching a link.
                const probe = await context.newPage();
                const stale = await probe.goto(conf.origin + base + '/large?view=history&tip=' + conf.parent);
                assert.equal(stale.status(), 409);
                assert.equal(await probe.locator('#large-history .timeline').count(), 0);
                await probe.close();
            });
        }
        await session(browser, 'outsider', mobile, async page => {
            assert.equal(await page.getByRole('link', {name:conf.slug, exact:true}).count(), 0);
            const response = await page.goto(conf.origin + base + '/large?view=tree&tip=' + conf.tip);
            assert.ok([403, 404].includes(response.status()));
            assert.equal(await page.locator('#large-tree, #stream-main-oid, #clone-url').count(), 0);
        });
        console.log('PASS real Chromium: desktop/dark owner, 360px mobile/light viewer, scoped denial, stale pin, tree, text, small binary/large metadata, breadcrumbs/back and history.');
    } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
"""


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-browse-browser-") as directory:
        work = Path(directory).resolve()
        root, local = (work / name for name in ("forge", "local"))
        root.mkdir(mode=0o700)
        (root / "repos").mkdir(mode=0o700)
        local.mkdir(mode=0o700)
        accounts = {role: password() for role in ("owner", "viewer", "outsider")}
        store = Store(root / "auth")
        store.bootstrap("owner", accounts["owner"])
        for role in ("viewer", "outsider"):
            store.add_user(role, accounts[role], "reader")
        forge_catalogue.create(root, store, SLUG)
        store.grant(SLUG, "viewer", "viewer")
        repo = forge_git.repo_path(root, SLUG)
        assert forge_large_mode.activate(repo)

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
                git(local, "init", "--object-format=sha1", "-b", "main", "-q")
                readme = ("# Тестовый проект Forge\n\n<em>Исходная разметка</em>\n\n"
                          "[Внешняя ссылка](https://example.invalid/fixture)\n").encode()
                parent = commit(local, "README.md", readme).decode("ascii")
                nested = local / FOLDER
                nested.mkdir()
                (nested / TEXT_NAME).write_text(TEXT)
                (nested / SMALL_BIN).write_bytes(BINARY)
                (nested / LARGE_BIN).write_bytes(LARGE)
                git(local, "add", "-A")
                git(local, "-c", "user.name=Forge Browser", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgSign=false", "commit", "-qm", "Synthetic pinned fixture")
                tip = git(local, "rev-parse", "HEAD").decode("ascii")
                git(local, "remote", "add", "origin", remote)
                git(local, "-c", f"http.sslCAInfo={cert}", "-c", "pack.window=0",
                    "push", "origin", "HEAD:main", account=("owner", accounts["owner"]))
                assert (repo / "refs/heads/main").read_text() == tip + "\n"

                config = work / "fixture.json"
                config.write_text(json.dumps(dict(
                    chromium=str(chromium), screenshots=str(screenshots), origin=server.origin,
                    spki=_spki_pin(cert), slug=SLUG, passwords=accounts, clone=remote,
                    tip=tip, parent=parent, folder=FOLDER, textName=TEXT_NAME, source=TEXT,
                    smallBin=SMALL_BIN, largeBin=LARGE_BIN, smallBytes=len(BINARY), largeBytes=len(LARGE),
                )))
                config.chmod(0o600)
                subprocess.run(["node", "-e", _BROWSER],
                               env={**os.environ, "RV_LARGE_BROWSE_FIXTURE": str(config)},
                               check=True, timeout=100)
                print(f"Screenshots: {screenshots}")
            finally:
                server.shutdown()
                loop.join(timeout=5)


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v015-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
