"""Actual Large Git branch chooser/create browser acceptance on loopback only.

    python3 -B test_large_git_browser017.py --chromium /path/to/chromium

Runs against disposable TLS Forge and stock Git commits. Chromium and Playwright
are local test dependencies; the application needs neither at runtime.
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
import forge_large_mode
import forge_large_multi
from forge_auth import Store
from forge_server import make_server
from test_forge_roundtrip import commit, git, password
from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


SLUG = "pilot-branches-fixture"
STOCK_BRANCH = "feature/cam/setup"
WEB_BRANCH = "review/cam/setup"
README = b"# Large Git fixture\n\nThis README appears on both branches.\n"
BRANCH_FILE = b"namespace CAM;\n// This source is only on the feature branch.\n"


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_LARGE_BRANCH_BROWSER, 'utf8'));
const base = '/r/' + conf.slug;
const desktop = {name:'desktop', theme:'dark', w:1440, h:900};
const mobile = {name:'mobile', theme:'light', w:360, h:780};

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

function pinned(input, branch, tip, section, parts = []) {
    const actual = new URL(input, conf.origin);
    assert.equal(actual.origin, conf.origin);
    assert.equal(actual.pathname, base + '/large');
    assert.equal(actual.searchParams.get('branch'), branch);
    assert.equal(actual.searchParams.get('view'), section);
    assert.equal(actual.searchParams.get('tip'), tip);
    assert.equal(actual.searchParams.get('path'), parts.length ? parts.join('/') : null);
}

async function current(page, branch, tip) {
    assert.equal(await page.locator('#large-snapshot-branch').textContent(), branch);
    assert.equal(await page.locator('#stream-main-oid').getAttribute('title'), tip);
}

async function capture(page, layout, file) {
    await page.evaluate(() => document.fonts.ready);
    assert.deepEqual(await page.evaluate(() => [
        innerWidth, innerHeight, document.documentElement.scrollWidth,
        parseFloat(getComputedStyle(document.body).fontSize),
    ]), [layout.w, layout.h, layout.w, layout.name === 'mobile' ? 15 : 14]);
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
                 layout.theme === 'dark' ? 'rgb(21, 21, 21)' : 'rgb(246, 246, 246)');
    await page.screenshot({path: path.join(conf.screenshots, file), fullPage: true});
}

async function openPicker(page) {
    const picker = page.locator('#large-branch-picker');
    const summary = picker.locator('summary');
    await summary.focus();
    await page.keyboard.press('Enter');
    await page.locator('#large-branch-picker[open]').waitFor();
    await page.keyboard.press('Tab');
    const focused = await page.evaluate(() => {
        const node = document.activeElement;
        return [node.textContent.trim(), node.matches(':focus-visible')];
    });
    assert.deepEqual(focused, ['main', true]);
    return picker;
}

(async () => {
    const browser = await chromium.launch({
        executablePath: conf.chromium,
        args: ['--disable-dev-shm-usage', '--ignore-certificate-errors-spki-list=' + conf.spki],
    });
    try {
        if (conf.phase === 'legacy') {
            await session(browser, 'owner', desktop, async page => {
                await page.getByRole('link', {name:conf.slug, exact:true}).click();
                await page.locator('#large-tree').waitFor();
                await current(page, 'main', conf.main);
                assert.equal(await page.locator('#large-branch-picker, #large-branch-form').count(), 0);
                pinned(await page.locator('#large-history-link').getAttribute('href'), null, conf.main, 'history');
                assert.match(await page.getByRole('region', {name:'Границы пилота'}).innerText(), /Только main/);
            });
            console.log('PASS default OFF on main-only repo: existing views and branch-free links unchanged.');
        } else if (conf.phase === 'downgrade') {
            await session(browser, 'viewer', mobile, async page => {
                const response = await page.goto(conf.origin + base);
                assert.equal(response.status(), 503);
                assert.match(await page.locator('#content').innerText(), /Не удалось открыть репозиторий/);
                assert.equal(await page.locator('#large-tree, #large-branch-picker, #large-file-preview').count(), 0);
            });
            console.log('PASS safe downgrade refusal with feature branch present.');
        } else {
            await session(browser, 'owner', desktop, async page => {
                await page.getByRole('link', {name:conf.slug, exact:true}).click();
                await current(page, 'main', conf.main);
                assert.equal(await page.locator('#large-tree').getByRole('link',{name:'Post.cs',exact:true}).count(), 0);
                const picker = await openPicker(page);
                assert.equal(await picker.locator('[aria-current=true]').textContent().then(s=>s.trim()), 'main');
                const feature = picker.getByRole('link', {name:conf.stockBranch, exact:true});
                pinned(await feature.getAttribute('href'), conf.stockBranch, conf.tip, 'tree');
                await capture(page, desktop, 'desktop-dark-large-branches.png');
                await feature.click();
                pinned(page.url(), conf.stockBranch, conf.tip, 'tree');
                await current(page, conf.stockBranch, conf.tip);
                assert.equal(await page.locator('#large-tree').getByRole('link',{name:'Post.cs',exact:true}).count(), 1);
                const create = page.locator('#large-branch-create > summary');
                await create.focus();
                await page.keyboard.press('Enter');
                const form = page.locator('#large-branch-form');
                await form.waitFor();
                assert.equal(await form.getAttribute('action'), '/large/branches');
                assert.equal(await form.locator('input[name=source]').inputValue(), conf.stockBranch);
                assert.equal(await form.locator('input[name=tip]').inputValue(), conf.tip);
                assert.equal(await form.locator('input[name=slug]').inputValue(), conf.slug);
                assert.match(await form.locator('input[name=csrf]').inputValue(), /[A-Za-z0-9_-]+/);
                const name = form.getByLabel('Имя ветки');
                await page.keyboard.press('Tab');
                assert.equal(await name.evaluate(node => node === document.activeElement), true);
                await name.fill('feature/../invalid');
                assert.equal(await name.evaluate(node => node.checkValidity()), false);
                await name.fill(conf.webBranch);
                assert.equal(await name.evaluate(node => node.checkValidity()), true);
                await capture(page, desktop, 'desktop-dark-large-branch-create.png');
                const post = page.waitForResponse(r => r.request().method() === 'POST' &&
                                                     new URL(r.url()).pathname === '/large/branches');
                await form.getByRole('button', {name:'Создать ветку'}).click();
                assert.equal((await post).status(), 303);
                await current(page, conf.webBranch, conf.tip);
                pinned(page.url(), conf.webBranch, conf.tip, 'tree');
                assert.equal(await page.getByRole('link', {name:'Запросы на слияние'}).count(), 0);
            });
            await session(browser, 'contrib', desktop, async page => {
                await page.getByRole('link', {name:conf.slug, exact:true}).click();
                assert.equal(await page.locator('#large-branch-create > summary').count(), 1);
                assert.equal(await page.locator('.repo-subnav').getByRole('link',{name:'Настройки',exact:true}).count(), 0);
            });
            await session(browser, 'viewer', mobile, async page => {
                await page.getByRole('link', {name:conf.slug, exact:true}).click();
                const summary = page.locator('#large-branch-picker > summary');
                const size = await summary.boundingBox();
                assert.ok(size.width >= 44 && size.height >= 44);
                await summary.click();
                const created = page.locator('#large-branch-picker').getByRole('link', {name:conf.webBranch, exact:true});
                await created.click();
                await current(page, conf.webBranch, conf.tip);
                assert.equal(await page.locator('#large-branch-create, #large-branch-form').count(), 0);
                assert.equal(await page.locator('.repo-subnav').getByRole('link',{name:'Настройки',exact:true}).count(), 0);
                const tabsCode = page.locator('.repo-subnav').getByRole('link',{name:'Код',exact:true});
                pinned(await tabsCode.getAttribute('href'), conf.webBranch, conf.tip, 'tree');
                const readme = page.locator('#large-readme').getByRole('link', {name:'Открыть файл',exact:true});
                pinned(await readme.getAttribute('href'), conf.webBranch, conf.tip, 'file', ['README.md']);
                const file = page.locator('#large-tree').getByRole('link', {name:'Post.cs', exact:true});
                pinned(await file.getAttribute('href'), conf.webBranch, conf.tip, 'file', ['Post.cs']);
                await file.click();
                assert.equal(await page.locator('#large-file-preview > code').textContent(), conf.text);
                const breadcrumb = page.locator('#large-breadcrumbs').getByRole('link', {name:'Корень', exact:true});
                pinned(await breadcrumb.getAttribute('href'), conf.webBranch, conf.tip, 'tree');
                await capture(page, mobile, 'mobile-light-large-branch.png');
                const history = page.locator('#large-history-link');
                pinned(await history.getAttribute('href'), conf.webBranch, conf.tip, 'history');
                await history.click();
                assert.deepEqual(await page.locator('#large-history .timeline code').evaluateAll(nodes=>nodes.map(n=>n.title)),
                                 [conf.tip,conf.main]);
                const files = page.locator('#large-code-link');
                pinned(await files.getAttribute('href'), conf.webBranch, conf.tip, 'tree');
            });
            console.log('PASS Chromium branch chooser keyboard/workflow, scoped roles and real pinned file/history navigation.');
        }
    } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
"""


@contextmanager
def _server(root, cert, key, *, enabled):
    kwargs = {"branch_enabled": True} if enabled else {}
    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", stream_enabled=True, **kwargs) as server:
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


def _browser(config, chromium, screenshots, cert, server, accounts, main, phase, **extra):
    config.write_text(json.dumps(dict(
        chromium=str(chromium), screenshots=str(screenshots), spki=_spki_pin(cert), origin=server.origin,
        slug=SLUG, main=main, passwords=accounts, phase=phase, stockBranch=STOCK_BRANCH,
        webBranch=WEB_BRANCH, text=BRANCH_FILE.decode(), **extra,
    )))
    config.chmod(0o600)
    subprocess.run(["node", "-e", _BROWSER],
                   env={**os.environ, "RV_LARGE_BRANCH_BROWSER": str(config)}, check=True, timeout=100)


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-branches-browser-") as directory:
        work = Path(directory).resolve()
        root, local = (work / name for name in ("forge", "local"))
        root.mkdir(mode=0o700)
        (root / "repos").mkdir(mode=0o700)
        local.mkdir(mode=0o700)
        accounts = {role: password() for role in ("owner", "viewer", "contrib")}
        store = Store(root / "auth")
        store.bootstrap("owner", accounts["owner"])
        store.add_user("viewer", accounts["viewer"], "reader")
        store.add_user("contrib", accounts["contrib"], "writer")
        forge_catalogue.create(root, store, SLUG)
        store.grant(SLUG, "viewer", "viewer")
        store.grant(SLUG, "contrib", "contributor")
        repo = forge_git.repo_path(root, SLUG)
        assert forge_large_mode.activate(repo)
        cert, key = certpair(work)
        config = work / "fixture.json"
        git(local, "init", "--object-format=sha1", "-b", "main", "-q")
        main = commit(local, "README.md", README).decode("ascii")
        with _server(root, cert, key, enabled=False) as server:
            remote = server.origin + f"/git/{SLUG}.git"
            git(local, "-c", f"http.sslCAInfo={cert}", "-c", "pack.window=0", "push",
                remote, "main", account=("owner", accounts["owner"]))
            _browser(config, chromium, screenshots, cert, server, accounts, main, "legacy")
        git(local, "switch", "-c", STOCK_BRANCH)
        tip = commit(local, "Post.cs", BRANCH_FILE).decode("ascii")
        with _server(root, cert, key, enabled=True) as server:
            remote = server.origin + f"/git/{SLUG}.git"
            git(local, "-c", f"http.sslCAInfo={cert}", "-c", "pack.window=0", "push",
                remote, STOCK_BRANCH, account=("owner", accounts["owner"]))
            _browser(config, chromium, screenshots, cert, server, accounts, main, "multi", tip=tip)
            assert forge_large_multi.heads(repo) == {"main": main, STOCK_BRANCH: tip, WEB_BRANCH: tip}
            git(work, "-c", f"http.sslCAInfo={cert}", "clone", "-q", "--branch", WEB_BRANCH,
                remote, "viewer-copy", account=("viewer", accounts["viewer"]))
            clone = work / "viewer-copy"
            assert git(clone, "branch", "--show-current").decode("ascii") == WEB_BRANCH
            assert git(clone, "rev-parse", "HEAD").decode("ascii") == tip
            assert (clone / "Post.cs").read_bytes() == BRANCH_FILE
            assert (clone / "README.md").read_bytes() == README
        with _server(root, cert, key, enabled=False) as server:
            _browser(config, chromium, screenshots, cert, server, accounts, main, "downgrade")
        assert forge_large_multi.heads(repo) == {"main": main, STOCK_BRANCH: tip, WEB_BRANCH: tip}
        print("PASS stock Git pushed nested branch, browser created a real pinned branch, scoped named clone matched bytes, no refs lost on downgrade.")
        print(f"Screenshots: {screenshots}")


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v017-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
