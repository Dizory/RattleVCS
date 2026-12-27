"""Standalone browser acceptance for authenticated source ZIP downloads.

Run with an installed Chromium and Node Playwright, for example:

    python3 -B test_source_archive_browser.py --chromium /path/to/chromium

Creates only disposable loopback TLS data and synthetic screenshots. Playwright
is a test dependency, never a Forge runtime dependency.
"""

from argparse import ArgumentParser
import base64
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import tempfile
from threading import Thread
import zipfile

from forge_auth import Store
import forge_git
from forge_lfs_store import LFSStore
from forge_server import make_server
from test_forge_roundtrip import commit, git, password
from test_lfs_roundtrip import certpair


SLUG = "archive-cam-fixture"
BRANCH = "feature/cam/check"
LFS_DATA = b"Synthetic object stored separately. It must not be hydrated in ZIP.\x00"
LFS_SHA = hashlib.sha256(LFS_DATA).hexdigest()
FILES = {
    ".gitattributes": b"*.step filter=lfs diff=lfs merge=lfs -text\n",
    "README.md": "Тестовый проект Forge\r\nПроверка точного снимка ветки.\r\n".encode(),
    "data/Контур.bin": b"binary\x00\xff\xfe\n",
    "models/fixture.step": (
        f"version https://git-lfs.github.com/spec/v1\noid sha256:{LFS_SHA}\nsize {len(LFS_DATA)}\n"
    ).encode("ascii"),
    "tools/run-check.sh": b"#!/bin/sh\nprintf '%s\\n' fixture\n",
}


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_ARCHIVE_FIXTURE, 'utf8'));
(async () => {
    const browser = await chromium.launch({
        executablePath: conf.chromium,
        args: ['--disable-dev-shm-usage', '--ignore-certificate-errors-spki-list=' + conf.spki],
    });
    try {
        for (const [name, theme, w, h, role] of [
            ['desktop', 'dark', 1440, 900, 'owner'], ['mobile', 'light', 390, 844, 'viewer'],
        ]) {
            const unwanted = [];
            const errors = [];
            const context = await browser.newContext({
                viewport: {width: w, height: h}, colorScheme: theme,
                isMobile: name === 'mobile', hasTouch: name === 'mobile',
            });
            await context.route('**/*', route => {
                const url = new URL(route.request().url());
                if (url.origin === conf.origin) {
                    if (url.pathname.includes('/info/lfs/')) {
                        unwanted.push('LFS requested by browser');
                        return route.abort();
                    }
                    return route.continue();
                }
                unwanted.push('External browser request');
                return route.abort();
            });
            try {
                const page = await context.newPage();
                page.setDefaultTimeout(10000);
                page.on('pageerror', err => errors.push(err.message));
                page.on('console', msg => {
                    if (['error', 'warning'].includes(msg.type()) && !msg.text().includes('favicon')) {
                        errors.push(msg.text());
                    }
                });
                await page.goto(conf.origin);
                await page.getByLabel('Имя пользователя').fill(role);
                await page.getByLabel('Пароль').fill(conf.passwords[role]);
                await page.getByRole('button', {name:'Войти'}).click();
                await page.getByRole('heading', {name:'Репозитории', exact:true}).waitFor();
                await page.getByRole('link', {name:conf.slug, exact:true}).click();
                if (name === 'mobile') {
                    await page.locator('.gh-menu-button').click();
                    const search = page.locator('#workspace-drawer .global-search');
                    await search.waitFor();
                    for (const control of ['input', 'button']) {
                        const box = await search.locator(control).boundingBox();
                        assert.ok(box.width >= 44 && box.height >= 44, control);
                    }
                    assert.equal(await search.locator('input').evaluate(e => getComputedStyle(e).fontSize), '16px');
                    await page.keyboard.press('Escape');
                    await search.waitFor({state:'hidden'});
                }
                await page.locator('#branch .branch-trigger').click();
                const choice = page.locator('.branch-options').getByRole('link', {name:conf.branch, exact:true});
                if (name === 'mobile') {
                    const box = await choice.boundingBox();
                    assert.ok(box.width >= 44 && box.height >= 44, 'branch link');
                }
                await choice.click();
                const target = new URL(page.url());
                assert.equal(target.searchParams.get('branch'), conf.branch);
                assert.match(await page.title(), /archive-cam-fixture/);
                await page.locator('.gh-code-menu > summary').click();
                const details = page.locator('.gh-code-menu[open] #source-archive');
                await details.waitFor();
                const link = details.getByRole('link', {name:'Скачать ZIP', exact:true});
                const href = new URL(await link.getAttribute('href'), conf.origin);
                assert.equal(href.pathname, '/r/' + conf.slug + '/archive.zip');
                assert.equal(href.searchParams.get('branch'), conf.branch);
                assert.equal(href.searchParams.get('oid'), conf.oid);
                assert.match(await details.innerText(), /Файлы Git LFS остаются указателями/);
                await page.evaluate(() => document.fonts.ready);
                const sizing = await page.evaluate(() => {
                    const selectors = {
                        branch: '#branch .branch-trigger',
                        tab: '.repo-subnav a',
                        archive: '.gh-code-menu > summary',
                        download: '#source-archive-link',
                        file: '.file-row',
                        panel: '.panel-header:has(#commits-title)',
                        menu: '.gh-menu-button',
                    };
                    const sizes = {};
                    for (const [key, selector] of Object.entries(selectors)) {
                        const element = document.querySelector(selector);
                        const dims = element.getBoundingClientRect();
                        sizes[key] = [dims.width, dims.height, parseFloat(getComputedStyle(element).fontSize)];
                    }
                    const app = getComputedStyle(document.querySelector('.gh-app'));
                    return {
                        viewport: [innerWidth, innerHeight],
                        scrollWidth: document.documentElement.scrollWidth,
                        bodyText: parseFloat(app.fontSize),
                        font: app.fontFamily,
                        background: app.backgroundColor,
                        filenameWeight: getComputedStyle(document.querySelector('.file-name')).fontWeight,
                        downloadWeight: getComputedStyle(document.querySelector('#source-archive-link')).fontWeight,
                        sizes,
                    };
                });
                assert.deepEqual(sizing.viewport, [w, h]);
                assert.equal(sizing.scrollWidth, w);
                console.log(name + ' CSS metrics: ' + JSON.stringify(sizing));
                assert.match(sizing.font, /Forge Instrument Sans/);
                assert.equal(sizing.filenameWeight, '400');
                assert.equal(sizing.downloadWeight, '400');
                assert.equal(sizing.bodyText, 14);
                if (name === 'mobile') {
                    for (const control of ['branch', 'tab', 'archive', 'download', 'file', 'menu']) {
                        assert.ok(sizing.sizes[control][0] >= 44 && sizing.sizes[control][1] >= 44, control);
                    }
                    assert.equal(sizing.sizes.branch[2], 14);
                } else {
                    assert.ok(sizing.sizes.file[1] < 42);
                    assert.ok(sizing.sizes.archive[1] < 38);
                    assert.ok(sizing.sizes.panel[1] < 46);
                }
                assert.equal(sizing.background, theme === 'dark' ? 'rgb(13, 17, 23)' : 'rgb(255, 255, 255)');
                await page.screenshot({path: path.join(conf.screenshots, name + '-' + theme + '-source-archive.png'),
                                       fullPage: name === 'mobile'});
                const pending = page.waitForEvent('download');
                await link.click();
                const download = await pending;
                assert.equal(download.suggestedFilename(), conf.slug + '-' + conf.oid.slice(0, 12) + '.zip');
                assert.equal(new URL(download.url()).searchParams.get('oid'), conf.oid);
                assert.equal(await download.failure(), null);
                await download.saveAs(path.join(conf.work, name + '.zip'));
                assert.deepEqual(unwanted, []);
                assert.deepEqual(errors, []);
            } finally {
                await context.close();
            }
        }
        console.log('PASS real Chromium desktop dark/mobile light, both authenticated downloads, no overflow or external assets.');
    } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
"""


def _spki_pin(cert):
    key = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"])
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=key,
                         stdout=subprocess.PIPE, check=True).stdout
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def _archive_bytes(path):
    with zipfile.ZipFile(path) as archive:
        assert archive.testzip() is None
        files = {item.filename for item in archive.infolist() if not item.is_dir()}
        assert files == set(FILES)
        for name, value in FILES.items():
            assert archive.read(name) == value, name
        assert archive.getinfo("tools/run-check.sh").external_attr >> 16 == stat.S_IFREG | 0o755
        assert archive.getinfo("data/Контур.bin").external_attr >> 16 == stat.S_IFREG | 0o644


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-source-archive-browser-") as directory:
        work = Path(directory).resolve()
        root, lfs_root, local = (work / name for name in ("forge", "lfs", "local"))
        for path in (root, lfs_root, local):
            path.mkdir(mode=0o700)
        auth = Store(root / "auth")
        owner_secret, reader_secret = password(), password()
        auth.bootstrap("owner", owner_secret)
        auth.add_user("viewer", reader_secret, "reader")
        auth.register_repo(SLUG)
        auth.grant(SLUG, "viewer", "viewer")
        forge_git.create(root, SLUG)
        lfs = LFSStore.initialize(lfs_root)
        lfs.upload(SLUG, LFS_SHA, len(LFS_DATA), BytesIO(LFS_DATA))

        cert, key = certpair(work)
        with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", lfs=lfs) as server:
            server.origin = f"https://127.0.0.1:{server.server_address[1]}"
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            loop = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
            loop.start()
            try:
                remote = server.origin + f"/git/{SLUG}.git"
                git(local, "init", "--object-format=sha1", "-b", "main", "-q")
                commit(local, "only-main.txt", b"Must not be in the archive.\n")
                git(local, "-c", f"http.sslCAInfo={cert}", "push", remote, "main", account=("owner", owner_secret))
                git(local, "switch", "-c", BRANCH)
                (local / "only-main.txt").unlink()
                for name, value in FILES.items():
                    target = local / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(value)
                (local / "tools/run-check.sh").chmod(0o755)
                git(local, "add", "-A")
                git(local, "-c", "user.name=Forge Browser Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgSign=false", "commit", "-qm", "Synthetic CAM archive branch")
                oid = git(local, "rev-parse", "HEAD").decode("ascii")
                git(local, "-c", f"http.sslCAInfo={cert}", "push", remote, BRANCH,
                    account=("owner", owner_secret))

                config = work / "fixture.json"
                config.write_text(json.dumps(dict(
                    chromium=str(chromium), screenshots=str(screenshots), work=str(work),
                    origin=server.origin, spki=_spki_pin(cert), slug=SLUG, branch=BRANCH, oid=oid,
                    passwords={"owner": owner_secret, "viewer": reader_secret},
                )))
                config.chmod(0o600)
                subprocess.run(["node", "-e", _BROWSER],
                               env={**os.environ, "RV_ARCHIVE_FIXTURE": str(config)}, check=True, timeout=100)
                for layout in ("desktop", "mobile"):
                    _archive_bytes(work / (layout + ".zip"))
                print("PASS both browser ZIPs: exact pinned paths/bytes, 0755, and preserved LFS pointer.")
                print(f"Screenshots: {screenshots}")
            finally:
                server.shutdown()
                loop.join(timeout=5)


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v013-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
