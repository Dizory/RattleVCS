"""Actual stock Git delta update and Chromium off/on consent messaging acceptance.

    python3 -B test_large_git_browser016.py --chromium /path/to/chromium

Runs on a disposable loopback TLS Forge. The test records the actual incoming
PACK fixtures without modifying transport, then checks them independently
using stock git index-pack/verify-pack. No runtime tracing or deployment changes.
"""

from argparse import ArgumentParser
from contextlib import contextmanager
import json
import os
from pathlib import Path
import random
import re
import shutil
import ssl
import subprocess
import tempfile
from threading import Thread
from unittest.mock import patch

import forge_catalogue
import forge_git
import forge_large_http
import forge_large_mode
from forge_auth import Store
from forge_server import make_server
from test_forge_roundtrip import commit, git, password
from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


SLUG = "pilot-delta-fixture"
README = b"# Delta fixture\n\nOriginal root README stays the same.\n"
FOLDER = "models"
SAMPLE = random.Random(2316).randbytes(512 * 1024)


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_DELTA_BROWSER_FIXTURE, 'utf8'));
const base = '/r/' + conf.slug;

async function session(browser, role, name, theme, w, h) {
    const external = [], errors = [];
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
        page.on('pageerror', err => errors.push(err.message));
        await page.goto(conf.origin);
        await page.getByLabel('Имя пользователя').fill(role);
        await page.getByLabel('Пароль').fill(conf.passwords[role]);
        await page.getByRole('button', {name:'Войти'}).click();
        await page.getByRole('heading', {name:'Репозитории', exact:true}).waitFor();
        await page.getByRole('link', {name:conf.slug, exact:true}).click();
        const tree = page.locator('#large-tree');
        await tree.waitFor();
        assert.equal(await page.locator('#stream-main-oid').getAttribute('title'), conf.tip);
        assert.equal(await page.locator('#clone-url').textContent(), conf.origin + '/git/' + conf.slug + '.git');
        const status = page.locator('#stream-delta-status');
        assert.equal(await status.getAttribute('data-mode'), conf.enabled ? 'pack-local' : 'full-only');
        const wording = await status.innerText();
        assert.match(wording, /с базой вне пакета не принимаются/);
        if (conf.enabled) {
            assert.match(wording, /OFS_DELTA.*REF_DELTA/s);
            assert.match(wording, /до 8 дельт/);
            assert.doesNotMatch(wording, /Дельты выключены/);
        } else {
            assert.match(wording, /Дельты выключены/);
            assert.doesNotMatch(wording, /OFS_DELTA|REF_DELTA/);
        }
        const access = await page.getByRole('region', {name:'Доступ по Git'}).innerText();
        if (role === 'owner') {
            assert.match(access, conf.enabled ? /git push origin HEAD:main/ : /git -c pack.window=0 push origin HEAD:main/);
            if (conf.enabled) {
                assert.doesNotMatch(access, /pack.window=0/);
                const fallback = page.locator('#large-delta-fallback');
                await fallback.getByText('Если Git-пакет отклонён', {exact:true}).click();
                assert.match(await fallback.innerText(), /git -c pack.window=0 push origin HEAD:main/);
                assert.match(await fallback.innerText(), /может переиспользовать дельты/);
                await fallback.getByText('Если Git-пакет отклонён', {exact:true}).click();
            }
        } else {
            assert.doesNotMatch(access, /push origin HEAD/);
            assert.equal(await page.locator('.repo-subnav').getByRole('link', {name:'Настройки', exact:true}).count(), 0);
        }
        assert.equal(await page.locator('#branch, #create-branch, #source-archive-link').count(), 0);
        assert.match(await page.getByRole('region', {name:'Границы пилота'}).innerText(),
                     /Только main\. Теги и другие ветки не принимаются/);
        const readme = page.locator('#large-readme');
        await readme.getByRole('heading', {name:'Delta fixture', exact:true}).waitFor();
        assert.match(await readme.innerText(), /Original root README stays the same/);
        const readmeHref = new URL(await readme.getByRole('link', {name:'Открыть файл', exact:true}).getAttribute('href'), conf.origin);
        assert.equal(readmeHref.pathname, base + '/large');
        assert.equal(readmeHref.searchParams.get('tip'), conf.tip);
        assert.equal(readmeHref.searchParams.get('path'), 'README.md');
        const models = tree.getByRole('link', {name:'models', exact:true});
        assert.equal(await models.count(), conf.enabled ? 1 : 0);

        await page.evaluate(() => document.fonts.ready);
        assert.deepEqual(await page.evaluate(() => [
            innerWidth, innerHeight, document.documentElement.scrollWidth,
            parseFloat(getComputedStyle(document.body).fontSize),
        ]), [w, h, w, name === 'mobile' ? 15 : 14]);
        assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
                     theme === 'dark' ? 'rgb(21, 21, 21)' : 'rgb(246, 246, 246)');
        await page.screenshot({
            path: path.join(conf.screenshots, name + '-' + theme + '-delta-' + (conf.enabled ? 'on' : 'off') + '.png'),
            fullPage: name === 'mobile',
        });

        if (conf.enabled) {
            await models.click();
            for (const dir of ['before', 'after']) {
                assert.equal(await tree.getByRole('link', {name:dir, exact:true}).count(), 1);
            }
            await tree.getByRole('link', {name:'after', exact:true}).click();
            await tree.getByRole('link', {name:'model.bin', exact:true}).click();
            assert.match(await page.locator('#large-file').innerText(), /Большой файл/);
            assert.equal(await page.locator('#large-file-preview').count(), 0);
        }
        assert.deepEqual(external, []);
        assert.deepEqual(errors, []);
    } finally { await context.close(); }
}

(async () => {
    const browser = await chromium.launch({
        executablePath: conf.chromium,
        args: ['--disable-dev-shm-usage', '--ignore-certificate-errors-spki-list=' + conf.spki],
    });
    try {
        await session(browser, 'owner', 'desktop', 'dark', 1440, 900);
        if (conf.enabled) await session(browser, 'viewer', 'mobile', 'light', 360, 780);
        console.log('PASS real Chromium: explicit delta ' + (conf.enabled ? 'ON' : 'OFF') + ', scope, tip, existing README and real tree.');
    } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
"""


@contextmanager
def _server(root, cert, key, *, enabled):
    kwargs = {"delta_enabled": True} if enabled else {}  # OFF uses actual factory default.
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


def _observe_wire_packs(captured):
    commit_spool = forge_large_http._PackSpool.commit

    def observe(spool):
        result = commit_spool(spool)
        _prefix, size = result
        if size:
            assert size <= 4 * 1024 * 1024, "synthetic browser fixture PACK grew unexpectedly"
            position = spool.file.tell()
            try:
                raw = spool.file.read(size)
                assert len(raw) == size and raw[:4] == b"PACK"
                captured.append(raw)
            finally:
                spool.file.seek(position)
        return result

    return patch.object(forge_large_http._PackSpool, "commit", observe)


def _verified_delta_kinds(cwd, path, raw):
    path.write_bytes(raw)
    git(cwd, "index-pack", str(path))
    report = git(cwd, "verify-pack", "-v", str(path.with_suffix(".idx"))).decode("ascii")
    delta_rows = [line for line in report.splitlines()
                  if re.fullmatch(r"[a-f0-9]{40}\s+\w+\s+\d+\s+\d+\s+\d+\s+\d+\s+[a-f0-9]{40}", line)]
    assert delta_rows, "inspection of actual HTTP request PACK found no Git deltas"
    assert all(int(line.split()[-2]) <= 8 for line in delta_rows)
    names = {6: "OFS_DELTA", 7: "REF_DELTA"}
    kinds = []
    for line in delta_rows:
        offset = int(line.split()[-3])
        assert 12 <= offset < len(raw) - 20
        pack_entry_type = (raw[offset] >> 4) & 7
        assert pack_entry_type in names
        kinds.append(names[pack_entry_type])
    return ", ".join(sorted(kinds))


def _run_browser(work, chromium, screenshots, server, cert, accounts, oid, *, enabled):
    config = work / "fixture.json"
    config.write_text(json.dumps(dict(
        chromium=str(chromium), screenshots=str(screenshots), origin=server.origin,
        slug=SLUG, passwords=accounts, enabled=enabled, tip=oid,
        spki=_spki_pin(cert),
    )))
    config.chmod(0o600)
    subprocess.run(["node", "-e", _BROWSER],
                   env={**os.environ, "RV_DELTA_BROWSER_FIXTURE": str(config)}, check=True, timeout=100)


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-delta-browser-") as directory:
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
        assert forge_large_mode.activate(repo)
        cert, key = certpair(work)
        captures = []
        git(local, "init", "--object-format=sha1", "-b", "main", "-q")
        initial = commit(local, "README.md", README).decode("ascii")
        with _observe_wire_packs(captures):
            with _server(root, cert, key, enabled=False) as server:
                remote = server.origin + f"/git/{SLUG}.git"
                git(local, "remote", "add", "origin", remote)
                git(local, "-c", f"http.sslCAInfo={cert}", "-c", "pack.window=0",
                    "push", "origin", "HEAD:main", account=("owner", accounts["owner"]))
                assert (repo / "refs/heads/main").read_text() == initial + "\n"
                sample_after = bytearray(SAMPLE)
                sample_after[12000:12020] = b"locally modified CAM"
                for dir_name, payload in (("before", SAMPLE), ("after", sample_after)):
                    folder = local / FOLDER / dir_name
                    folder.mkdir(parents=True)
                    (folder / "model.bin").write_bytes(payload)
                git(local, "add", "-A")
                git(local, "-c", "user.name=Forge Browser", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgSign=false", "commit", "-qm", "Similar stock Git files")
                intended = git(local, "rev-parse", "HEAD").decode("ascii")
                captures.clear()
                rejected = git(local, "-c", f"http.sslCAInfo={cert}", "push", "origin", "HEAD:main",
                               account=("owner", accounts["owner"]), expect_failure=True)
                assert b"pack deltas are not supported" in rejected
                assert (repo / "refs/heads/main").read_text() == initial + "\n"
                assert len(captures) == 1
                disabled_delta_kinds = _verified_delta_kinds(local, work / "off.pack", captures[0])
                _run_browser(work, chromium, screenshots, server, cert, accounts, initial, enabled=False)

            captures.clear()
            with _server(root, cert, key, enabled=True) as server:
                remote = server.origin + f"/git/{SLUG}.git"
                git(local, "remote", "set-url", "origin", remote)
                git(local, "-c", f"http.sslCAInfo={cert}", "push", "origin", "HEAD:main",
                    account=("owner", accounts["owner"]))
                assert (repo / "refs/heads/main").read_text() == intended + "\n"
                assert len(captures) == 1
                enabled_delta_kinds = _verified_delta_kinds(local, work / "on.pack", captures[0])
                git(work, "-c", f"http.sslCAInfo={cert}", "clone", "-q", remote, "viewer-copy",
                    account=("viewer", accounts["viewer"]))
                clone = work / "viewer-copy"
                assert git(clone, "rev-parse", "HEAD").decode("ascii") == intended
                assert (clone / "README.md").read_bytes() == README
                assert (clone / FOLDER / "before" / "model.bin").read_bytes() == SAMPLE
                assert (clone / FOLDER / "after" / "model.bin").read_bytes() == sample_after
                _run_browser(work, chromium, screenshots, server, cert, accounts, intended, enabled=True)
        print(f"PASS actual stock Git default push wire packs: OFF rejected [{disabled_delta_kinds}] and kept main;"
              f" ON accepted [{enabled_delta_kinds}], advanced main and cloned exact bytes.")
        print(f"Screenshots: {screenshots}")


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v016-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
