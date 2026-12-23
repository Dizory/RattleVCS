"""Actual Chromium consent, stock Git threshold, and pause/resume for Large Git.

    python3 -B test_large_git_browser020.py --chromium /path/to/chromium

Runs authenticated on an ephemeral loopback TLS Forge with tiny synthetic C#
sources; captures only synthetic QA output.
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
from forge_auth import Store
from forge_server import make_server
from test_forge_roundtrip import git, password
from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


SLUG = "pilot-history-fixture"


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_HISTORY_BROWSER, 'utf8'));
const base = '/r/' + conf.slug;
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

async function capture(page, layout, image) {
    await page.evaluate(() => document.fonts.ready);
    assert.deepEqual(await page.evaluate(() => [
        innerWidth,innerHeight,document.documentElement.scrollWidth,
        parseFloat(getComputedStyle(document.body).fontSize),
    ]),[layout.w,layout.h,layout.w,layout.name==='mobile'?15:14]);
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
                 layout.theme==='dark'?'rgb(21, 21, 21)':'rgb(246, 246, 246)');
    await page.screenshot({path:path.join(conf.screenshots,image),fullPage:true});
}

async function stage(page, profile, tip) {
    await page.getByRole('link',{name:conf.slug,exact:true}).click();
    assert.equal(await page.locator('#large-history-profile').getAttribute('data-profile'),profile);
    assert.equal(await page.locator('#stream-main-oid').getAttribute('title'),tip);
}

(async () => {
    const browser = await chromium.launch({
        executablePath:conf.chromium,
        args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+conf.spki],
    });
    try {
        if (conf.phase==='opt-in') {
            await session(browser,'viewer',mobile,async (page,context) => {
                await stage(page,'standard',conf.initial);
                assert.equal(await page.locator('.repo-subnav').getByRole('link',{name:'Настройки',exact:true}).count(),0);
                assert.equal(await page.locator('#large-history-form').count(),0);
                const denied = await context.newPage();
                const response = await denied.goto(conf.origin+base+'/settings');
                assert.ok([403,404].includes(response.status()));
                assert.equal(await denied.locator('#large-history-settings').count(),0);
                await denied.close();
            });
            await session(browser,'owner',desktop,async page => {
                await stage(page,'standard',conf.initial);
                assert.match(await page.locator('#large-history-profile').innerText(),/128 .*56 МиБ/);
                assert.equal(await page.locator('#stream-export-status').count(),0);
                await page.locator('.repo-subnav').getByRole('link',{name:'Настройки',exact:true}).click();
                const profile = page.locator('#large-history-settings');
                assert.equal(await profile.getAttribute('data-profile'),'standard');
                const form = page.locator('#large-history-form');
                assert.equal(await form.getAttribute('action'),'/large/history/enable');
                assert.equal(await form.locator('input[name=slug]').inputValue(),conf.slug);
                assert.match(await form.locator('input[name=csrf]').inputValue(),/[A-Za-z0-9_-]+/);
                const control = form.getByRole('checkbox',{name:/старые версии Forge/});
                assert.equal(await control.isChecked(),false);
                assert.equal(await control.getAttribute('value'),'extended');
                assert.equal(await control.evaluate(node=>node.checkValidity()),false);
                await capture(page,desktop,'desktop-dark-history-opt-in.png');
                await control.focus();
                await page.keyboard.press('Space');
                assert.equal(await control.isChecked(),true);
                assert.equal(await control.evaluate(node=>node.checkValidity()),true);
                const sent = page.waitForResponse(r=>r.request().method()==='POST' &&
                                                     new URL(r.url()).pathname==='/large/history/enable');
                await form.getByRole('button',{name:'Включить расширенную историю',exact:true}).click();
                assert.equal((await sent).status(),303);
                await profile.locator('[id=large-history-status]').getByText(/Расширенная история включена/).waitFor();
                assert.equal(new URL(page.url()).pathname,base+'/settings');
                assert.equal(await profile.getAttribute('data-profile'),'extended');
                assert.equal(await form.count(),0);
            });
            console.log('PASS real Chromium: viewer cannot opt in and owner acknowledges incompatibility before POST.');
        } else if (conf.phase==='extended') {
            await session(browser,'owner',desktop,async page => {
                await stage(page,'extended',conf.tip);
                await page.locator('.repo-subnav').getByRole('link',{name:'Настройки',exact:true}).click();
                assert.equal(await page.locator('#large-history-settings').getAttribute('data-profile'),'extended');
                assert.equal(await page.locator('#large-history-form').count(),0);
                await capture(page,desktop,'desktop-dark-history-extended.png');
            });
            await session(browser,'viewer',mobile,async page => {
                await stage(page,'extended',conf.tip);
                assert.match(await page.locator('#large-history-profile').innerText(),/512 .*192 МиБ/);
                assert.match(await page.locator('#stream-export-status').innerText(),/git clone.*196 МиБ/s);
                assert.match(await page.locator('#stream-attachment-limits').innerText(),/56 МиБ содержимого, 64 МиБ на архив/);
                assert.match(await page.getByRole('region',{name:'Границы пилота'}).innerText(),/128 объектов и 48 МиБ распакованных данных/);
                const tree = page.locator('#large-tree');
                await tree.getByRole('link',{name:'src',exact:true}).click();
                await tree.getByRole('link',{name:'Module1',exact:true}).click();
                await tree.getByRole('link',{name:'Task121.cs',exact:true}).click();
                assert.match(await page.locator('#large-file-preview').innerText(),/public static string Tiny121/);
                assert.equal(await page.locator('#large-history-form').count(),0);
                assert.equal(await page.locator('#large-raw-link').count(),1);
                await capture(page,mobile,'mobile-light-history-profile.png');
            });
            console.log('PASS real Chromium: 512/192/196 display after real stock Git advanced above 128, inbound/ZIP old caps unchanged.');
        } else {
            await session(browser,'owner',desktop,async page => {
                const code = await page.goto(conf.origin+base);
                assert.equal(code.status(),503);
                assert.equal(await page.locator('#large-tree').count(),0);
                const settingsLink = page.getByRole('link',{name:'Настройки репозитория',exact:true});
                assert.equal(await settingsLink.getAttribute('href'),base+'/settings');
                await settingsLink.click();
                assert.equal(new URL(page.url()).pathname,base+'/settings');
                const profile = page.locator('#large-history-settings');
                assert.equal(await profile.getAttribute('data-profile'),'paused');
                assert.match(await profile.innerText(),/Данные не удалены/);
                assert.match(await profile.innerText(),/RV_HISTORY020=1/);
                assert.equal(await page.locator('#large-history-form').count(),0);
                await capture(page,desktop,'desktop-dark-history-paused.png');
            });
            await session(browser,'viewer',mobile,async page => {
                const code = await page.goto(conf.origin+base);
                assert.equal(code.status(),503);
                assert.equal(await page.locator('#history-paused-settings').count(),0);
            });
            console.log('PASS real Chromium: paused Code refuses service, only owner gets Settings recovery link.');
        }
    } finally {await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
"""


@contextmanager
def _server(root, cert, key, *, available):
    kwargs = {"history_enabled": True} if available else {}
    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", stream_enabled=True,
                     branch_enabled=True, **kwargs) as server:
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


def _browser(config, chromium, screenshots, cert, server, accounts, initial, tip, phase):
    config.write_text(json.dumps(dict(
        chromium=str(chromium), screenshots=str(screenshots), spki=_spki_pin(cert), origin=server.origin,
        slug=SLUG, initial=initial, tip=tip, passwords=accounts, phase=phase,
    )))
    config.chmod(0o600)
    subprocess.run(["node", "-e", _BROWSER],
                   env={**os.environ, "RV_HISTORY_BROWSER": str(config)}, check=True, timeout=100)


def _write_source(local, number):
    folder = local / "src" / f"Module{number % 4}"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"Task{number:03d}.cs").write_text(
        f'namespace Demo.Module{number % 4};\npublic static class Task{number:03d} '
        f'{{ public static string Tiny{number:03d} => "fixture-{number:03d}"; }}\n',
        encoding="utf-8",
    )


def _commit(local, label):
    git(local, "add", "-A")
    git(local, "-c", "user.name=Forge Browser", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgSign=false", "commit", "-qm", label)
    return git(local, "rev-parse", "HEAD").decode("ascii")


def _push(local, server, ca, creds, oid, *, reject=False):
    return git(local, "-c", f"http.sslCAInfo={ca}", "-c", "pack.window=0", "push",
               server.origin + f"/git/{SLUG}.git", f"{oid}:refs/heads/main",
               account=creds, expect_failure=reject)


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-history-browser-") as directory:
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
        assert not forge_history_profile.is_extended(repo)
        cert, key = certpair(work)
        config = work / "fixture.json"
        creds = ("owner", accounts["owner"])
        git(local, "init", "--object-format=sha1", "-b", "main", "-q")
        for number in range(121):
            _write_source(local, number)
        initial = _commit(local, "Synthetic 128-object boundary")
        _write_source(local, 121)
        tip = _commit(local, "One source beyond the standard profile")
        assert len(git(local, "rev-list", "--objects", initial).splitlines()) == 128
        assert len(git(local, "rev-list", "--objects", tip).splitlines()) == 133
        with _server(root, cert, key, available=True) as server:
            _push(local, server, cert, creds, initial)
            _push(local, server, cert, creds, tip, reject=True)
            assert (repo / "refs/heads/main").read_text() == initial + "\n"
            _browser(config, chromium, screenshots, cert, server, accounts, initial, tip, "opt-in")
            assert forge_history_profile.is_extended(repo)
            assert (repo / "refs/heads/main").read_text() == initial + "\n"
            _push(local, server, cert, creds, tip)
            assert (repo / "refs/heads/main").read_text() == tip + "\n"
            _browser(config, chromium, screenshots, cert, server, accounts, initial, tip, "extended")
        with _server(root, cert, key, available=False) as server:
            _browser(config, chromium, screenshots, cert, server, accounts, initial, tip, "paused")
            assert (repo / "refs/heads/main").read_text() == tip + "\n"
            assert forge_history_profile.is_extended(repo)
        with _server(root, cert, key, available=True) as server:
            git(work, "-c", f"http.sslCAInfo={cert}", "clone", "-q", server.origin + f"/git/{SLUG}.git",
                "restored-reader", account=("viewer",accounts["viewer"]))
            restored = work / "restored-reader"
            assert git(restored, "rev-parse", "HEAD").decode() == tip
            assert len(git(restored, "rev-list", "--objects", "HEAD").splitlines()) == 133
            assert (restored / "src/Module1/Task121.cs").read_bytes() == (local / "src/Module1/Task121.cs").read_bytes()
        print("PASS actual stock Git stayed at 128 until owner opted in; accepted 133 after opt-in and"
              " restored a scoped exact clone after deliberate server-side disable/enable.")
        print(f"Screenshots: {screenshots}")


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v020-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
