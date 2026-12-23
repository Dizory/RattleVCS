"""Large Git attachment acceptance: actual Chromium, local Git oracle, loopback TLS.

    python3 -B test_large_git_browser019.py --chromium /path/to/chromium

Creates only disposable synthetic repositories and screenshots.
"""

from argparse import ArgumentParser
import json
import os
from pathlib import Path
import random
import shutil
import ssl
import stat
import subprocess
import tempfile
from threading import Thread
import zipfile

import forge_catalogue
import forge_git
import forge_large_mode
from forge_auth import Store
from forge_server import make_server
from test_forge_roundtrip import commit, git, password
from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


SLUG = "pilot-attachment-fixture"
EMPTY = "pilot-unborn-fixture"
BRANCH = "feature/cam/attachments"
FOLDER = "CAM & детали"
BIN = "Контур +50%.bin"
SOURCE = "Пост %.cs"
EXE = "check.sh"
MIB = 1024 * 1024
SOURCE_BYTES = "namespace Fixture;\r\n// Исходный текст с CRLF и <tag>.\r\n".encode("utf-8")
EXEC_BYTES = b"#!/bin/sh\nprintf '%s\\n' fixture\n"
README = b"# Large Git attachments\n\nSynthetic private QA fixture.\n"


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_LARGE_ATTACH_BROWSER, 'utf8'));
const base = '/r/' + conf.slug;

async function session(browser, role, layout, exercise) {
    const external = [], errors = [];
    const context = await browser.newContext({
        viewport:{width:layout.w,height:layout.h}, colorScheme:layout.theme,
        isMobile:layout.name==='mobile', hasTouch:layout.name==='mobile', acceptDownloads:true,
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

function pinned(input, endpoint, branch, tip, relative=null) {
    const actual = new URL(input,conf.origin);
    assert.equal(actual.origin,conf.origin);
    assert.equal(actual.pathname,base+'/large/'+endpoint);
    assert.equal(actual.searchParams.get('branch'),branch);
    assert.equal(actual.searchParams.get('tip'),tip);
    assert.equal(actual.searchParams.get('path'),relative);
    assert.deepEqual([...actual.searchParams.keys()].sort(),relative===null?['branch','tip']:['branch','path','tip']);
}

async function download(page, link, type, filename, local, relative=null) {
    pinned(await link.getAttribute('href'),type,conf.branch,conf.tip,relative);
    assert.equal(await link.getAttribute('download'),null);
    const [item] = await Promise.all([page.waitForEvent('download'),link.click()]);
    assert.equal(item.suggestedFilename(),filename);
    assert.equal(await item.failure(),null);
    pinned(item.url(),type,conf.branch,conf.tip,relative);
    await item.saveAs(path.join(conf.local,local));
}

async function capture(page, layout, name) {
    await page.evaluate(() => document.fonts.ready);
    assert.deepEqual(await page.evaluate(() => [
        innerWidth,innerHeight,document.documentElement.scrollWidth,
        parseFloat(getComputedStyle(document.body).fontSize),
    ]),[layout.w,layout.h,layout.w,layout.name==='mobile'?15:14]);
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
                 layout.theme==='dark'?'rgb(21, 21, 21)':'rgb(246, 246, 246)');
    await page.screenshot({path:path.join(conf.screenshots,name),fullPage:true});
}

const desktop = {name:'desktop',theme:'dark',w:1440,h:900};
const mobile = {name:'mobile',theme:'light',w:360,h:800};
const zipName = conf.slug+'-'+conf.tip.slice(0,12)+'.zip';

(async () => {
    const browser = await chromium.launch({
        executablePath:conf.chromium,
        args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+conf.spki],
    });
    try {
        for (const [layout,role] of [[desktop,'owner'],[mobile,'viewer']]) {
            await session(browser,role,layout,async (page,context) => {
                if (role==='owner') {
                    await page.getByRole('link',{name:conf.empty,exact:true}).click();
                    assert.equal(await page.getByText('Ветка main пока пуста',{exact:true}).count(),1);
                    assert.equal(await page.locator('#large-download-actions').count(),0);
                    await page.getByRole('link',{name:'Репозитории',exact:true}).last().click();
                }
                await page.getByRole('link',{name:conf.slug,exact:true}).click();
                await page.locator('#large-tree').waitFor();
                const archive = page.getByRole('link',{name:'Скачать ZIP',exact:true});
                pinned(await archive.getAttribute('href'),'archive.zip','main',conf.main);
                assert.equal(await page.locator('#large-raw-link').count(),0);

                const branchMenu = page.locator('#large-branch-picker > summary');
                await branchMenu.click();
                await page.locator('#large-branch-picker').getByRole('link',{name:conf.branch,exact:true}).click();
                assert.equal(await page.locator('#large-snapshot-branch').textContent(),conf.branch);
                assert.equal(await page.locator('#stream-main-oid').getAttribute('title'),conf.tip);
                assert.match(await page.locator('#large-archive-note').innerText(),/ZIP всей ветки на показанном коммите, без истории Git/);
                pinned(await archive.getAttribute('href'),'archive.zip',conf.branch,conf.tip);
                if (layout.name==='desktop') {
                    await capture(page,layout,'desktop-dark-attachments-tree.png');
                    await download(page,archive,'archive.zip',zipName,'desktop.zip');
                }
                await page.locator('#large-history-link').click();
                pinned(await archive.getAttribute('href'),'archive.zip',conf.branch,conf.tip);
                assert.equal(await page.locator('#large-raw-link').count(),0);
                if (layout.name==='mobile') {
                    await download(page,archive,'archive.zip',zipName,'mobile.zip');
                }
                await page.locator('#large-code-link').click();
                await page.locator('#large-tree').getByRole('link',{name:conf.folder,exact:true}).click();
                pinned(await archive.getAttribute('href'),'archive.zip',conf.branch,conf.tip);
                await page.locator('#large-tree').getByRole('link',{name:conf.bin,exact:true}).click();
                const file = page.getByRole('link',{name:'Скачать файл',exact:true});
                const filePanel = page.locator('#large-file');
                assert.match(await filePanel.innerText(),/Большой файл/);
                assert.equal(await page.locator('#large-file-preview').count(),0);
                const shownSize = (await page.locator('#large-file-size').textContent()).replace(/\D/g,'');
                assert.equal(Number(shownSize),conf.size);
                pinned(await archive.getAttribute('href'),'archive.zip',conf.branch,conf.tip);
                if (layout.name==='mobile') {
                    for (const action of [file,archive]) {
                        const dims = await action.boundingBox();
                        assert.ok(dims.width>=44&&dims.height>=44);
                    }
                    await capture(page,layout,'mobile-light-attachments-file.png');
                }
                await download(page,file,'raw',conf.bin,layout.name+'.bin',conf.folder+'/'+conf.bin);

                await page.goBack();
                await page.locator('#large-tree').getByRole('link',{name:conf.source,exact:true}).click();
                assert.match(await page.locator('#large-file-preview').innerText(),/<tag>/);
                if (layout.name==='desktop') {
                    await capture(page,layout,'desktop-dark-attachments-text.png');
                    await download(page,file,'raw',conf.source,'desktop.cs',conf.folder+'/'+conf.source);
                }

                const stale = await context.newPage();
                const old = await stale.goto(conf.origin+base+'/large/archive.zip?branch='+encodeURIComponent(conf.branch)+'&tip='+conf.main);
                assert.equal(old.status(),409);
                assert.equal(old.headers()['content-disposition'],undefined);
                assert.equal(await stale.locator('#large-download-actions').count(),0);
                await stale.close();
            });
        }
        console.log('PASS actual Chromium ZIP and exact-file attachments, desktop dark owner/mobile light reader, pinned URLs and stale non-attachment.');
    } finally {await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
"""


def _git_blob(cwd, oid, path):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "CURL_")) and not key.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    return subprocess.run(["git", "cat-file", "blob", f"{oid}:{path}"], cwd=cwd, env=env,
                          check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30).stdout


def _verify_downloads(work, local, oid):
    files = ("README.md", f"{FOLDER}/{BIN}", f"{FOLDER}/{SOURCE}", f"{FOLDER}/{EXE}")
    expected = {name: _git_blob(local, oid, name) for name in files}
    for layout in ("desktop", "mobile"):
        with zipfile.ZipFile(work / (layout + ".zip")) as attachment:
            assert attachment.testzip() is None
            assert set(entry.filename for entry in attachment.infolist() if not entry.is_dir()) == set(files)
            for name, blob in expected.items():
                assert attachment.read(name) == blob, name
            assert attachment.getinfo(f"{FOLDER}/{EXE}").external_attr >> 16 == stat.S_IFREG | 0o755
        assert (work / (layout + ".bin")).read_bytes() == expected[f"{FOLDER}/{BIN}"]
    assert (work / "desktop.cs").read_bytes() == expected[f"{FOLDER}/{SOURCE}"] == SOURCE_BYTES


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-download-browser-") as directory:
        work = Path(directory).resolve()
        root, local = (work / name for name in ("forge", "local"))
        root.mkdir(mode=0o700)
        (root / "repos").mkdir(mode=0o700)
        local.mkdir(mode=0o700)
        accounts = {role: password() for role in ("owner", "viewer")}
        store = Store(root / "auth")
        store.bootstrap("owner", accounts["owner"])
        store.add_user("viewer", accounts["viewer"], "reader")
        for slug in (SLUG, EMPTY):
            forge_catalogue.create(root, store, slug)
            assert forge_large_mode.activate(forge_git.repo_path(root, slug))
        store.grant(SLUG, "viewer", "viewer")
        repo = forge_git.repo_path(root, SLUG)
        cert, key = certpair(work)
        with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", stream_enabled=True,
                         branch_enabled=True) as server:
            server.origin = f"https://127.0.0.1:{server.server_address[1]}"
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            loop = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
            loop.start()
            try:
                remote = server.origin + f"/git/{SLUG}.git"
                git(local, "init", "--object-format=sha1", "-b", "main", "-q")
                main = commit(local, "README.md", README).decode("ascii")
                git(local, "-c", f"http.sslCAInfo={cert}", "-c", "pack.window=0", "push",
                    remote, "main", account=("owner", accounts["owner"]))
                git(local, "switch", "-c", BRANCH)
                nested = local / FOLDER
                nested.mkdir()
                size = 22 * MIB
                (nested / BIN).write_bytes(random.Random(2319).randbytes(size))
                (nested / SOURCE).write_bytes(SOURCE_BYTES)
                (nested / EXE).write_bytes(EXEC_BYTES)
                (nested / EXE).chmod(0o755)
                git(local, "add", "-A")
                git(local, "-c", "user.name=Forge Browser", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgSign=false", "commit", "-qm", "Synthetic attachment fixture")
                tip = git(local, "rev-parse", "HEAD").decode("ascii")
                git(local, "-c", f"http.sslCAInfo={cert}", "-c", "pack.window=0", "push",
                    remote, BRANCH, account=("owner", accounts["owner"]))
                assert (repo / "refs/heads" / BRANCH).read_text() == tip + "\n"

                config = work / "fixture.json"
                config.write_text(json.dumps(dict(
                    chromium=str(chromium), screenshots=str(screenshots), spki=_spki_pin(cert), origin=server.origin,
                    slug=SLUG, empty=EMPTY, main=main, tip=tip, branch=BRANCH, folder=FOLDER,
                    bin=BIN, source=SOURCE, size=size, passwords=accounts, local=str(work),
                )))
                config.chmod(0o600)
                subprocess.run(["node", "-e", _BROWSER],
                               env={**os.environ, "RV_LARGE_ATTACH_BROWSER": str(config)}, check=True, timeout=140)
                _verify_downloads(work, local, tip)
                print("PASS both real ZIPs and 22 MiB raw attachments match stock Git's pinned blobs exactly;"
                      " executable mode and CRLF text unchanged.")
                print(f"Screenshots: {screenshots}")
            finally:
                server.shutdown()
                loop.join(timeout=5)


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v019-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
