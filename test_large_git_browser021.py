"""Actual Large Git PRs in Chromium against a disposable loopback TLS Forge.

    python3 -B test_large_git_browser021.py --chromium /path/to/chromium

Creates only synthetic branches, PRs, and screenshots. Ordinary stock Git
push/clone is used to prove ref changes (and no changes on stale/diverged).
"""

from argparse import ArgumentParser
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
import forge_large_multi
from forge_auth import Store
from forge_server import make_server
from test_forge_roundtrip import git, password
from test_lfs_roundtrip import certpair
from test_source_archive_browser import _spki_pin


CLASSIC = "pilot-pr-fixture"
EXTENDED = "pilot-pr-extension"
FEATURE = "feature/cam-review"
STALE_SOURCE = "source/pinned"
STALE_TARGET = "target/pinned"
DIVERGE_SOURCE = "source/parallel"
DIVERGE_TARGET = "target/parallel"
BINARY_NAME = "Контур.bin"
BINARY = b"fixture-data\x00\xff\xfe\n"
README = b"# Large Git pull fixture\n\nOriginal root README.\n"
CHANGED_README = "# Large Git pull fixture\n\nNew <em>строка</em> для проверки.\n".encode()
EXEC = b"#!/bin/sh\nprintf '%s\\n' fixture\n"


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_LARGE_PR_BROWSER, 'utf8'));
const desktop = {name:'desktop',theme:'dark',w:1440,h:900};
const mobile = {name:'mobile',theme:'light',w:360,h:800};
const titles = {classic:'Готовые изменения Large Git', stale:'Устаревший запрос Large Git',
                diverged:'Разошедшиеся ветки Large Git', extended:'Запрос из расширенной истории'};
const comment = 'Проверено читателем: <текст комментария>.';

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

function pullPath(slug, item='') { return '/r/'+slug+'/pulls'+(item?'/'+item:''); }
function pullTab(page) {
    return page.locator('.repo-subnav').getByRole('link',{name:'Запросы на слияние',exact:true});
}

async function open(page, slug, item='') {
    const response = await page.goto(conf.origin+pullPath(slug,item));
    assert.equal(response.status(),200);
    assert.match(await page.locator('#large-pr-policy').innerText(),/только слияние fast-forward/);
}

async function newPull(page, slug, source, target, label, snap=false) {
    await open(page,slug);
    const disclosure = page.locator('details.pull-create');
    if (!await disclosure.evaluate(node=>node.open)) await disclosure.locator('summary').click();
    const form = page.locator('#pull-create');
    await form.getByLabel('Исходная ветка').selectOption(source);
    await form.getByLabel('Целевая ветка').selectOption(target);
    await form.getByLabel('Заголовок').fill(label);
    await form.getByLabel('Описание').fill('Синтетическое локальное сравнение.');
    if (snap) await capture(page,desktop,'desktop-dark-large-pr-create.png');
    const sent = page.waitForResponse(r=>r.request().method()==='POST' &&
                                         new URL(r.url()).pathname==='/pulls/create');
    await form.getByRole('button',{name:'Открыть запрос',exact:true}).click();
    assert.equal((await sent).status(),303);
    await page.getByRole('heading',{name:label,exact:true}).waitFor();
    assert.equal(await page.locator('#pull-source').textContent(),source);
    assert.equal(await page.locator('#pull-target').textContent(),target);
    const item = new URL(page.url()).pathname.split('/').at(-1);
    assert.match(item,/^[1-9][0-9]*$/);
    return item;
}

async function merge(page, slug, item) {
    await open(page,slug,item);
    assert.equal(await page.locator('#pull-comparison-state').textContent(),'Готов к слиянию');
    assert.match(await page.locator('.comparison-note').innerText(),/без создания нового коммита/);
    const merge = page.locator('#pull-merge');
    assert.equal(await merge.getByRole('button',{name:'Слить изменения',exact:true}).count(),1);
    const sent = page.waitForResponse(r=>r.request().method()==='POST' &&
                                         new URL(r.url()).pathname==='/pulls/merge');
    await merge.getByRole('button',{name:'Слить изменения',exact:true}).click();
    assert.equal((await sent).status(),303);
    assert.equal(await page.locator('#pull-comparison-state').textContent(),'Слияние выполнено');
    assert.match(await page.locator('.comparison-note').innerText(),/Новый коммит не создан/);
    assert.equal(await page.locator('#pull-merge').count(),0);
}

(async () => {
    const browser = await chromium.launch({
        executablePath:conf.chromium,
        args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+conf.spki],
    });
    try {
        if (conf.phase==='create') {
            await session(browser,'writer',desktop,async page => {
                await page.getByRole('link',{name:conf.classic,exact:true}).click();
                assert.equal(await pullTab(page).getAttribute('href'),pullPath(conf.classic));
                const ids = {};
                ids.classic = await newPull(page,conf.classic,conf.feature,'main',titles.classic,true);
                ids.stale = await newPull(page,conf.classic,conf.staleSource,conf.staleTarget,titles.stale);
                ids.diverged = await newPull(page,conf.classic,conf.divergeSource,conf.divergeTarget,titles.diverged);
                ids.extended = await newPull(page,conf.extended,conf.feature,'main',titles.extended);
                fs.writeFileSync(conf.idFile,JSON.stringify(ids),{mode:0o600});
            });
            console.log('PASS actual contributor creates classic/expanded, stale candidate, and divergent PRs.');
        } else {
            const ids = JSON.parse(fs.readFileSync(conf.idFile,'utf8'));
            await session(browser,'viewer',mobile,async (page,context) => {
                await page.getByRole('link',{name:conf.classic,exact:true}).click();
                await pullTab(page).click();
                assert.equal(await page.locator('#pull-create').count(),0);
                await page.getByRole('link',{name:new RegExp(titles.classic)}).click();
                assert.equal(await page.locator('#pull-merge').count(),0);
                assert.equal(await page.locator('#pull-close').count(),0);
                const binary = page.locator('.changes-list li').filter({hasText:conf.binary});
                assert.match(await binary.innerText(),/Бинарный файл: текстовое сравнение недоступно/);
                assert.equal(await binary.locator('details,.diff-content').count(),0);
                const mode = page.locator('.changes-list li').filter({hasText:'check.sh'});
                assert.match(await mode.innerText(),/100644 → 100755/);
                assert.equal(await mode.locator('.diff-content').count(),0);
                const text = page.locator('.pr-diff').filter({hasText:'README.md'});
                await text.locator('summary').click();
                assert.match(await text.locator('pre').innerText(),/<em>строка<\/em>/);
                assert.equal(await text.locator('pre em').count(),0);
                const form = page.locator('#pull-comment');
                await form.getByLabel('Комментарий').fill(comment);
                const sent = page.waitForResponse(r=>r.request().method()==='POST' &&
                                                     new URL(r.url()).pathname==='/pulls/comment');
                await form.getByRole('button',{name:'Добавить комментарий',exact:true}).click();
                assert.equal((await sent).status(),303);
                await page.getByText(comment,{exact:true}).waitFor();
                await capture(page,mobile,'mobile-light-large-pr-comment.png');
                const settingsProbe = await context.newPage();
                const settings = await settingsProbe.goto(conf.origin+'/r/'+conf.classic+'/settings');
                assert.ok([403,404].includes(settings.status()));
                await settingsProbe.close();
            });
            await session(browser,'owner',desktop,async page => {
                await open(page,conf.classic,ids.stale);
                assert.match(await page.locator('#pull-comparison-state').innerText(),/устарело/i);
                assert.equal(await page.locator('#pull-merge').count(),0);
                assert.equal(await page.locator('.pull-ref-current').count(),1);
                await open(page,conf.classic,ids.diverged);
                assert.match(await page.locator('#pull-comparison-state').innerText(),/разошлись/i);
                assert.match(await page.locator('.comparison-note').innerText(),/Разошедшиеся ветки здесь не сливаются/);
                assert.equal(await page.locator('#pull-merge,.merge-evidence').count(),0);
                await capture(page,desktop,'desktop-dark-large-pr-diverged.png');
                await open(page,conf.classic,ids.classic);
                await page.getByText(comment,{exact:true}).waitFor();
                await capture(page,desktop,'desktop-dark-large-pr-ready.png');
                await merge(page,conf.classic,ids.classic);
                await merge(page,conf.extended,ids.extended);
            });
            console.log('PASS Chromium reader discussion, real binary/exec/text compare, stale/diverged no FF and actual classic/extended FF.');
        }
    } finally {await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
"""


def _browser(config, chromium, screenshots, cert, server, accounts, phase, id_file):
    config.write_text(json.dumps(dict(
        chromium=str(chromium), screenshots=str(screenshots), spki=_spki_pin(cert), origin=server.origin,
        passwords=accounts, phase=phase, idFile=str(id_file), classic=CLASSIC, extended=EXTENDED,
        feature=FEATURE, staleSource=STALE_SOURCE, staleTarget=STALE_TARGET,
        divergeSource=DIVERGE_SOURCE, divergeTarget=DIVERGE_TARGET, binary=BINARY_NAME,
    )))
    config.chmod(0o600)
    subprocess.run(["node", "-e", _BROWSER],
                   env={**os.environ, "RV_LARGE_PR_BROWSER": str(config)}, check=True, timeout=160)


def _commit(author, note):
    git(author, "add", "-A")
    git(author, "-c", "user.name=Forge Browser QA", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgSign=false", "commit", "-qm", note)
    return git(author, "rev-parse", "HEAD").decode("ascii")


def _push(author, cert, remote, branch, creds):
    git(author, "-c", f"http.sslCAInfo={cert}", "-c", "pack.window=0", "push",
        remote, branch, account=creds)
    return git(author, "rev-parse", branch).decode("ascii")


def _branch(author, cert, remote, branch, base, creds, file=None):
    git(author, "switch", "-c", branch, base)
    if file:
        (author / file).write_text("Synthetic branch: " + branch + "\n")
        _commit(author, "Synthetic " + branch)
    return _push(author, cert, remote, branch, creds)


def _seed(work, server, cert, slug, creds, *, parallel):
    author = work / (slug + "-author")
    author.mkdir()
    git(author, "init", "--object-format=sha1", "-b", "main", "-q")
    (author / "README.md").write_bytes(README)
    (author / "check.sh").write_bytes(EXEC)
    main = _commit(author, "Synthetic common base")
    remote = server.origin + f"/git/{slug}.git"
    assert _push(author, cert, remote, "main", creds) == main
    git(author, "switch", "-c", FEATURE)
    (author / "README.md").write_bytes(CHANGED_README)
    (author / BINARY_NAME).write_bytes(BINARY)
    (author / "check.sh").chmod(0o755)
    feature = _commit(author, "Text, binary and executable mode changes")
    assert _push(author, cert, remote, FEATURE, creds) == feature
    if parallel:
        _branch(author, cert, remote, STALE_SOURCE, main, creds, "awaiting-review.txt")
        _branch(author, cert, remote, STALE_TARGET, main, creds)
        _branch(author, cert, remote, DIVERGE_SOURCE, main, creds, "from-source.txt")
        _branch(author, cert, remote, DIVERGE_TARGET, main, creds, "from-target.txt")
    return author, remote, main, feature


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-pr-browser-") as directory:
        work = Path(directory).resolve()
        root = work / "forge"
        root.mkdir(mode=0o700)
        (root / "repos").mkdir(mode=0o700)
        accounts = {role: password() for role in ("owner", "writer", "viewer")}
        store = Store(root / "auth")
        store.bootstrap("owner", accounts["owner"])
        store.add_user("writer", accounts["writer"], "writer")
        store.add_user("viewer", accounts["viewer"], "reader")
        for slug in (CLASSIC, EXTENDED):
            forge_catalogue.create(root, store, slug)
            repo = forge_git.repo_path(root, slug)
            assert forge_large_mode.activate(repo)
            if slug == EXTENDED:
                assert forge_history_profile.enable(repo)
            store.grant(slug,"writer","contributor")
            store.grant(slug,"viewer","viewer")
        cert, key = certpair(work)
        config = work / "fixture.json"
        ids = work / "pull-ids.json"
        creds = ("owner", accounts["owner"])
        with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", stream_enabled=True,
                         branch_enabled=True, history_enabled=True, large_pr_enabled=True) as server:
            server.origin = f"https://127.0.0.1:{server.server_address[1]}"
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cert, key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            loop = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
            loop.start()
            try:
                classic = _seed(work, server, cert, CLASSIC, creds, parallel=True)
                extended = _seed(work, server, cert, EXTENDED, creds, parallel=False)
                _browser(config, chromium, screenshots, cert, server, accounts, "create", ids)
                author, remote, _, _ = classic
                git(author, "switch", STALE_SOURCE)
                (author / "after-review.txt").write_text("Later commit after PR opened.\n")
                _commit(author, "Moved source after review")
                _push(author, cert, remote, STALE_SOURCE, creds)
                old = forge_large_multi.heads(forge_git.repo_path(root, CLASSIC))
                _browser(config, chromium, screenshots, cert, server, accounts, "review", ids)
                new = forge_large_multi.heads(forge_git.repo_path(root, CLASSIC))
                assert new == {**old, "main": classic[3]}
                assert new[STALE_TARGET] == old[STALE_TARGET]
                assert new[DIVERGE_TARGET] == old[DIVERGE_TARGET]
                for slug, fixture in ((CLASSIC,classic),(EXTENDED,extended)):
                    expected = fixture[3]
                    clone = work / (slug + "-reader")
                    assert forge_large_multi.heads(forge_git.repo_path(root,slug))["main"] == expected
                    git(work, "-c", f"http.sslCAInfo={cert}", "clone", "-q", fixture[1], str(clone),
                        account=("viewer",accounts["viewer"]))
                    assert git(clone,"rev-parse","HEAD").decode() == expected
                    assert (clone / BINARY_NAME).read_bytes() == BINARY
                    assert (clone / "README.md").read_bytes() == CHANGED_README
                    assert (clone / "check.sh").stat().st_mode & 0o111
            finally:
                server.shutdown()
                loop.join(timeout=5)
        print("PASS stock Git exact classic/expanded FF tips and data; all stale/diverged refs unchanged.")
        print(f"Screenshots: {screenshots}")


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v021-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
