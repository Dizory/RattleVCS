"""Loopback authenticated Chromium and actual 14 MiB stock Git thin push smoke.

    python3 -B test_large_git_browser018.py --chromium /path/to/chromium

Tests independent default/OFF and Thin-ON Forge servers with delta support
already ON. Captures private disposable real PACKs without changing transport
and uses ordinary Git as an interoperability oracle.
"""

from argparse import ArgumentParser
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import random
import re
import shutil
import ssl
import struct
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


SLUG = "pilot-thin-fixture"
BLOB = "model-fixture.bin"
MIB = 1024 * 1024
README = b"# Large Git fixture\n\nOriginal root README stays the same.\n"


_BROWSER = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const conf = JSON.parse(fs.readFileSync(process.env.RV_THIN_BROWSER, 'utf8'));

async function session(browser, role, name, theme, w, h) {
    const external = [], errors = [];
    const context = await browser.newContext({
        viewport: {width: w,height: h}, colorScheme:theme,
        isMobile:name==='mobile', hasTouch:name==='mobile',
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
        await page.getByRole('heading', {name:'Репозитории',exact:true}).waitFor();
        await page.getByRole('link', {name:conf.slug,exact:true}).click();
        await page.locator('#large-tree').waitFor();
        assert.equal(await page.locator('#stream-main-oid').getAttribute('title'),conf.tip);
        assert.equal(await page.locator('#clone-url').textContent(),conf.origin+'/git/'+conf.slug+'.git');
        assert.equal(await page.locator('#large-branch-picker').count(),0);
        const status = page.locator('#stream-delta-status');
        assert.equal(await status.getAttribute('data-mode'),conf.enabled?'reachable-thin':'pack-local');
        if (conf.enabled) {
            assert.match(await status.innerText(),/достижима из текущей истории этого репозитория/);
            assert.match(await status.innerText(),/Базы из другого репозитория не используются/);
            assert.match(await status.innerText(),/16 внешних баз.*64 МиБ.*128 МиБ/s);
            const exportLine = page.locator('#stream-export-status');
            assert.match(await exportLine.innerText(), /git clone.*git fetch.*полный пакет объектов, до 57 МиБ/s);
            assert.match(await exportLine.innerText(),/Сервер не отправляет тонкие пакеты/);
        } else {
            assert.match(await status.innerText(),/с базой вне пакета не принимаются/);
            assert.equal(await page.locator('#stream-export-status').count(),0);
        }
        const readme = page.locator('#large-readme');
        await readme.getByRole('heading',{name:'Large Git fixture',exact:true}).waitFor();
        assert.match(await readme.innerText(),/Original root README stays the same/);

        const access = page.getByRole('region',{name:'Доступ по Git'});
        if (role==='owner') assert.match(await access.innerText(),/git push origin HEAD:main/);
        else {
            assert.doesNotMatch(await access.innerText(),/push origin HEAD/);
            assert.equal(await page.getByRole('link',{name:'Настройки',exact:true}).count(),0);
        }
        const file = page.locator('#large-tree').getByRole('link',{name:conf.blob,exact:true});
        const query = new URL(await file.getAttribute('href'),conf.origin).searchParams;
        assert.equal(query.get('tip'),conf.tip);
        assert.equal(query.get('path'),conf.blob);
        assert.equal(query.get('branch'),null);
        await file.click();
        await page.locator('#large-file').waitFor();
        assert.match(await page.locator('#large-file').innerText(),/Большой файл/);
        assert.equal(Number((await page.locator('#large-file-size').textContent()).replace(/\D/g,'')),conf.size);
        assert.equal(await page.locator('#large-file-preview,[download]').count(),0);
        if (name==='desktop') await page.goBack();

        await page.evaluate(() => document.fonts.ready);
        assert.deepEqual(await page.evaluate(() => [
            innerWidth,innerHeight,document.documentElement.scrollWidth,
            parseFloat(getComputedStyle(document.body).fontSize),
        ]),[w,h,w,name==='mobile'?15:14]);
        assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
                     theme==='dark'?'rgb(21, 21, 21)':'rgb(246, 246, 246)');
        await page.screenshot({
            path:path.join(conf.screenshots,name+'-'+theme+'-thin-'+(conf.enabled?'on':'off')+'.png'),
            fullPage:true,
        });
        assert.deepEqual(external,[]);
        assert.deepEqual(errors,[]);
    } finally {await context.close();}
}

(async () => {
    const browser = await chromium.launch({
        executablePath:conf.chromium,
        args:['--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+conf.spki],
    });
    try {
        await session(browser,'owner','desktop','dark',1440,900);
        if (conf.enabled) await session(browser,'viewer','mobile','light',360,800);
        console.log('PASS actual Chromium thin '+(conf.enabled?'ON':'OFF')+
                    ': scope, current pushed tip, README, large file and true directional help.');
    } finally {await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
"""


@contextmanager
def _server(root, cert, key, *, enabled):
    kwargs = {"thin_enabled": True} if enabled else {}  # OFF is the real factory default.
    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", stream_enabled=True,
                     delta_enabled=True, **kwargs) as server:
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


def _record(file, size, destination, observed):
    position = file.tell()
    try:
        if size:
            assert 32 <= size <= 57 * MIB
            assert file.read(4) == b"PACK"
            file.seek(position)
            with destination.open("wb") as target:
                shutil.copyfileobj(file, target, 128 * 1024)
            assert destination.stat().st_size == size
            observed.append(size)
    finally:
        file.seek(position)


@contextmanager
def _capture_wire(before, after):
    incoming, outgoing = [], []
    commit_spool = forge_large_http._PackSpool.commit
    send_pack = forge_large_http._send_pack

    def observe_in(spool):
        result = commit_spool(spool)
        _prefix, size = result
        _record(spool.file, size, before, incoming)
        return result

    def observe_out(handler, pack, size):
        _record(pack, size, after, outgoing)
        return send_pack(handler, pack, size)

    with ExitStack() as stack:
        stack.enter_context(patch.object(forge_large_http._PackSpool, "commit", observe_in))
        stack.enter_context(patch.object(forge_large_http, "_send_pack", observe_out))
        yield incoming, outgoing


def _index_and_verify(cwd, path, *, outgoing=False):
    git(cwd, "index-pack", str(path))
    report = git(cwd, "verify-pack", "-v", str(path.with_suffix(".idx"))).decode("ascii")
    if outgoing:
        assert not _delta_rows(report), "outbound PACK unexpectedly contains deltas"
    return report


def _delta_rows(report):
    return [line for line in report.splitlines()
            if re.fullmatch(r"[a-f0-9]{40}\s+\w+\s+\d+\s+\d+\s+\d+\s+\d+\s+[a-f0-9]{40}", line)]


def _verify_thin(cwd, path, expected_base):
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("GIT_", "CURL_")) and not key.upper().endswith("_PROXY")}
    environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    with path.open("rb", buffering=0) as file:
        raw = file.read(12)
        _, version, objects = struct.unpack("!4sII", raw)
        assert version == 2
        file.seek(0)
        incomplete = subprocess.run(["git", "index-pack", "--stdin"], cwd=cwd, stdin=file,
                                    capture_output=True, timeout=40, env=environment)
        assert incomplete.returncode and b"unresolved delta" in incomplete.stderr, (
            path.stat().st_size, objects, incomplete.returncode, incomplete.stderr[:512])
        file.seek(0)
        finished = subprocess.run(["git", "index-pack", "--stdin", "--fix-thin"], cwd=cwd, stdin=file,
                                  capture_output=True, timeout=40, env=environment)
    assert finished.returncode == 0
    pack_oid = finished.stdout.split()[-1].decode("ascii")
    assert re.fullmatch(r"[a-f0-9]{40}", pack_oid)
    packed = cwd / ".git" / "objects" / "pack" / ("pack-" + pack_oid + ".pack")
    with packed.open("rb") as file:
        _, version, fixed = struct.unpack("!4sII", file.read(12))
    assert version == 2 and fixed == objects + 1
    report = git(cwd, "verify-pack", "-v", str(packed.with_suffix(".idx"))).decode("ascii")
    assert any(line.split()[-1] == expected_base for line in _delta_rows(report))


def _browser(config, chromium, screenshots, cert, server, accounts, tip, *, enabled, size):
    config.write_text(json.dumps(dict(
        chromium=str(chromium), screenshots=str(screenshots), spki=_spki_pin(cert), origin=server.origin,
        slug=SLUG, blob=BLOB, tip=tip, enabled=enabled, passwords=accounts, size=size,
    )))
    config.chmod(0o600)
    subprocess.run(["node", "-e", _BROWSER],
                   env={**os.environ, "RV_THIN_BROWSER": str(config)}, check=True, timeout=100)


def _run_mode(work, chromium, screenshots, base, modified, *, enabled):
    work.mkdir(mode=0o700)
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
    config = work / "fixture.json"
    initial_clone = work / "reader-working"
    git(local, "init", "--object-format=sha1", "-b", "main", "-q")
    commit(local, "README.md", README)
    initial = commit(local, BLOB, base).decode("ascii")
    base_oid = git(local, "rev-parse", "HEAD:" + BLOB).decode("ascii")

    with _server(root, cert, key, enabled=enabled) as server:
        remote = server.origin + f"/git/{SLUG}.git"
        git(local, "remote", "add", "origin", remote)
        git(local, "-c", f"http.sslCAInfo={cert}", "push", "origin", "HEAD:main",
            account=("owner", accounts["owner"]))
        assert (repo / "refs/heads/main").read_text() == initial + "\n"
        git(work, "-c", f"http.sslCAInfo={cert}", "clone", "-q", remote, initial_clone.name,
            account=("viewer", accounts["viewer"]))
        assert git(initial_clone, "rev-parse", "HEAD").decode("ascii") == initial
        assert (initial_clone / BLOB).read_bytes() == base

        tip = commit(local, BLOB, modified).decode("ascii")
        inbound, outbound = work / "update-pack.pack", work / "fetch-pack.pack"
        with _capture_wire(inbound, outbound) as (in_sizes, out_sizes):
            git(local, "-c", f"http.sslCAInfo={cert}", "push", "origin", "HEAD:main",
                account=("owner", accounts["owner"]))
            assert (repo / "refs/heads/main").read_text() == tip + "\n"
            git(initial_clone, "-c", f"http.sslCAInfo={cert}", "fetch", "origin",
                account=("viewer", accounts["viewer"]))
        assert len(in_sizes) == len(out_sizes) == 1
        git(initial_clone, "switch", "--detach", "origin/main")
        assert git(initial_clone, "rev-parse", "HEAD").decode("ascii") == tip
        assert (initial_clone / BLOB).read_bytes() == modified
        assert (initial_clone / "README.md").read_bytes() == README
        _index_and_verify(local, outbound, outgoing=True)
        if enabled:
            _verify_thin(local, inbound, expected_base=base_oid)
        else:
            _index_and_verify(local, inbound)

        git(work, "-c", f"http.sslCAInfo={cert}", "clone", "-q", remote, "fresh-reader",
            account=("viewer", accounts["viewer"]))
        fresh = work / "fresh-reader"
        assert git(fresh, "rev-parse", "HEAD").decode("ascii") == tip
        assert (fresh / BLOB).read_bytes() == modified
        _browser(config, chromium, screenshots, cert, server, accounts, tip, enabled=enabled, size=len(modified))
    return in_sizes[0], out_sizes[0]


def run(chromium, screenshots):
    screenshots.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rv-large-thin-browser-") as directory:
        work = Path(directory).resolve()
        base = random.Random(2318).randbytes(14 * MIB)
        modified = bytearray(base)
        modified[55_111:55_171] = b"R" * 60
        modified[12 * MIB:12 * MIB + 50] = b"S" * 50
        modified = bytes(modified)
        off, off_fetch = _run_mode(work / "off", chromium, screenshots, base, modified, enabled=False)
        on, on_fetch = _run_mode(work / "on", chromium, screenshots, base, modified, enabled=True)
        assert off > 13 * MIB and on < 128 * 1024 and on < off
        print(f"PASS actual second stock Git push PACK: thin OFF {off:,} bytes vs thin ON {on:,} bytes.")
        print(f"PASS ordinary scoped fetch full non-delta PACKs ({off_fetch:,} / {on_fetch:,} bytes),"
              " fetched and freshly cloned 14 MiB files matched every byte.")
        print(f"Screenshots: {screenshots}")


def main():
    parser = ArgumentParser()
    parser.add_argument("--chromium", type=Path, default=os.environ.get("RV_TEST_CHROMIUM") or shutil.which("chromium"))
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "v018-qa")
    args = parser.parse_args()
    if args.chromium is None or not args.chromium.is_file():
        parser.error("Provide --chromium pointing to a compatible local Chromium.")
    run(args.chromium.resolve(), args.screenshots.resolve())


if __name__ == "__main__":
    main()
