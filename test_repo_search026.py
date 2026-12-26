"""Stock Git + current staged Forge + HTTPS + scoped REST/MCP and Chromium.

  python3 -B test_repo_search026.py [--no-browser]
Synthetic disposable repositories and credentials; no live service or remote.
"""
from argparse import ArgumentParser, SUPPRESS
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import time
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
CHROME = Path(os.environ.get("RV_TEST_CHROMIUM", "/usr/bin/chromium"))
ORDINARY = "fixture-code"
LARGE = "fixture-large"
OTHER = "private-sibling"
TERM = "MARKER[.]literal"
NESTED = "feature/cam"
TEXT_FILE = "src/пост Post.cs"


def _check(condition, label):
    if not condition:
        raise AssertionError(label)


@contextmanager
def _server(root, cert, key, enabled):
    from forge_server import make_server
    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1", stream_enabled=True,
                     branch_enabled=True, discussions_enabled=True, repo_search_enabled=enabled) as server:
        server.origin = f"https://127.0.0.1:{server.server_address[1]}"
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(5)


def _http(server, ca, uri, *, token=None, obj=None, form=None, origin=None, cookie=None):
    conn = http.client.HTTPSConnection("127.0.0.1", server.server_address[1], timeout=15,
                                      context=ssl.create_default_context(cafile=str(ca)))
    headers = {"Host": f"127.0.0.1:{server.server_address[1]}"}
    body = None
    if token:
        headers["Authorization"] = "Bearer " + token
    if origin:
        headers["Origin"] = origin
    if cookie:
        headers["Cookie"] = "__Host-rvsession=" + cookie
    if obj is not None:
        body = json.dumps(obj).encode()
        headers.update({"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    if form is not None:
        body = urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        conn.request("POST" if body is not None else "GET", uri, body=body, headers=headers)
        with conn.getresponse() as res:
            raw = res.read(2 * 1024 * 1024)
            if res.getheader("Content-Type", "").startswith("application/json"):
                return res.status, json.loads(raw)
            return res.status, raw.decode("utf-8")
    finally:
        conn.close()


def _mcp(server, cert, slug, token, method, params):
    return _http(server, cert, "/repos/"+slug+"/mcp", token=token,
                 obj={"jsonrpc": "2.0", "id": 4, "method": method, "params": params})


def _rest(server, cert, slug, token, **spec):
    return _http(server, cert, "/repos/"+slug+"/api/v1/repo_search", token=token, obj=spec)


def _source(client, directory):
    directory.mkdir(mode=0o700)
    client.cmd(directory, "init", "--object-format=sha1", "-q", "-b", "main")
    src = directory / "src"
    src.mkdir()
    (directory / "README.md").write_text("# Synthetic source search\n", encoding="utf-8")
    (src / "пост Post.cs").write_text("namespace Fixture;\n" +
                                      f"// <b>{TERM}</b>\n// {TERM} again\n", encoding="utf-8")
    (src / "literal-marker.txt").write_text("MARKER.literal, not bracket syntax.\n", encoding="utf-8")
    (src / "picture.bin").write_bytes(b"\0" + TERM.encode() + b"\xff")
    (src / "model.step").write_bytes(b"version https://git-lfs.github.com/spec/v1\n"
                                     b"oid sha256:" + b"1" * 64 + b"\nsize 134217728\n")
    (src / "oversize.txt").write_bytes(TERM.encode() + b"A" * (12*1024*1024))
    for dirname, n in (("many-paths", 525), ("many-text", 35)):
        folder = directory / dirname
        folder.mkdir()
        sample = b"X" * (128*1024 if dirname == "many-text" else 10)
        for i in range(n):
            (folder / f"tiny{i:03}.txt").write_bytes(sample)
    main = client.commit(directory, "Synthetic basic source").decode()
    client.cmd(directory, "switch", "-c", NESTED)
    (src / "OnlyFeature.cs").write_text("FEATURE_ONLY_SYNTHETIC\n", encoding="utf-8")
    feature = client.commit(directory, "Synthetic nested branch").decode()
    return main, feature


def _work(work, chromium, screenshots):
    from forge_auth import Store
    import forge_agent_identity as identity
    import forge_catalogue
    import forge_large_mode
    from forge_repo_search import SearchBusy, SearchGate, selection
    from test_large_git014 import Redactor, StockGit, certpair
    from test_source_archive_browser import _spki_pin

    root = work / "forge"
    root.mkdir(mode=0o700)
    (root / "repos").mkdir(mode=0o700)
    cert, key = certpair(work)
    store = Store(root / "auth")
    accounts = {role: secrets.token_urlsafe(27) for role in ("owner", "writer", "reader", "outsider")}
    store.bootstrap("owner", accounts["owner"])
    for role in ("writer", "reader", "outsider"):
        store.add_user(role, accounts[role], "writer" if role == "writer" else "reader")
    for slug in (ORDINARY, LARGE, OTHER):
        forge_catalogue.create(root, store, slug)
        for name, level in (("writer", "contributor"), ("reader", "viewer")):
            if slug != OTHER:
                store.grant(slug, name, level)
    forge_large_mode.activate(root / "repos" / (LARGE + ".git"))
    owner = store.login("owner", accounts["owner"])
    reader = store.login("reader", accounts["reader"])
    outsider = store.login("outsider", accounts["outsider"])
    redaction = Redactor()
    for name, password in accounts.items():
        redaction.account((name, password))
    credentials = {}
    with store._connection(write=True) as db:
        for slug, label, aud, scopes in ((ORDINARY, "api", "forge-api", ("repo.read",)),
                                         (LARGE, "mcp", "forge-mcp", ("repo.read",)),
                                         (ORDINARY, "limited", "forge-api", ("discussion.read",)),
                                         (ORDINARY, "off-mcp", "forge-mcp", ("repo.read",))):
            credentials[label] = identity.issue(db, actor=owner, audience=aud, slug=slug, scopes=scopes,
                                                label="Synthetic "+label).take_token()
            redaction.secret(credentials[label])
    stock = StockGit(work, cert, redaction)
    directory = work / "source"
    main, feature = _source(stock, directory)

    class Endpoint:
        def __init__(self, origin):
            self.origin = origin
        def url(self, slug):
            return self.origin + "/git/" + slug + ".git"

    with _server(root, cert, key, False) as server:
        endpoint = Endpoint(server.origin)
        for slug in (ORDINARY, LARGE, OTHER):
            credentials_for_push = ("owner", accounts["owner"]) if slug == OTHER else ("writer", accounts["writer"])
            stock.cmd(directory, "-c", "pack.window=0", "push", "--no-thin", endpoint.url(slug),
                      "refs/heads/main:refs/heads/main", account=credentials_for_push)
            if slug != OTHER:
                stock.cmd(directory, "-c", "pack.window=0", "push", "--no-thin", endpoint.url(slug),
                          "refs/heads/"+NESTED+":refs/heads/"+NESTED, account=credentials_for_push)
        _check(_http(server, cert, f"/r/{ORDINARY}/search", cookie=reader[0])[0] == 404, "disabled Web search")
        code, result = _mcp(server, cert, ORDINARY, credentials["off-mcp"], "tools/list", {})
        _check(code == 200 and all(t["name"] != "repo_search" for t in result["result"]["tools"]), "disabled MCP discovery")

    with _server(root, cert, key, True) as server:
        data = dict(query=TERM, branch="main", expected_tip=main, path="src", mode="content", limit=20)
        code, ordinary = _rest(server, cert, ORDINARY, credentials["api"], **data)
        _check(code == 200 and not ordinary["truncated"] and
               [(row["path"], row["line"]) for row in ordinary["results"]] == [(TEXT_FILE, 2), (TEXT_FILE, 3)],
               "ordinary literal match not exact")
        _check(ordinary["skipped"] == dict(binary=1, lfs=1, oversized=1, path_encoding=0), "ordinary skips wrong")
        _check(_rest(server, cert, ORDINARY, credentials["api"], **data)[0] == 503, "repeat gate did not refuse")
        _check(_rest(server, cert, ORDINARY, credentials["limited"], **data)[0] == 403, "missing scope allowed")
        _check(_rest(server, cert, LARGE, credentials["api"], **data)[0] == 401, "cross repository token allowed")
        _check(_rest(server, cert, LARGE, credentials["mcp"], **data)[0] == 401, "wrong transport audience allowed")
        _check(_http(server, cert, f"/r/{OTHER}/search", cookie=reader[0])[0] == 404, "web leaked sibling")
        _check(_http(server, cert, f"/r/{ORDINARY}/search", cookie=outsider[0])[0] == 404, "web leaked to outsider")
        time.sleep(.87)
        code, result = _mcp(server, cert, LARGE, credentials["mcp"], "tools/list", {})
        _check(code == 200 and any(t["name"] == "repo_search" and t["annotations"]["readOnlyHint"]
                                  for t in result["result"]["tools"]), "enabled discovery missing")
        code, result = _mcp(server, cert, LARGE, credentials["mcp"], "tools/call",
                            {"name": "repo_search", "arguments": data})
        large = result.get("result", {}).get("structuredContent", {})
        _check(code == 200 and large.get("results") == ordinary["results"] and large.get("skipped") == ordinary["skipped"],
               "Large shared search differs from normal")
        _check(large["stats"]["read_bytes"] < 512*1024 and ordinary["stats"]["read_bytes"] > 12*1024*1024,
               "Large oversize header did not avoid full large-file read")
        time.sleep(.87)
        code, result = _rest(server, cert, ORDINARY, credentials["api"], **{**data, "expected_tip": feature})
        _check(code == 409 and "results" not in result, "stale expected tip allowed")
        for path in ("../src", "src/.git", "/src", "src\\bad", "src/picture.bin/child", "src/\u200f"):
            spec = {**data, "path": path}
            if path == "src/picture.bin/child":
                time.sleep(.87)
            code, result = _rest(server, cert, ORDINARY, credentials["api"], **spec)
            _check(code == 400 and "results" not in result, "unsafe subtree accepted")
        time.sleep(.87)
        code, result = _rest(server, cert, ORDINARY, credentials["api"], **{**data, "mode": "path", "query": "model"})
        _check(code == 200 and result["results"] == [{"path":"src/model.step","line":None,"snippet":None,"span":None}]
               and result["stats"]["text_bytes"] == 0 and not any(result["skipped"].values()), "path mode loaded blobs")
        time.sleep(.87)
        code, result = _mcp(server, cert, LARGE, credentials["mcp"], "tools/call",
                            {"name":"repo_search","arguments":{**data,"branch":NESTED,"expected_tip":feature,
                                                                "query":"FEATURE_ONLY_SYNTHETIC"}})
        _check(code == 200 and result["result"]["structuredContent"]["results"][0]["path"] == "src/OnlyFeature.cs",
               "named branch not searched")
        time.sleep(.87)
        code, result = _rest(server, cert, ORDINARY, credentials["api"], **{**data, "limit": 1})
        _check(code == 200 and result["truncated"] and result["stop_reason"] == "results" and len(result["results"]) == 1,
               "limit did not report truncation")
        time.sleep(.87)
        code, result = _rest(server, cert, ORDINARY, credentials["api"],
                             **{**data, "path":"many-paths","mode":"path","query":"not-present"})
        _check(code == 200 and result["truncated"] and result["stop_reason"] == "entries"
               and result["stats"]["entries"] == 512 and not result["results"],
               "tree traversal budget was not enforced")
        time.sleep(.87)
        code, result = _rest(server, cert, ORDINARY, credentials["api"],
                             **{**data, "path":"many-text","query":"not-present"})
        _check(code == 200 and result["truncated"] and result["stop_reason"] == "text-bytes"
               and result["stats"]["text_bytes"] == 4*1024*1024 and not result["results"],
               "text budget was not enforced")
        with SearchGate().reserve(ORDINARY):
            pass
        try:
            selection(ORDINARY, **{**data, "query": "X\0Y"})
        except ValueError:
            pass
        else:
            raise AssertionError("control query accepted")
        time.sleep(.87)
        _check(_http(server, cert, f"/r/{ORDINARY}?"+urlencode({"branch":"main","path":TEXT_FILE,"expected_tip":feature}),
                     cookie=reader[0])[0] == 409, "ordinary result link can silently move commits")
        _check(_http(server, cert, f"/r/{ORDINARY}?"+urlencode({"branch":"main","path":TEXT_FILE,"expected_tip":main}),
                     cookie=reader[0])[0] == 200, "ordinary library result link does not open pinned source")
        print("PASS real stock Git, native regular/Large readers, HTTPS REST/MCP, pin, ACL, skips, limits and rate gate.", flush=True)
        if chromium:
            cfg = work / "browser.json"
            cfg.touch(mode=0o600)
            cfg.write_text(json.dumps(dict(origin=server.origin, chromium=str(chromium), screenshots=str(screenshots),
                                           slug=ORDINARY, large=LARGE, user=accounts["reader"], spki=_spki_pin(cert),
                                           main=main, feature=feature, term=TERM, file=TEXT_FILE)))
            args = ["node", "-e", _BROWSER]
            completed = subprocess.run(args, timeout=85, cwd=HERE, check=False,
                                       env={**os.environ, "RV_SEARCH_BROWSER": str(cfg), "NODE_EXTRA_CA_CERTS": str(cert)})
            _check(completed.returncode == 0, "local real Chromium search failed")


_BROWSER = r"""
const assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path');
const cfg=JSON.parse(fs.readFileSync(process.env.RV_SEARCH_BROWSER,'utf8'));
const {chromium}=require('playwright');
const modes=[
    {slug:cfg.slug,w:1280,h:850,color:'dark',filename:'regular-desktop-dark.png'},
    {slug:cfg.large,w:360,h:810,color:'light',filename:'large-mobile-light.png'},
];
(async()=>{
 const browser=await chromium.launch({executablePath:cfg.chromium,args:[
    '--ignore-certificate-errors-spki-list='+cfg.spki,'--disable-dev-shm-usage']});
 try {
  for(const dim of modes){
   const ctx=await browser.newContext({viewport:{width:dim.w,height:dim.h},colorScheme:dim.color,
       isMobile:dim.w===360,hasTouch:dim.w===360});
   let external=0,errors=0;
   await ctx.route('**/*',r=>{
     if(new URL(r.request().url()).origin===cfg.origin)return r.continue();
     external++;return r.abort();
   });
   const p=await ctx.newPage();
   p.on('pageerror',()=>errors++);
   await p.goto(cfg.origin);
   await p.getByLabel('Имя пользователя').fill('reader');
   await p.getByLabel('Пароль').fill(cfg.user);
   await p.getByRole('button',{name:'Войти',exact:true}).click();
   await p.getByRole('link',{name:dim.slug,exact:true}).click();
   await p.locator('.code-toolbar').getByRole('link',{name:'Поиск по коду',exact:true}).click();
   if(dim.slug===cfg.large){
     const picker=p.locator('#repo-search-branch');
     await picker.getByLabel('Ветка').selectOption('feature/cam');
     await picker.getByRole('button',{name:'Выбрать ветку'}).click();
     assert.equal(new URL(p.url()).searchParams.get('branch'),'feature/cam');
   }
   const form=p.locator('#repo-search-form');
   const branchSelect=await p.locator('#repo-search-branch select').boundingBox();
   const branchPick=await p.locator('#repo-search-branch button').boundingBox();
   assert.ok(branchSelect.x+branchSelect.width < branchPick.x);
   assert.ok(Math.abs(branchSelect.y+branchSelect.height-branchPick.y-branchPick.height)<2);
   const fields=await form.evaluate(f=>['[name=query]','[name=mode]','[name=path]','button']
       .map(s=>f.querySelector(s).getBoundingClientRect().toJSON()));
   if(dim.w>=1024) assert.ok(fields.every(b=>Math.abs(b.bottom-fields[0].bottom)<2));
   else assert.ok(Math.abs(fields[0].width-fields[3].width)<2);
   await form.getByLabel('Что найти').fill(cfg.term);
   await form.getByLabel('Папка в репозитории').fill('src');
   await form.getByRole('button',{name:'Найти совпадения'}).click();
   await p.locator('#repo-search-results').waitFor();
   assert.equal(await p.locator('#repo-search-results mark').first().innerText(),cfg.term);
   assert.equal(await p.locator('#repo-search-results b').count(),0);
   const text=await p.locator('#repo-search-results').innerText();
   assert.ok(text.includes('<b>'+cfg.term+'</b>'));
   assert.ok(text.includes('Строка 2'));
   assert.ok(!new URL(p.url()).search.includes(cfg.term));
   const link=p.locator('#repo-search-results a').first();
   const target=new URL(await link.getAttribute('href'), cfg.origin);
   assert.equal(target.searchParams.get(dim.slug===cfg.large?'tip':'expected_tip'),dim.slug===cfg.large?cfg.feature:cfg.main);
   assert.equal(target.searchParams.get('path'),cfg.file);
   assert.equal(target.hash,'#L2');
   await p.evaluate(()=>document.fonts.ready);
   assert.deepEqual(await p.evaluate(()=>[innerWidth,document.documentElement.scrollWidth]),[dim.w,dim.w]);
   await p.screenshot({path:path.join(cfg.screenshots,dim.filename),fullPage:true});
   await link.click();
   assert.equal(new URL(p.url()).searchParams.get('path'),cfg.file);
   assert.equal(new URL(p.url()).hash,'#L2');
   await p.locator('.source-lines > #L2:target').waitFor();
   assert.equal(await p.locator('.source-lines > span').count(),3);
   assert.equal(await p.locator('.source b').count(),0);
   assert.ok((await p.locator('.source > code').textContent()).includes('<b>'+cfg.term+'</b>'));
   await p.locator('#L3 > a').click();
   assert.equal(new URL(p.url()).hash,'#L3');
   assert.equal(new URL(p.url()).search,target.search);
   assert.deepEqual(await p.evaluate(()=>[innerWidth,document.documentElement.scrollWidth]),[dim.w,dim.w]);
   assert.equal(external,0);assert.equal(errors,0);
   await ctx.close();
  }
 } finally {await browser.close();}
})().catch(err=>{const msg=String(err.message||'').split('Call log')[0].split('\n').slice(0,6).join('\n');
  console.error(msg.replace(/[A-Za-z0-9_-]{40,}/g,'[fixture-value]'));process.exitCode=1;});
"""


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, default=CHROME)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--screenshots", type=Path, default=Path(__file__).resolve().parent / "build" / "screenshots" / "search026-qa")
    parser.add_argument("--stage", type=Path, help=SUPPRESS)
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    chromium = None if args.no_browser else args.chromium.resolve(strict=True)
    if args.stage:
        sys.path.insert(0, str(args.stage.resolve(strict=True)))
        _work(args.work, chromium, args.screenshots)
        return
    with tempfile.TemporaryDirectory(prefix="rv-search026-test-") as tmp:
        work = Path(tmp).resolve()
        stage = HERE
        if chromium:
            args.screenshots.mkdir(parents=True, exist_ok=True)
        arguments = [sys.executable, "-B", __file__, "--stage", str(stage), "--work", str(work),
                     "--screenshots",str(args.screenshots.resolve())]
        if chromium:
            arguments += ["--chromium", str(chromium)]
        else:
            arguments += ["--no-browser"]
        subprocess.run(arguments, check=True, timeout=180, cwd=stage)


if __name__ == "__main__":
    main()
