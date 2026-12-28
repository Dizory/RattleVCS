"""Real no-script Chromium worklists over a disposable loopback HTTPS Forge."""
from argparse import ArgumentParser
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
from threading import Thread
from types import SimpleNamespace
from unittest.mock import patch

import forge_auth
import forge_catalogue
import forge_large_mode
from forge_server import make_server
from test_i18n_browser028 import CHROME
from test_large_git014 import Redactor, StockGit, certpair
from test_source_archive_browser import _spki_pin


ORDINARY, LARGE = "worklists-fixture", "worklists-large"
MAIN, FEATURE, RELEASE, SPARE = "main", "Feature/Primary", "release", "feature/spare"
TASKS = "- [x] Synthetic completed item\n- [ ] Synthetic pending item"


@contextmanager
def server_at(root, cert, key):
    with make_server(root, ("127.0.0.1", 0), "https://127.0.0.1",
                     stream_enabled=True, branch_enabled=True, large_pr_enabled=True,
                     discussions_enabled=True, ui_i18n_enabled=True, ui_default_locale="en") as service:
        service.origin += f":{service.server_port}"
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        service.socket = tls.wrap_socket(service.socket, server_side=True)
        thread = Thread(target=service.serve_forever, kwargs={"poll_interval": .04}, daemon=True)
        thread.start()
        try:
            yield service
        finally:
            service.shutdown()
            thread.join(4)


def seed(service, work, cert, password):
    other = secrets.token_urlsafe(23)
    service.store.bootstrap("owner", password)
    service.store.add_user("writer", other, "writer")
    owner = service.store.login("owner", password)
    writer = service.store.login("writer", other)
    for slug in (ORDINARY, LARGE):
        forge_catalogue.create(service.root, service.store, slug)
    service.store.grant(ORDINARY, "writer", "contributor")
    forge_large_mode.activate(service.root / "repos" / (LARGE + ".git"))

    redact = Redactor()
    account = ("owner", password)
    redact.account(account)
    git = StockGit(work, cert, redact)
    source = work / "source"
    source.mkdir()
    endpoint = SimpleNamespace(url=lambda slug: service.origin + "/git/" + slug + ".git")
    git.cmd(source, "init", "--object-format=sha1", "-q", "-b", MAIN)
    (source / "fixture.txt").write_text("base\n", encoding="utf-8")
    base_oid = git.commit(source, "Synthetic base").decode("ascii")
    for slug in (ORDINARY, LARGE):
        git.push(source, endpoint, account, slug=slug, branch=MAIN, full=True)
    git.push(source, endpoint, account, slug=ORDINARY, branch=RELEASE, full=True)
    (source / "fixture.txt").write_text("review\n", encoding="utf-8")
    head_oid = git.commit(source, "Synthetic review").decode("ascii")
    for slug in (ORDINARY, LARGE):
        git.push(source, endpoint, account, slug=slug, branch=FEATURE, full=True)
    git.push(source, endpoint, account, slug=ORDINARY, branch=SPARE, full=True)

    for number in range(1, 37):
        title = "Материал" if number <= 30 else "Другая задача"
        row = service.issues.create(
            ORDINARY, actor=owner if number % 2 == 0 else writer,
            title=f"{title} {number:02}", body=TASKS if number in (1, 25) else "Synthetic issue body",
        )
        assert row["number"] == number
        for _ in range({8: 3, 12: 2, 19: 2}.get(number, 0)):
            service.issues.comment(ORDINARY, number, "Synthetic issue comment", actor=owner)
        if 26 <= number <= 30:
            service.issues.close(ORDINARY, number, actor=owner)

    for _ in range(18):
        service.issues.comment(ORDINARY, 8, "Additional context", actor=owner)
    service.issues.comment(ORDINARY, 8, "Проверка сборки <draft> & #1", actor=writer)

    def pull(slug, head, base):
        return service.pull.open(slug, actor=owner, title=f"Synthetic {head} into {base}", body=TASKS,
                                 source=head, target=base, source_oid=head_oid, target_oid=base_oid)

    first = pull(ORDINARY, FEATURE, MAIN)
    service.pull.comment(ORDINARY, first["number"], "Synthetic review comment", actor=owner)
    closed = pull(ORDINARY, FEATURE, RELEASE)
    service.pull.close(ORDINARY, closed["number"], actor=owner)
    spare = pull(ORDINARY, SPARE, MAIN)
    large = pull(LARGE, FEATURE, MAIN)
    service.pull.comment(LARGE, large["number"], "Large review comment", actor=owner)

    discussions = service.discussions
    qa = discussions.create_category(ORDINARY, actor=owner, name="Synthetic questions", kind="qa")["number"]
    general = discussions.create_category(ORDINARY, actor=owner, name="Synthetic general", kind="discussion")["number"]

    def topic(category, title, body):
        return discussions.create_topic(ORDINARY, actor=writer, category_number=category,
                                        title=title, body=body)["number"]

    answered = topic(qa, "Synthetic answered question", TASKS)
    reply = discussions.reply(ORDINARY, answered, "Synthetic answer", actor=owner)["number"]
    discussions.set_answer(ORDINARY, answered, actor=owner, reply_number=reply)
    withheld = discussions.reply(ORDINARY, answered, "withheld private text", actor=writer)["number"]
    discussions.hide_reply(ORDINARY, answered, withheld, actor=owner)
    unanswered = topic(qa, "Synthetic unanswered question", "Synthetic pending question")
    other_topic = topic(general, "Synthetic general conversation", "Synthetic discussion text")
    parent = None
    for depth in range(7):
        child = discussions.reply(ORDINARY, other_topic, "depth" if depth < 6 else "😀" * 500,
                                  actor=owner, parent_number=parent)
        parent = child["number"]
    hidden = topic(qa, "Synthetic hidden heading", "Synthetic hidden body")
    discussions.reply(ORDINARY, hidden, "Synthetic hidden reply", actor=owner)
    discussions.hide_topic(ORDINARY, hidden, actor=owner)
    return {
        "slug": ORDINARY, "large": LARGE, "feature": FEATURE, "spare": spare["number"], "spareBranch": SPARE,
        "pr": first["number"], "closed": closed["number"], "large_pr": large["number"],
        "qa": qa, "answered": answered, "unanswered": unanswered, "general": other_topic, "hidden": hidden,
    }


BROWSER = r"""
const assert = require('node:assert/strict'), fs = require('node:fs');
const {chromium} = require('playwright');
const c = JSON.parse(fs.readFileSync(0, 'utf8'));
const ascending = (a, b) => Array.from({length:b-a+1}, (_, i) => a+i);
const descending = (a, b) => ascending(b, a).reverse();
let stage = 'startup';

async function exercise(browser) {
  const ctx = await browser.newContext({
    viewport:{width:1280,height:900}, javaScriptEnabled:false, locale:'en-US',
  });
  let external = 0, errors = 0;
  await ctx.route('**/*', route => {
    if (new URL(route.request().url()).origin === c.origin) return route.continue();
    external++;
    return route.abort();
  });
  const p = await ctx.newPage();
  p.setDefaultTimeout(12000);
  p.on('pageerror', () => errors++);

  const go = async path => assert.equal((await p.goto(c.origin+path)).status(), 200, path);
  const nav = async (link, path) => {
    const [reply] = await Promise.all([p.waitForNavigation({waitUntil:'domcontentloaded'}), link.click()]);
    assert.equal(reply.status(), 200);
    assert.equal(reply.request().method(), 'GET');
    assert.equal(new URL(reply.url()).pathname, path);
    assert.equal(await p.locator('script').count(), 0);
  };
  const params = () => new URL(p.url()).searchParams;
  const field = () => p.locator('form.record-query input[name="q"]');
  const search = async (q, path) => {
    assert.equal(await p.locator('form.record-query').getAttribute('method'), 'get');
    await field().fill(q);
    await nav(p.locator('form.record-query button[type="submit"]'), path);
    assert.equal(await field().inputValue(), q.trim());
  };
  const ids = async () => Promise.all((await p.locator('.pull-list .pull-row').all()).map(async row => {
    const path = new URL(await row.getAttribute('href'), c.origin).pathname;
    const match = path.match(/\/([1-9][0-9]*)$/);
    assert.ok(match, 'Non-record row in worklist');
    return Number(match[1]);
  }));
  const rows = async expected => assert.deepEqual(await ids(), expected);
  const states = name => p.locator('.record-states a[data-state="'+name+'"]');
  const state = async (name, path) => {
    await nav(states(name), path);
    assert.equal(await states(name).getAttribute('aria-current'), 'page');
  };
  const sort = async (name, path) => {
    const option = p.locator('.record-sort a[data-sort="'+name+'"]');
    if (!await option.isVisible()) await p.locator('.record-sort summary').click();
    await nav(option, path);
    assert.equal(await option.getAttribute('aria-current'), 'page');
  };
  const page = (rel, path) => nav(p.locator('.record-pages a[rel="'+rel+'"]'), path);

  stage = 'local sign-in';
  await go('/login');
  await p.getByLabel('Username', {exact:true}).fill('owner');
  await p.getByLabel('Password', {exact:true}).fill(c.password);
  await p.getByRole('button',{name:'Sign in',exact:true}).click();

  async function publishQuote(path, origin, formId, source, target, text, width) {
    stage = 'quoting and posting on '+path;
    await p.setViewportSize({width, height:826});
    const late = source===22 ? '?after=21' : '';
    await go(path+late);
    const msg=p.locator('#'+origin+'-'+source);
    const action=msg.locator('a.comment-quote');
    assert.equal(await action.getAttribute('href'),path+'?quote='+source+'#quote-reply');
    assert.ok(await action.getAttribute('aria-label'));
    const rect=await action.boundingBox();
    assert.ok(rect && rect.x>=0 && rect.x+rect.width<=width+1 && rect.height>=(width<780?43:31));
    const saved=p.locator('#'+formId+' textarea');
    await saved.fill('Unsent work in the first tab');
    await action.focus();
    const [tab]=await Promise.all([ctx.waitForEvent('page',{timeout:7000}),action.press('Enter')]);
    await tab.waitForLoadState('domcontentloaded');
    assert.equal(new URL(tab.url()).search,'?quote='+source);
    assert.equal(await tab.locator('script, draft').count(),0);
    assert.equal(await tab.locator('#quote-reply:target').count(),1);
    const draft=tab.locator('#quote-reply');
    assert.ok(await draft.isVisible());
    assert.ok(await draft.evaluate(e => e.getBoundingClientRect().top < innerHeight));
    assert.equal(await draft.inputValue(),'> '+text+'\n\n');
    const form=draft.locator('xpath=ancestor::form[1]');
    assert.equal(await form.locator('.quote-source a').getAttribute('href'),'#'+origin+'-'+source);
    const parent=origin==='discussion-reply';
    if(parent) {
      assert.equal(await form.locator('[name=parent]').inputValue(),String(source));
      const root=tab.locator('#discussion-reply textarea');
      assert.equal(await root.inputValue(),'');
      assert.equal(await root.isVisible(),false);
      await tab.locator('.discussion-other-reply summary').click();
      assert.equal(await root.isVisible(),true);
      await tab.locator('.discussion-other-reply summary').click();
    }
    const typed=(await draft.inputValue())+'Quoted **reply** <draft>';
    await draft.press('Control+End');
    await draft.pressSequentially('Quoted **reply** <draft>');
    assert.equal(await draft.inputValue(),typed);
    await form.locator('.quote-source a').click();
    assert.equal(await tab.locator('#'+origin+'-'+source+':target').count(),1);
    assert.equal(await draft.inputValue(),typed);
    const [preview]=await Promise.all([ctx.waitForEvent('page',{timeout:7000}),form.locator('.draft-preview').click()]);
    await preview.waitForLoadState('domcontentloaded');
    assert.equal(await preview.locator('.draft-content blockquote').count(),1);
    assert.equal(await preview.locator('.draft-content strong').innerText(),'reply');
    assert.equal(await preview.locator('draft').count(),0);
    await preview.close();
    assert.equal(await draft.inputValue(),typed);
    const [done]=await Promise.all([tab.waitForNavigation({waitUntil:'domcontentloaded'}),
      form.locator('button[type=submit]:not([formaction])').click()]);
    assert.equal(done.status(),200);
    const permalink=path+(target>20?'?after='+(target-1):'')+'#'+origin+'-'+target;
    assert.equal(tab.url(),c.origin+permalink);
    const row=tab.locator('#'+origin+'-'+target+':target');
    assert.equal(await row.locator('blockquote').count(),1);
    assert.equal(await row.locator('.comment-markdown strong').innerText(),'reply');
    assert.equal(await row.locator('draft').count(),0);
    if(parent) assert.equal(await row.locator('a[href$="#discussion-reply-1"]').count(),1);
    await tab.close();
    assert.equal(await saved.inputValue(),'Unsent work in the first tab');
  }

  if (c.publish) {
    await publishQuote('/r/'+c.slug+'/issues/8','issue-comment','issue-comment',22,23,
      'Проверка сборки <draft> & #1',390);
    await publishQuote('/r/'+c.slug+'/pulls/'+c.pr,'pull-comment','pull-comment',1,2,
      'Synthetic review comment',1280);
    await publishQuote('/r/'+c.large+'/pulls/'+c.large_pr,'pull-comment','pull-comment',1,2,
      'Large review comment',320);
    await publishQuote('/r/'+c.slug+'/discussions/'+c.answered,'discussion-reply','discussion-reply',1,3,
      'Synthetic answer',360);
    assert.equal(external,0);
    assert.equal(errors,0);
    await ctx.close();
    return;
  }

  stage = 'issues search and server-side cursors';
  const issuePath = '/r/'+c.slug+'/issues';
  await go(issuePath);
  const tips = p.locator('.record-tips summary');
  await tips.focus();
  await p.keyboard.press('Enter');
  assert.notEqual(await p.locator('.record-tips').getAttribute('open'), null);
  await search('МАТЕРИАЛ', issuePath);
  await state('open', issuePath);
  assert.equal(await states('open').locator('.record-count').textContent(), '25');
  assert.equal(await states('closed').locator('.record-count').textContent(), '5');
  await rows(descending(25,6));
  assert.equal(await p.locator('.pull-list .record-tasks').count(), 1);
  const openQuery = params().get('q');
  assert.equal(openQuery, 'МАТЕРИАЛ is:open');
  await page('next', issuePath);
  await rows(descending(5,1));
  assert.equal(params().get('before'), '6');
  assert.equal(await field().inputValue(), openQuery);
  assert.equal(await states('open').getAttribute('aria-current'), 'page');
  assert.equal(await p.locator('.record-pages a[rel="next"]').count(), 0);
  await page('prev', issuePath);
  await rows(descending(25,6));
  assert.equal(params().get('q'), openQuery);
  assert.equal(params().has('before'), false);

  stage = 'issues author and other sort orders';
  await state('closed', issuePath);
  await rows(descending(30,26));
  await nav(p.locator('.record-mine'), issuePath);
  assert.equal(await p.locator('.record-mine').getAttribute('aria-current'), 'page');
  assert.match(params().get('q'), /(?:^| )author:@me(?: |$)/);
  await rows([30,28,26]);
  await nav(p.locator('.record-mine'), issuePath);
  assert.doesNotMatch(params().get('q'), /author:@me/);
  await rows(descending(30,26));

  await state('open', issuePath);
  await sort('oldest', issuePath);
  await rows(ascending(1,20));
  await page('next', issuePath);
  assert.equal(params().get('sort'), 'oldest');
  assert.equal(params().get('before'), '20');
  await rows(ascending(21,25));
  await page('prev', issuePath);
  await rows(ascending(1,20));
  await sort('comments', issuePath);
  assert.deepEqual((await ids()).slice(0,4), [8,19,12,25]);
  await sort('fewest', issuePath);
  assert.deepEqual((await ids()).slice(0,3), [25,24,23]);
  await sort('newest', issuePath);
  await rows(descending(25,6));
  await nav(p.locator('.record-reset'), issuePath);
  assert.equal(await field().inputValue(), '');
  assert.equal(await states('all').getAttribute('aria-current'), 'page');
  await rows(descending(36,17));

  stage = 'excluding comments and resetting status and author';
  await search('in:comments synthetic -commenter:writer -is:closed',issuePath);
  await rows([19,12]);
  assert.equal(await p.locator('.record-states [aria-current]').count(),0);
  await state('all',issuePath);
  assert.equal(await field().inputValue(),'in:comments synthetic -commenter:writer');
  await search('-author:@me comments:>=2', issuePath);
  await rows([19]);
  await nav(p.locator('.record-mine'),issuePath);
  await rows([12,8]);
  assert.equal(await field().inputValue(),'comments:>=2 author:@me');

  stage = 'ordinary and Large PR branch filters';
  const pulls = '/r/'+c.slug+'/pulls';
  await go(pulls);
  await rows([c.spare,c.closed,c.pr]);
  await search('-base:release -head:'+c.spareBranch,pulls);
  await rows([c.pr]);
  await search('head:'+c.feature+' base:main', pulls);
  await rows([c.pr]);
  assert.equal(await p.locator('.pull-list .record-tasks').count(), 1);
  await search('head:'+c.feature.toLowerCase()+' base:main', pulls);
  await rows([]);
  await search('head:'+c.feature+' base:release', pulls);
  await rows([c.closed]);
  const large = '/r/'+c.large+'/pulls';
  await go(large);
  await search('head:'+c.feature+' base:main', large);
  await rows([c.large_pr]);

  stage = 'discussions categories, answered facet and private tombstone';
  const discussion = '/r/'+c.slug+'/discussions';
  await go(discussion);
  await rows([c.hidden,c.general,c.unanswered,c.answered]);
  const content = await p.locator('.pull-list').innerText();
  assert.doesNotMatch(content, /Synthetic hidden (heading|body|reply)/);
  await nav(p.locator('.discussion-filters a[href*="category='+c.qa+'"]'), discussion);
  await rows([c.unanswered,c.answered]);
  assert.equal(params().get('category'), String(c.qa));
  await state('answered', discussion);
  assert.equal(params().get('category'), String(c.qa));
  assert.equal(params().get('q'), 'is:answered');
  await rows([c.answered]);
  assert.equal(await p.locator('.pull-list .record-tasks').count(), 1);
  await search('#'+c.hidden, discussion);
  await rows([]);
  assert.equal(params().get('category'), String(c.qa));
  stage = 'searching reply text through a stable permalink';
  await go(issuePath);
  await search('in:comments "проверка сборки" commenter:@me comments:>20', issuePath);
  await rows([]);
  await search('in:comments "проверка сборки" commenter:writer comments:>=22', issuePath);
  await rows([8]);
  const matched = p.locator('.record-hit');
  assert.match(await matched.innerText(), /writer/);
  assert.equal(await matched.locator("mark").innerText(), "Проверка сборки");
  assert.match(await matched.innerText(), /<draft>/);
  assert.equal(await matched.locator('draft').count(),0);
  assert.equal(await matched.getAttribute('href'),issuePath+'/8?after=21#issue-comment-22');
  await nav(matched,issuePath+'/8');
  assert.equal(new URL(p.url()).hash,'#issue-comment-22');
  assert.equal(await p.locator('#issue-comment-22:target').count(),1);
  assert.equal(await p.locator('#issue-comment-22 .comment-link').getAttribute('href'),issuePath+'/8?after=21#issue-comment-22');
  await nav(p.locator('.earlier-comments'),issuePath+'/8');
  assert.equal(await p.locator('.comment-list li[id]').count(),20);
  assert.equal(await p.locator('.comment-list li[id]').last().getAttribute('id'),'issue-comment-21');
  await nav(p.locator('.earlier-comments'),issuePath+'/8');
  assert.equal(await p.locator('.comment-list li[id]').first().getAttribute('id'),'issue-comment-1');
  await go(pulls);
  await search('in:comments review commenter:@me',pulls);
  await rows([c.pr]);
  await nav(matched,pulls+'/'+c.pr);
  assert.equal(await p.locator('#pull-comment-1:target').count(),1);
  await go(discussion);
  await search('in:comments withheld',discussion);
  await rows([]);
  await search('in:comments answer',discussion);
  await rows([c.answered]);
  await nav(matched,discussion+'/'+c.answered);
  assert.equal(await p.locator('#discussion-reply-1:target').count(),1);

  stage = 'reject hidden, closed, absent or ambiguous quotes';
  assert.equal(await p.locator('#discussion-reply-2 a.comment-quote').count(),0);
  for(const [path,code] of [
    [discussion+'/'+c.answered+'?quote=2',404],
    [discussion+'/'+c.hidden+'?quote=1',404],
    [discussion+'/'+c.answered+'?quote=1&after=1',400],
    [pulls+'/'+c.closed+'?quote=1',404],
    [issuePath+'/26?quote=1',404],
    [issuePath+'/8?quote=999',404],
    [issuePath+'/8?quote=1&quote=2',400],
    [issuePath+'/8?quote=0',400]
  ]) {
    const response=await p.goto(c.origin+path);
    assert.equal(response.status(),code,path);
    assert.equal(await p.locator('#quote-reply,.quote-source').count(),0);
    assert.doesNotMatch(await p.locator('main').innerText(),/withheld|Synthetic hidden/);
  }
  await go(discussion+'/'+c.general+'?quote=7#quote-reply');
  assert.equal(await p.locator('#discussion-reply #quote-reply').count(),1);
  assert.equal(await p.locator('#discussion-reply [name=parent]').count(),0);
  assert.equal(await p.locator('.quote-source span').count(),1);
  assert.ok((await p.locator('#quote-reply').inputValue()).endsWith('…\n\n'));

  stage = 'draft preview on all three sections';
  const draft = [
    '**Preview** <unsafe> and #1', '',
    '- [x] included', '- [ ] pending', '',
    '| Platform | Result |', '| :--- | ---: |', '| ARM | done |', '',
    '> [!IMPORTANT]', '> Alert <unsafe> and details', '',
    'https://example.com/doc_(v1).',
  ].join('\n');
  async function checkDraft(path,id,section,action) {
    stage = 'draft '+id+' on '+path;
    await go(path);
    const form = p.locator('#'+id);
    if(!(await form.isVisible())) await form.locator('xpath=ancestor::details[1]/summary').click();
    const text = form.locator('textarea');
    await text.fill(draft);
    const selector = form.locator('select').first();
    const saved = (await selector.count()) ? await selector.inputValue() : null;
    const button=form.locator('.draft-preview');
    assert.equal(await button.getAttribute('formaction'),'/preview/'+section+'/'+action);
    const [tab] = await Promise.all([ctx.waitForEvent('page',{timeout:6500}),button.click()]);
    await tab.waitForLoadState('domcontentloaded');
    assert.equal(new URL(tab.url()).pathname,'/preview/'+section+'/'+action);
    assert.equal(new URL(tab.url()).search,'');
    assert.equal(await tab.locator('main h1').innerText(),'Markdown preview');
    const markup=tab.locator('.draft-content .comment-markdown');
    assert.equal(await markup.locator('strong').innerText(),'Preview');
    assert.equal(await markup.locator('.task-checkbox.checked').count(),1);
    assert.equal(await markup.locator('.task-checkbox').count(),2);
    assert.ok(await markup.locator('.task-checkbox.checked').evaluate(e =>
      getComputedStyle(e,'::after').borderBottomWidth==='2px' && e.getBoundingClientRect().width>=14));
    assert.equal(await markup.locator('td.align-right').innerText(),'done');
    assert.equal(await markup.locator('.markdown-alert-important .markdown-alert-title').textContent(),'Important');
    assert.ok(await markup.locator('.markdown-alert').evaluate(e =>
      parseFloat(getComputedStyle(e).borderInlineStartWidth)>=3 && e.scrollWidth<=e.clientWidth+1));
    assert.equal(await markup.locator('a.comment-reference').getAttribute('href'),'/r/'+path.split('/')[2]+'/'+section+'/1');
    assert.equal(await markup.locator('a[href^="https:"]').getAttribute('href'),'https://example.com/doc_(v1)');
    assert.equal(await tab.locator('unsafe,script,iframe,main form,.draft-content img').count(),0);
    assert.ok(await tab.evaluate('document.documentElement.scrollWidth <= innerWidth+1'));
    await tab.close();
    assert.equal(await text.inputValue(),draft);
    if(saved!==null) assert.equal(await selector.inputValue(),saved);
  }
  await checkDraft(issuePath,'issue-create','issues','create');
  await checkDraft(issuePath+'/8','issue-comment','issues','comment');
  await checkDraft(pulls,'pull-create','pulls','create');
  await checkDraft(pulls+'/'+c.pr,'pull-comment','pulls','comment');
  await p.setViewportSize({width:360,height:800});
  await checkDraft(large+'/'+c.large_pr,'pull-comment','pulls','comment');
  await checkDraft(discussion,'discussion-create','discussions','create');
  await checkDraft(discussion+'/'+c.answered,'discussion-reply','discussions','reply');

  stage = 'owner edits and toggles an issue with another edit tab open';
  await p.setViewportSize({width:390,height:810});
  await go(issuePath);
  for (const width of [320,360,375,390,430]) {
    await p.setViewportSize({width,height:810});
    assert.ok(await p.locator('.wb-tab-strip').evaluate(el =>
      el.scrollWidth <= el.clientWidth + 1 &&
      [...el.querySelectorAll('a')].every(a => a.getAttribute('aria-label') && a.clientWidth >= 43)
    ), 'Repository tabs clipped at '+width);
  }
  await p.setViewportSize({width:390,height:810});
  const sample = issuePath+'/1';
  await go(sample);
  const old = await ctx.newPage();
  await old.goto(c.origin+sample);
  await old.locator('.issue-editor > summary').click();
  const oldForm = old.locator('#issue-edit');
  const staleText = 'Unsaved </textarea><draft> & #3';
  await oldForm.locator('[name=description]').fill(staleText);
  await p.locator('.issue-editor > summary').click();
  const editor = p.locator('#issue-edit');
  assert.equal(await editor.locator('[name=title]').inputValue(),'Материал 01');
  assert.equal(await editor.locator('[name=description]').inputValue(),'- [x] Synthetic completed item\n- [ ] Synthetic pending item');
  const title = 'Check <two> things';
  const body = '\n- [ ] mobile\n  - [x] nested\n\n' + String.fromCharCode(96).repeat(3)+'\n- [ ] code\n'+String.fromCharCode(96).repeat(3);
  await editor.locator('[name=title]').fill(title);
  await editor.locator('[name=description]').fill(body);
  const [preview]=await Promise.all([ctx.waitForEvent('page',{timeout:6500}),editor.locator('.draft-preview').click()]);
  await preview.waitForLoadState('domcontentloaded');
  assert.equal(await preview.locator('#draft-title').innerText(),title);
  assert.equal(await preview.locator('.draft-panel .task-checkbox').count(),2);
  assert.equal(await preview.locator('.draft-panel button').count(),0);
  await preview.close();
  assert.ok(await p.evaluate('document.documentElement.scrollWidth <= innerWidth+1'));
  await editor.locator('button:not([formaction])').click();
  await p.waitForURL('**/issues/1#issue-description-title');
  assert.equal(await p.locator('main h1').innerText(),title);
  assert.equal(await p.locator('#issue-checklist button').count(),2);
  assert.equal(await p.locator('#issue-task-1').getAttribute('aria-checked'),'false');
  await p.locator('#issue-task-1').press('Space');
  await p.waitForURL('**/issues/1#issue-task-1');
  assert.equal(await p.locator('#issue-task-1').getAttribute('aria-checked'),'true');
  assert.equal(await p.locator('#issue-task-2').getAttribute('aria-checked'),'true');
  assert.equal(await p.locator('#issue-edit [name=description]').inputValue(),body.replace('[ ] mobile','[x] mobile'));
  assert.equal(await p.locator('#issue-checklist pre button').count(),0);
  const [stale] = await Promise.all([
    old.waitForNavigation({waitUntil:'domcontentloaded'}),
    oldForm.locator('button:not([formaction])').click(),
  ]);
  assert.equal(stale.status(),409);
  assert.equal(await old.locator('.issue-conflict textarea[readonly]').inputValue(),staleText);
  assert.equal(await old.locator('draft').count(),0);
  await old.close();
  await go(issuePath+'?q=%231');
  await rows([1]);
  assert.equal(await p.locator('.record-tasks progress').getAttribute('value'),'2');
  await go(issuePath+'/26');
  assert.equal(await p.locator('#issue-edit,#issue-checklist').count(),0);
  assert.equal(external, 0);
  assert.equal(errors, 0);
  await ctx.close();
}

(async () => {
  const browser = await chromium.launch({executablePath:c.chrome, args:[
    '--disable-dev-shm-usage', '--disable-background-networking',
    '--ignore-certificate-errors-spki-list='+c.spki,
  ]});
  try { await exercise(browser); }
  finally { await browser.close(); }
})().catch(e => {
  console.error(stage+': '+String(e.message).split('Call log')[0].split('\n').slice(0,9).join('\n'));
  process.exitCode = 1;
});
"""


def counts(service):
    with service.store._connection(snapshot=True) as db:
        return tuple(db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] for table in (
            "issues", "issue_comments", "pull_requests", "pull_request_comments", "discussion_topics",
            "discussion_replies", "forge_events", "forge_wake_jobs",
        ))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path, default=CHROME)
    args = parser.parse_args()
    if args.chromium is None:
        parser.error("Specify --chromium pointing to an installed local Chromium")
    chrome = args.chromium.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="forge-worklists-synthetic-") as temp:
        work = Path(temp).resolve()
        root = work / "forge"
        root.mkdir(mode=0o700)
        cert, key = certpair(work)
        password = secrets.token_urlsafe(23)
        with patch.object(forge_auth, "_KDF_ITERATIONS", 1200), server_at(root, cert, key) as service:
            data = seed(service, work, cert, password)
            config = dict(data, chrome=str(chrome), origin=service.origin, password=password, spki=_spki_pin(cert))
            original = counts(service)
            checked = subprocess.run(["node", "-e", BROWSER], input=json.dumps(config), text=True, timeout=135)
            if checked.returncode:
                raise SystemExit("Chromium worklists fixture failed")
            assert counts(service) == original, "Editing or previewing created another record or event"
            config["publish"] = True
            checked = subprocess.run(["node", "-e", BROWSER], input=json.dumps(config), text=True, timeout=100)
            if checked.returncode:
                raise SystemExit("Chromium quote replies fixture failed")
            changes = [n - before for n, before in zip(counts(service), original)]
            assert changes[:6] == [0, 1, 0, 2, 0, 1], changes
    print("PASS: no-script HTTPS issues, ordinary/Large PRs, discussions, permalinks, previews, quotes, task edits and stale drafts")


if __name__ == "__main__":
    main()
