"""Actual stock Git + private local TLS + localized Code and PR flows."""
from argparse import ArgumentParser
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
from threading import Thread
from types import SimpleNamespace

import forge_catalogue
import forge_large_mode
import forge_large_tag_profile
import forge_i18n
from forge_auth import Store
from forge_server import make_server
from test_i18n_browser028 import CHROME
from test_large_git014 import Redactor, StockGit, certpair
from test_source_archive_browser import _spki_pin

SLUGS = ("code-desktop", "code-mobile", "large-desktop", "large-mobile")
BRANCH = "feature/review"
FILE = "src/Post.cs"


BROWSER = r"""
const assert = require('node:assert/strict'), fs = require('node:fs'), path = require('node:path');
const {chromium} = require('playwright');
const c = JSON.parse(fs.readFileSync(0,'utf8'));
let phase = 'startup';
const labels = {
    en: {user:'Username', password:'Password', login:'Sign in', repos:'Repositories',
         code:'Code', pulls:'Pull requests', file:'File', files:'Files', history:'Commit history',
         branch:'New branch', branchSubmit:'Create branch', source:'Source branch', target:'Target branch',
         title:'Title', description:'Description', open:'Open pull request', none:'No pull requests yet',
         comment:'Comment', add:'Add comment', merge:'Merge changes', ready:'Ready to merge', merged:'Merged',
         binary:'Binary file: no text diff.', missing:'Page not found.', moved:'The branch moved. Reopen the repository.'},
    ru: {user:'Имя пользователя', password:'Пароль', login:'Войти', repos:'Репозитории',
         code:'Код', pulls:'Запросы на слияние', file:'Файл', files:'Файлы', history:'История коммитов',
         branch:'Новая ветка', branchSubmit:'Создать ветку', source:'Исходная ветка', target:'Целевая ветка',
         title:'Заголовок', description:'Описание', open:'Открыть запрос', none:'Запросов пока нет',
         comment:'Комментарий', add:'Добавить комментарий', merge:'Слить изменения', ready:'Готов к слиянию', merged:'Слит',
         binary:'Бинарный файл: текстовое сравнение недоступно.',missing:'Страница не найдена.',moved:'Ветка изменилась. Откройте репозиторий заново.'},
};
async function exercise(browser,mobile) {
 const locale=mobile?'ru':'en', dim=mobile?{width:360,height:820}:{width:1280,height:850},
     name=mobile?'mobile-light':'desktop-dark', kind=mobile?'mobile':'desktop',
     lang=labels[locale], regular='code-'+kind, large='large-'+kind;
 const ctx=await browser.newContext({viewport:dim,isMobile:mobile,hasTouch:mobile,colorScheme:mobile?'light':'dark'});
 let exterior=0, failures=0;
 await ctx.route('**/*', r => {
    if(new URL(r.request().url()).origin === c.origin) return r.continue();
    exterior++; return r.abort();
 });
 const p=await ctx.newPage();
 p.on('pageerror',()=>failures++);
 const go=route=>p.goto(c.origin+route);
 const title=name=>p.getByRole('heading',{name, exact:true});
 const post = async (route, click) => {
    const received=p.waitForResponse(r=>r.request().method()==='POST' && new URL(r.url()).pathname===route);
    await click;
    return (await received).status();
 };
 const verify=async () => {
    assert.equal(await p.locator('html').getAttribute('lang'), locale);
    assert.equal(await p.locator('[data-ui-partial]').count(),0);
    await p.evaluate(()=>document.fonts.ready);
    assert.deepEqual(await p.evaluate(()=>[innerWidth,document.documentElement.scrollWidth]),[dim.width,dim.width]);
    assert.equal(await p.locator('script').count(),0);
 };
 const shot=async(part)=>{await verify(); await p.screenshot({path:path.join(c.shots,name+'-'+part+'.png'),fullPage:true});};
 // Check the final cascade with Primer loaded. A weight of 510 already selects
 // the bold face of the bundled sans on platforms without a system UI font.
 const weights=async (expected,selectors)=>{
    const wrong=await p.evaluate(({expected,selectors})=>selectors.filter(sel=>{
       const nodes=[...document.querySelectorAll(sel)];
       return !nodes.length || nodes.some(e=>getComputedStyle(e).fontWeight!==expected);
    }),{expected,selectors});
    assert.deepEqual(wrong,[], 'Expected weight '+expected+' on '+wrong.join(', '));
 };
 const signin=async (who) => {
    await go('/login');
    await p.getByLabel(lang.user,{exact:true}).fill(who);
    await p.getByLabel(lang.password,{exact:true}).fill(c.passwords[who]);
    await p.getByRole('button',{name:lang.login,exact:true}).click();
    await title(lang.repos).waitFor();
 };
 phase=name+' login';
 await go('/login');
 await weights('400',['.forge-signin h1','label[for=signin-username]','label[for=signin-password]']);
 await weights('500',['.signin-submit']);
 if(mobile) {
    await p.locator('.auth-card .language-picker select').selectOption('ru');
    await p.getByRole('button',{name:'Apply language'}).click();
    assert.equal(await p.locator('html').getAttribute('lang'),'ru');
 }
 const commitDetails=async(expected,part)=>{
    const details=p.locator('details.commit-details').first();
    const summary=details.locator('summary');
    assert.equal(await summary.locator('code').textContent(),expected.slice(0,12));
    await summary.focus();
    await p.keyboard.press('Enter');
    const values=details.locator('.commit-details-data code');
    await values.first().waitFor();
    assert.deepEqual(await values.allTextContents(),[expected,'git show '+expected]);
    for (const value of await values.all()) {
        await value.click();
        assert.equal(await p.evaluate(()=>getSelection().toString()),await value.textContent());
    }
    await p.evaluate(()=>getSelection().removeAllRanges());
    await verify();
    if (mobile) {
        await p.setViewportSize({width:320,height:820});
        assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth),320);
        await p.setViewportSize(dim);
    }
    await shot('commit-'+part);
    await summary.focus();
    await p.keyboard.press('Space');
    assert.equal(await details.getAttribute('open'),null);
 };
 const fileHistory=async(isLarge)=>{
    const part=isLarge?'large':'ordinary';
    phase=name+' '+part+' pinned file history';
    const trigger=p.locator('.file-history-link');
    assert.equal((await trigger.innerText()).trim(),mobile?'История файла':'File history');
    if(mobile){
        await p.setViewportSize({width:320,height:820});
        assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth),320);
        assert.ok(await trigger.evaluate(a=>a.getBoundingClientRect().right<=innerWidth));
        if(isLarge) assert.ok(await p.locator('#large-history-link').evaluate(a=>a.getBoundingClientRect().right<=innerWidth));
        await p.setViewportSize(dim);
    }
    phase=name+' '+part+' pinned line history';
    const currentURL=p.url();
    const blame=p.locator('.blame-link');
    assert.equal((await blame.innerText()).trim(),mobile?'По строкам':'Blame');
    await weights('400',['.file-actions .blame-link','.file-actions .file-history-link']);
    await shot('file-'+part);
    const blameURL=new URL(await blame.evaluate(a=>a.href));
    assert.equal(blameURL.searchParams.get('rev'),c.main);
    assert.equal(blameURL.searchParams.get('blame'),'1');
    assert.equal(blameURL.searchParams.has('base'),false);
    assert.equal(blameURL.searchParams.get('path'),c.file);
    assert.equal(blameURL.searchParams.get(isLarge?'tip':'expected_tip'),c.main);
    if(isLarge) assert.equal(blameURL.searchParams.get('view'),'versions');
    await blame.focus();
    await p.keyboard.press('Enter');
    await p.locator('#blame-title').waitFor();
    assert.equal(p.url(),blameURL.href);
    const lineRows=p.locator('.blame-row');
    assert.deepEqual(await lineRows.locator('.blame-text').allTextContents(),['namespace Fixture;','// <i>initial</i>']);
    assert.equal(await p.locator('.blame-text i,.blame-pages,#large-raw-link,#large-archive-link').count(),0);
    await weights('400',['.blame-origin code','.blame-origin bdi','.blame-text','.blame-number']);
    await weights('500',['#blame-title']);
    await shot('blame-'+part);
    if(mobile){
        await p.setViewportSize({width:320,height:820});
        assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth),320);
        assert.ok(await p.locator('#L1 .blame-origin').evaluate(a=>a.getBoundingClientRect().right<=innerWidth));
        await p.setViewportSize(dim);
    }
    await p.locator('#blame-wrap').check();
    assert.equal(await p.locator('.blame-text').first().evaluate(e=>getComputedStyle(e).whiteSpace),'pre-wrap');
    await p.locator('#L2 .blame-number').click();
    assert.equal(await p.locator('#L2:target').count(),1);
    for(const [index,commit] of [[1,c.first],[2,c.main]]){
        const origin=p.locator('#L'+index+' .blame-origin');
        const href=new URL(await origin.evaluate(a=>a.href));
        assert.equal(href.hash,'#L'+index);
        assert.equal(href.searchParams.get('rev'),commit);
        assert.equal(href.searchParams.has('blame'),false);
        for(const [key,value] of blameURL.searchParams) if (!['rev','blame'].includes(key))
            assert.equal(href.searchParams.get(key),value);
    }
    await p.locator('#L1 .blame-origin').click();
    await p.locator('.version-source').waitFor();
    assert.equal(new URL(p.url()).searchParams.get('rev'),c.first);
    assert.equal(await p.locator('#L1:target').count(),1);
    await p.locator('.version-caption .blame-link').click();
    await p.locator('#blame-title').waitFor();
    assert.equal(new URL(p.url()).searchParams.get('rev'),c.first);
    assert.equal(await p.locator('#L2 .blame-text').textContent(),'// <i>original</i>');
    assert.equal(await p.locator('.blame-repeat').count(),1);
    await p.locator('.blame-source').click();
    await p.locator('.version-source').waitFor();
    assert.equal(new URL(p.url()).searchParams.get('rev'),c.first);
    await p.goto(currentURL);
    await verify();
    phase=name+' '+part+' pinned file history';
    await trigger.click();
    const versions=new URL(p.url());
    assert.equal(versions.searchParams.get(isLarge?'tip':'expected_tip'),c.main);
    assert.equal(versions.searchParams.get('path'),c.file);
    assert.equal(versions.searchParams.get('branch'),'main');
    if(isLarge) assert.equal(versions.searchParams.get('view'),'versions');
    await p.locator('.version-list').waitFor();
    await weights('400',['.version-heading h2','.version-change','.version-meta > span','.version-open']);
    assert.equal(await p.locator('.version-heading h2').evaluate(e=>getComputedStyle(e).fontSynthesisWeight),'none');
    assert.ok(await p.evaluate(async()=>{
       const faces=[...document.fonts].filter(f=>f.family.includes("Forge Instrument"));
       await Promise.all(faces.map(f=>f.load()));
       return faces.length===3 && faces.every(f=>f.status==='loaded') &&
              getComputedStyle(document.querySelector('.version-change')).fontFamily.includes("Forge Instrument Sans");
    }));
    assert.equal(await p.locator('.version-change').count(),2);
    assert.equal(await p.locator('.version-change module').count(),0);
    await shot('history-'+part);
    await commitDetails(c.main,'history-'+part);
    phase=name+' '+part+' pinned two-version comparison';
    const picker=p.locator('.version-picker');
    const before=picker.locator('[name=base]'), after=picker.locator('[name=rev]');
    assert.equal(await before.inputValue(),c.first);
    assert.equal(await after.inputValue(),c.main);
    await picker.getByRole('button',{name:mobile?'Сравнить':'Compare',exact:true}).click();
    const pair=new URL(p.url());
    assert.equal(pair.searchParams.get('base'),c.first);
    assert.equal(pair.searchParams.get('rev'),c.main);
    for(const [key,value] of versions.searchParams) assert.equal(pair.searchParams.get(key),value);
    const diff=p.locator('.version-comparison');
    await diff.waitFor();
    assert.equal(await diff.locator('.review-counts').innerText(),'+1 −1');
    assert.equal(await diff.locator('.review-row.minus code').textContent(),'-// <i>original</i>');
    assert.equal(await diff.locator('.review-row.plus code').textContent(),'+// <i>initial</i>');
    assert.equal(await diff.locator('code i').count(),0);
    assert.equal(await diff.locator('.review-nums a:not([tabindex])').count(),2);
    await diff.locator('.review-scroll').focus();
    await p.keyboard.press('Tab');
    assert.equal(await diff.locator('.review-row.minus a:focus').count(),1);
    await p.keyboard.press('Tab');
    assert.equal(await diff.locator('.review-row.plus a:focus').count(),1);
    await diff.locator('.review-row.plus a').blur();
    await weights('400',['.version-picker select','.review-row code','.review-nums a']);
    await shot('compare-'+part);
    if(mobile){
       await p.setViewportSize({width:320,height:820});
       assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth),320);
       for(const control of await picker.locator('select,button').all()){
          const box=await control.boundingBox();
          assert.ok(box.height>=44 && box.x>=0 && box.x+box.width<=320);
       }
       await p.setViewportSize(dim);
    }
    await diff.locator('#review-wrap').check();
    assert.equal(await diff.locator('.review-row code').first().evaluate(e=>getComputedStyle(e).whiteSpace),'pre-wrap');
    for (const [kind,id,line] of [['minus',c.first,'original'],['plus',c.main,'initial']]){
       await diff.locator('.review-row.'+kind+' a').click();
       const pin=new URL(p.url());
       assert.equal(pin.hash,'#L2');
       assert.equal(pin.searchParams.get('rev'),id);
       assert.equal(pin.searchParams.has('base'),false);
       assert.ok((await p.locator('.source').innerText()).includes('<i>'+line+'</i>'));
       await p.goto(pair.href);
    }
    await diff.locator('.version-swap').click();
    assert.equal(await before.inputValue(),c.main);
    assert.equal(await after.inputValue(),c.first);
    assert.equal(await diff.locator('.review-row.minus code').textContent(),'-// <i>initial</i>');
    await after.selectOption(c.main);
    await picker.getByRole('button').click();
    assert.equal(await diff.locator('.review-row').count(),0);
    assert.equal(await diff.locator('.review-note').innerText(),
                 mobile?'В этих версиях файл одинаковый.':'The file is identical in both versions.');
    await p.locator('.version-back').click();
    await p.locator('.version-list').waitFor();
    assert.equal(new URL(p.url()).href,versions.href);
    await p.locator('.version-open').last().click();
    assert.equal(new URL(p.url()).searchParams.get('rev'),c.first);
    assert.ok((await p.locator('.source').innerText()).includes('<i>original</i>'));
    assert.equal(await p.locator('.source i, #large-raw-link, #large-archive-link').count(),0);
    await shot('version-'+part);
    await commitDetails(c.first,'version-'+part);
    await p.locator('#L2 a').click();
    assert.equal(new URL(p.url()).hash,'#L2');
    assert.equal(await p.locator('#L2:target').count(),1);
    await p.locator('.version-pager a').click();
    assert.equal(new URL(p.url()).searchParams.get('rev'),c.main);
    assert.ok((await p.locator('.source').innerText()).includes('<i>initial</i>'));
    await p.locator('.version-previous').click();
    assert.equal(new URL(p.url()).searchParams.get('base'),c.first);
    assert.equal(new URL(p.url()).searchParams.get('rev'),c.main);
    await diff.waitFor();
    await p.locator('.version-back').click();
    await p.locator('.version-current').click();
    await p.locator('.file-history-link').waitFor();
    assert.equal(new URL(p.url()).searchParams.get(isLarge?'tip':'expected_tip'),c.main);
    await verify();
    return versions;
 };
 await signin('owner');

 phase=name+' regular tree + text';
 await p.getByRole('link',{name:regular,exact:true}).click();
 await title(lang.files).waitFor();
 await weights('400',['.wb-tab-strip a:not([aria-current])','.private-mark','.gh-files .file-name',
                      '.revision-subject','.gh-history-link']);
 await weights('500',['.brand','.wb-tab-strip a[aria-current]','.gh-repo-identity h1']);
 await commitDetails(c.main,'tree');
 assert.equal(await p.locator('nav.repo-subnav').getByRole('link',{name:lang.code,exact:true}).count(),1);
 await p.getByRole('link',{name:'src',exact:true}).click();
 await p.getByRole('link',{name:'Post.cs',exact:true}).click();
 await title('Post.cs').waitFor();
 assert.equal(await p.locator('.wb-file-head h2').textContent(),'Post.cs');
 await weights('400',['.wb-file-head h2','.source-lines a']);
 assert.ok((await p.locator('.source').innerText()).includes('<i>initial</i>'));
 assert.equal(await p.locator('.source i').count(),0);
 await verify();
 const ordinaryHistory=await fileHistory(false);

 phase=name+' ordinary branch form and unchanged layout';
 await go('/r/'+regular);
 await p.locator('.gh-code-menu > summary').click();
 const newBranch=p.locator('.branch-create');
 await newBranch.locator('summary').click();
 await newBranch.locator('[name=new]').fill('feature/ui-locale');
 assert.equal(await post('/branches',newBranch.getByRole('button',{name:lang.branchSubmit,exact:true}).click()),303);
 assert.equal(new URL(p.url()).searchParams.get('branch'),'feature/ui-locale');
 assert.equal(await p.locator('#branch .branch-trigger code').innerText(),'feature/ui-locale');
 await verify();

 phase=name+' PR create + comparison and localized binary disclosure';
 await p.locator('.repo-subnav').getByRole('link',{name:lang.pulls,exact:true}).click();
 assert.match(await p.locator('main').innerText(),new RegExp(lang.none));
 const pr=p.locator('#pull-create');
 await p.locator('.pull-create.collab-create > summary').click();
 await pr.locator('[name=source]').selectOption(c.branch);
 await pr.locator('[name=target]').selectOption('main');
 await pr.getByLabel(lang.title,{exact:false}).fill('Synthetic review');
 await pr.getByLabel(lang.description,{exact:false}).fill('<b>Fixture review</b>');
 assert.equal(await post('/pulls/create',pr.getByRole('button',{name:lang.open,exact:true}).click()),303);
 const prPath=new URL(p.url()).pathname;
 await commitDetails(c.source,'pull');
 assert.equal(await p.locator('#pull-comparison-state').innerText(),lang.ready);
 assert.equal(await p.locator('#pull-merge input[name=expected_source]').inputValue(),c.source);
 assert.equal(await p.locator('#pull-merge input[name=expected_target]').inputValue(),c.main);
 assert.equal(await p.locator('.pull-description b').count(),0);
 const textDiff=p.locator('details.pr-diff').filter({hasText:'src/Post.cs'});
 await textDiff.locator('summary').click();
 const addition=textDiff.locator('.diff-line.addition');
 assert.ok((await addition.innerText()).includes('<i>reviewed</i>'));
 assert.equal(await addition.locator('i').count(),0);
 assert.equal(await p.locator('.changes-list').getByText(lang.binary,{exact:true}).count(),1);
 await shot('pr-diff');

 phase=name+' review comment and genuine merge';
 const form=p.locator('#pull-comment');
 await form.locator('[name=body]').fill('<b>Fixture response</b>');
 assert.equal(await post('/pulls/comment',form.getByRole('button',{name:lang.add,exact:true}).click()),303);
 assert.ok((await p.locator('.comment-list').innerText()).includes('<b>Fixture response</b>'));
 assert.equal(await p.locator('.comment-list b').count(),0);
 assert.equal(await post('/pulls/merge',p.getByRole('button',{name:lang.merge,exact:true}).click()),303);
 assert.equal(await p.locator('#pull-state').textContent(),lang.merged);
 assert.equal(await p.locator('#pull-merge').count(),0);
 assert.ok((await p.locator('.pull-merged-head').innerText()).includes(c.source));
 assert.equal((await p.goto(ordinaryHistory.href)).status(),409);
 assert.equal((await p.goto(ordinaryHistory.href+'&base='+c.first+'&rev='+c.main)).status(),409);
 assert.equal(await p.locator('.version-comparison').count(),0);
 assert.equal(await p.locator('.version-list, .version-source').count(),0);
 assert.ok((await p.locator('main').innerText()).includes(mobile?'Откройте файл заново.':'Reopen the file.'));

 phase=name+' Large Git file/history and pinned archive';
 await go('/r/'+large);
 await p.getByRole('link',{name:'src',exact:true}).click();
 await p.getByRole('link',{name:'Post.cs',exact:true}).click();
 await title(lang.file).waitFor();
 const largePath=new URL(p.url());
 assert.equal(largePath.searchParams.get('tip'),c.main);
 assert.equal(largePath.searchParams.get('path'),c.file);
 assert.ok((await p.locator('#large-file-preview').innerText()).includes('<i>initial</i>'));
 assert.equal(await p.locator('#large-file-preview i').count(),0);
 const raw=new URL(await p.locator('#large-raw-link').getAttribute('href'),c.origin);
 const zip=new URL(await p.locator('#large-archive-link').getAttribute('href'),c.origin);
 assert.equal(raw.searchParams.get('tip'),c.main);
 assert.equal(raw.searchParams.get('path'),c.file);
 assert.equal(zip.searchParams.get('tip'),c.main);
 await shot('large-file');
 const largeHistory=await fileHistory(true);
 await p.locator('#large-history-link').click();
 await title(lang.history).waitFor();
 assert.ok((await p.locator('#large-history').innerText()).includes('Synthetic initial commit'));
 await commitDetails(c.main,'large');
 assert.equal(await p.locator('.repo-subnav').count(),1);
 const pinnedTree=new URL(await p.locator('.repo-subnav [aria-current]').getAttribute('href'),c.origin);
 assert.equal(pinnedTree.searchParams.get('tip'),c.main);
 assert.equal(pinnedTree.searchParams.get('view'),'tree');
 const historic=new URL(p.url());
 assert.equal(historic.searchParams.get('tip'),c.main);

 phase=name+' Large branch genuine pin and stale state';
 const largeBranch=p.locator('#large-branch-create');
 await largeBranch.locator('summary').click();
 await largeBranch.locator('input[name=name]').fill('feature/locale-large');
 assert.equal(await post('/large/branches',largeBranch.getByRole('button',{name:lang.branchSubmit,exact:true}).click()),303);
 assert.equal(new URL(p.url()).searchParams.get('branch'),'feature/locale-large');
 assert.equal(new URL(p.url()).searchParams.get('tip'),c.main);
 const stale=new URL(p.url());
 stale.searchParams.set('tip',c.source);
 assert.equal((await p.goto(stale.toString())).status(),409);
 assert.equal(await p.getByText(lang.moved,{exact:true}).count(),1);

 phase=name+' Large Git real fast-forward PR';
 await go('/r/'+large);
 await p.locator('.repo-subnav').getByRole('link',{name:lang.pulls,exact:true}).click();
 assert.ok((await p.locator('#large-pr-policy').innerText()).includes('fast-forward'));
 const largePr=p.locator('#pull-create');
 await p.locator('.pull-create.collab-create > summary').click();
 await largePr.locator('[name=source]').selectOption(c.branch);
 await largePr.locator('[name=target]').selectOption('main');
 await largePr.getByLabel(lang.title,{exact:false}).fill('Synthetic Large Git review');
 assert.equal(await post('/pulls/create',largePr.getByRole('button',{name:lang.open,exact:true}).click()),303);
 assert.equal(await p.locator('#pull-comparison-state').innerText(),lang.ready);
 assert.match(await p.locator('.comparison-note').innerText(),/without creating|без создания/);
 await commitDetails(c.source,'large-pull');
 assert.equal(await p.locator('#pull-merge input[name=expected_source]').inputValue(),c.source);
 assert.equal(await p.locator('#pull-merge input[name=expected_target]').inputValue(),c.main);
 assert.equal(await post('/pulls/merge',p.getByRole('button',{name:lang.merge,exact:true}).click()),303);
 assert.equal(await p.locator('#pull-state').innerText(),lang.merged);
 assert.equal((await p.goto(largeHistory.href+'&rev='+c.first)).status(),409);
 assert.equal((await p.goto(largeHistory.href+'&base='+c.first+'&rev='+c.main)).status(),409);
 assert.equal(await p.locator('.version-comparison').count(),0);
 assert.equal(await p.locator('.version-list, .version-source').count(),0);
 await p.goto(largePath.toString().replace(c.main,c.source));
 await p.locator('.forge-account > summary').click();
 const flags = p.locator('.forge-account .language-picker');
 await flags.locator('select').selectOption(locale);
 assert.equal(await post('/locale',flags.locator('button').click()),303);
 assert.equal(new URL(p.url()).pathname,'/r/'+large);
 assert.equal(await p.locator('#stream-main-oid').getAttribute('title'),c.source);

 if(!mobile) {
    phase=name+' explicit Russian fallback and locale navigation';
    assert.equal((await go('/r/'+large+'/large-tags')).status(),200);
    assert.equal(await p.locator('[data-ui-partial]').innerText(),'This section is currently available in Russian.');
    assert.equal(await p.locator('.language-fallback').getAttribute('lang'),'ru');
    assert.equal(await p.locator('#large-tags-list').getByText('Тегов пока нет',{exact:true}).count(),1);
    if(c.ownerUi) {
       assert.equal((await go('/r/'+large+'/settings')).status(),200);
       assert.equal(await title('Repository settings').count(),1);
       assert.equal(await p.locator('[data-owner-partial]').count(),1);
       assert.equal(await p.locator('.language-fallback').getAttribute('lang'),'ru');
    }
 }
 phase=name+' viewer ACL unchanged';
 await p.locator('.forge-account > summary').click();
 await p.locator('.forge-account form[action="/logout"]').locator('button').click();
 await signin('reader');
 await go('/r/'+large);
 assert.equal(await p.locator('#large-branch-form').count(),0);
 assert.equal(await p.locator('.repo-subnav a[href$="/settings"]').count(),0);
 assert.equal((await go(prPath)).status(),200);
 assert.equal(await p.locator('#pull-merge').count(),0);
 assert.equal((await go('/r/hidden-fixture')).status(),404);
 assert.equal(await p.getByText(lang.missing,{exact:true}).count(),1);
 assert.equal(exterior,0);
 assert.equal(failures,0);
 await ctx.close();
}
(async () => {
 const browser=await chromium.launch({executablePath:c.chrome,args:[
    '--disable-dev-shm-usage','--ignore-certificate-errors-spki-list='+c.spki]});
 try {await exercise(browser,false); await exercise(browser,true);}
 finally {await browser.close();}
})().catch(e=>{
 console.error(phase+': '+String(e.message).split('Call log')[0].split('\n').slice(0,9).join('\n').replace(/[A-Za-z0-9_-]{45,}/g,'[fixture]'));
 process.exitCode=1;
});
"""


def run(chrome, shots):
    with tempfile.TemporaryDirectory(prefix="rv-code-pr-locale-") as tmp:
        work = Path(tmp)
        root = work / "forge"
        root.mkdir(mode=0o700)
        (root / "repos").mkdir(mode=0o700)
        cert, key = certpair(work)
        auth = Store(root / "auth")
        passwords = {actor:secrets.token_urlsafe(30) for actor in ("owner","reader")}
        auth.bootstrap("owner",passwords["owner"])
        auth.add_user("reader",passwords["reader"],"reader")
        redact = Redactor()
        for entry in passwords.items():
            redact.account(entry)
        for slug in (*SLUGS, "hidden-fixture"):
            forge_catalogue.create(root,auth,slug)
            if slug != "hidden-fixture":
                auth.grant(slug,"reader","viewer")
            if slug.startswith("large-"):
                repo = root / "repos" / (slug+".git")
                forge_large_mode.activate(repo)
                forge_large_tag_profile.enable(repo)
        git = StockGit(work,cert,redact)
        writer = ("owner",passwords["owner"])
        src = work / "source"
        src.mkdir()
        git.cmd(src,"init","--object-format=sha1","-b","main","-q")
        (src / "src").mkdir()
        (src / FILE).write_text("namespace Fixture;\n// <i>original</i>\n",encoding="utf-8")
        first = git.commit(src,"Add Post.cs <module>").decode()
        (src / FILE).write_text("namespace Fixture;\n// <i>initial</i>\n",encoding="utf-8")
        (src / "README.md").write_text("# Local synthetic test\n",encoding="utf-8")
        main = git.commit(src,"Synthetic initial commit").decode()
        with make_server(root,("127.0.0.1",0),"https://127.0.0.1",stream_enabled=True,
                         branch_enabled=True,large_pr_enabled=True,large_tags_enabled=True,repo_search_enabled=True,
                         ui_i18n_enabled=True,ui_default_locale="en") as server:
            server.origin += f":{server.server_address[1]}"
            ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_context.load_cert_chain(cert,key)
            server.socket = ssl_context.wrap_socket(server.socket,server_side=True)
            worker = Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
            worker.start()
            try:
                endpoint = SimpleNamespace(url=lambda slug:server.origin+"/git/"+slug+".git")
                for slug in SLUGS:
                    git.push(src,endpoint,writer,slug=slug,branch="main",full=True)
                git.cmd(src,"switch","-c",BRANCH)
                (src / FILE).write_text("namespace Fixture;\n// <i>reviewed</i>\n",encoding="utf-8")
                (src / "state.bin").write_bytes(b"\0\x89\xff\x86sample\0")
                source = git.commit(src,"Synthetic reviewed change").decode()
                for slug in SLUGS:
                    git.push(src,endpoint,writer,slug=slug,branch=BRANCH,full=True)
                config = dict(origin=server.origin,chrome=str(chrome),spki=_spki_pin(cert),file=FILE,
                              shots=str(shots),passwords=passwords,source=source,main=main,branch=BRANCH,first=first,
                              ownerUi="owner.repo.large_fallback" in forge_i18n.catalogs()[0]["en"])
                outcome = subprocess.run(["node","-e",BROWSER],input=json.dumps(config),text=True,timeout=160)
                if outcome.returncode:
                    raise SystemExit(outcome.returncode)
                for slug in SLUGS[:2]:
                    assert git.remote(src,endpoint,writer,slug=slug,ref="refs/heads/main") == source.encode()
                    assert git.remote(src,endpoint,writer,slug=slug,ref="refs/heads/feature/ui-locale") == main.encode()
                for slug in SLUGS[2:]:
                    assert git.remote(src,endpoint,writer,slug=slug,ref="refs/heads/main") == source.encode()
                    assert git.remote(src,endpoint,writer,slug=slug,ref="refs/heads/feature/locale-large") == main.encode()
                print("PASS actual localized ordinary code/branch/PR including merge ref, "
                      "Large pinned file/history/branch and stale rejection, desktop EN and mobile RU.")
            finally:
                server.shutdown()
                worker.join(5)


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("--chromium",type=Path,default=CHROME)
    p.add_argument("--screenshots",type=Path,required=True)
    a=p.parse_args()
    if a.chromium is None: p.error('install Chromium or specify --chromium')
    a.screenshots.mkdir(parents=True,exist_ok=True)
    run(a.chromium.resolve(strict=True),a.screenshots.resolve())
