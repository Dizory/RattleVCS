// SPDX-License-Identifier: MIT
//! Final2/Login-R2 presentation. Values come from the authenticated server,
//! never directly from form data. HTTP, SQLite, ACL and token creation live
//! in the server, not in this renderer.
#![forbid(unsafe_code)]
mod approved;
mod approved_code;
pub mod code;
pub mod compare;
pub mod commit;
pub mod file_history;
pub mod search;
mod source;
mod readme;
mod comment_markdown;
pub mod list_search;
mod approved_pr;
pub mod pr;
pub mod collab_view;
mod approved_issue;
pub mod issue;
mod approved_discussion;
pub mod discussion;
use approved::*;
use std::fmt::Write as _;

pub const CSS: &[u8] = include_bytes!("../assets/forge.css");
pub const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
pub const HTML_HEADERS: &[(&str, &str)] = &[
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "same-origin"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
];
pub const CSS_PATH: &str = "/assets/forge.css";
pub const FAVICON_PATH: &str = "/assets/forge-mark.svg";

/// Reuse the header mark without relying on CSS variables in the browser tab.
pub fn favicon() -> &'static [u8] {
    static ICON: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ICON.get_or_init(|| {
        MARK.replace("<svg ", "<svg xmlns=\"http://www.w3.org/2000/svg\" ")
            .replace("fill=\"currentColor\"", "fill=\"#252525\" stroke=\"#848d97\"")
            .replace("var(--mark-ink)", "#fff")
            .replace("var(--mark-dot)", "#bdbdbd")
    }).as_bytes()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale { #[default] Ru, En }
impl Locale {
    pub fn from_code(code: &str) -> Option<Self> {
        match code { "ru" => Some(Self::Ru), "en" => Some(Self::En), _ => None }
    }
    pub const fn code(self) -> &'static str { match self { Self::Ru => "ru", Self::En => "en" } }
    fn text(self, key: &str) -> &'static str {
        CATALOG.binary_search_by(|row| row.0.cmp(key)).map_or("", |n| {
            let (_, en, ru) = CATALOG[n];
            match self { Self::En => en, Self::Ru => ru }
        })
    }
    fn tr(self, key: &str) -> String { escape(self.text(key)) }
    fn named(self, key: &str, var: &str, raw: &str) -> String {
        escape(&self.text(key).replace(var, raw))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Role { Owner, Writer, Reader }
impl Role {
    fn code(self) -> &'static str { match self { Self::Owner=>"owner", Self::Writer=>"writer", Self::Reader=>"reader" } }
    fn label(self,l:Locale)->String { l.tr(match self { Self::Owner=>"chrome.role_owner",Self::Writer=>"chrome.role_writer",Self::Reader=>"chrome.role_reader" }) }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Grant { Viewer, Contributor }
impl Grant { fn key(self) -> &'static str { match self { Self::Viewer=>"owner.access.viewer",Self::Contributor=>"owner.access.contributor" } } }
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Scope { Read, Write }
impl Scope { fn key(self) -> &'static str { match self { Self::Read=>"owner.pat.read",Self::Write=>"owner.pat.write" } } }

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Csrf<'a>(&'a str);
impl<'a> Csrf<'a> {
    pub fn from_session(token: &'a str) -> Option<Self> {
        (token.len()==43 && token.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_'))).then_some(Self(token))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slug<'a>(&'a str);
impl<'a> Slug<'a> {
    pub fn from_catalog(s:&'a str)->Option<Self> {
        if s.is_empty() || s.len()>63 {return None}
        let a=s.as_bytes();
        let an=|b:u8|b.is_ascii_lowercase()||b.is_ascii_digit();
        (an(a[0])&&an(a[a.len()-1])&&a.iter().all(|b|an(*b)||*b==b'-')).then_some(Self(s))
    }
    pub const fn as_str(self)->&'a str { self.0 }
    fn url(self)->String { format!("/r/{}",self.0) }
}
#[derive(Clone,Copy)] pub struct Account<'a> {pub name:&'a str,pub role:Role}
#[derive(Clone,Copy)] pub struct RepositoryGrant<'a> {pub user:Account<'a>,pub grant:Grant}
#[derive(Clone,Copy)] pub struct Session<'a> {pub actor:Account<'a>,pub csrf:Csrf<'a>}
#[derive(Clone,Copy)] pub struct Notice<'a> {pub text:&'a str,pub russian_fallback:bool}
/// Opaque schema-6 PAT identifier, never a secret or a numeric row id.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PatId<'a>(&'a str);
impl<'a> PatId<'a> {
    pub fn from_store(raw: &'a str) -> Option<Self> {
        (raw.len()==22 && raw.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_'))).then_some(Self(raw))
    }
    pub const fn as_str(self)->&'a str { self.0 }
}
#[derive(Clone,Copy)] pub struct Pat<'a> {
    pub id: PatId<'a>,
    pub label: &'a str,
    pub slug: Slug<'a>,
    pub scope: Scope,
    pub expires_at: i64,
}
/// Borrowed only to render the single successful issue response. Never use
/// this view with a token fetched from disk, or send it in a redirect.
pub struct IssuedPat<'a>(pub &'a str);
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub enum RepoTab { Code, Search, Issues, Pulls, Discussions, LargeTags, Settings }
impl RepoTab {
    fn fields(self)->(&'static str,&'static str,&'static str) {
        match self {
            Self::Code=>("repo.code","code",""), Self::Search=>("repo.search","search","/search"),
            Self::Issues=>("repo.issues","issue","/issues"), Self::Pulls=>("repo.pulls","pull","/pulls"),
            Self::Discussions=>("repo.discussions","comment","/discussions"),
            Self::LargeTags=>("repo.large_tags","tag","/large-tags"), Self::Settings=>("repo.settings","settings","/settings"),
        }
    }
}
#[derive(Clone, Copy, Default)]
pub struct RepoFeatures {
    pub search:bool,
    pub compare:bool,
    pub discussions:bool,
    pub large:bool,
    pub large_pr:bool,
    pub large_tags:bool,
    /// Set only after the backend has checked repository Administration.
    pub admin:bool,
}
#[derive(Clone, Copy)]
pub struct RepoChrome<'a> {
    pub slug:Slug<'a>,
    pub active:RepoTab,
    pub features:RepoFeatures,
    pub detail:bool,
    pub branch:Option<&'a str>,
}
#[derive(Clone, Copy)]
pub struct Chrome<'a> {
    pub locale: Locale,
    pub diff_layout: commit::Layout,
    pub session: Session<'a>,
    /// Already restricted by the caller to visibility of the current viewer.
    pub visible_repos: &'a [Slug<'a>],
    pub query: &'a str,
    pub notice: Option<Notice<'a>>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] enum Active { Repos, Settings, Tokens }
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Denial { NotOwner, UnknownRepository }

pub fn escape(raw:&str)->String {
    let mut s=String::with_capacity(raw.len());
    for c in raw.chars() {
        match c { '&'=>s.push_str("&amp;"), '<'=>s.push_str("&lt;"), '>'=>s.push_str("&gt;"),
            '"'=>s.push_str("&quot;"), '\''=>s.push_str("&#x27;"), _=>s.push(c) }
    }
    s
}
fn fill(parts:&[&str],v:&[&str])->String {
    assert_eq!(parts.len(),v.len()+1,"internal template argument mismatch");
    let mut s=String::with_capacity(parts.iter().map(|p|p.len()).sum::<usize>()+v.iter().map(|p|p.len()).sum::<usize>());
    for (p,v) in parts.iter().zip(v){s.push_str(p);s.push_str(v)}
    s.push_str(parts[parts.len()-1]);s
}
fn icon(name:&str)->String {
    let lines=match name{
        "check"=>Some("M2.5 8.5 6 12 13.5 4"),
        "request-review"=>Some("M2 14v-1a4 4 0 0 1 4-4h1a4 4 0 0 1 4 4v1M6.5 2a2.5 2.5 0 1 0 0 5 2.5 2.5 0 1 0 0-5M13 3v4m-2-2h4"),
        "review"=>Some("M2.5 1.75h11a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H8l-3.5 2.5v-2.5h-2a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1zM5 6.75l2 2 4-4"),
        "approved"=>Some("M14.5 8a6.5 6.5 0 1 1-13 0 6.5 6.5 0 0 1 13 0M5 8l2 2 4-4"),
        "changes-needed"=>Some("M4 10.5H2.5a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1h11a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1H8l-4 3v-3M8 4v2.2M8 8.3v.1"),
        "reopen"=>Some("M2.5 2.5v4h4m-4 0a5.7 5.7 0 1 1 .8 5"),
        "unified"=>Some("M2 2.5h12v11H2zM2 8h12"),
        "split"=>Some("M2 2.5h12v11H2zM8 2.5v11"),
        "jump-up"=>Some("m4 10 4-4 4 4"),
        "jump-down"=>Some("m4 6 4 4 4-4"),
        "next-file"=>Some("M2 8h9M7 4l4 4-4 4m7-9v10"),
        "file-list"=>Some("M2 2.5h12v11H2zM6 2.5v11M3.8 5h.4m-.4 3h.4m-.4 3h.4"),
        "compare"=>Some("M3 3.5v7m0 0-2-2m2 2 2-2M13 12.5v-7m0 0-2 2m2-2 2 2M4.5 2a1.5 1.5 0 1 1-3 0 1.5 1.5 0 1 1 3 0M14.5 14a1.5 1.5 0 1 1-3 0 1.5 1.5 0 1 1 3 0"),
        "swap"=>Some("M2 5h12l-3-3m3 9H2l3 3"),
        "link"=>Some("M6 10l4-4M7.5 4.5l2-2a3 3 0 1 1 4.2 4.2l-2 2M8.5 11.5l-2 2a3 3 0 1 1-4.2-4.2l2-2"),
        _=>None,
    };
    if let Some(d)=lines{
        return format!(r#"<svg class="icon" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d="{d}" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>"#)
    }
    if name=="close" {
        return concat!(r#"<svg class="icon" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false">"#,
            r#"<path d="m4 4 8 8m0-8-8 8" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>"#).into()
    }
    format!(r#"<svg class="icon octicon" width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" focusable="false">{}</svg>"#,path(name))
}
fn hidden(name:&'static str,v:&str)->String {
    format!(r#"<input type="hidden" name="{name}" value="{}">"#,escape(v))
}
fn csrf(value:Csrf<'_>)->String { hidden("csrf",value.0) }
fn notice(value:Option<Notice<'_>>)->String {
    value.filter(|v|!v.text.is_empty()).map_or_else(String::new,|v|fill(NOTICE_0,&[
        if v.russian_fallback {r#" lang="ru""#} else {""},&icon("info"),&escape(v.text)
    ]))
}
fn document(l:Locale,title:&str,body:&str)->String {
    fill(DOCUMENT_0,&[l.code(),&escape(title),&l.tr("chrome.skip"),body])
}
fn language(l:Locale,token:Option<Csrf<'_>>,return_to:&str)->String {
    let mut options=String::new();
    for (lng,label) in [(Locale::En,"English"),(Locale::Ru,"Русский")] {
        options.push_str(&fill(LANGUAGE_PICKER_0,&[lng.code(),lng.code(),if l==lng {" selected"}else{""},label]));
    }
    fill(LANGUAGE_PICKER_1,&[&token.map_or_else(String::new,csrf),&escape(return_to),&l.tr("chrome.language"),&options,
        &l.tr("chrome.apply_language"),&l.tr("chrome.apply")])
}
pub fn login(l:Locale, message:Option<Notice<'_>>)->String {
    let msg=notice(message);
    let aria=if msg.is_empty(){""}else{r#" aria-describedby="signin-feedback""#};
    let feedback=if msg.is_empty(){String::new()}else{fill(LOGIN_0,&[&msg])};
    let body=fill(LOGIN_1,&[MARK,&l.tr("login.heading"),aria,&feedback,&l.tr("login.username"),&l.tr("login.password"),
        &l.tr("login.submit"),&icon("lock"),&l.tr("login.private"),&language(l,None,"/login")]);
    document(l,l.text("login.title"),&body)
}
fn global_search(l:Locale,query:&str,id:&'static str)->String {
    fill(GLOBAL_SEARCH_0,&[id,&l.tr("chrome.global_search"),id,&escape(query),&l.tr("chrome.find_repo_placeholder"),&l.tr("chrome.find"),&icon("search")])
}
fn current(active:bool)->&'static str {if active{r#" aria-current="page""#}else{""}}
fn cookie_dest(repo:Option<RepoChrome<'_>>,active:Active)->String {
    if let Some(repo)=repo {return format!("{}{}",repo.slug.url(),repo.active.fields().2)}
    match active {Active::Repos=>"/",Active::Settings=>"/settings",Active::Tokens=>"/tokens"}.into()
}
fn account_menu(c:Chrome<'_>,active:Active,return_to:&str)->String {
    let l=c.locale;
    let a=c.session.actor;
    let first=a.name.chars().next().unwrap_or('·').to_uppercase().collect::<String>();
    let av=fill(WORKSPACE_ACCOUNT_0,&[&escape(&first)]);
    let owner=if a.role==Role::Owner {fill(WORKSPACE_ACCOUNT_1,&[current(active==Active::Settings),&icon("users"),&l.tr("nav.access")])}else{String::new()};
    let signout=fill(SIGNOUT_0,&[&csrf(c.session.csrf),&l.tr("chrome.signout_label"),&icon("logout"),&l.tr("chrome.signout")]);
    fill(WORKSPACE_ACCOUNT_2,&[&l.named("wb.profile","{username}",a.name),&av,&escape(a.name),&a.role.label(l),&icon("down"),
        &l.tr("chrome.account_menu"),current(active==Active::Tokens),&icon("key"),&l.tr("nav.tokens"),&owner,
        &language(l,Some(c.session.csrf),return_to),&signout])
}
fn repo_menu(c:Chrome<'_>,selected:Option<Slug<'_>>)->String {
    let l=c.locale;let mut links=String::new();
    for &slug in c.visible_repos.iter().take(10) {
        links.push_str(&fill(WORKSPACE_MENU_0,&[&slug.url(),if selected==Some(slug){r#" aria-current="location""#}else{""},&icon("repo"),slug.0]));
    }
    let choices=if links.is_empty(){String::new()}else{fill(WORKSPACE_MENU_1,&[&l.tr("wb.workspace_repos"),&links])};
    fill(WORKSPACE_MENU_2,&[&l.tr("wb.workspace"),&icon("folder"),&l.tr("nav.repos"),&choices])
}
fn form_pct(raw:&str)->String {
    let mut out=String::new();for b in raw.bytes() {
        match b {b' '=>out.push('+'),b if b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b'~')=>out.push(b as char),
            _=>{let _=write!(out,"%{b:02X}");}}
    }out
}
fn subnav(c:Chrome<'_>,repo:RepoChrome<'_>)->String {
    use RepoTab::*;
    let l=c.locale;let f=repo.features;
    let mut links=String::new();
    for section in [Code,Search,Issues,Pulls,Discussions,LargeTags,Settings] {
        let show=match section {
            Search=>f.search&&repo.active==Search,
            Pulls=>!f.large||f.large_pr, Discussions=>f.discussions,LargeTags=>f.large&&f.large_tags,
            Settings=>f.admin&&c.session.actor.role==Role::Owner,_=>true,
        };
        if !show{continue}
        let (key,symbol,suffix)=section.fields();
        let mut href=repo.slug.url()+suffix;
        if section==Search {if let Some(branch)=repo.branch.filter(|s|!s.is_empty()){href.push_str(&format!("?branch={}",form_pct(branch)));}}
        let marker=if repo.active!=section{""}else if repo.detail||section==Code{r#" aria-current="location""#}else{r#" aria-current="page""#};
        let label=l.tr(key);let short=if section==Pulls{l.tr("repo.pulls_short")}else{label.clone()};
        links.push_str(&fill(REPO_SUBNAV_0,&[&escape(&href),marker,&label,&icon(symbol),&label,&short]));
    }
    fill(REPO_SUBNAV_1,&[&format!(r#" lang="{}""#,l.code()),&l.tr("repo.sections"),&links])
}
fn shell(c:Chrome<'_>,active:Active,repo:Option<RepoChrome<'_>>,body:&str)->String {
    shell_at(c,active,repo,body,None)
}
fn shell_at(c:Chrome<'_>,active:Active,repo:Option<RepoChrome<'_>>,body:&str,exact_return_to:Option<&str>)->String {
    let l=c.locale;
    let crumb=repo.map_or_else(||fill(SHELL_2,&[&l.tr("nav.repos")]),|r|fill(SHELL_1,&[
        &l.tr("repo.breadcrumb"),&l.tr("nav.repos"),&r.slug.url(),r.slug.0]));
    let tabs=repo.map_or_else(String::new,|r|subnav(c,r));
    fill(SHELL_3,&[&l.tr("wb.open_menu"),&icon("menu"),&fill(BRAND_0,&[MARK]),&crumb,&global_search(l,c.query,"global-q"),
        &account_menu(c,active,&exact_return_to.map_or_else(||cookie_dest(repo,active),str::to_owned)),&tabs,&l.tr("wb.workspace"),&l.tr("wb.workspace"),&l.tr("wb.close_menu"),
        &icon("close"),&global_search(l,c.query,"drawer-repo-query"),&repo_menu(c,repo.map(|r|r.slug)),
        if repo.is_some(){" gh-repo-content"}else{""},&notice(c.notice),body])
}
fn list(class:&str,rows:&str)->String { format!(r#"<ul class="{class}">{rows}</ul>"#) }
fn empty(l:Locale,i:&str,title:&str,description:&str)->String {fill(EMPTY_0,&[&icon(i),&l.tr(title),&l.tr(description)])}

/// The supplied result slice must already be filtered by access and query.
/// Creation affordance additionally requires an active create route.
pub fn repositories(c:Chrome<'_>,results:&[Slug<'_>],allow_create:bool)->Result<String,Denial> {
    if results.iter().any(|r|!c.visible_repos.contains(r)){return Err(Denial::UnknownRepository)}
    let l=c.locale;let who=c.session.actor.role;let mut rows=String::new();
    for &r in results {rows.push_str(&fill(REPOS_0,&[&r.url(),&icon("repo"),r.0,&icon("chevron")]));}
    let listing=if !rows.is_empty(){list("repo-list",&rows)}else if !c.query.is_empty(){
        empty(l,"search","repos.empty_search","repos.empty_search_hint")
    }else{
        empty(l,"repo","repos.empty",if who==Role::Owner{"repos.empty_owner_hint"}else{"repos.empty_reader_hint"})
    };
    let create=if allow_create&&who==Role::Owner {fill(REPOS_1,&[&icon("plus"),&l.tr("repos.new"),&l.tr("repos.create_lede"),
        &csrf(c.session.csrf),&l.tr("repos.create_name"),&l.tr("repos.create_tip"),&icon("plus"),&l.tr("repos.create")])}else{String::new()};
    let results_line=if c.query.is_empty(){String::new()}else{fill(REPOS_2,&[&l.tr("repos.query"),&escape(c.query),&l.tr("repos.reset")])};
    let heading=l.tr(if c.query.is_empty(){"repos.available"}else{"repos.results"});
    let body=fill(REPOS_3,&[&l.tr("nav.repos"),&create,&l.tr("repos.lede"),&heading,&results.len().to_string(),&results_line,&listing]);
    Ok(document(l,l.text("nav.repos"),&shell(c,Active::Repos,None,&body)))
}

/// Explicit owner-only rendering; still requires a second, transactional
/// permission/CSRF check for every POST in the application.
pub fn repository_access(c:Chrome<'_>,repo:RepoChrome<'_>,users:&[Account<'_>],grants:&[RepositoryGrant<'_>])->Result<String,Denial>{
    if c.session.actor.role!=Role::Owner||!repo.features.admin {return Err(Denial::NotOwner)}
    if !c.visible_repos.contains(&repo.slug){return Err(Denial::UnknownRepository)}
    let l=c.locale;
    let mut rows=String::new();let mut count=0usize;
    for r in grants.iter().filter(|r|r.user.role!=Role::Owner) {
        let mut label=l.tr(r.grant.key());
        if r.grant==Grant::Contributor&&r.user.role==Role::Reader {label.push_str(&format!(" ({})",l.tr("owner.access.read_only")))}
        let name=escape(r.user.name);
        rows.push_str(&fill(REPO_ACCESS_0,&[&name,&label,&csrf(c.session.csrf),repo.slug.0,&name,
            &l.named("owner.access.revoke_named","{username}",r.user.name),&l.tr("owner.access.revoke")]));
        count+=1;
    }
    let listing=if count==0{empty(l,"users","owner.access.empty","owner.access.empty_hint")}else{list("member-list",&rows)};
    let mut names=String::new();
    for u in users.iter().filter(|u|u.role!=Role::Owner) {
        let n=escape(u.name);names.push_str(&fill(REPO_ACCESS_1,&[&n,&n,&u.role.label(l)]));
    }
    let controls=if names.is_empty(){fill(REPO_ACCESS_3,&[&l.tr("owner.access.start"),&l.tr("owner.access.add_user"),&l.tr("owner.access.in_forge")])}
    else{fill(REPO_ACCESS_2,&[&csrf(c.session.csrf),repo.slug.0,&l.tr("owner.access.user"),&l.tr("owner.access.choose_user"),&names,
        &l.tr("owner.access.level"),&l.tr("owner.access.viewer"),&l.tr("owner.access.contributor"),&l.tr("owner.access.save")])};
    let panel=fill(REPO_ACCESS_4,&[&l.tr("owner.access.title"),&count.to_string(),&l.tr("owner.access.rules"),
        &l.tr("owner.access.effects"),&listing,&controls]);
    let title=l.tr("repo.settings_title");
    let body=format!(r#"<header class="page-heading repo-page-heading settings"><div class="repo-heading-row"><h1 dir="auto">{title}</h1></div><p class="lede">{}</p></header>{panel}"#,l.tr("owner.repo.lede"));
    Ok(document(l,l.text("repo.settings_title"),&shell(c,Active::Repos,Some(RepoChrome{active:RepoTab::Settings,..repo}),&body)))
}
fn role_options(l:Locale,selected:Role)->String{
    [Role::Reader,Role::Writer].iter().map(|r|fill(ROLE_OPTIONS_0,&[r.code(),if *r==selected{" selected"}else{""},&r.label(l)])).collect()
}
pub fn accounts(c:Chrome<'_>,users:&[Account<'_>])->Result<String,Denial>{
    if c.session.actor.role!=Role::Owner{return Err(Denial::NotOwner)}
    let l=c.locale;let mut rows=String::new();
    for &a in users {
        let name=escape(a.name);
        let control=if a.role==Role::Owner {fill(SETTINGS_1,&[&a.role.label(l)])}else{
            fill(SETTINGS_0,&[&csrf(c.session.csrf),&name,&l.named("owner.accounts.role_named","{username}",a.name),
                &role_options(l,a.role),&l.named("owner.accounts.save_role_named","{username}",a.name),&l.tr("owner.accounts.save")])
        };
        rows.push_str(&fill(SETTINGS_2,&[&name,&control]));
    }
    let listing=if rows.is_empty(){empty(l,"users","owner.accounts.empty","owner.accounts.empty_hint")}else{list("member-list",&rows)};
    let body=fill(SETTINGS_3,&[&l.tr("nav.access"),&l.tr("owner.accounts.lede"),&l.tr("owner.accounts.users"),&users.len().to_string(),
        &listing,&l.tr("owner.accounts.new"),&l.tr("owner.accounts.rules"),&l.tr("owner.accounts.each_repo"),&csrf(c.session.csrf),
        &l.tr("login.username"),&l.tr("owner.accounts.username_rule"),&l.tr("login.password"),&l.tr("owner.accounts.role"),
        &role_options(l,Role::Reader),&icon("plus"),&l.tr("owner.accounts.add")]);
    Ok(document(l,l.text("nav.access"),&shell(c,Active::Settings,None,&body)))
}
#[derive(Clone,Copy)]enum IssueScope{Both,Read,Write}
fn issue_form(c:Chrome<'_>,repos:&[Slug<'_>],scope:IssueScope)->String{
    let l=c.locale;
    let options=repos.iter().map(|slug|fill(ISSUE_FORM_0,&[slug.0,slug.0])).collect::<String>();
    let (layout,field,key)=match scope {
        IssueScope::Both=>("",fill(ISSUE_FORM_1,&[&l.tr("owner.pat.access"),&l.tr("owner.pat.read"),&l.tr("owner.pat.write")]),"owner.pat.issue"),
        IssueScope::Read=>(" scoped",fill(ISSUE_FORM_2,&["read"]),"owner.pat.issue_read"),
        IssueScope::Write=>(" scoped",fill(ISSUE_FORM_2,&["write"]),"owner.pat.issue_write"),
    };
    fill(ISSUE_FORM_3,&[layout,&csrf(c.session.csrf),&l.tr("nav.repository"),&l.tr("owner.pat.choose_repo"),&options,&field,
        &l.tr("owner.pat.days"),&l.tr("owner.pat.label"),&icon("plus"),&l.tr(key)])
}
fn token_issue(c:Chrome<'_>,writable:&[Slug<'_>])->String {
    let l=c.locale;
    if c.visible_repos.is_empty(){return fill(TOKEN_ISSUE_0,&[&l.tr("owner.pat.no_repos")])}
    let allowed:Vec<_>=if c.session.actor.role==Role::Reader{vec![]}else{
        c.visible_repos.iter().copied().filter(|s|writable.contains(s)).collect()};
    if allowed.len()==c.visible_repos.len(){return issue_form(c,c.visible_repos,IssueScope::Both)}
    let read=issue_form(c,c.visible_repos,IssueScope::Read);
    if allowed.is_empty(){return read}
    fill(TOKEN_ISSUE_1,&[&read,&icon("key"),&l.tr("owner.pat.write_token"),&icon("down"),&l.tr("owner.pat.write_repos"),
        &issue_form(c,&allowed,IssueScope::Write)])
}
fn stamp(unix:i64)->Option<(String,String)> {
    // UTC Gregorian decomposition. Restrict datetime to the old formatter's
    // valid 0001..9999 range; both errors and bounds are deterministic.
    if !(-62_135_596_800..=253_402_300_799).contains(&unix){return None}
    let s=unix.rem_euclid(86_400);let h=s/3600;let m=s/60%60;let secs=s%60;
    let a=unix.div_euclid(86_400)+719_468;let era=a.div_euclid(146_097);
    let doe=a-era*146_097;let yoe=(doe-doe/1460+doe/36_524-doe/146_096)/365;
    let mut y=yoe+era*400;let doy=doe-(365*yoe+yoe/4-yoe/100);let mp=(5*doy+2)/153;
    let d=doy-(153*mp+2)/5+1;let month=mp+if mp<10{3}else{-9};if month<=2{y+=1;}
    Some((format!("{y:04}-{month:02}-{d:02}T{h:02}:{m:02}:{secs:02}+00:00"),format!("{d:02}.{month:02}.{y:04}, {h:02}:{m:02}")))
}
fn expiry(l:Locale,until:i64,now:i64)->String{
    let Some((date,label))=stamp(until) else{return l.tr("owner.pat.expiry_missing")};
    let badge=if until<=now{fill(EXPIRY_0,&[&l.tr("owner.pat.expired")])}else{String::new()};
    fill(EXPIRY_1,&[&date,&label,&badge])
}
/// Personal token rows must already belong to this session. The renderer does
/// not query or mint tokens. Supply issued only on the confirmed POST response.
pub fn tokens(c:Chrome<'_>,personal:&[Pat<'_>],writable:&[Slug<'_>],now:i64,issued:Option<IssuedPat<'_>>)->String{
    let l=c.locale;let mut rows=String::new();
    for row in personal {
        let label=if row.label.is_empty(){l.text("owner.pat.no_label")}else{row.label};
        rows.push_str(&fill(TOKENS_0,&[&escape(label),row.slug.0,&l.tr(row.scope.key()),&l.tr("owner.pat.until"),
            &expiry(l,row.expires_at,now),&csrf(c.session.csrf),row.id.as_str(),
            &l.named("owner.pat.revoke_named","{label}",label),&l.tr("owner.access.revoke")]));
    }
    let listing=if rows.is_empty(){empty(l,"key","owner.pat.empty","owner.pat.empty_hint")}else{list("token-list",&rows)};
    let reveal=issued.filter(|v|!v.0.is_empty()).map_or_else(String::new,|raw|fill(TOKEN_REVEAL_0,&[
        &l.tr("owner.pat.created"),&icon("key"),&l.tr("owner.pat.copy"),&escape(raw.0),&l.tr("owner.pat.keep"),&l.tr("owner.pat.back")]));
    let body=fill(TOKENS_1,&[&l.tr("nav.tokens"),&l.tr("owner.pat.lede"),&reveal,&l.tr("owner.pat.mine"),&personal.len().to_string(),&listing,
        &l.tr("owner.pat.issue"),&l.tr("owner.pat.issue_note"),&token_issue(c,writable)]);
    document(l,l.text("nav.tokens"),&shell(c,Active::Tokens,None,&body))
}
