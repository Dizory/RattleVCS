// SPDX-License-Identifier: MIT
//! Owner-only human viewer/contributor management for the one enrolled repo.
use super::*;
use Val::Text as T;
use human_auth::Ticket;

const MAX_ACCOUNTS:usize=512;
const MAX_VIEW:usize=120*1024;
const MAX_FORM:usize=8192;
const MAX_RECEIPTS:usize=64;
const AGE:Duration=Duration::from_secs(180);
const ACCOUNTS:&[u8]=b"SELECT u.username,u.role,g.level FROM main.users AS u LEFT JOIN main.repo_grants AS g ON g.username=u.username AND g.slug=?1 ORDER BY u.username LIMIT 513\0";
const SAVE:&[u8]=b"INSERT INTO main.repo_grants(slug,username,level) VALUES(?1,?2,?3) ON CONFLICT(slug,username) DO UPDATE SET level=excluded.level\0";
const REMOVE:&[u8]=b"DELETE FROM main.repo_grants WHERE slug=?1 AND username=?2\0";
const TOKENS:&[u8]=b"DELETE FROM main.personal_tokens WHERE slug=?1 AND username=?2\0";
const WRITE_TOKENS:&[u8]=b"DELETE FROM main.personal_tokens WHERE slug=?1 AND username=?2 AND scope='write'\0";

#[derive(PartialEq,Eq)]
struct Account{name:String,role:String,grant:String}
#[derive(PartialEq,Eq)]
struct View{who:browser_issue::Account,accounts:Vec<Account>,snapshot:[u8;32]}
struct Permit{slug:String,session:[u8;32],snapshot:[u8;32],nonce:Ticket,expiry:Instant}
pub struct Pending(std::collections::VecDeque<Permit>);

impl Pending{
 pub fn new()->Self{Self(std::collections::VecDeque::new())}
 fn mint(&mut self,slug:&str,d:&[u8;32],s:&[u8;32])->Option<&str>{
  let now=Instant::now();
  self.0.retain(|p|p.expiry>now);
  while self.0.len()>=MAX_RECEIPTS{self.0.pop_front();}
  self.0.push_back(Permit{slug:slug.to_owned(),session:*d,snapshot:*s,nonce:human_auth::new_ticket()?,expiry:now+AGE});
  Some(self.0.back()?.nonce.text())
 }
 fn take(&mut self,slug:&str,d:&[u8;32],nonce:&str)->Option<[u8;32]>{
  let now=Instant::now();self.0.retain(|p|p.expiry>now);
  let index=self.0.iter().position(|p|p.slug==slug&&ct(&p.session,d)&&ct(p.nonce.text().as_bytes(),nonce.as_bytes()))?;
  Some(self.0.remove(index)?.snapshot)
 }
}
fn ct(a:&[u8],b:&[u8])->bool{a.len()==b.len()&&(unsafe{CRYPTO_memcmp(a.as_ptr(),b.as_ptr(),a.len())})==0}
fn name(s:&str)->bool{
 let a=s.as_bytes();!a.is_empty()&&a.len()<=32&&a[0].is_ascii_lowercase()&&
 a.iter().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||matches!(b,b'-'|b'_'|b'.'))
}
fn token(s:&str)->bool{s.len()==43&&s.bytes().all(alnum)}
fn owner(db:&Db,slug:&str,d:&[u8;32])->Option<Option<browser_issue::Account>>{
 Some(browser_issue::principal(db,slug,d)?.filter(|a|a.access==3))
}
fn account_rows(db:&Db,slug:&str)->Option<(Vec<Account>,[u8;32])>{
 let s=db.bound(ACCOUNTS,&[T(slug)],true)?;
 let mut rows:Vec<Account>=Vec::new();
 let mut canonical=Vec::new();
 loop{
  let rc=unsafe{sqlite3_step(s.0)};
  if rc==SQLITE_DONE{break}
  if rc!=SQLITE_ROW||rows.len()>=MAX_ACCOUNTS{return None}
  let id=browser_issue::text(s.0,0,32)?;
  let role=browser_issue::text(s.0,1,6)?;
  let grant=if unsafe{sqlite3_column_type(s.0,2)}==5{"none".to_string()}else{browser_issue::text(s.0,2,11)?};
  if !name(&id)||!matches!(role.as_str(),"owner"|"writer"|"reader")||!matches!(grant.as_str(),"none"|"viewer"|"contributor")||
     rows.last().is_some_and(|a|a.name>=id){return None}
  for v in [&id,&role,&grant]{canonical.extend_from_slice(v.as_bytes());canonical.push(0);}
  rows.push(Account{name:id,role,grant});
 }
 s.finish()?;Some((rows,sha(&canonical)?))
}
fn snapshot(f:&volume::Fence,slug:&str,d:&[u8;32])->Option<Option<View>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let Some(who)=owner(&db,slug,d)? else{human_auth::finish(f,db)?;return Some(None)};
 let (accounts,snapshot)=account_rows(&db,slug)?;
 human_auth::finish(f,db)?;
 Some(Some(View{who,accounts,snapshot}))
}
struct Form{csrf:String,nonce:String,user:String,level:String}
fn form(raw:&[u8])->Option<Form>{
 let mut csrf=None;let mut nonce=None;let mut user=None;let mut level=None;
 for p in raw.split(|b|*b==b'&'){
  let n=p.iter().position(|b|*b==b'=')?;let v=&p[n+1..];
  match &p[..n]{
   b"csrf" if csrf.is_none()=>csrf=Some(browser_issue::unquote(v,43)?),
   b"nonce" if nonce.is_none()=>nonce=Some(browser_issue::unquote(v,43)?),
   b"username" if user.is_none()=>user=Some(browser_issue::unquote(v,32)?),
   b"level" if level.is_none()=>level=Some(browser_issue::unquote(v,11)?),
   _=>return None,
  }
 }
 let (csrf,nonce,user,level)=(csrf?,nonce?,user?,level?);
 if !token(&csrf)||!token(&nonce)||!name(&user)||!matches!(level.as_str(),"none"|"viewer"|"contributor"){return None}
 Some(Form{csrf,nonce,user,level})
}
enum Result{Success,Denied,Conflict,Unavailable}
fn apply(f:&volume::Fence,slug:&str,d:&[u8;32],form:Form,pending:&mut Pending)->Result{
 (||{
  let db=Db::open(f,true)?;
  // Same SQLite writer reservation used before consulting current owner,
  // its CSRF/revision, target identity and exact scoped grant snapshot.
  db.check_schema(f,true)?;
  let Some(actor)=owner(&db,slug,d)?.filter(|x|ct(x.csrf.as_bytes(),form.csrf.as_bytes()))
     else{return Some(Result::Denied)};
  let Some(pinned)=pending.take(slug,d,&form.nonce) else{return Some(Result::Conflict)};
  let (accounts,current)=account_rows(&db,slug)?;
  if !ct(&pinned,&current){return Some(Result::Conflict)}
  let Some(who)=accounts.iter().find(|a|a.name==form.user) else{return Some(Result::Conflict)};
  if who.role=="owner"||actor.name==who.name{return Some(Result::Denied)}
  if form.level=="none"{
   db.exec(REMOVE,&[T(slug),T(&who.name)])?;
   db.exec(TOKENS,&[T(slug),T(&who.name)])?;
  }else{
   db.exec(SAVE,&[T(slug),T(&who.name),T(&form.level)])?;
   if form.level=="viewer"{db.exec(WRITE_TOKENS,&[T(slug),T(&who.name)])?;}
  }
  human_auth::check_pages(&db)?;
  human_auth::finish(f,db)?;
  Some(Result::Success)
 })().unwrap_or(Result::Unavailable)
}

fn render(
    l: browser_discussion::Words,
    slug: &str,
    v: &View,
    nonce: &str,
    page: usize,
    conflict: bool,
) -> Option<String> {
    let tokens = format!("<p><a class=\"button button-neutral\" href=\"/r/{slug}/tokens\">{}</a></p>",
        l.t("Токены Git этого репозитория", "Git tokens for this repository"));
    let slug = rv_ui::Slug::from_catalog(slug)?;
    let visible = [slug];
    let mut c = accounts::chrome(l, &v.who, &visible)?;
    if conflict {
        c.notice = Some(rv_ui::Notice {
            text: l.t(
                "Форма устарела. Проверьте текущие права и повторите действие.",
                "This form has expired. Check current access and try again.",
            ),
            russian_fallback: false,
        });
    }
    let repo = rv_ui::RepoChrome {
        slug,
        active: rv_ui::RepoTab::Settings,
        branch: None,
        detail: false,
        features: rv_ui::RepoFeatures {
            admin: true,
            search: true,
            discussions: true,
            ..Default::default()
        },
    };
    let mut users = Vec::new();
    let mut grants = Vec::new();
    for row in &v.accounts {
        let user = rv_ui::Account {
            name: &row.name,
            role: accounts::role(&row.role)?,
        };
        users.push(user);
        let grant = match row.grant.as_str() {
            "viewer" => rv_ui::Grant::Viewer,
            "contributor" => rv_ui::Grant::Contributor,
            "none" => continue,
            _ => return None,
        };
        grants.push(rv_ui::RepositoryGrant { user, grant });
    }
    let forms = rv_ui::members::AccessForms { nonce, page };
    let mut html = rv_ui::members::repository_access(c, repo, &users, &grants, Some(forms)).ok()?;
    // The local release checker is part of this server, not the renderer.
    let end = html.rfind("</main>")?;
    html.insert_str(end, &release_status::card(l.ru));
    html.insert_str(end, &tokens);
    Some(html)
}
fn show(
    f: &volume::Fence,
    slug: &str,
    session: &[u8; 32],
    l: browser_discussion::Words,
    pending: &mut Pending,
    number: usize,
    conflict: bool,
) -> Reply {
    let approved = match snapshot(f, slug, session) {
        Some(Some(v)) => v,
        Some(None) => return browser_denied_lang(l),
        None => return unavailable(),
    };
    let total = approved
        .accounts
        .iter()
        .filter(|a| a.role != "owner" && a.grant != "none")
        .count();
    if number > 1 && (number - 1) * rv_ui::members::PAGE_SIZE >= total {
        return not_found();
    }
    let Some(nonce) = pending.mint(slug, session, &approved.snapshot) else {
        return unavailable();
    };
    let Some(html) = render(l, slug, &approved, nonce, number, conflict) else {
        return unavailable();
    };
    if html.len() > MAX_VIEW {
        return unavailable();
    }
    match snapshot(f, slug, session) {
        Some(Some(v)) if v == approved => (if conflict { 409 } else { 200 }, html),
        Some(Some(_)) => answer(409, l.t("Обновите страницу.", "Reload the page.")),
        Some(None) => browser_denied_lang(l),
        None => unavailable(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn route(
    stream: &mut TcpStream,
    initial: Vec<u8>,
    f: &volume::Fence,
    slug: &str,
    pending: &mut Pending,
    method: &str,
    path: &str,
    origin: Option<&str>,
    site: Option<&str>,
    mode: Option<&str>,
    dest: Option<&str>,
    ct: Option<&str>,
    len: Option<&str>,
    cookies: &[&str],
) -> Reply {
    let b = format!("/r/{}/settings", slug);
    let page = owned_fd::settings_page(path);
    let read = match path.strip_prefix(b.as_str()) {
        Some("/set") => false,
        Some(_) if page.is_some() => true,
        _ => return not_found(),
    };
    if (read && method != "GET") || (!read && method != "POST") {
        return method_denied();
    }
    let l = browser_discussion::locale(cookies);
    if mode != Some("navigate")
        || dest != Some("document")
        || (if read {
            !matches!(site, Some("none") | Some("same-origin"))
        } else {
            origin.is_none() || site != Some("same-origin")
        })
    {
        return untrusted();
    }
    if f.live().is_none() {
        return unavailable();
    }
    let d = match human_auth::cookie(cookies) {
        Some(Some(d)) => d,
        Some(None) => return browser_denied_lang(l),
        None => return bad_head(),
    };
    if read {
        if !initial.is_empty() || ct.is_some() || len.is_some_and(|n| n != "0") {
            return bad_head();
        }
        let Some(number) = page else {
            return not_found();
        };
        return show(f, slug, &d, l, pending, number, false);
    }
    if ct != Some("application/x-www-form-urlencoded") {
        return bad_head();
    }
    let Some(n) = len.and_then(|s| {
        if !s.is_empty() && s.len() <= 5 && s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse::<usize>().ok()
        } else {
            None
        }
    }) else {
        return bad_head();
    };
    if n > MAX_FORM {
        return answer(413, l.t("Форма слишком большая.", "Form too large."));
    }
    let Some(raw) = input_body(stream, initial, n) else {
        return bad_head();
    };
    let Some(request) = form(&raw) else {
        return bad_view();
    };
    match apply(f, slug, &d, request, pending) {
        Result::Success => (303, b),
        Result::Denied => browser_denied_lang(l),
        Result::Conflict => show(f, slug, &d, l, pending, 1, true),
        Result::Unavailable => answer(
            503,
            l.t(
                "Проверьте текущий доступ перед повтором.",
                "Check current access before retrying.",
            ),
        ),
    }
}
