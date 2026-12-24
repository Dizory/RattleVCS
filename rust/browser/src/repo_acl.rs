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
impl Account{
 fn effective(&self)->&str{
  match (self.role.as_str(),self.grant.as_str()){
   ("owner",_)=>"owner",(_,"none")=>"none",("writer","contributor")=>"contributor",_=>"viewer",
  }
 }
}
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

fn render(l:browser_discussion::Words,b:&str,v:&View,nonce:&str)->String{
 let title=l.t("Доступ к репозиторию","Repository access");
 let mut s=format!("<!doctype html><html lang=\"{}\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><main><h1>{}</h1>",
              if l.ru{"ru"}else{"en"},title,title);
 s.push_str(l.t("<p>Владелец всегда сохраняет все права. Роль «читатель» ограничивает доступ чтением.</p>",
                "<p>Owners retain access. A global reader always remains read-only.</p>"));
 s.push_str(&format!("<form id=\"repo-acl\" method=\"post\" action=\"{}/set\">",b));
 browser_issue::hidden(&mut s,&v.who.csrf);
 s.push_str("<input type=\"hidden\" name=\"nonce\" value=\"");s.push_str(nonce);s.push_str("\">");
 s.push_str(l.t("<label>Пользователь ","<label>Account "));
 s.push_str("<select name=\"username\" required><option value=\"\"></option>");
 for x in &v.accounts{
  if x.role=="owner"{continue}
  s.push_str("<option value=\"");s.push_str(&x.name);s.push_str("\">");s.push_str(&x.name);s.push_str("</option>");
 }
 s.push_str("</select></label>");
 s.push_str(l.t("<label>Право ","<label>Grant "));
 s.push_str(l.t("<select name=\"level\"><option value=\"viewer\">Чтение</option><option value=\"contributor\">Участник</option><option value=\"none\">Отозвать доступ</option></select></label>",
                "<select name=\"level\"><option value=\"viewer\">Viewer</option><option value=\"contributor\">Contributor</option><option value=\"none\">Remove access</option></select></label>"));
 s.push_str(l.t("<button>Сохранить</button></form>","<button>Save access</button></form>"));
 s.push_str(l.t("<h2>Доступ</h2><table><thead><tr><th>Пользователь</th><th>Грант</th><th>Итог</th></tr></thead><tbody>",
                "<h2>Access</h2><table><thead><tr><th>Account</th><th>Grant</th><th>Effective access</th></tr></thead><tbody>"));
 for a in &v.accounts{
  // Username, stored grant and role already passed exact ASCII allowlists.
  if a.role!="owner"&&a.grant=="none"{continue}
  s.push_str("<tr><th scope=\"row\">");s.push_str(&a.name);s.push_str("</th><td>");
  s.push_str(&a.grant);s.push_str("</td><td>");s.push_str(a.effective());s.push_str("</td></tr>");
 }
 s.push_str("</tbody></table>");s.push_str(&release_status::card(l.ru));s.push_str("</main></html>");s
}
#[allow(clippy::too_many_arguments)]
pub fn route(stream:&mut TcpStream,initial:Vec<u8>,f:&volume::Fence,slug:&str,pending:&mut Pending,method:&str,path:&str,origin:Option<&str>,site:Option<&str>,mode:Option<&str>,dest:Option<&str>,ct:Option<&str>,len:Option<&str>,cookies:&[&str])->Reply{
 let b=format!("/r/{}/settings",slug);
 let read=match path.strip_prefix(b.as_str()){Some("")=>true,Some("/set")=>false,_=>return not_found()};
 if (read&&method!="GET")||(!read&&method!="POST"){return method_denied()}
 let l=browser_discussion::locale(cookies);
 if mode!=Some("navigate")||dest!=Some("document")||
   (if read{!matches!(site,Some("none")|Some("same-origin"))}else{origin.is_none()||site!=Some("same-origin")}){return untrusted()}
 if f.live().is_none(){return unavailable()}
 let d=match human_auth::cookie(cookies){Some(Some(d))=>d,Some(None)=>return browser_denied_lang(l),None=>return bad_head()};
 if read{
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
  let approved=match snapshot(f,slug,&d){Some(Some(v))=>v,Some(None)=>return browser_denied_lang(l),None=>return unavailable()};
  let Some(nonce)=pending.mint(slug,&d,&approved.snapshot) else{return unavailable()};
  let html=render(l,&b,&approved,nonce);if html.len()>MAX_VIEW{return unavailable()}
  return match snapshot(f,slug,&d){Some(Some(v)) if v==approved=>(200,html),
    Some(Some(_))=>answer(409,l.t("Обновите страницу.","Reload this page.")),
    Some(None)=>browser_denied_lang(l),None=>unavailable()}
 }
 if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
 let Some(n)=len.and_then(|s|if !s.is_empty()&&s.len()<=5&&s.bytes().all(|c|c.is_ascii_digit()){s.parse::<usize>().ok()}else{None}) else{return bad_head()};
 if n>MAX_FORM{return answer(413,l.t("Форма слишком большая.","Form too large."))}
 let Some(raw)=input_body(stream,initial,n) else{return bad_head()};
 let Some(request)=form(&raw) else{return bad_view()};
 match apply(f,slug,&d,request,pending){
  Result::Success=>(303,b),
  Result::Denied=>browser_denied_lang(l),
  Result::Conflict=>answer(409,l.t("Права изменились. Обновите форму.","Access changed. Reload the form.")),
  Result::Unavailable=>answer(503,l.t("Проверьте текущий доступ перед повтором.","Check current access before retrying.")),
 }
}
