// SPDX-License-Identifier: MIT
//! Enrolled-repository PAT operations using the current repository grant.
use super::*;
use human_auth::Ticket;
use Val::{Blob as B,Num as N,Text as T};

const REPO_ROWS:&[u8]=b"SELECT id,scope,label,created_at,expires_at FROM main.personal_tokens WHERE username=?1 AND slug=?2 ORDER BY created_at DESC,id LIMIT 33\0";
const PRUNE:&[u8]=b"DELETE FROM main.personal_tokens WHERE username=?1 AND slug=?2 AND expires_at<=?3\0";
const COUNT:&[u8]=b"SELECT count(*) FROM main.personal_tokens WHERE username=?1 AND expires_at>?2\0";
const INSERT:&[u8]=b"INSERT INTO main.personal_tokens(id,username,slug,digest,scope,label,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)\0";
const REVOKE:&[u8]=b"DELETE FROM main.personal_tokens WHERE username=?1 AND slug=?2 AND id=?3\0";
const MAX_ROWS:usize=32;
const MAX_FORM:usize=8192;
const MAX_RECEIPTS:usize=64;
pub(super) const CLEAR_JS:&str=r#"addEventListener("pagehide",()=>document.getElementById("pat-secret")?.remove());"#;
pub const NO_REPLAY_CSP:&str="sha256-w0oTB4ubj8XxtrdlULQKSMTnIvL920n5N2E3YEKHSZ4=";
const RECEIPT_TTL:Duration=Duration::from_secs(180);
// The prefix includes a fixed exact relative return route after the secret;
// use a separate suffix so labels and IDs never enter the one-time page.
pub struct Receipt{pub intro:String,pub prefix:&'static str,pub secret:Ticket,pub outro:String}
struct Permit{slug:String,digest:[u8;32],request:Ticket,expires:Instant}
pub struct Permits{data:std::collections::VecDeque<Permit>}
impl Permits{
 pub fn new()->Self{Self{data:std::collections::VecDeque::new()}}
 fn mint(&mut self,slug:&str,digest:&[u8;32])->Option<&str>{
  let now=Instant::now();self.data.retain(|p|p.expires>now);
  // A second tab may hold a different receipt; cap storage regardless of actor.
  while self.data.len()>=MAX_RECEIPTS{self.data.pop_front();}
  let request=human_auth::new_ticket()?;
  self.data.push_back(Permit{slug:slug.to_owned(),digest:*digest,request,expires:now+RECEIPT_TTL});
  Some(self.data.back()?.request.text())
 }
 fn consume(&mut self,slug:&str,digest:&[u8;32],raw:&str)->bool{
  if !tok(raw,43){return false}
  let now=Instant::now();self.data.retain(|p|p.expires>now);
  let found=self.data.iter().position(|p|p.slug==slug&&eq(&p.digest,digest)&&eq(p.request.text().as_bytes(),raw.as_bytes()));
  found.and_then(|i|self.data.remove(i)).is_some()
 }
}
fn eq(a:&[u8],b:&[u8])->bool{a.len()==b.len()&&(unsafe{CRYPTO_memcmp(a.as_ptr(),b.as_ptr(),a.len())})==0}
fn tok(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(alnum)}
fn label(s:&str)->bool{
 let n=s.chars().count();
 n>=1&&n<=80&&!s.chars().all(char::is_whitespace)&&s.chars().all(pat_label::allowed)
}
#[derive(PartialEq,Eq)]
struct Row{id:String,scope:String,label:String,created:i64,expires:i64}
#[derive(PartialEq,Eq)]
struct View{account:browser_issue::Account,rows:Vec<Row>}
fn token_actor(f:&volume::Fence,db:&Db,slug:&str,d:&[u8;32])->Option<Option<browser_issue::Account>>{
 let live=f.maintenance().is_some_and(|h|h.active_member(slug));
 Some(browser_issue::principal(db,slug,d)?.filter(|x|live||x.access==3))
}
fn view(f:&volume::Fence,slug:&str,d:&[u8;32])->Option<Option<View>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let Some(account)=token_actor(f,&db,slug,d)? else{human_auth::finish(f,db)?;return Some(None)};
 let query=db.bound(REPO_ROWS,&[T(&account.name),T(slug)],true)?;
 let mut rows=Vec::new();
 loop{
  let rc=unsafe{sqlite3_step(query.0)};
  if rc==SQLITE_DONE{break}
  if rc!=SQLITE_ROW||rows.len()>=MAX_ROWS||unsafe{sqlite3_column_type(query.0,3)}!=SQLITE_INTEGER||
      unsafe{sqlite3_column_type(query.0,4)}!=SQLITE_INTEGER{return None}
  let id=browser_issue::text(query.0,0,22)?;
  let scope=browser_issue::text(query.0,1,5)?;
  let label_text=browser_issue::text(query.0,2,320)?;
  let created=unsafe{sqlite3_column_int64(query.0,3)};let expires=unsafe{sqlite3_column_int64(query.0,4)};
  if !tok(&id,22)||!matches!(scope.as_str(),"read"|"write")||!label(&label_text)||created<0||expires<=created{return None}
  rows.push(Row{id,scope,label:label_text,created,expires});
 }
 query.finish()?;
 human_auth::finish(f,db)?;Some(Some(View{account,rows}))
}
fn current_actor(f:&volume::Fence,slug:&str,d:&[u8;32],csrf:&str,write:bool)->Option<bool>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let pass=token_actor(f,&db,slug,d)?.is_some_and(|p|(!write||p.access>=2)&&eq(p.csrf.as_bytes(),csrf.as_bytes()));
 human_auth::finish(f,db)?;Some(pass)
}
enum Form{Issue{csrf:String,request:String,scope:String,days:i64,label:String},Revoke{csrf:String,id:String}}
fn decode(raw:&[u8],create:bool)->Option<Form>{
 let mut csrf=None;let mut request=None;let mut scope=None;let mut days=None;let mut name=None;let mut id=None;
 for pair in raw.split(|b|*b==b'&'){
  let at=pair.iter().position(|b|*b==b'=')?;let e=&pair[at+1..];
  match &pair[..at]{
   b"csrf" if csrf.is_none()=>csrf=Some(browser_issue::unquote(e,43)?),
   b"nonce" if create&&request.is_none()=>request=Some(browser_issue::unquote(e,43)?),
   b"scope" if create&&scope.is_none()=>scope=Some(browser_issue::unquote(e,5)?),
   b"days" if create&&days.is_none()=>days=Some(browser_issue::unquote(e,2)?),
   b"label" if create&&name.is_none()=>name=Some(browser_issue::unquote(e,320)?),
   b"id" if !create&&id.is_none()=>id=Some(browser_issue::unquote(e,22)?),
   _=>return None,
  }
 }
 let csrf=csrf?;if !tok(&csrf,43){return None}
 if !create{let id=id?;if !tok(&id,22){return None}return Some(Form::Revoke{csrf,id})}
 let request=request?;let scope=scope?;let days=days?;let name=name?;
 if !tok(&request,43)||!matches!(scope.as_str(),"read"|"write")||days.starts_with('0')||
  !days.bytes().all(|b|b.is_ascii_digit())||!label(&name){return None}
 let days=days.parse::<i64>().ok()?;if !(1..=90).contains(&days){return None}
 Some(Form::Issue{csrf,request,scope,days,label:name})
}
enum Action{Issued(Ticket),Revoked,Denied,Conflict,Unavailable}
fn apply(f:&volume::Fence,slug:&str,d:&[u8;32],input:Form,pending:&mut Permits)->Action{
 let result=(||{
  let archived=matches!(&input,Form::Issue{scope,..} if scope=="write")
   &&workspace::repository_archive::read(f,slug)?.archived;
  let db=Db::open(f,true)?;db.check_schema(f,true)?;
  let csrf=match &input{Form::Issue{csrf,..}|Form::Revoke{csrf,..}=>csrf};
  let Some(actor)=token_actor(f,&db,slug,d)?.filter(|a|eq(a.csrf.as_bytes(),csrf.as_bytes())) else{return Some(Action::Denied)};
  match input{
   Form::Revoke{id,..}=>{
    db.exec(REVOKE,&[T(&actor.name),T(slug),T(&id)])?;
    human_auth::finish(f,db)?;Some(Action::Revoked)
   },
   Form::Issue{csrf,request,scope,days,label}=>{
    let write=scope=="write";
    if write&&(actor.access<2||archived){return Some(Action::Denied)}
    if !pending.consume(slug,d,&request){return Some(Action::Conflict)}
    let now=human_auth::now()?;
    // Profile stays scoped to this repository. Expired rows elsewhere need
    // not be pruned to evaluate the same .29 non-expired per-account cap.
    if db.number(COUNT,&[T(&actor.name),N(now)])?>=MAX_ROWS as i64{return Some(Action::Conflict)}
    db.exec(PRUNE,&[T(&actor.name),T(slug),N(now)])?;
    let id=human_auth::pat_id()?;let secret=human_auth::new_ticket()?;
    let witness=human_auth::pat_digest(&secret)?;
    db.exec(INSERT,&[T(&id),T(&actor.name),T(slug),B(&witness),T(&scope),T(&label),N(now),N(now.checked_add(days.checked_mul(86400)?)?)])?;
    human_auth::check_pages(&db)?;
    human_auth::finish(f,db)?;
    // Do not produce one-time plaintext if the live session no longer
    // matches after commit. Listing/revocation are the only recovery path.
    if current_actor(f,slug,d,&csrf,write)?{Some(Action::Issued(secret))}else{Some(Action::Denied)}
   },
  }
 })();
 result.unwrap_or(Action::Unavailable)
}
fn start(l:browser_discussion::Words)->String{
 maintenance_pages::start(l,l.t("Токены Git","Git tokens"))
}
fn page(l:browser_discussion::Words,b:&str,v:&View,nonce:&str,archived:bool)->String{
 let mut s=start(l);
 s.push_str(l.t("<h1>Токены Git этого репозитория</h1>","<h1>Git tokens for this repository</h1>"));
 s.push_str(&format!("<form id=\"pat-issue\" method=\"post\" action=\"{}/issue\">",b));
 browser_issue::hidden(&mut s,&v.account.csrf);
 s.push_str("<input type=\"hidden\" name=\"nonce\" value=\"");s.push_str(nonce);s.push_str("\">");
 s.push_str(l.t("<label>Название ","<label>Label "));
 s.push_str("<input name=\"label\" maxlength=\"80\" required></label>");
 s.push_str(l.t("<label>Права ","<label>Scope "));
 s.push_str(l.t("<select name=\"scope\"><option value=\"read\">Чтение</option>","<select name=\"scope\"><option value=\"read\">Read</option>"));
 if v.account.access>=2&&!archived{s.push_str(l.t("<option value=\"write\">Запись</option>","<option value=\"write\">Write</option>"));}
 s.push_str("</select></label>");
 s.push_str(l.t("<label>Срок (дней) ","<label>Lifetime (days) "));
 s.push_str("<input type=\"number\" name=\"days\" min=\"1\" max=\"90\" value=\"7\" required></label>");
 s.push_str(l.t("<button>Выдать токен Git</button></form><h2>Мои токены этого репозитория</h2>",
                "<button>Issue Git token</button></form><h2>My tokens for this repository</h2>"));
 for r in &v.rows{
  s.push_str("<article class=\"pat\"><h3>");browser_issue::safe(&mut s,&r.label);
  s.push_str("</h3><p>");s.push_str(r.scope.as_str());s.push_str(l.t(" · истекает (Unix): "," · expires (Unix): "));
  s.push_str(&r.expires.to_string());s.push_str("</p>");
  s.push_str(&format!("<form method=\"post\" action=\"{}/revoke\">",b));
  browser_issue::hidden(&mut s,&v.account.csrf);
  s.push_str("<input type=\"hidden\" name=\"id\" value=\"");s.push_str(&r.id);s.push_str("\">");
  s.push_str(l.t("<button>Отозвать</button></form></article>","<button>Revoke</button></form></article>"));
 }
 maintenance_pages::end(&mut s);s
}
fn just_issued(l:browser_discussion::Words,base:&str,secret:Ticket)->Receipt{
 let mut intro=start(l);
 intro.push_str(l.t("<h1>Токен Git выдан</h1><p>Скопируйте: это единственный показ.</p><p><code id=\"pat-secret\">",
                     "<h1>Git token issued</h1><p>Copy it now. It is shown only once.</p><p><code id=\"pat-secret\">"));
 let mut outro=format!("</code></p><p><a href=\"{}\">{}</a></p><script>{}</script>",
  base,l.t("К списку токенов","Back to the token list"),CLEAR_JS);
 maintenance_pages::end(&mut outro);
 Receipt{intro,prefix:"rvp_",secret,outro}
}

pub(super) fn index(f:&volume::Fence,cookies:&[&str])->Reply{
 let l=browser_discussion::locale(cookies);
 let d=match human_auth::cookie(cookies){Some(Some(v))=>v,Some(None)=>return answer(303,"/login"),None=>return bad_head()};
 let listed=(||{
  let h=f.maintenance()?;
  let db=Db::open(f,false)?;db.check_schema(f,false)?;
  let rows=repo_create::registered(&db)?;repo_create::census(h,&rows,None,false)?;
  let mut visible=Vec::new();
  for slug in rows{
   if h.active_member(&slug)&&token_actor(f,&db,&slug,&d)?.is_some(){visible.push(slug);}
  }
  human_auth::finish(f,db)?;
  Some(visible)
 })();
 let Some(rows)=listed else{return unavailable()};
 match human_auth::live_session(f,&d){Some(Some(_))=>{},Some(None)=>return answer(303,"/login"),None=>return unavailable()}
 let mut html=start(l);
 html.push_str(l.t("<h1>Токены Git</h1><p>Выберите репозиторий.</p>","<h1>Git tokens</h1><p>Choose a repository.</p>"));
 html.push_str("<ul class=\"panel Box\">");
 for slug in rows{html.push_str(&format!("<li class=\"Box-row\"><a href=\"/r/{slug}/tokens\">{slug}</a></li>"));}
 html.push_str("</ul>");maintenance_pages::end(&mut html);
 (200,html)
}
#[allow(clippy::too_many_arguments)]
pub fn route(stream:&mut TcpStream,initial:Vec<u8>,f:&volume::Fence,slug:&str,pending:&mut Permits,receipt:&mut Option<Receipt>,method:&str,path:&str,origin:Option<&str>,site:Option<&str>,mode:Option<&str>,dest:Option<&str>,ct:Option<&str>,len:Option<&str>,cookies:&[&str])->Reply{
 let base=format!("/r/{}/tokens",slug);let prefix=base.as_str();
 let (read,create)=match path.strip_prefix(prefix){Some("")=>(true,false),Some("/issue")=>(false,true),Some("/revoke")=>(false,false),_=>return not_found()};
 if (read&&method!="GET")||(!read&&method!="POST"){return method_denied()}
 let l=browser_discussion::locale(cookies);
 if mode!=Some("navigate")||dest!=Some("document")||
  (if read{!matches!(site,Some("none")|Some("same-origin"))}else{origin.is_none()||site!=Some("same-origin")}){return untrusted()}
 if f.live().is_none(){return unavailable()}
 let d=match human_auth::cookie(cookies){Some(Some(d))=>d,Some(None)=>return browser_denied_lang(l),None=>return bad_head()};
 if read{
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
  let snapshot=match view(f,slug,&d){Some(Some(v))=>v,Some(None)=>return browser_denied_lang(l),None=>return unavailable()};
  let Some(nonce)=pending.mint(slug,&d) else{return unavailable()};
  let Some(archive)=workspace::repository_archive::read(f,slug)else{return unavailable()};
  let html=page(l,&base,&snapshot,nonce,archive.archived);
  return match view(f,slug,&d){Some(Some(fresh)) if fresh==snapshot=>(200,html),Some(Some(_))=>answer(409,l.t("Обновите страницу.","Reload this page.")),
   Some(None)=>browser_denied_lang(l),None=>unavailable()}
 }
 if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
 let Some(n)=len.and_then(|s|if !s.is_empty()&&s.len()<=5&&s.bytes().all(|c|c.is_ascii_digit()){s.parse::<usize>().ok()}else{None}) else{return bad_head()};
 if n>MAX_FORM{return answer(413,l.t("Форма слишком большая.","Form too large."))}
 let Some(raw)=input_body(stream,initial,n) else{return bad_head()};
 let Some(form)=decode(&raw,create) else{return bad_view()};
 match apply(f,slug,&d,form,pending){
  Action::Issued(s)=>{*receipt=Some(just_issued(l,&base,s));answer(200,"")},
  Action::Revoked=>(303,base),
  Action::Denied=>browser_denied_lang(l),
  Action::Conflict=>answer(409,l.t("Обновите форму. Проверьте число токенов перед повтором.","Reload the form. Check the token count before trying again.")),
  Action::Unavailable=>answer(503,l.t("Проверьте список токенов перед повтором.","Check the token list before trying again.")),
 }
}
