// SPDX-License-Identifier: MIT
//! Owner browser account administration, never a credential-reset surface.
use super::*;
use human_auth::{Secret,Ticket};
use Val::{Blob as B,Text as T};

const MAX_USERS:usize=512;
const MAX_FORM:usize=8192;
const MAX_PENDING:usize=64;
const MAX_DOC:usize=120*1024;
const AGE:Duration=Duration::from_secs(180);
const USERS:&[u8]=b"SELECT username,role,session_revision FROM main.users ORDER BY username LIMIT 513\0";
const ADD:&[u8]=b"INSERT INTO main.users(username,role,salt,password_digest) VALUES(?1,?2,?3,?4)\0";
const ROLE:&[u8]=b"UPDATE main.users SET role=?2,session_revision=session_revision+1 WHERE username=?1 AND role IN ('reader','writer') AND typeof(session_revision)='integer' AND session_revision<9223372036854775807\0";
const SESSIONS:&[u8]=b"DELETE FROM main.sessions WHERE username=?1\0";
const PATS:&[u8]=b"DELETE FROM main.personal_tokens WHERE username=?1\0";

struct Permit{sid:[u8;32],snapshot:[u8;32],operation:u8,nonce:Ticket,ends:Instant}
pub struct Pending(std::collections::VecDeque<Permit>);
impl Pending{
 pub fn new()->Self{Self(std::collections::VecDeque::new())}
 fn new_form(&mut self,sid:&[u8;32],snapshot:&[u8;32],operation:u8)->Option<String>{
  let now=Instant::now();self.0.retain(|p|p.ends>now);
  if self.0.len()>=MAX_PENDING{self.0.pop_front();}
  let nonce=human_auth::new_ticket()?;let raw=nonce.text().to_string();
  self.0.push_back(Permit{sid:*sid,snapshot:*snapshot,operation,nonce,ends:now+AGE});
  Some(raw)
 }
 fn take(&mut self,sid:&[u8;32],op:u8,raw:&str)->Option<[u8;32]>{
  let now=Instant::now();self.0.retain(|p|p.ends>now);
  let i=self.0.iter().position(|p|p.operation==op&&ct(&p.sid,sid)&&ct(p.nonce.text().as_bytes(),raw.as_bytes()))?;
  Some(self.0.remove(i)?.snapshot)
 }
}
fn ct(a:&[u8],b:&[u8])->bool{a.len()==b.len()&&(unsafe{CRYPTO_memcmp(a.as_ptr(),b.as_ptr(),a.len())})==0}
fn token(s:&str)->bool{s.len()==43&&s.bytes().all(alnum)}
fn username(s:&str)->bool{
 let b=s.as_bytes();!b.is_empty()&&b.len()<=32&&b[0].is_ascii_lowercase()&&
 b.iter().all(|x|x.is_ascii_lowercase()||x.is_ascii_digit()||matches!(x,b'-'|b'_'|b'.'))
}
#[derive(PartialEq,Eq)]
struct Row{name:String,role:String,revision:i64}
#[derive(PartialEq,Eq)]
struct View{actor:browser_issue::Account,users:Vec<Row>,fingerprint:[u8;32]}
fn owner(db:&Db,f:&volume::Fence,d:&[u8;32])->Option<Option<browser_issue::Account>>{
 Some(browser_issue::principal(db,&f.slug,d)?.filter(|x|x.access==3))
}
fn records(db:&Db)->Option<(Vec<Row>,[u8;32])>{
 let statement=db.prepare(USERS,true)?;let mut row:Vec<Row>=Vec::new();let mut digest=Vec::new();
 loop{
  let k=unsafe{sqlite3_step(statement.0)};
  if k==SQLITE_DONE{break}
  if k!=SQLITE_ROW||row.len()>=MAX_USERS||unsafe{sqlite3_column_type(statement.0,2)}!=SQLITE_INTEGER{return None}
  let name=browser_issue::text(statement.0,0,32)?;let role=browser_issue::text(statement.0,1,6)?;
  let revision=unsafe{sqlite3_column_int64(statement.0,2)};
  if !username(&name)||!matches!(role.as_str(),"owner"|"writer"|"reader")||revision<0||row.last().is_some_and(|p|p.name>=name){return None}
  digest.extend_from_slice(name.as_bytes());digest.push(0);
  digest.extend_from_slice(role.as_bytes());digest.push(0);
  digest.extend_from_slice(&revision.to_le_bytes());
  row.push(Row{name,role,revision});
 }
 statement.finish()?;Some((row,sha(&digest)?))
}
fn snapshot(f:&volume::Fence,d:&[u8;32])->Option<Option<View>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let Some(actor)=owner(&db,f,d)? else{human_auth::finish(f,db)?;return Some(None)};
 let (users,fingerprint)=records(&db)?;
 human_auth::finish(f,db)?;Some(Some(View{actor,users,fingerprint}))
}
struct Args{csrf:String,nonce:String,user:String,role:String,pass:Option<Secret>}
fn form(raw:&[u8],issue:bool)->Option<Args>{
 let mut csrf=None;let mut nonce=None;let mut user=None;let mut role=None;let mut pass=None;
 for pair in raw.split(|b|*b==b'&'){
  let at=pair.iter().position(|x|*x==b'=')?;let v=&pair[at+1..];
  match &pair[..at]{
   b"csrf" if csrf.is_none()=>csrf=Some(browser_issue::unquote(v,43)?),
   b"nonce" if nonce.is_none()=>nonce=Some(browser_issue::unquote(v,43)?),
   b"username" if user.is_none()=>user=Some(browser_issue::unquote(v,32)?),
   b"role" if role.is_none()=>role=Some(browser_issue::unquote(v,6)?),
   b"password" if issue&&pass.is_none()=>pass=Some(Secret(browser_issue::unquote(v,512)?.into_bytes())),
   _=>return None,
  }
 }
 let (csrf,nonce,user,role)=(csrf?,nonce?,user?,role?);
 if !token(&csrf)||!token(&nonce)||!username(&user)||!matches!(role.as_str(),"writer"|"reader")||issue!=pass.is_some(){return None}
 Some(Args{csrf,nonce,user,role,pass})
}
enum Done{Changed,Denied,Conflict,Invalid,Storage}
fn mutate(f:&volume::Fence,d:&[u8;32],pending:&mut Pending,args:Args,create:bool)->Done{
 (||{
  // Do not run even a valid password KDF for an unauthenticated actor,
  // empty receipt, conflicted snapshot, existing username or full roster.
  let Some(before)=snapshot(f,d)? else{return Some(Done::Denied)};
  if !ct(before.actor.csrf.as_bytes(),args.csrf.as_bytes()){return Some(Done::Denied)}
  let Some(want)=pending.take(d,if create{0}else{1},&args.nonce) else{return Some(Done::Conflict)};
  if !ct(&want,&before.fingerprint){return Some(Done::Conflict)}
  let target=before.users.iter().find(|u|u.name==args.user);
  if create&&(target.is_some()||before.users.len()>=MAX_USERS){return Some(Done::Conflict)}
  if !create&&target.is_none(){return Some(Done::Conflict)}
  if !create&&target.is_some_and(|u|u.role=="owner"){return Some(Done::Denied)}
  let prepared=if let Some(pass)=args.pass{
   if !human_auth::valid_account_password(&pass.0){return Some(Done::Invalid)}
   Some(human_auth::password_record(&pass.0)?)
  }else{None};
  // Re-authorize the actual owner and compare exact account/role revisions
  // inside BEGIN IMMEDIATE after the KDF, never use plaintext in SQL.
  let db=Db::open(f,true)?;db.check_schema(f,true)?;
  if !owner(&db,f,d)?.is_some_and(|u|u.name==before.actor.name&&ct(u.csrf.as_bytes(),args.csrf.as_bytes())){
   return Some(Done::Denied)
  }
  let (current,pin)=records(&db)?;
  if !ct(&want,&pin){return Some(Done::Conflict)}
  if !current.iter().any(|u|u.role=="owner"){return Some(Done::Denied)}
  if let Some((salt,expected))=prepared{
   if current.len()>=MAX_USERS||current.iter().any(|u|u.name==args.user){return Some(Done::Conflict)}
   db.exec(ADD,&[T(&args.user),T(&args.role),B(&salt.0),B(&expected.0)])?;
  }else{
   let Some(human)=current.iter().find(|u|u.name==args.user) else{return Some(Done::Conflict)};
   // Match existing UI: owner rows are not editable. The final owner
   // therefore cannot be demoted and no new owner can be minted here.
   if human.role=="owner"{return Some(Done::Denied)}
   if human.role!=args.role{
    db.exec(ROLE,&[T(&args.user),T(&args.role)])?;
    if db.number(b"SELECT changes()\0",&[])?!=1{return None}
    db.exec(SESSIONS,&[T(&args.user)])?;
    db.exec(PATS,&[T(&args.user)])?;
   }
  }
  human_auth::check_pages(&db)?;human_auth::finish(f,db)?;
  Some(Done::Changed)
 })().unwrap_or(Done::Storage)
}

fn nonce_html(s:&mut String,n:&str){
 s.push_str("<input type=\"hidden\" name=\"nonce\" value=\"");s.push_str(n);s.push_str("\">");
}
fn roles(s:&mut String,l:browser_discussion::Words){
 s.push_str(l.t("<select name=\"role\"><option value=\"reader\">Читатель</option><option value=\"writer\">Автор</option></select>",
                "<select name=\"role\"><option value=\"reader\">Reader</option><option value=\"writer\">Writer</option></select>"));
}
fn role_label<'a>(l:browser_discussion::Words,key:&'a str)->&'a str{
 match key{"owner"=>l.t("Владелец","Owner"),"reader"=>l.t("Читатель","Reader"),_=>l.t("Автор","Writer")}
}
fn page(l:browser_discussion::Words,v:&View,a:&str,b:&str)->String{
 let title=l.t("Учётные записи Forge","Forge accounts");
 let mut s=format!("<!doctype html><html lang=\"{}\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><main><h1>{}</h1>",
                  if l.ru{"ru"}else{"en"},title,title);
 s.push_str(l.t("<p>Новая учётная запись не получает права ни на один репозиторий.</p>",
                "<p>A new account has no repository access until you grant it explicitly.</p>"));
 s.push_str("<form id=\"add-user\" method=\"post\" action=\"/native/accounts/create\" autocomplete=\"off\">");
 browser_issue::hidden(&mut s,&v.actor.csrf);nonce_html(&mut s,a);
 s.push_str(l.t("<label>Имя пользователя ","<label>Username "));
 s.push_str("<input name=\"username\" maxlength=\"32\" autocapitalize=\"none\" required></label>");
 s.push_str(l.t("<label>Первоначальный пароль ","<label>Initial password "));
 s.push_str("<input name=\"password\" type=\"password\" minlength=\"12\" maxlength=\"512\" autocomplete=\"new-password\" required></label>");
 s.push_str(l.t("<label>Роль ","<label>Role "));roles(&mut s,l);
 s.push_str(l.t("</label><button>Создать</button></form>","</label><button>Create account</button></form>"));
 s.push_str(l.t("<h2>Учётные записи</h2><ul id=\"accounts\">","<h2>Accounts</h2><ul id=\"accounts\">"));
 for u in &v.users{
  s.push_str("<li><strong>");s.push_str(&u.name);s.push_str("</strong> · ");s.push_str(role_label(l,&u.role));s.push_str("</li>");
 }
 s.push_str("</ul>");
 if v.users.iter().any(|u|u.role!="owner"){
  s.push_str("<form id=\"role-user\" method=\"post\" action=\"/native/accounts/role\">");
  browser_issue::hidden(&mut s,&v.actor.csrf);nonce_html(&mut s,b);
  s.push_str(l.t("<label>Пользователь ","<label>Account "));
  s.push_str("<select name=\"username\" required><option value=\"\"></option>");
  for u in &v.users{
   if u.role=="owner"{continue}
   s.push_str("<option value=\"");s.push_str(&u.name);s.push_str("\">");s.push_str(&u.name);s.push_str("</option>");
  }
  s.push_str(l.t("</select></label><label>Новая роль ","</select></label><label>New role "));
  roles(&mut s,l);
  s.push_str(l.t("</label><button>Изменить роль</button></form>","</label><button>Change role</button></form>"));
 }
 s.push_str("</main></html>");s
}
#[allow(clippy::too_many_arguments)]
pub fn route(stream:&mut TcpStream,initial:Vec<u8>,f:&volume::Fence,pending:&mut Pending,method:&str,path:&str,
 origin:Option<&str>,site:Option<&str>,mode:Option<&str>,dest:Option<&str>,ct:Option<&str>,len:Option<&str>,cookies:&[&str])->Reply{
 let op=match path{"/native/accounts"=>0,"/native/accounts/create"=>1,"/native/accounts/role"=>2,_=>return not_found()};
 if (op==0&&method!="GET")||(op!=0&&method!="POST"){return method_denied()}
 let l=browser_discussion::locale(cookies);
 if mode!=Some("navigate")||dest!=Some("document")||(if op==0{!matches!(site,Some("none")|Some("same-origin"))}else{origin.is_none()||site!=Some("same-origin")}){
  return untrusted();
 }
 if f.live().is_none(){return unavailable()}
 let d=match human_auth::cookie(cookies){Some(Some(d))=>d,Some(None)=>return browser_denied_lang(l),None=>return bad_head()};
 if op==0{
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
  let v=match snapshot(f,&d){Some(Some(x))=>x,Some(None)=>return browser_denied_lang(l),None=>return unavailable()};
  let Some(create)=pending.new_form(&d,&v.fingerprint,0) else{return unavailable()};
  let Some(role)=pending.new_form(&d,&v.fingerprint,1) else{return unavailable()};
  let body=page(l,&v,&create,&role);
  if body.len()>MAX_DOC{return unavailable()}
  return match snapshot(f,&d){Some(Some(fresh)) if fresh==v=>(200,body),Some(Some(_))=>answer(409,l.t("Обновите список.","Reload the list.")),
   Some(None)=>browser_denied_lang(l),None=>unavailable()};
 }
 if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
 let Some(n)=len.and_then(|s|if !s.is_empty()&&s.len()<=5&&s.bytes().all(|c|c.is_ascii_digit()){s.parse::<usize>().ok()}else{None}) else{return bad_head()};
 if n>MAX_FORM{return answer(413,l.t("Форма слишком большая.","Form too large."))}
 let Some(raw)=input_body(stream,initial,n).map(Secret) else{return bad_head()};
 let Some(args)=form(&raw.0,op==1) else{return bad_view()};
 drop(raw);
 match mutate(f,&d,pending,args,op==1){
  Done::Changed=>answer(303,"/native/accounts"),
  Done::Denied=>browser_denied_lang(l),
  Done::Conflict=>answer(409,l.t("Проверьте список и обновите форму.","Check the list and reload the form.")),
  Done::Invalid=>answer(400,l.t("Проверьте правила пароля.","Check the password rules.")),
  Done::Storage=>answer(503,l.t("Проверьте список перед повторной операцией.","Check the list before retrying.")),
 }
}
