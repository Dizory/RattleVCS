// SPDX-License-Identifier: MIT
//! Browser sessions using the exact .29 database and OS OpenSSL primitives.
use super::*;
mod recovery;
pub(in super) mod account;
use Val::{Blob as B,Num as N,Text as T};

unsafe extern "C" {
    fn PKCS5_PBKDF2_HMAC(pass:*const u8,n:i32,salt:*const u8,sn:i32,rounds:i32,md:*const c_void,len:i32,key:*mut u8)->i32;
    fn EVP_sha256()->*const c_void;
    fn EVP_EncodeBlock(out:*mut u8,input:*const u8,len:i32)->i32;
    fn RAND_bytes(out:*mut u8,len:i32)->i32;
    fn OPENSSL_cleanse(p:*mut c_void,n:usize);
    fn sqlite3_column_blob(stmt:Statement,index:i32)->*const c_void;
    fn sqlite3_changes(db:Sqlite)->i32;
}
const MAX_SECONDS:i64=43_200;
const MAX_SESSIONS:i64=16;
const MAX_COOKIE_BYTES:usize=32_768;
const MAX_FORM:usize=8192;
const WINDOW:Duration=Duration::from_secs(30);
const IDENTITIES:usize=512;
const BUCKET:usize=10;
const ALL:usize=40;
const CREDENTIALS:&[u8]=b"SELECT role,salt,password_digest,session_revision FROM main.users WHERE username=?1 LIMIT 2\0";
const SESSION:&[u8]=b"SELECT u.username,s.csrf FROM main.sessions s JOIN main.users u ON s.username=u.username AND s.session_revision=u.session_revision WHERE s.digest=?1 AND s.expires_at>?2 LIMIT 2\0";
const INSERT:&[u8]=b"INSERT INTO main.sessions(digest,username,session_revision,csrf,expires_at) VALUES (?1,?2,?3,?4,?5)\0";
const TRIM:&[u8]=b"DELETE FROM main.sessions WHERE id IN (SELECT id FROM main.sessions WHERE username=?1 ORDER BY id DESC LIMIT -1 OFFSET ?2)\0";
const REVOKE:&[u8]=b"DELETE FROM main.sessions WHERE digest=?1\0";

pub unsafe fn wipe(b:&mut [u8]){unsafe{OPENSSL_cleanse(b.as_mut_ptr().cast(),b.len());}}
pub(super) struct Secret(pub(super) Vec<u8>);
impl Drop for Secret{
    fn drop(&mut self){unsafe{OPENSSL_cleanse(self.0.as_mut_ptr().cast(),self.0.len())}}
}
pub(super) struct Bytes<const N:usize>(pub(super) [u8;N]);
impl<const LEN:usize> Drop for Bytes<LEN>{
 fn drop(&mut self){unsafe{OPENSSL_cleanse(self.0.as_mut_ptr().cast(),LEN)}}
}
pub struct Ticket(Bytes<43>);
impl Ticket {
 pub fn text(&self)->&str{str::from_utf8(&self.0.0).expect("canonical URL token")}
}
pub enum Header { Install(Ticket), BeginReset(Secret), EndReset, Clear, Locale(rv_ui::Locale), DiffLayout(rv_ui::commit::Layout), Viewed(super::viewed::Cookie) }
pub struct Brake {
 all:std::collections::VecDeque<Instant>,
 names:std::collections::VecDeque<(String,std::collections::VecDeque<Instant>)>,
}
impl Brake {
 pub fn new()->Self{Self{all:std::collections::VecDeque::new(),names:std::collections::VecDeque::new()}}
 fn permitted(&mut self,name:&str)->bool{
  let now=Instant::now();
  self.all.retain(|ts|now.saturating_duration_since(*ts)<WINDOW);
  self.all.len()<ALL && self.names.iter().find(|(k,_)|k==name)
    .map_or(true,|(_,ts)|ts.iter().filter(|v|now.saturating_duration_since(**v)<WINDOW).count()<BUCKET)
 }
 fn failed(&mut self,name:&str){
  let now=Instant::now();
  let mut values=self.names.iter().position(|(k,_)|k==name)
   .and_then(|i|self.names.remove(i)).map_or_else(std::collections::VecDeque::new,|(_,v)|v);
  if values.len()>=BUCKET{values.pop_front();}
  values.push_back(now);self.names.push_back((name.to_string(),values));
  if self.names.len()>IDENTITIES{self.names.pop_front();}
  if self.all.len()>=ALL{self.all.pop_front();}
  self.all.push_back(now);
 }
}

fn token(s:&str)->bool{s.len()==43&&s.bytes().all(alnum)}
fn user(s:&str)->bool{
 let b=s.as_bytes();!b.is_empty()&&b.len()<=32&&b[0].is_ascii_lowercase()&&
 b.iter().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||matches!(c,b'.'|b'_'|b'-'))
}
fn password(b:&[u8])->bool{
 if b.len()>512{return false}
 let Ok(s)=str::from_utf8(b) else{return false};
 s.chars().count()>=12 && s.bytes().all(|x|x>=32&&x!=127)
}
pub(super) fn now()->Option<i64>{SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs().try_into().ok()}
fn equal<const L:usize>(a:&[u8;L],b:&[u8;L])->bool{(unsafe{CRYPTO_memcmp(a.as_ptr(),b.as_ptr(),L)})==0}
fn kdf(pass:&[u8],salt:&[u8;16])->Option<Bytes<32>>{
 let mut out=Bytes([0u8;32]);
 let md=unsafe{EVP_sha256()};if md.is_null(){return None}
 if unsafe{PKCS5_PBKDF2_HMAC(pass.as_ptr(),pass.len() as i32,salt.as_ptr(),16,600_000,md,32,out.0.as_mut_ptr())}!=1{return None}
 Some(out)
}
pub(super) fn new_ticket()->Option<Ticket>{
 let mut raw=Bytes([0u8;32]);let mut block=Bytes([0u8;45]);let mut out=Bytes([0u8;43]);
 if unsafe{RAND_bytes(raw.0.as_mut_ptr(),32)}!=1 ||
    unsafe{EVP_EncodeBlock(block.0.as_mut_ptr(),raw.0.as_ptr(),32)}!=44||block.0[43]!=b'=' {return None}
 for (d,s) in out.0.iter_mut().zip(&block.0[..43]){
  *d=match s{b'+'=>b'-',b'/'=>b'_',v if v.is_ascii_alphanumeric()=>*v,_=>return None};
 }
 Some(Ticket(out))
}
pub fn cookie(rows:&[&str])->Option<Option<[u8;32]>>{
 if rows.len()>8||rows.iter().map(|row|row.len()).sum::<usize>()>MAX_COOKIE_BYTES{return None}
 let mut candidate=None;
 for row in rows{
  for f in row.split(';'){
   let field=f.trim_matches(' ');
   let (name,v)=field.split_once('=').unwrap_or((field,""));
   if name.trim_matches(' ')!="__Host-rvsession"{continue}
   if name!="__Host-rvsession"||candidate.is_some()||!token(v){return None}
   candidate=Some(v);
  }
 }
 match candidate{None=>Some(None),Some(v)=>Some(Some(sha(v.as_bytes())?))}
}
fn exact_blob<const L:usize>(s:Statement,col:i32)->Option<Bytes<L>>{
 if unsafe{sqlite3_column_type(s,col)}!=4||unsafe{sqlite3_column_bytes(s,col)}!=L as i32{return None}
 let p=unsafe{sqlite3_column_blob(s,col)} as *const u8;if p.is_null(){return None}
 let mut v=Bytes([0u8;L]);v.0.copy_from_slice(unsafe{std::slice::from_raw_parts(p,L)});Some(v)
}
struct Credentials{role:String,salt:Bytes<16>,key:Bytes<32>,rev:i64}
fn credentials(db:&Db,username:&str)->Option<Option<Credentials>>{
 if !user(username){return Some(None)}
 let s=db.bound(CREDENTIALS,&[T(username)],true)?;
 let result=match unsafe{sqlite3_step(s.0)}{
  SQLITE_DONE=>None,
  SQLITE_ROW=>{
   let role=browser_issue::text(s.0,0,6)?;
   if !matches!(role.as_str(),"owner"|"writer"|"reader")||unsafe{sqlite3_column_type(s.0,3)}!=SQLITE_INTEGER{return None}
   let salt=exact_blob(s.0,1)?;let key=exact_blob(s.0,2)?;let rev=unsafe{sqlite3_column_int64(s.0,3)};
   if rev<0||unsafe{sqlite3_step(s.0)}!=SQLITE_DONE{return None}
   Some(Credentials{role,salt,key,rev})
  },
  _=>return None,
 };
 s.finish()?;Some(result)
}
pub(super) fn finish(f:&volume::Fence,db:Db)->Option<()>{
 db.identity(f)?;db.control(b"COMMIT\0")?;db.close()?;f.live()
}
pub(super) fn check_pages(db:&Db)->Option<()>{
 let n=db.scalar(b"PRAGMA main.page_count\0",None)??;let size=db.scalar(b"PRAGMA main.page_size\0",None)??;
 (n>0&&size>=512&&n.checked_mul(size)?<=64*1024*1024).then_some(())
}
fn snapshot(f:&volume::Fence,name:&str)->Option<Option<Credentials>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let result=credentials(&db,name)?;finish(f,db)?;Some(result)
}
fn current(db:&Db,digest:&[u8;32],time:i64)->Option<Option<(String,String)>>{
 let s=db.bound(SESSION,&[B(digest),N(time)],true)?;
 let result=match unsafe{sqlite3_step(s.0)}{
  SQLITE_DONE=>None,
  SQLITE_ROW=>{
   let name=browser_issue::text(s.0,0,32)?;let csrf=browser_issue::text(s.0,1,43)?;
   if !user(&name)||!token(&csrf)||unsafe{sqlite3_step(s.0)}!=SQLITE_DONE{return None}
   Some((name,csrf))
  },
  _=>return None,
 };
 s.finish()?;Some(result)
}
pub(super) fn live_session(f:&volume::Fence,digest:&[u8;32])->Option<Option<(String,String)>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let result=current(&db,digest,now()?)?;finish(f,db)?;Some(result)
}
pub(super) enum LoginError { Bad, Busy, Storage }
enum LoginStep { Issued(Header), SecondFactor(Ticket) }

// A password check can race a new operator reset or role revision. All
// three transitions recheck the complete snapshot inside the write lock.
fn checked_write(f:&volume::Fence,name:&str,before:&Credentials)->Result<Db,LoginError>{
 use LoginError::Storage;
 let db=Db::open(f,true).ok_or(Storage)?;db.check_schema(f,true).ok_or(Storage)?;
 fresh(&db,name,before)?;
 Ok(db)
}
fn fresh(db:&Db,name:&str,before:&Credentials)->Result<(),LoginError>{
 use LoginError::{Bad,Storage};
 let live=credentials(db,name).ok_or(Storage)?;
 let still=live.is_some_and(|live|live.role==before.role&&live.rev==before.rev&&
  equal(&live.salt.0,&before.salt.0)&&equal(&live.key.0,&before.key.0));
 if !still{return Err(Bad)}
 Ok(())
}
pub(super) fn confirm_password(db:&Db,brake:&mut Brake,name:&str,pass:&[u8])->Result<(),LoginError>{
 use LoginError::{Bad,Busy,Storage};
 if !brake.permitted(name){return Err(Busy)}
 let record=credentials(db,name).ok_or(Storage)?.ok_or(Bad)?;
 if !password(pass)||!equal(&kdf(pass,&record.salt.0).ok_or(Storage)?.0,&record.key.0){
  brake.failed(name);return Err(Bad)
 }
 Ok(())
}
fn throttled(l:browser_discussion::Words)->Reply{
 answer(429,l.t("Слишком много попыток. Повторите позже.","Too many attempts. Retry later."))
}
fn login(f:&volume::Fence,brake:&mut Brake,name:&str,pass:&[u8],prior:Option<[u8;32]>)->Result<LoginStep,LoginError>{
 use LoginError::{Bad,Busy,Storage};
 if name.chars().count()>32{return Err(Bad)}
 if !brake.permitted(name){return Err(Busy)}
 if !password(pass){brake.failed(name);return Err(Bad)}
 let before=snapshot(f,name).ok_or(Storage)?;
 let (salt,expected)=before.as_ref().map_or((&[0u8;16],&[0u8;32]),|x|(&x.salt.0,&x.key.0));
 let tested=kdf(pass,salt).ok_or(Storage)?;
 let matched=equal(&tested.0,expected);
 if !matched || before.is_none(){
  let result=match recovery::code_expiry(pass){
   Some(expiry)=>recovery::exchange(f,name,pass,expiry,before.as_ref()),
   None=>Err(Bad),
  };
  if matches!(result,Err(Bad)){brake.failed(name)}
  return result.map(LoginStep::Issued)
 }
 let before=before.ok_or(Storage)?;
 let (db,attached)=workspace::open_acl(f,true).ok_or(Storage)?;
 fresh(&db,name,&before).map_err(|e|{if matches!(e,Bad){brake.failed(name)} e})?;
 let time=now().ok_or(Storage)?;
 if attached{
  if let Some(challenge)=workspace::two_factor::start(&db,name,before.rev,time)?{
   workspace::finish_acl(f,db,true,true).ok_or(Storage)?;
   return Ok(LoginStep::SecondFactor(challenge))
  }
 }
 issue_session(f,db,attached,name,before.rev,prior,time).map(LoginStep::Issued)
}
fn issue_session(f:&volume::Fence,db:Db,attached:bool,name:&str,revision:i64,prior:Option<[u8;32]>,time:i64)->Result<Header,LoginError>{
 use LoginError::Storage;
 let tok=new_ticket().ok_or(Storage)?;let csrf=new_ticket().ok_or(Storage)?;
 let digest=sha(tok.text().as_bytes()).ok_or(Storage)?;
 db.exec(b"DELETE FROM main.sessions WHERE expires_at<=?1\0",&[N(time)]).ok_or(Storage)?;
 db.exec(INSERT,&[B(&digest),T(name),N(revision),T(csrf.text()),N(time.checked_add(MAX_SECONDS).ok_or(Storage)?)]).ok_or(Storage)?;
 if unsafe{sqlite3_changes(db.0)}!=1{return Err(Storage)}
 db.exec(TRIM,&[T(name),N(MAX_SESSIONS)]).ok_or(Storage)?;
 if let Some(old)=prior{
  if old==digest{return Err(Storage)}
  db.exec(REVOKE,&[B(&old)]).ok_or(Storage)?;
 }
 workspace::finish_acl(f,db,attached,true).ok_or(Storage)?;
 Ok(Header::Install(tok))
}
fn complete_mfa(f:&volume::Fence,raw:&[u8],prior:Option<[u8;32]>,head:&mut Option<Header>,l:browser_discussion::Words)->Option<Reply>{
 use workspace::two_factor::Outcome;
 let Some(mut fields)=frontend::fields(raw) else{return Some(bad_head())};
 let (Some(proof),Some(code))=(fields.remove("challenge"),fields.remove("otp")) else{return Some(bad_head())};
 let code=Secret(code.into_bytes());
 if !fields.is_empty()||!token(&proof)||code.0.len()>48{return Some(bad_head())}
 let (db,attached)=workspace::open_acl(f,true)?;
 let time=now()?;
 let outcome=if attached{workspace::two_factor::complete(&db,&sha(proof.as_bytes())?,&code.0,time)?}else{Outcome::Expired};
 if let Outcome::Accepted(name,revision)=outcome{
  *head=Some(issue_session(f,db,true,&name,revision,prior,time).ok()?);
  return Some(answer(303,"/"))
 }
 workspace::finish_acl(f,db,attached,true)?;
 let loc=if l.ru{rv_ui::Locale::Ru}else{rv_ui::Locale::En};
 Some(match outcome{
  Outcome::Rejected=>(401,rv_ui::account::two_factor::challenge(loc,&proof,true)),
  Outcome::Blocked=>throttled(l),
  Outcome::Expired=>(401,rv_ui::login(loc,Some(rv_ui::Notice{text:l.t("Подтверждение истекло. Войдите заново.","The challenge expired. Sign in again."),russian_fallback:false}))),
  Outcome::Accepted(..)=>return None,
 })
}
fn logout(f:&volume::Fence,digest:&[u8;32],csrf:&str)->Option<bool>{
 let Some(want):Option<&[u8;43]>=csrf.as_bytes().try_into().ok() else{return Some(false)};
 if !token(csrf){return Some(false)}
 let db=Db::open(f,true)?;db.check_schema(f,true)?;
 let Some((_,actual))=current(&db,digest,now()?)? else{return Some(false)};
 if !equal(actual.as_bytes().try_into().ok()?,want){return Some(false)}
 db.exec(REVOKE,&[B(digest)])?;
 if unsafe{sqlite3_changes(db.0)}!=1{return None}
 finish(f,db)?;Some(true)
}
fn decode(raw:&[u8],login:bool)->Option<(String,Secret)>{
 let mut first=None;let mut second=None;
 for pair in raw.split(|x|*x==b'&'){
  let at=pair.iter().position(|x|*x==b'=')?;
  let raw=&pair[at+1..];
  match &pair[..at]{
   b"username" if login&&first.is_none()=>first=Some(browser_issue::unquote(raw,128)?),
   b"password" if login&&second.is_none()=>second=Some(Secret(browser_issue::unquote(raw,512)?.into_bytes())),
   b"csrf" if !login&&first.is_none()=>first=Some(browser_issue::unquote(raw,43)?),
   _=>return None,
  }
 }
 Some((first?,if login{second?}else{Secret(Vec::new())}))
}
// A link from a sibling domain, a message or an older browser can open
// the public form. Never use session credentials for that landing page.
pub(super) fn public_entry(
    method: &str,
    path: &str,
    site: Option<&str>,
    mode: Option<&str>,
    dest: Option<&str>,
) -> bool {
    method == "GET"
        && matches!(path, "/" | "/login")
        && matches!(
            (site, mode, dest),
            (Some("same-site" | "cross-site"), Some("navigate"), Some("document"))
                | (None, None, None)
        )
}

pub(super) fn sign_in_page(l:browser_discussion::Words,bad:bool)->String{
 let loc=if l.ru{rv_ui::Locale::Ru}else{rv_ui::Locale::En};
 rv_ui::login(loc,if bad{Some(rv_ui::Notice{text:l.t("Не удалось войти. Проверьте имя и пароль.","Could not sign in. Check your username and password."),russian_fallback:false})}else{None})
}
#[allow(clippy::too_many_arguments)]
pub fn route(stream:&mut TcpStream,initial:Vec<u8>,f:&volume::Fence,brake:&mut Brake,head:&mut Option<Header>,method:&str,path:&str,
                 origin:Option<&str>,site:Option<&str>,mode:Option<&str>,dest:Option<&str>,ct:Option<&str>,len:Option<&str>,cookies:&[&str])->Reply{
 let l=browser_discussion::locale(cookies);
 let reset=path=="/login?reset";
 let view=method=="GET"&&(path=="/login"||reset);
 if !view&&method!="POST"{return method_denied()}
 if mode!=Some("navigate")||dest!=Some("document")||
    (if view{!matches!(site,Some("none")|Some("same-origin"))}else{origin.is_none()||site!=Some("same-origin")}){return untrusted()}
 if f.live().is_none(){return unavailable()}
 let Some(prior)=cookie(cookies) else{return bad_head()};
 if view{
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|s|s!="0"){return bad_head()}
  if reset{return recovery::route(f,brake,head,cookies,None,l)}
  let account=match prior{None=>None,Some(d)=>match live_session(f,&d){Some(a)=>a,None=>return unavailable()}};
  if let (Some(d),Some(a))=(prior,account){
   return match live_session(f,&d){Some(Some(b)) if a==b=>answer(303,"/"),Some(_)=>(200,sign_in_page(l,false)),None=>unavailable()}
  }
  return (200,sign_in_page(l,false))
 }
 if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
 let Some(n)=len.and_then(|s| if !s.is_empty()&&s.len()<=5&&s.bytes().all(|c|c.is_ascii_digit()){s.parse::<usize>().ok()}else{None}) else{return bad_head()};
 if n>MAX_FORM{return answer(413,l.t("Форма слишком большая.","Form too large."))}
 let Some(raw)=input_body(stream,initial,n).map(Secret) else{return bad_head()};
 if reset{return recovery::route(f,brake,head,cookies,Some(raw),l)}
 let signing_in=path=="/login";
 if signing_in && raw.0.split(|b|*b==b'&').any(|p|p.starts_with(b"challenge=")||p.starts_with(b"otp=")){
  return complete_mfa(f,&raw.0,prior,head,l).unwrap_or_else(unavailable)
 }
 let Some((name,pass))=decode(&raw.0,signing_in) else{return bad_head()};
 drop(raw);
 if signing_in{
  return match login(f,brake,&name,&pass.0,prior){
   Ok(LoginStep::Issued(h@Header::Install(_)))=>{*head=Some(h);answer(303,"/")},
   Ok(LoginStep::Issued(h@Header::BeginReset(_)))=>{*head=Some(h);answer(303,"/login?reset")},
   Ok(LoginStep::SecondFactor(challenge))=>(200,rv_ui::account::two_factor::challenge(if l.ru{rv_ui::Locale::Ru}else{rv_ui::Locale::En},challenge.text(),false)),
   Ok(_)=>unavailable(),
   Err(LoginError::Bad)=>(401,sign_in_page(l,true)),
   Err(LoginError::Busy)=>throttled(l),
   Err(LoginError::Storage)=>unavailable(),
  }
 }
 let Some(d)=prior else{return browser_denied_lang(l)};
 match logout(f,&d,&name){
  Some(true)=>{*head=Some(Header::Clear);answer(303,"/login")},
  Some(false)=>browser_denied_lang(l),
  None=>unavailable(),
 }
}

pub(super) fn pat_id()->Option<String>{
 let mut raw=Bytes([0u8;16]);let mut block=Bytes([0u8;25]);
 if unsafe{RAND_bytes(raw.0.as_mut_ptr(),16)}!=1 ||
    unsafe{EVP_EncodeBlock(block.0.as_mut_ptr(),raw.0.as_ptr(),16)}!=24|| &block.0[22..24]!=b"==" {return None}
 let mut out=String::new();
 for x in &block.0[..22]{
  out.push(match x{b'+'=>'-',b'/'=>'_',v if v.is_ascii_alphanumeric()=>*v as char,_=>return None});
 }
 Some(out)
}
pub(super) fn pat_digest(secret:&Ticket)->Option<[u8;32]>{
 let mut raw=Bytes([0u8;47]);raw.0[..4].copy_from_slice(b"rvp_");raw.0[4..].copy_from_slice(secret.text().as_bytes());
 sha(&raw.0)
}

pub(super) fn service_digest(aud:&str,prefix:&str,key:&Ticket)->Option<[u8;32]>{
 // This domain label and separators are the exact .29 service witness.
 let mut buf=Bytes([0u8;128]);let mut at=0usize;
 for part in [b"RattleVCS Forge service bearer credential v1\0".as_slice(),
              aud.as_bytes(),b"\0",prefix.as_bytes(),key.text().as_bytes()]{
  let end=at.checked_add(part.len())?;
  buf.0.get_mut(at..end)?.copy_from_slice(part);at=end;
 }
 sha(&buf.0[..at])
}

pub(super) fn valid_account_password(b:&[u8])->bool{
 password(b)&&recovery::code_expiry(b).is_none()&&!(b.len()==47&&b.starts_with(b"rvp_")&&b[4..].iter().copied().all(alnum))
}
fn random_salt()->Option<Bytes<16>>{
 let mut salt=Bytes([0u8;16]);
 if unsafe{RAND_bytes(salt.0.as_mut_ptr(),16)}!=1{return None}
 Some(salt)
}
pub(super) fn password_record(p:&[u8])->Option<(Bytes<16>,Bytes<32>)>{
 if !valid_account_password(p){return None}
 let salt=random_salt()?;
 let key=kdf(p,&salt.0)?;
 Some((salt,key))
}
