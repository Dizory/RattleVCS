// SPDX-License-Identifier: MIT
mod owned_fd;
mod external_trust;
mod merge_issue_grant;
mod repo_facts;
mod git_session;
mod repo_pages;
mod workspace;
mod repo_search;
mod forge_search;
mod repo_commit;
mod repo_compare;
mod repo_pull_open;
mod repo_pull_merge;
mod repo_pull_review;
mod repo_pull_resolve;
mod repo_pull_revisions;
mod repo_pull_versions;
#[path="../../pr_revisions.rs"]
mod pr_revisions;
mod repo_pull_activity;
#[path="../../browser_pr.rs"]
mod browser_pr;
#[path="../../browser_branch.rs"]
mod browser_branch;
#[path="../../browser_fork.rs"]
mod browser_fork;
#[path="../../browser_edit.rs"]
mod browser_edit;
mod repo_branch;
mod repo_editor;
mod repo_fork;
mod repo_fork_transfer;
mod frontend;
mod events_api;
mod viewed;
mod printable;
mod volume;
mod browser_issue;
mod browser_issue_write;
mod copy_lease;
mod browser_discussion;
mod browser_discussion_write;
mod human_discussion_events;
mod repo_collaboration;
mod human_auth;
mod pat;
mod pat_label;
mod repo_acl;
mod release_status;
mod agent_id;
mod accounts;
mod account;
#[path="../../ssh_keys.rs"]
mod ssh_keys;
mod repo_create;
mod repo_import;
mod maintenance_pages;
#[path="../../repository_limits.rs"]
mod repository_limits;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::{ptr, str};
use std::time::{SystemTime,UNIX_EPOCH};

type Sqlite = *mut c_void;
type Statement = *mut c_void;
type Destruct = Option<unsafe extern "C" fn(*mut c_void)>;

#[link(name="libsqlite3.so.0",kind="dylib",modifiers="+verbatim")]
#[link(name="crypto")]
unsafe extern "C" {
    fn sqlite3_libversion_number() -> i32;
    fn sqlite3_open_v2(path: *const u8, out: *mut Sqlite, flags: i32, vfs: *const u8) -> i32;
    fn sqlite3_close(db: Sqlite) -> i32;
    fn sqlite3_db_readonly(db: Sqlite, name: *const u8) -> i32;
    fn sqlite3_limit(db:Sqlite,category:i32,value:i32)->i32;
    fn sqlite3_file_control(db:Sqlite,name:*const u8,op:i32,arg:*mut c_void)->i32;
    fn sqlite3_progress_handler(db:Sqlite,ops:i32,callback:Option<unsafe extern "C" fn(*mut c_void)->i32>,user:*mut c_void);
    fn sqlite3_busy_timeout(db: Sqlite, ms: i32) -> i32;
    fn sqlite3_prepare_v2(db: Sqlite, sql: *const u8, bytes: i32, stmt: *mut Statement, tail: *mut *const u8) -> i32;
    fn sqlite3_stmt_readonly(stmt: Statement) -> i32;
    fn sqlite3_bind_text(stmt: Statement, i: i32, value: *const u8, bytes: i32, drop: Destruct) -> i32;
    fn sqlite3_bind_blob(stmt:Statement,i:i32,p:*const u8,n:i32,drop:Destruct)->i32;
    fn sqlite3_bind_null(stmt:Statement,i:i32)->i32;
    fn sqlite3_bind_int64(stmt:Statement,i:i32,n:i64)->i32;
    fn sqlite3_column_text(stmt:Statement,i:i32)->*const u8;
    fn sqlite3_column_bytes(stmt:Statement,i:i32)->i32;
    fn EVP_Q_digest(ctx:*mut c_void,algo:*const u8,props:*const u8,p:*const u8,n:usize,out:*mut u8,l:*mut usize)->i32;
    fn CRYPTO_memcmp(a:*const u8,b:*const u8,n:usize)->i32;
    fn sqlite3_step(stmt: Statement) -> i32;
    fn sqlite3_column_type(stmt: Statement, i: i32) -> i32;
    fn sqlite3_column_int64(stmt: Statement, i: i32) -> i64;
    fn sqlite3_finalize(stmt: Statement) -> i32;
}

const SQLITE_OK: i32 = 0;
const SQLITE_ROW: i32 = 100;
const SQLITE_DONE: i32 = 101;
const SQLITE_INTEGER: i32 = 1;
const OPEN_READWRITE: i32 = 2;
const OPEN_PRIVATECACHE: i32 = 0x0004_0000;
const OPEN_NOFOLLOW: i32 = 0x0100_0000;
const MIN_SQLITE: i32 = 3_046_001; // Tested minimum, not an assertion about older releases.
const APP_ID:i64=0x52564647;
const SCHEMA:&[u8]=b"SELECT group_concat(hex(CAST(type AS BLOB)) || ':' || hex(CAST(name AS BLOB)) || ':' || hex(CAST(tbl_name AS BLOB)) || ':' || coalesce(hex(CAST(sql AS BLOB)),'') ,'|') FROM (SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name)\0";
const CATALOG_SIZE:usize=43045;
const PIN:[u8;32]=[142, 11, 18, 55, 179, 105, 183, 185, 0, 141, 107, 211, 96, 168, 4, 243, 73, 155, 87, 9, 87, 73, 119, 6, 46, 44, 105, 97, 14, 255, 184, 125];

fn sqlite_ok(code: i32) -> Option<()> {
    if code == SQLITE_OK { Some(()) } else { None }
}

struct Db(Sqlite,Box<Instant>);
unsafe extern "C" fn query_budget(raw:*mut c_void)->i32{
 if raw.is_null(){return 1}
 if Instant::now()>=unsafe{*raw.cast::<Instant>()}{1}else{0}
}

impl Db {
    fn open(fence:&volume::Fence,write:bool) -> Option<Self> {
        fence.live()?;
        if unsafe { sqlite3_libversion_number() } < MIN_SQLITE { return None; }
        let mut handle=Db(ptr::null_mut(),Box::new(Instant::now()+Duration::from_millis(750)));
        let rc = unsafe { sqlite3_open_v2(
            fence.db_name.as_ptr(), &mut handle.0,
            (if write {OPEN_READWRITE} else {1}) | OPEN_PRIVATECACHE | OPEN_NOFOLLOW, ptr::null(),
        ) };
        sqlite_ok(rc)?;
        if handle.0.is_null() { return None; }
        // Bound materialisation of the fixed schema-description SQL before allocation.
        unsafe {sqlite3_limit(handle.0,0,262144);sqlite3_limit(handle.0,1,65536);}
        if unsafe { sqlite3_db_readonly(handle.0, b"main\0".as_ptr()) } != (if write{0}else{1}) { return None; }
        sqlite_ok(unsafe { sqlite3_busy_timeout(handle.0, 400) })?;
        unsafe{sqlite3_progress_handler(handle.0,1000,Some(query_budget),(&mut *handle.1 as *mut Instant).cast());}
        handle.identity(fence)?;
        handle.control(b"PRAGMA temp_store=MEMORY\0")?;
        handle.control(b"PRAGMA cache_size=-2048\0")?;
        if write{
          handle.control(b"PRAGMA synchronous=FULL\0")?;
          if handle.scalar(b"PRAGMA synchronous\0",None)?!=Some(2){return None}
        }
        handle.control(b"PRAGMA trusted_schema=OFF\0")?;
        if write{handle.control(b"PRAGMA query_only=OFF\0")?}else{handle.control(b"PRAGMA query_only=ON\0")?}
        handle.control(b"PRAGMA foreign_keys=ON\0")?;
        if handle.scalar(b"PRAGMA foreign_keys\0",None)?!=Some(1){return None;}
        if handle.scalar(b"PRAGMA trusted_schema\0", None)? != Some(0)
            || handle.scalar(b"PRAGMA query_only\0", None)? != Some(if write{0}else{1}) { return None; }
        let mode=handle.prepare(b"PRAGMA main.journal_mode\0",false)?;
        unsafe{
          if sqlite3_step(mode.0)!=SQLITE_ROW||sqlite3_column_type(mode.0,0)!=3||
             sqlite3_column_bytes(mode.0,0)!=6{return None}
          let p=sqlite3_column_text(mode.0,0);
          if p.is_null()||std::slice::from_raw_parts(p,6)!=b"delete"||sqlite3_step(mode.0)!=SQLITE_DONE{return None}
        }
        mode.finish()?;
        Some(handle)
    }

    fn identity(&self,fence:&volume::Fence)->Option<()>{
        fence.live()?;
        let mut moved=1i32;
        sqlite_ok(unsafe{sqlite3_file_control(self.0,b"main\0".as_ptr(),20,(&mut moved as *mut i32).cast())})?;
        (moved==0).then_some(())
    }

    fn prepare(&self, sql: &[u8], read_only: bool) -> Option<Stmt> {
        let mut stmt = Stmt(ptr::null_mut());
        let rc = unsafe { sqlite3_prepare_v2(self.0, sql.as_ptr(), sql.len() as i32, &mut stmt.0, ptr::null_mut()) };
        sqlite_ok(rc)?;
        if stmt.0.is_null() || (read_only && unsafe { sqlite3_stmt_readonly(stmt.0) } != 1) { return None; }
        Some(stmt)
    }

    fn control(&self, sql: &[u8]) -> Option<()> {
        let stmt = self.prepare(sql, false)?;
        if unsafe { sqlite3_step(stmt.0) } != SQLITE_DONE { return None; }
        stmt.finish()
    }

    fn scalar(&self, sql: &[u8], pair: Option<(&[u8], &[u8])>) -> Option<Option<i64>> {
        let stmt = self.prepare(sql, true)?;
        if let Some((repo, user)) = pair {
            // A NULL destructor is SQLite's documented SQLITE_STATIC. These
            // caller-owned slices stay live through this statement's finalize
            // (also on every early return via Drop). No binding escapes here.
            sqlite_ok(unsafe { sqlite3_bind_text(stmt.0, 1, repo.as_ptr(), repo.len() as i32, None) })?;
            sqlite_ok(unsafe { sqlite3_bind_text(stmt.0, 2, user.as_ptr(), user.len() as i32, None) })?;
        }
        let status = unsafe { sqlite3_step(stmt.0) };
        let value = if status == SQLITE_DONE {
            None
        } else if status == SQLITE_ROW && unsafe { sqlite3_column_type(stmt.0, 0) } == SQLITE_INTEGER {
            let number = unsafe { sqlite3_column_int64(stmt.0, 0) };
            if unsafe { sqlite3_step(stmt.0) } != SQLITE_DONE { return None; }
            Some(number)
        } else {
            return None;
        };
        stmt.finish()?;
        Some(value)
    }

}
impl Drop for Db {
    fn drop(&mut self) {
        if !self.0.is_null() { unsafe { sqlite3_progress_handler(self.0,0,None,ptr::null_mut());sqlite3_close(self.0); } }
    }
}

struct Stmt(Statement);
impl Stmt {
    fn finish(mut self) -> Option<()> {
        let rc = unsafe { sqlite3_finalize(self.0) };
        self.0 = ptr::null_mut(); // finalize consumes even an errored statement
        sqlite_ok(rc)
    }
}
impl Drop for Stmt {
    fn drop(&mut self) {
        if !self.0.is_null() { unsafe { sqlite3_finalize(self.0); } }
    }
}

fn sha(data:&[u8])->Option<[u8;32]>{
 let mut a=[0u8;32];let mut n=0usize;
 if unsafe{EVP_Q_digest(ptr::null_mut(),b"SHA256\0".as_ptr(),ptr::null(),data.as_ptr(),data.len(),a.as_mut_ptr(),&mut n)}!=1 || n!=32 {None}else{Some(a)}
}
fn alnum(x:u8)->bool{x.is_ascii_alphanumeric()||x==b'-'||x==b'_'}
fn slug_ok(x:&[u8])->bool{!x.is_empty()&&x.len()<=63&&x.first()!=Some(&b'-')&&x.last()!=Some(&b'-')&&x.iter().all(|v|v.is_ascii_lowercase()||v.is_ascii_digit()||*v==b'-')}
impl Db{
 fn close(mut self)->Option<()>{unsafe{sqlite3_progress_handler(self.0,0,None,ptr::null_mut());}sqlite_ok(unsafe{sqlite3_close(self.0)})?; self.0=ptr::null_mut();Some(())}
 fn check_schema(&self,fence:&volume::Fence,write:bool)->Option<()>{
  if write{self.control(b"BEGIN IMMEDIATE\0")?}else{self.control(b"BEGIN DEFERRED\0")?}
  self.identity(fence)?;
  if self.scalar(b"PRAGMA main.application_id\0",None)?!=Some(APP_ID)||self.scalar(b"PRAGMA main.user_version\0",None)?!=Some(6){return None;}
  let s=self.prepare(SCHEMA,true)?;
  unsafe{
   if sqlite3_step(s.0)!=SQLITE_ROW || sqlite3_column_type(s.0,0)!=3 || sqlite3_column_bytes(s.0,0)!=CATALOG_SIZE as i32{return None;}
   let p=sqlite3_column_text(s.0,0);if p.is_null()||sha(std::slice::from_raw_parts(p,CATALOG_SIZE))?!=PIN||sqlite3_step(s.0)!=SQLITE_DONE{return None;}
  }s.finish()
 }

}
enum Val<'a>{Text(&'a str),Num(i64),Blob(&'a [u8]),Null}
impl Db{
 fn bound<'a>(&self,sql:&[u8],args:&[Val<'a>],r:bool)->Option<Stmt>{
  let s=self.prepare(sql,r)?;
  for (i,v) in args.iter().enumerate(){let idx=i as i32+1;unsafe{match v{
   Val::Text(t)=>sqlite_ok(sqlite3_bind_text(s.0,idx,t.as_bytes().as_ptr(),t.len() as i32,None))?,
   Val::Num(n)=>sqlite_ok(sqlite3_bind_int64(s.0,idx,*n))?,
   Val::Blob(b)=>sqlite_ok(sqlite3_bind_blob(s.0,idx,b.as_ptr(),b.len() as i32,None))?,
   Val::Null=>sqlite_ok(sqlite3_bind_null(s.0,idx))?,
  }}}Some(s)
 }
 fn number(&self,sql:&[u8],args:&[Val])->Option<i64>{
   let s=self.bound(sql,args,true)?;unsafe{
    if sqlite3_step(s.0)!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=SQLITE_INTEGER{return None}
    let v=sqlite3_column_int64(s.0,0);if sqlite3_step(s.0)!=SQLITE_DONE{return None} s.finish()?;Some(v)
   }
 }
 fn exec(&self,sql:&[u8],args:&[Val])->Option<()>{
   let s=self.bound(sql,args,false)?;if unsafe{sqlite3_step(s.0)}!=SQLITE_DONE{return None}s.finish()
 }
}
fn separator(c:char)->bool{matches!(c as u32,0x20|0xa0|0x1680|0x2000..=0x200a|0x2028|0x2029|0x202f|0x205f|0x3000)}
fn field(t:&str,multi:bool)->Option<String>{
 if t.len()>if multi{4096}else{240} ||t.chars().count()>if multi{1000}else{120}{return None}
 for c in t.chars(){if !printable::ok(c)&&!separator(c)&&!(multi&&matches!(c,'\t'|'\r'|'\n')){return None}}
 if multi{Some(t.replace("\r\n","\n").replace('\r',"\n"))}else{let v=t.trim_matches(separator);if v.is_empty(){None}else{Some(v.to_string())}}
}
// All event names and payload shapes come from the operation that was applied.
enum HumanEvent{IssueOpened(i64),IssueReply(i64,i64),IssueClosed(i64),IssueReopened(i64),PullClosed(i64),PullReply(i64,i64),Discussion(human_discussion_events::RootEvent)}
fn publish(db:&Db,slug:&str,actor:&str,now:i64,event:HumanEvent)->Option<bool>{
 use Val::{Text as T,Num as N};
 let (kind,entity,pay)=match event{
  HumanEvent::IssueOpened(n)=>("issue.opened",format!("issue:{n}"),format!(r#"{{"issue":{n}}}"#)),
  HumanEvent::IssueReply(n,r)=>("issue.reply.created",format!("issue:{n}"),format!(r#"{{"issue":{n},"reply":{r}}}"#)),
  HumanEvent::IssueClosed(n)=>("issue.closed",format!("issue:{n}"),format!(r#"{{"issue":{n}}}"#)),
  HumanEvent::IssueReopened(n)=>("issue.reopened",format!("issue:{n}"),format!(r#"{{"issue":{n}}}"#)),
  HumanEvent::PullClosed(n)=>("pr.closed",format!("pr:{n}"),format!(r#"{{"pr":{n}}}"#)),
  HumanEvent::PullReply(n,r)=>("pr.reply.created",format!("pr:{n}"),format!(r#"{{"pr":{n},"reply":{r}}}"#)),
  HumanEvent::Discussion(event)=>event.metadata(),
 };
 let (entity,pay)=(entity.as_str(),pay.as_str());
 if db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1\0",&[T(slug)])?>=8192||db.number(b"SELECT count(*) FROM main.forge_events\0",&[])?>=32768{return Some(false)}
 // Caller owns BEGIN IMMEDIATE throughout: neither subscription nor credential may change before outbox commit.
 let candidates=format!("FROM main.forge_wake_subscriptions s JOIN main.forge_wake_filters f ON f.subscription_id=s.id AND f.kind='{}' ",kind);
 let active="JOIN main.agent_credentials c ON c.id=s.agent_id AND c.slug=s.slug AND c.audience=s.audience JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision ";
 let filt="WHERE s.slug=?1 AND s.disabled_at IS NULL AND (s.entity IS NULL OR s.entity=?2)";
 let extra=" AND c.issued_at<=?3 AND c.expires_at>?3 AND (c.scope_mask & 16)!=0";
 if db.number(format!("SELECT count(*) {}{}\0",candidates,filt).as_bytes(),&[T(slug),T(entity)])?>32{return Some(false)}
 let recv=format!("{}{}{}{}",candidates,active,filt,extra);
 let ctx=[T(slug),T(entity),N(now)];
 let eligible=db.number(format!("SELECT count(*) {}\0",recv).as_bytes(),&ctx)?;
 if eligible>0{
  let full=db.number(format!("SELECT count(*) {} AND (SELECT count(*) FROM main.forge_wake_jobs j WHERE j.slug=s.slug AND j.agent_id=s.agent_id AND j.state IN ('pending','leased'))>=256\0",recv).as_bytes(),&ctx)?;
  if full>0||db.number(b"SELECT count(*) FROM main.forge_wake_jobs WHERE slug=?1\0",&[T(slug)])?+eligible>16384||db.number(b"SELECT count(*) FROM main.forge_wake_jobs\0",&[])?+eligible>65536{return Some(false)}
 }
 let mut raw=[0u8;16];std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut raw).ok()?;let mut eid=String::new();for b in raw.iter(){eid.push_str(&format!("{:02x}",b))}
 db.exec(b"INSERT INTO main.forge_events(event_id,slug,kind,actor,entity,payload,origin_agent,causation_id,hop,created_at) VALUES(?1,?2,?7,?3,?4,?5,NULL,NULL,0,?6)\0",&[T(&eid),T(slug),T(actor),T(entity),T(pay),N(now),T(kind)])?;
 if eligible>0{
  let q=format!("INSERT INTO main.forge_wake_jobs(slug,agent_id,event_id,subscription_id,state) SELECT s.slug,s.agent_id,?4,s.id,'pending' {} ORDER BY s.id\0",recv);
  db.exec(q.as_bytes(),&[T(slug),T(entity),N(now),T(&eid)])?;
  if db.number(b"SELECT changes()\0",&[])?!=eligible{return None}
 }
 Some(true)
}
use std::net::{TcpListener,TcpStream};use std::time::{Instant,Duration};
type Reply=(u16,String);
fn answer(status:u16,body:&str)->Reply{(status,body.to_string())}
fn bad_view()->Reply{answer(400,r#"{"error":"invalid operation or unavailable object"}"#)}
fn unavailable()->Reply{answer(503,r#"{"error":"service unavailable"}"#)}
fn denied()->Reply{answer(403,r#"{"error":"not permitted"}"#)}
fn untrusted()->Reply{answer(403,r#"{"error":"untrusted origin"}"#)}
fn bad_head()->Reply{answer(400,r#"{"error":"invalid request"}"#)}
fn not_found()->Reply{answer(404,r#"{"error":"not found"}"#)}
fn method_denied()->Reply{answer(405,r#"{"error":"method not allowed"}"#)}

fn packet(stream:&mut TcpStream)->Option<(Vec<u8>,Vec<u8>)>{
 let start=Instant::now();let mut raw:Vec<u8>=Vec::new();let mut buf=[0u8;512];
 loop {
  let left=Duration::from_secs(3).checked_sub(start.elapsed())?;if left.is_zero(){return None;}
  stream.set_read_timeout(Some(left)).ok()?;let n=stream.read(&mut buf).ok()?;if n==0{return None;}
  let scan=raw.len().saturating_sub(3);
  raw.extend_from_slice(&buf[..n]);
  if let Some(at)=raw[scan..].windows(4).position(|w|w==b"\r\n\r\n"){
   let i=at+scan;
   if i>40960{return None;}
   let tail=raw.split_off(i+4);raw.truncate(i);return Some((raw,tail));
  }
  if raw.len()>40960{return None}
 }
}
fn input_body(stream:&mut TcpStream,initial:Vec<u8>,size:usize)->Option<Vec<u8>>{
 input_body_bounded(stream,initial,size,16384)
}
fn input_body_bounded(stream:&mut TcpStream,mut initial:Vec<u8>,size:usize,limit:usize)->Option<Vec<u8>>{
 if size>limit||initial.len()>size{return None}
 let start=Instant::now();let mut buf=[0u8;512];
 while initial.len()<size{
  let left=Duration::from_secs(3).checked_sub(start.elapsed())?;if left.is_zero(){return None}
  stream.set_read_timeout(Some(left)).ok()?;
  let limit=buf.len().min(size-initial.len());
  let n=stream.read(&mut buf[..limit]).ok()?;
  if n==0{return None;}initial.extend_from_slice(&buf[..n]);
 }
 Some(initial)
}
fn browser_denied_lang(l:browser_discussion::Words)->Reply{
 answer(403,l.t("Нет доступа к этой странице. Используйте существующую сессию Forge.",
                "Page unavailable. Use an existing Forge session or ask the repository owner."))
}
struct Browser<'a> {
 search:repo_search::ScanGate,
 owner:Option<&'a std::os::unix::net::UnixDatagram>,pending:repo_create::Pending,accounts:accounts::Pending,brake:human_auth::Brake,pat:pat::Permits,acl:repo_acl::Pending,agent:agent_id::Permits,
}
// The route, never an incoming path prefix or request header, selects the
// delivery budget after its own authorization and rendering checks.
enum Delivery { Standard, Json, Asset(frontend::Asset), Download(workspace::Download), Code, Editor, Search, Resolution, PullReview, SignIn, Account, Factor }
fn http(stream:&mut TcpStream,head:&[u8],initial:Vec<u8>,f:&volume::Fence,cookie:i64,state:&mut Browser,cookie_head:&mut Option<human_auth::Header>,receipt:&mut Option<pat::Receipt>,delivery:&mut Delivery)->Reply{
 if !head.is_ascii(){return bad_head()}
 let s=match str::from_utf8(head){Ok(v)=>v,Err(_)=>return bad_head()};
 let mut lines=s.split("\r\n");let mut first=lines.next().unwrap_or("").split(' ');
 let method=first.next().unwrap_or("");let path=first.next().unwrap_or("");
 if first.next()!=Some("HTTP/1.1")||first.next().is_some(){return bad_head()}
 let auth_path=matches!(path,"/login"|"/login?reset"|"/logout");
 let event=owned_fd::public_events::request(path);
 if !auth_path&&head.len()>8192{return bad_head()}
 let mut host=None;let mut origin=None;let mut key=None;let mut len=None;let mut ct=None;
 let mut site=None;let mut mode=None;let mut dest=None;let mut cookies=Vec::new();
 let mut authorization=None;
 for (i,row) in lines.enumerate(){
  if i>=48||row.starts_with(' ')||row.starts_with('\t'){return bad_head()}
  let (k,v)=match row.split_once(':'){Some(x)=>x,None=>return bad_head()};
  if k.is_empty()||!k.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')||v.bytes().any(|b|b<32||b>=127){return bad_head()}
  let v=v.trim_matches(' ');
  match k.to_ascii_lowercase().as_str(){
   "host"=>{if host.replace(v).is_some()||v!=f.host{return untrusted()}}
   "origin"=>{if origin.replace(v).is_some()||v!=f.origin{return untrusted()}}
   "x-rattle-edge-key"=>{if key.replace(v).is_some(){return denied()}}
   "cookie"=>{if cookies.len()>=8{return bad_head()}cookies.push(v);}
   "sec-fetch-site"=>{if site.replace(v).is_some(){return untrusted()}}
   "sec-fetch-mode"=>{if mode.replace(v).is_some(){return untrusted()}}
   "sec-fetch-dest"=>{if dest.replace(v).is_some(){return untrusted()}}
   "content-type"=>{if ct.replace(v).is_some(){return bad_head()}}
   "content-length"=>{if len.replace(v).is_some(){return bad_head()}}
   "authorization" if event.is_some()=>{if authorization.replace(v).is_some(){return bad_head()}}
   "authorization"|"transfer-encoding"|"content-encoding"|"forwarded"|"x-real-ip"|"proxy-authorization"|"upgrade"|"expect"=>return bad_head(),
   p if p.starts_with("x-forwarded-")=>return bad_head(),
   _=>{}
  }
 }
 if host.is_none(){return bad_head()}
 if !key.is_some_and(|k|f.matches(k.as_bytes())){return denied()}
 if let Some((slug,after))=event{
  *delivery=Delivery::Json;
  if method!="GET"||state.owner.is_none()||slug!=f.slug{return not_found()}
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0")||!cookies.is_empty(){return bad_head()}
  return events_api::read(f,slug,after,authorization)
 }
 if path=="/__rv_repository_maintenance_ready"{
  if method!="GET"||!initial.is_empty()||!cookies.is_empty()||origin.is_some()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
  return if readiness(f,cookie)&&repo_create::ready(f).is_some(){answer(200,r#"{"status":"ready"}"#)}else{unavailable()};
 }
 // The owner-pinned borrowed lane may serve only explicitly matched routes.
 // Each admitted mutation uses the real publication gate exactly once;
 // code/collaboration readers and agent mutations already acquire it in
 // their canonical handler. Only an opted-in owner can activate a new member.
 let mut peer_read=false;
 let _hot_guard=if let Some(h)=f.maintenance().filter(|h|h.is_hot()){
  if state.owner.is_none()&&!path.starts_with("/native/agents/"){return not_found();}
  let Some((lane,member))=owned_fd::lane(path,method)else{return not_found()};
  if matches!(path,"/repos"|"/repos/new"|"/tokens")&&!h.live_repositories(){return answer(503,"This operation is not enabled in the active owner profile")}
  if let Some(slug)=member{
   if slug==f.slug{if h.agent_grants(slug).is_none(){return not_found()}}
   else if h.active_member(slug)&&owned_fd::member_page(path,method,slug){}
   else if owned_fd::peer_read(path,method,slug)&&h.browser_peer(slug){peer_read=true}
   else{return not_found()}
  }
  match lane{
   owned_fd::Lane::Stopped=>return answer(503,"This operation is not enabled in the active owner profile"),
   owned_fd::Lane::Gate=>match h.hot_gate(){Some(g)=>g,None=>return unavailable()},
   owned_fd::Lane::Nested=>None,
  }
 }else{None};
 if let Some((kind,bytes))=frontend::asset(path){
  if !matches!(method,"HEAD"|"GET"){return method_denied()}
  if !initial.is_empty() || ct.is_some() || len.is_some_and(|s|s!="0"){return bad_head()}
  *delivery=Delivery::Asset(frontend::Asset{kind,bytes,head:method=="HEAD"});return answer(200,"")
 }
 if matches!(path,"/locale"|"/diff-view"|"/reviewed-file"){return frontend::change_preference(stream,initial,f,cookie_head,path,method,origin,site,mode,dest,ct,len,&cookies);}
 if human_auth::public_entry(method,path,site,mode,dest){
  if origin.is_some(){return untrusted()}
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|s|s!="0"){return bad_head()}
  if f.live().is_none(){return unavailable()}
  *delivery=Delivery::SignIn;
  return (200,human_auth::sign_in_page(browser_discussion::locale(&cookies),false))
 }
 if auth_path{
  if matches!(path,"/login"|"/login?reset"){*delivery=Delivery::SignIn}
  return human_auth::route(stream,initial,f,&mut state.brake,cookie_head,method,path,origin,site,mode,dest,ct,len,&cookies);
 }
 if owned_fd::account_route(path,method){
  if state.owner.is_none(){return not_found()}
  if path==workspace::ssh_account::PATH&&!workspace::ssh_account::enabled(f){return not_found()}
  if mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
  *delivery=Delivery::Account;
  if method=="GET"{
   if !matches!(site,Some("none")|Some("same-origin")){return untrusted()}
   if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
   return account::page(f,path,&cookies)
  }
  if origin.is_none()||site!=Some("same-origin"){return untrusted()}
  if matches!(path,workspace::ssh_account::PATH|workspace::two_factor::PATH)&&origin!=Some(f.origin.as_str()){return untrusted()}
  if path==workspace::two_factor::PATH{*delivery=Delivery::Factor;}
  if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
  let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
  if size>8192{return answer(413,"Form too large")}
  let Some(raw)=input_body_bounded(stream,initial,size,8192).map(human_auth::Secret)else{return bad_head()};
  return account::post(f,path,raw,&cookies,&mut state.brake,cookie_head)
 }
 if path=="/search"{
  let result=forge_search::route(stream,initial,f,&mut state.search,method,origin,site,mode,dest,ct,len,&cookies);
  if matches!(result.0,200|429){*delivery=Delivery::Search}
  return result
 }
 if path=="/settings"||path.starts_with("/settings?")||matches!(path,"/users"|"/roles"){
  if state.owner.is_none() || !f.maintenance().is_some_and(|h|h.is_hot()&&h.agent_grants(&f.slug).is_some()){return not_found()}
  return accounts::route(stream,initial,f,&mut state.accounts,method,path,origin,site,mode,dest,ct,len,&cookies)
 }
 if path.starts_with("/native/agents/"){
  return agent_id::route(stream,initial,f,&mut state.agent,receipt,method,path,origin,site,mode,dest,ct,len,&cookies)
 }
 if path=="/branches"{
  let Some(socket)=state.owner else{return not_found()};
  if method!="POST"||!f.maintenance().is_some_and(|h|h.live_repositories()){return not_found()}
  if origin.is_none()||site!=Some("same-origin")||mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
  if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
  let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
  if size>2048{return answer(413,"Form too large")}
  let Some(raw)=input_body(stream,initial,size)else{return bad_head()};
  return repo_branch::post(socket,f,&raw,&cookies)
 }
 if path=="/tokens"&&f.maintenance().is_some_and(|h|h.live_repositories()){
  if method!="GET"{return method_denied()}
  if mode!=Some("navigate")||dest!=Some("document")||!matches!(site,Some("none")|Some("same-origin")){return untrusted()}
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
  return pat::index(f,&cookies)
 }
 if let Some(repo)=path.strip_prefix("/r/"){
  // Only the exact read routes can carry queries. Each handler validates
  // its own raw target. Never send queries to mutation routes.
  let route=repo.split_once('?').map_or(repo,|(p,_)|p);
  let (slug,op)=route.split_once('/').unwrap_or((route,""));
  if !copy_lease::slug(slug){return not_found();}
  if op=="import"{
   if method!="GET"||route!=repo||state.owner.is_none()||peer_read||!f.maintenance().is_some_and(|h|h.active_member(slug)){return not_found()}
   if mode!=Some("navigate")||dest!=Some("document")||!matches!(site,Some("none")|Some("same-origin")){return untrusted()}
   if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
   return repo_import::page(f,slug,&cookies)
  }
  if matches!(op,"settings/details"|"preferences"){
   if method!="POST"||route!=repo||state.owner.is_none()||peer_read||!f.maintenance().is_some_and(|h|h.active_member(slug)){return not_found()}
   if origin.is_none()||site!=Some("same-origin")||mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
   if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
   let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
   if size>8192{return answer(413,"Form too large")}
   let Some(raw)=input_body_bounded(stream,initial,size,8192)else{return bad_head()};
   return workspace::repository_catalog::post(f,slug,op,&raw,&cookies)
  }
  if op=="branches/delete"{
   let Some(socket)=state.owner else{return not_found()};
   if method!="POST"||peer_read||repo!=route{return not_found()}
   if origin!=Some(f.origin.as_str())||site!=Some("same-origin")||mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
   if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
   let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
   if size>1024{return answer(413,"Form too large")}
   let Some(raw)=input_body(stream,initial,size)else{return bad_head()};
   return repo_branch::delete(socket,f,slug,&raw,&cookies)
  }
  if op=="settings/archive"{
   if method!="POST"||route!=repo||state.owner.is_none()||peer_read||!f.maintenance().is_some_and(|h|h.active_member(slug)){return not_found()}
   if origin.is_none()||site!=Some("same-origin")||mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
   if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
   let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
   if size>512{return answer(413,"Form too large")}
   let Some(raw)=input_body(stream,initial,size)else{return bad_head()};
   return workspace::repository_archive::post(f,slug,&raw,&cookies)
  }
  if op=="edit"{
   let Some(socket)=state.owner else{return not_found()};
   if !f.maintenance().is_some_and(|h|h.live_repositories()&&h.active_member(slug)){return not_found()}
   if mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
   *delivery=Delivery::Editor;
   if method=="GET"{
    let Some((_,query))=repo.split_once('?')else{return bad_view()};
    if !matches!(site,Some("none")|Some("same-origin")){return untrusted()}
    if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
    return repo_editor::page(f,slug,query,&cookies)
   }
   if method!="POST"||route!=repo{return method_denied()}
   if origin.is_none()||site!=Some("same-origin"){return untrusted()}
   if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
   let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
   if size>65536{return answer(413,"Form too large")}
   let Some(raw)=input_body_bounded(stream,initial,size,65536)else{return bad_head()};
   return repo_editor::post(socket,f,slug,&raw,&cookies)
  }
  if owned_fd::workspace_section(op) {
   if state.owner.is_none(){return not_found()}
   if mode!=Some("navigate")||dest!=Some("document")||!matches!(site,Some("none")|Some("same-origin")){return untrusted()}
   let form=match method{
    "GET"=>{if !initial.is_empty()||ct.is_some()||len.is_some_and(|s|s!="0"){return bad_head()}None}
    "POST" if route==repo=>{
     if origin!=Some(f.origin.as_str())||site!=Some("same-origin"){return untrusted()}
     if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
     let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
     let limit=if op=="environments"{65536}else{32768};
     if size>limit{return answer(413,"Form too large")}
     let Some(raw)=input_body_bounded(stream,initial,size,limit)else{return bad_head()};
     Some(raw)
    }
    _=>return method_denied()
   };
   *delivery=Delivery::Code;
   return workspace::route(f,slug,op,repo.split_once('?').map(|(_,q)|q),form.as_deref(),&cookies,delivery)
  }
  if matches!(op,"fork"|"fork/sync"|"fork/review"|"template"){
   let Some(socket)=state.owner else{return not_found()};
   if repo!=route||!f.maintenance().is_some_and(|h|h.active_member(slug)){return not_found()}
   if mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
   if method=="GET"{
    if !matches!(site,Some("none")|Some("same-origin")){return untrusted()}
    if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
    return match op{
     "fork/sync"=>repo_fork_transfer::page(f,slug,browser_fork::Action::Sync,&cookies),
     "fork/review"=>repo_fork_transfer::page(f,slug,browser_fork::Action::Review,&cookies),
     "template"=>repo_fork::page(f,slug,browser_fork::CopyKind::Template,&cookies),
     _=>repo_fork::page(f,slug,browser_fork::CopyKind::Fork,&cookies),
    }
   }
   if method!="POST"{return method_denied()}
   if origin.is_none()||site!=Some("same-origin"){return untrusted()}
   if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
   let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
   if size>2048{return answer(413,"Form too large")}
   let Some(raw)=input_body(stream,initial,size)else{return bad_head()};
   return match op{
    "fork/sync"=>repo_fork_transfer::post(socket,f,slug,browser_fork::Action::Sync,&raw,&cookies),
    "fork/review"=>repo_fork_transfer::post(socket,f,slug,browser_fork::Action::Review,&raw,&cookies),
    "template"=>repo_fork::post(socket,f,slug,browser_fork::CopyKind::Template,&raw,&cookies),
    _=>repo_fork::post(socket,f,slug,browser_fork::CopyKind::Fork,&raw,&cookies),
   }
  }
  if op=="search" && !peer_read {
   let result=repo_search::route(stream,initial,f,slug,&mut state.search,method,path,origin,site,mode,dest,ct,len,&cookies);
   if matches!(result.0,200|429){*delivery=Delivery::Search}
   return result
  }
  if !peer_read && (op=="history" || op=="compare" || op.starts_with("commit/")){
   if method!="GET"{return method_denied()}
   if mode!=Some("navigate")||dest!=Some("document")||!matches!(site,Some("none")|Some("same-origin")){return untrusted()}
   if !initial.is_empty()||ct.is_some()||len.is_some_and(|s|s!="0"){return bad_head()}
   let query=repo.split_once('?').map(|(_,q)|q);
   let result=if op=="compare"{repo_compare::page(f,slug,query,&cookies)}else{
    let Some(query)=query else{return bad_view()};
    repo_commit::page(f,slug,op.strip_prefix("commit/"),query,&cookies)
   };
   if result.0==200{*delivery=Delivery::Code}
   return result
  }
  if let Some(action)=owned_fd::Collaboration::from_path(op){
   if method!="POST"||state.owner.is_none()||peer_read||repo!=route||!repo_collaboration::available(f,slug){return not_found()}
   if origin!=Some(f.origin.as_str())||site!=Some("same-origin")||mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
   if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
   let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
   if size>16384{return answer(413,"Form too large")}
   let Some(raw)=input_body(stream,initial,size)else{return bad_head()};
   return repo_collaboration::post(f,slug,action,&raw,&cookies)
  }
  if matches!(op,"pulls/create"|"pulls/merge"|"pulls/merge-commit"|"pulls/squash"|"pulls/update-branch"|"pulls/resolve"|"pulls/comment"|"pulls/close"){
   let Some(socket)=state.owner else{return not_found()};
   if method!="POST"||peer_read||repo!=route||slug!=f.slug{return not_found()}
   if origin!=Some(f.origin.as_str())||site!=Some("same-origin")||mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
   if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
   let Some(size)=len.and_then(copy_lease::decimal).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
   if op=="pulls/resolve"{
    if size>65536{return answer(413,"Form too large")}
    let Some(raw)=input_body_bounded(stream,initial,size,65536)else{return bad_head()};
    *delivery=Delivery::Resolution;
    return repo_pull_resolve::post(socket,f,slug,&raw,&cookies)
   }
   let limit=match op{"pulls/create"=>16384,"pulls/comment"|"pulls/merge-commit"|"pulls/squash"=>7168,_=>512};
   if size>limit{return answer(413,"Form too large")}
   let Some(raw)=input_body(stream,initial,size)else{return bad_head()};
   let result=match op{
    "pulls/create"=>repo_pull_open::create(socket,f,slug,&raw,&cookies),
    "pulls/merge"=>repo_pull_merge::merge(socket,f,slug,&raw,&cookies,repo_pull_merge::Action::FastForward),
    "pulls/merge-commit"=>repo_pull_merge::merge(socket,f,slug,&raw,&cookies,repo_pull_merge::Action::MergeCommit),
    "pulls/squash"=>repo_pull_merge::merge(socket,f,slug,&raw,&cookies,repo_pull_merge::Action::Squash),
    "pulls/update-branch"=>repo_pull_merge::merge(socket,f,slug,&raw,&cookies,repo_pull_merge::Action::UpdateBranch),
    _=>repo_pull_activity::post(f,slug,op,&raw,&cookies),
   };
   // A stale confirmation re-renders the authorized conversation in place.
   if result.0==409&&matches!(op,"pulls/merge"|"pulls/merge-commit"|"pulls/squash"|"pulls/update-branch"){
    *delivery=Delivery::PullReview;
   }
   return result
  }
  if matches!(op.split('/').next(),Some("issues"|"discussions"|"pulls")){
   if method!="GET"{return method_denied()}
   if mode!=Some("navigate")||dest!=Some("document")||!matches!(site,Some("none")|Some("same-origin")){return untrusted()}
   if !initial.is_empty()||ct.is_some()||len.is_some_and(|s|s!="0"){return bad_head()}
   if let Some((number,revision))=owned_fd::conflict_number(op){
    if state.owner.is_none()||peer_read||repo!=route||slug!=f.slug{return not_found()}
    *delivery=Delivery::Resolution;
    return repo_pull_resolve::page(f,slug,number,revision,&cookies)
   }
   if owned_fd::pull_review(op){
    if peer_read||slug!=f.slug{return not_found()}
    let result=repo_pull_revisions::page(f,path,&cookies,state.owner.is_some());
    if result.0==200{*delivery=Delivery::Code}
    return result
   }
   let primary=op.starts_with("pulls/")&&state.owner.is_some()&&!peer_read&&slug==f.slug;
   if owned_fd::review_card(op).is_some()&&(!primary||owned_fd::review_path(path).is_none()){return not_found()}
   let activity=primary&&f.maintenance().is_some_and(|h|h.pr_open());
   let merge=primary&&f.maintenance().is_some_and(|h|h.pr_merge());
   let pr_actions=rv_ui::pr::Actions{comment:activity,close:activity,merge,..Default::default()};
   let collaboration=state.owner.is_some()&&!peer_read&&repo_collaboration::available(f,slug);
   let result=repo_pages::page(f,path,&cookies,repo_pages::Features{discussions:true,peer_read,pr_actions,collaboration,issue_projects:collaboration,..Default::default()});
   if result.0==200&&matches!(op.split('/').next(),Some("issues"|"discussions")){*delivery=Delivery::Code}
   if primary&&owned_fd::pull_snapshot(op).is_some()&&matches!(result.0,200|409){
    *delivery=Delivery::PullReview;
   }
   return result
  }
  if !matches!(op,""|"settings"|"settings/set"|"tokens"|"tokens/issue"|"tokens/revoke"){return not_found();}
  if !op.is_empty()&&repo!=route&&!(op=="settings"&&method=="GET"&&owned_fd::settings_page(path).is_some()){return not_found()}
  if repo_create::ready(f).is_none(){return unavailable()}
  let access=match maintenance_pages::access(f,slug,&cookies){
   Some(Some(access))=>access,Some(None)=>return not_found(),None=>return unavailable()
  };
  if !op.is_empty()&&access!=3&&(!op.starts_with("tokens")||!f.maintenance().is_some_and(|h|h.active_member(slug))){
   return browser_denied_lang(browser_discussion::locale(&cookies));
  }
  if op.starts_with("settings"){
   return repo_acl::route(stream,initial,f,slug,&mut state.acl,method,path,origin,site,mode,dest,ct,len,&cookies)
  }
  if op.starts_with("tokens"){
   return pat::route(stream,initial,f,slug,&mut state.pat,receipt,method,path,origin,site,mode,dest,ct,len,&cookies)
  }
  if route.ends_with('/'){return not_found()}
  if method!="GET"{return method_denied();}
  if mode!=Some("navigate")||dest!=Some("document")||!matches!(site,Some("none")|Some("same-origin")){return untrusted();}
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|v|v!="0"){return bad_head();}
  let live_member=state.owner.is_some()&&f.maintenance().is_some_and(|h|h.active_member(slug));
  let branch_delete=!peer_read&&state.owner.is_some()&&f.maintenance().is_some_and(|h|h.is_hot()&&(slug==f.slug||h.active_member(slug)));
  let result=repo_pages::code_page(f,path,&cookies,repo_pages::CodeFeatures{branch_create:live_member,branch_delete,fork_create:live_member,file_edit:live_member,archive:state.owner.is_some(),discussions:true,search:!peer_read,peer_read,..Default::default()});
  // No fallback for unreadable Git or any stale requested branch/path.
  // The earlier maintenance UX is only allowed when the exact registered
  // empty tree is proven under exclusive cold lease, not merely a 503.
  if result.0==503 && repo==route && repo_pages::known_cold_empty(f,slug,&cookies){
   return maintenance_pages::code(f,slug,&cookies)
  }
  if result.0==200{*delivery=Delivery::Code}
  return result;
 }
 repo_create::route(stream,initial,f,&mut state.pending,method,path,origin,site,mode,dest,ct,len,&cookies)
}
fn schema_cookie(f:&volume::Fence)->Option<i64>{
 let db=Db::open(f,false)?;
 db.check_schema(f,false)?;
 let cookie=db.scalar(b"PRAGMA main.schema_version\0",None)??;
 db.identity(f)?;db.control(b"COMMIT\0")?;db.close()?;Some(cookie)
}
fn readiness(f:&volume::Fence,cookie:i64)->bool{
 (||{
  let db=Db::open(f,false)?;
  db.control(b"BEGIN DEFERRED\0")?;
  let ok=db.scalar(b"PRAGMA main.application_id\0",None)?==Some(APP_ID)&&db.scalar(b"PRAGMA main.user_version\0",None)?==Some(6)&&
     db.scalar(b"PRAGMA main.schema_version\0",None)?==Some(cookie);
  db.identity(f)?;db.control(b"COMMIT\0")?;db.close()?;Some(ok)
 })()==Some(true)
}
fn send(stream:&mut TcpStream,mut code:u16,mut body:&str,auth_head:Option<human_auth::Header>,pat_page:Option<pat::Receipt>,delivery:Delivery){
 let search=matches!(delivery,Delivery::Search);
 let signin=matches!(delivery,Delivery::SignIn)&&auth_head.is_none()&&pat_page.is_none();
 let limit=match delivery{
  Delivery::Asset(a)=>return frontend::send_asset(stream,a),
  Delivery::Download(file) if code==200&&auth_head.is_none()&&pat_page.is_none()=>return file.send(stream),
  Delivery::Editor if matches!(code,200|400|403|409)&&body.starts_with("<!doctype html>")&&auth_head.is_none()&&pat_page.is_none()=>128*1024,
  Delivery::Account|Delivery::Factor if matches!(code,200|400|403|409|429)&&body.starts_with("<!doctype html>")&&auth_head.is_none()&&pat_page.is_none()=>128*1024,
  Delivery::Resolution if matches!(code,200|400|409)&&body.starts_with("<!doctype html>")&&auth_head.is_none()&&pat_page.is_none()=>repo_pull_resolve::MAX_PAGE,
  Delivery::PullReview if matches!(code,200|409)&&body.starts_with("<!doctype html>")&&auth_head.is_none()&&pat_page.is_none()=>repo_pull_review::MAX_PAGE,
  Delivery::Code|Delivery::Search if code==200&&body.starts_with("<!doctype html>")&&auth_head.is_none()&&pat_page.is_none()=>repo_pages::MAX_CODE_PAGE,
  _=>browser_issue::MAX_PAGE,
 };
 let cookie=if code==303 {match auth_head {
 Some(human_auth::Header::Install(t)) if body=="/"||matches!(delivery,Delivery::Account)&&body==account::PASSWORD_CHANGED=>Some(human_auth::Header::Install(t)),
 Some(human_auth::Header::BeginReset(key)) if body=="/login?reset"&&matches!(delivery,Delivery::SignIn)=>Some(human_auth::Header::BeginReset(key)),
 Some(human_auth::Header::EndReset) if body=="/login"&&matches!(delivery,Delivery::SignIn)=>Some(human_auth::Header::EndReset),
 Some(human_auth::Header::Clear) if body=="/login"=>Some(human_auth::Header::Clear),
 Some(human_auth::Header::Locale(l)) if frontend::target(body)==body=>Some(human_auth::Header::Locale(l)),
 Some(human_auth::Header::DiffLayout(layout)) if frontend::valid_diff_location(body)=>Some(human_auth::Header::DiffLayout(layout)),
 Some(human_auth::Header::Viewed(marks)) if frontend::valid_viewed_location(body)=>Some(human_auth::Header::Viewed(marks)),
 _=>None,
 }}else{None};
 if body.len()>limit{code=503;body=r#"{"error":"invalid response"}"#;}
 let reason=match code{200=>"OK",201=>"Created",303=>"See Other",401=>"Unauthorized",429=>"Too Many Requests",403=>"Forbidden",404=>"Not Found",405=>"Method Not Allowed",409=>"Conflict",413=>"Content Too Large",503=>"Service Unavailable",_=>"Bad Request"};
 let secret=if matches!(code,200|201){pat_page}else{None};
 let size=if let Some(p)=secret.as_ref(){p.intro.len()+p.prefix.len()+43+p.outro.len()}else if code==303{0}else{body.len()};
 let kind=if matches!(delivery,Delivery::Json){"application/json"}else if secret.is_some()||body.starts_with("<!doctype html>"){"text/html; charset=utf-8"}else{"text/plain; charset=utf-8"};
 let location=if code==303{let h=format!("Location: {}\r\n",body);body="";h}else{String::new()};
 let mut h=format!("HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",code,reason,kind,size);
 for &(name,value) in rv_ui::HTML_HEADERS{
  h.push_str(name);h.push_str(": ");h.push_str(value);
  if signin&&matches!(code,200|401)&&body.starts_with("<!doctype html>")&&name=="Content-Security-Policy"{
   h.push_str("; ");h.push_str(rv_ui::SIGNIN_SCRIPT_POLICY);
  }
  h.push_str("\r\n");
 }
 h.push_str("Cross-Origin-Resource-Policy: same-origin\r\nX-Robots-Tag: noindex\r\nConnection: close\r\n");
 if matches!(delivery,Delivery::Json)&&code==401{h.push_str("WWW-Authenticate: Bearer\r\n")}
 h.push_str(&location);
 let stop=Instant::now()+Duration::from_secs(2);
 if code==429{h.push_str(if search{"Retry-After: 1\r\n"}else{"Retry-After: 30\r\n"});}
 if secret.is_some(){
  h=h.replace("Referrer-Policy: same-origin","Referrer-Policy: no-referrer")
    .replace("default-src 'none';",&format!("default-src 'none'; script-src '{}';",pat::NO_REPLAY_CSP));
 }
 if matches!(delivery,Delivery::Factor)&&code==200&&body.contains("id=\"one-time-content\""){
  // Keep same-origin for the enrollment form. no-referrer turns the next
  // browser POST's Origin into null. No receipt data appears in a URL.
  h=h.replace("default-src 'none';",&format!("default-src 'none'; script-src '{}';",rv_ui::account::two_factor::CLEAR_CSP));
 }
 if cookie.is_none(){h.push_str("\r\n");}
 let mut parts:Vec<&[u8]>=vec![h.as_bytes()];
 match &cookie{
  Some(human_auth::Header::Install(t))=>{
   parts.extend_from_slice(&[b"Set-Cookie: __Host-rvsession=",t.text().as_bytes(),
    b"; Path=/; Secure; HttpOnly; SameSite=Strict\r\n"]);
  },
  Some(human_auth::Header::Locale(l))=>{
   parts.extend_from_slice(&[b"Set-Cookie: __Host-rvlocale=",l.code().as_bytes(),b"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=31536000\r\n"]);
  },
  Some(human_auth::Header::DiffLayout(layout))=>{
   let value: &[u8]=match layout{
    rv_ui::commit::Layout::Unified=>b"unified",
    rv_ui::commit::Layout::Split=>b"split",
   };
   parts.extend_from_slice(&[b"Set-Cookie: __Host-rvdiff=",value,b"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=31536000\r\n"]);
  },
  Some(human_auth::Header::Viewed(marks))=>{
   parts.extend_from_slice(&[b"Set-Cookie: __Host-rvreview=",marks.bytes(),b"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=31536000\r\n"]);
  },
  Some(human_auth::Header::BeginReset(key))=>{
   parts.extend_from_slice(&[b"Set-Cookie: __Host-rvreset=",&key.0,
    b"; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900\r\n"]);
  },
  Some(human_auth::Header::EndReset)=>{
   parts.push(b"Set-Cookie: __Host-rvreset=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0\r\n");
  },
  Some(human_auth::Header::Clear)=>{
   parts.push(b"Set-Cookie: __Host-rvsession=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0\r\n");
  },
  None=>{},
 }
 if cookie.is_some(){parts.push(b"\r\n");}
 if let Some(p)=&secret{parts.extend_from_slice(&[p.intro.as_bytes(),p.prefix.as_bytes(),p.secret.text().as_bytes(),p.outro.as_bytes()]);}
 else{parts.push(body.as_bytes());}
 for part in parts{
  let mut at=0;while at<part.len(){
   let Some(left)=stop.checked_duration_since(Instant::now()) else{return};
   if left.is_zero()||stream.set_write_timeout(Some(left)).is_err(){return}
   match stream.write(&part[at..]){Ok(n) if n>0=>at+=n,Err(e) if e.kind()==io::ErrorKind::Interrupted=>{},_=>return}
  }
 }
}

fn complete(stream:&mut TcpStream){
 // Early 4xx returns need not parse or authenticate bodies. Complete the
 // response before closing and briefly discard only remaining bounded
 // transport bytes. Otherwise a local TCP close with unconsumed unread
 // bytes can abort a valid 4xx response between header and body.
 if stream.shutdown(std::net::Shutdown::Write).is_err(){return}
 let start=Instant::now();let mut buf=[0u8;512];let mut total=0usize;
 while total<16384{
  let Some(left)=Duration::from_millis(40).checked_sub(start.elapsed()) else{break};
  if left.is_zero()||stream.set_read_timeout(Some(left)).is_err(){break}
  match stream.read(&mut buf){Ok(n) if n>0=>total+=n,_=>break}
 }
 unsafe{human_auth::wipe(&mut buf);}
}
fn dispatch(stream:&mut TcpStream,f:&volume::Fence,cookie:i64,state:&mut Browser)->Option<repo_create::Completion>{
 let mut auth_head=None;let mut receipt=None;let mut delivery=Delivery::Standard;
 let (code,body)=match packet(stream){
  Some((head,tail))=>http(stream,&head,tail,f,cookie,state,&mut auth_head,&mut receipt,&mut delivery),None=>bad_head(),
 };
 send(stream,code,&body,auth_head,receipt,delivery);complete(stream);
 state.pending.take_completion()
}
#[cfg(test)]
mod delivery_tests;

const OWNED_FD_REQUEST_LIMIT: usize = 192;
#[path = "../../owner_watchdog.rs"]
mod owner_watchdog;
use owner_watchdog::WORKER_TIMEOUT as OWNED_FD_WATCHDOG;

fn serve_owned_requests(
 channel: &std::os::unix::net::UnixDatagram,
 started: Instant,
 mut owner_alive: impl FnMut() -> bool,
 mut handle: impl FnMut(&mut TcpStream)->Option<repo_create::Completion>,
) -> bool {
 let mut done = 0;
 while started.elapsed() < OWNED_FD_WATCHDOG && owner_alive() {
  match owned_fd::recv_stream(channel) {
   Ok(mut stream) => {
    // Keep serving the lifetime socket after the last allowed request so
    // the owner can verify the final ACK and perform its handback checks.
    if done == OWNED_FD_REQUEST_LIMIT || started.elapsed() >= OWNED_FD_WATCHDOG || !owner_alive() {
     return false;
    }
    done += 1;
    let response=match handle(&mut stream){
     None=>"D".to_owned(),
     Some(repo_create::Completion::Created(slug))=>format!("C{slug}"),
     Some(repo_create::Completion::Uncertain)=>"E".to_owned(),
    };
    drop(stream);
    if !owner_alive() || channel.send(response.as_bytes()).ok()!=Some(response.len()){return false;}
   }
   Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
   Err(_) => return false,
  }
 }
 true
}

fn serve_owned_fd(slug:&str,authority:&str,channel:&str,hot:&[String],merge:Option<copy_lease::MergeConfig<'_>>,external:Option<external_trust::External>)->bool{
 use std::os::{fd::FromRawFd,unix::net::UnixDatagram};
 unsafe extern "C"{fn fcntl(fd:i32,cmd:i32,...)->i32;}
 let Some(fd)=copy_lease::decimal(channel).and_then(|v|i32::try_from(v).ok()).filter(|v|*v>=3)else{return false};
 if hot.iter().take(3).any(|s|s==channel)||unsafe{fcntl(fd,2,1)}<0{return false}
 let c=unsafe{UnixDatagram::from_raw_fd(fd)};
 if !c.local_addr().is_ok_and(|a|a.as_pathname().is_none())||!c.peer_addr().is_ok_and(|a|a.as_pathname().is_none()){return false}
 let Some(f)=volume::Fence::start_mode(slug,authority,Some(hot),merge,external)else{return false};
 let Some(h)=f.maintenance()else{return false};
 let cookie={let Some(_gate)=h.hot_gate()else{return false};let Some(n)=schema_cookie(&f)else{return false};if repo_create::ready(&f).is_none(){return false}n};
 if c.set_read_timeout(Some(Duration::from_millis(200))).is_err()||c.set_write_timeout(Some(Duration::from_secs(2))).is_err()||c.send(b"RVB1").ok()!=Some(4){return false}
 let mut state=Browser{search:repo_search::ScanGate::new(),owner:Some(&c),pending:repo_create::Pending::new(),accounts:accounts::Pending::new(),brake:human_auth::Brake::new(),pat:pat::Permits::new(),acl:repo_acl::Pending::new(),agent:agent_id::Permits::new()};
 serve_owned_requests(&c, Instant::now(), || h.owner_alive(), |stream| dispatch(stream,&f,cookie,&mut state))
}
fn serve(slug:&str,authority:&str,port:u16,hot:Option<&[String]>)->bool{
 let Some(f)=volume::Fence::start(slug,authority,hot) else{return false};
 let Some(cookie)=schema_cookie(&f) else{return false};
 if repo_create::ready(&f).is_none(){return false}
 let listener=match TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,port)){Ok(l)=>l,Err(_)=>return false};
 if listener.set_nonblocking(true).is_err(){return false}
 let local=match listener.local_addr(){Ok(a)=>a,Err(_)=>return false};
 println!("LISTEN {}",local);if io::stdout().flush().is_err(){return false}
 let mut done=0usize;let lifetime=Instant::now();let mut state=Browser{search:repo_search::ScanGate::new(),owner:None,pending:repo_create::Pending::new(),accounts:accounts::Pending::new(),brake:human_auth::Brake::new(),pat:pat::Permits::new(),acl:repo_acl::Pending::new(),agent:agent_id::Permits::new()};
 while done<128&&lifetime.elapsed()<Duration::from_secs(240)&&f.maintenance().is_some_and(|h|h.owner_alive()){
  match listener.accept(){
   Ok((mut stream,_))=>{
    done+=1;
    let _=dispatch(&mut stream,&f,cookie,&mut state);
   },
   Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
   Err(_)=>return false,
  }
 }
 true
}
fn main()->ExitCode{
 let a:Vec<String>=std::env::args().collect();
 unsafe{volume::umask(0o077);}
 // The external profile is paired-anchor only. Fresh trust and the
 // durable catalogue are separate fixed production directories.
 if a.len()>=25&&matches!(a[1].as_str(),"--borrow-owner-service-catalogue-fd-external-pr-merge-v1"|"--borrow-owner-service-catalogue-fd-external-pr-merge-v2"){
  let Some(external)=external_trust::External::parse(&a[5..11])else{return ExitCode::from(3)};
  let open=match a[13].as_str(){"0"=>false,"1"=>true,_=>return ExitCode::from(3)};
  let config=copy_lease::MergeConfig{trust:std::path::Path::new(&a[11]),pack:&a[12],open,merge_commit:a[1].ends_with("-v2"),fingerprint:&a[14]};
  return if serve_owned_fd(&a[2],&a[3],&a[4],&a[15..],Some(config),Some(external)){ExitCode::SUCCESS}else{ExitCode::from(3)};
 }
 if a.len()>=21&&a[1]=="--borrow-owner-service-catalogue-fd-external-v1"{
  let Some(external)=external_trust::External::parse(&a[5..11])else{return ExitCode::from(3)};
  return if serve_owned_fd(&a[2],&a[3],&a[4],&a[11..],None,Some(external)){ExitCode::SUCCESS}else{ExitCode::from(3)};
 }
 if a.len()>=19&&matches!(a[1].as_str(),"--borrow-owner-service-catalogue-fd-pr-merge-v1"|"--borrow-owner-service-catalogue-fd-pr-merge-v2"){
  let open=match a[7].as_str(){"0"=>false,"1"=>true,_=>return ExitCode::from(3)};
  let config=copy_lease::MergeConfig{trust:std::path::Path::new(&a[5]),pack:&a[6],open,merge_commit:a[1].ends_with("-v2"),fingerprint:&a[8]};
  return if serve_owned_fd(&a[2],&a[3],&a[4],&a[9..],Some(config),None){ExitCode::SUCCESS}else{ExitCode::from(3)};
 }
 if a.len()>=15&&a[1]=="--borrow-owner-service-catalogue-fd-v1"{
  return if serve_owned_fd(&a[2],&a[3],&a[4],&a[5..],None,None){ExitCode::SUCCESS}else{ExitCode::from(3)};
 }
 if a.len()>=14&&a[1]=="--borrow-owner-service-catalogue"{
  return if serve(&a[2],&a[3],0,Some(&a[4..])){ExitCode::SUCCESS}else{ExitCode::from(3)};
 }
 if (a.len()==5||a.len()==7)&&a[1]=="--serve-repo-maintenance"{
  if a.len()==7{
   if a[5]!="--qa-stop-at"||a[6].parse::<u8>().ok().is_none_or(|n|!repo_create::qa_stage(n)){return ExitCode::from(3)}
  }
  if let Ok(port)=a[4].parse::<u16>(){if serve(&a[2],&a[3],port,None){return ExitCode::SUCCESS}}
 }else if a.len()==4&&matches!(a[1].as_str(),"--recover-repo-maintenance"|"--recover-application-repositories"){
  let external=if a[1]=="--recover-application-repositories"{
   let Some(e)=external_trust::External::observe_recovery()else{return ExitCode::from(3)};Some(e)
  }else{None};
  if let Some(f)=volume::Fence::start_mode(&a[2],&a[3],None,None,external){
   if repo_create::recover(&f).is_some(){println!("RATTLE_LOCAL_REPO_RECOVERED");return ExitCode::SUCCESS}
  }
 }
 ExitCode::from(3)
}
