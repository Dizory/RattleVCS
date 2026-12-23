// SPDX-License-Identifier: MIT
mod printable;
mod json;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::{ptr, str};
use std::time::{SystemTime,UNIX_EPOCH};

type Sqlite = *mut c_void;
type Statement = *mut c_void;
type Destruct = Option<unsafe extern "C" fn(*mut c_void)>;

unsafe extern "C" {
    fn sqlite3_libversion_number() -> i32;
    fn sqlite3_open_v2(path: *const u8, out: *mut Sqlite, flags: i32, vfs: *const u8) -> i32;
    fn sqlite3_close(db: Sqlite) -> i32;
    fn sqlite3_db_readonly(db: Sqlite, name: *const u8) -> i32;
    fn sqlite3_limit(db:Sqlite,category:i32,value:i32)->i32;
    fn sqlite3_busy_timeout(db: Sqlite, ms: i32) -> i32;
    fn sqlite3_prepare_v2(db: Sqlite, sql: *const u8, bytes: i32, stmt: *mut Statement, tail: *mut *const u8) -> i32;
    fn sqlite3_stmt_readonly(stmt: Statement) -> i32;
    fn sqlite3_bind_text(stmt: Statement, i: i32, value: *const u8, bytes: i32, drop: Destruct) -> i32;
    fn sqlite3_bind_blob(stmt:Statement,i:i32,p:*const u8,n:i32,drop:Destruct)->i32;
    fn sqlite3_bind_int64(stmt:Statement,i:i32,n:i64)->i32;
    fn sqlite3_column_blob(stmt:Statement,i:i32)->*const u8;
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
const QUERY:&[u8]=b"SELECT c.id,c.scope_mask,c.digest FROM main.agent_credentials c JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.session_revision=c.issuer_revision AND u.role='owner' WHERE c.slug=?1 AND c.audience='forge-api' AND c.issued_at<=?2 AND c.expires_at>?2 AND c.digest=?3 LIMIT 2\0";

fn sqlite_ok(code: i32) -> Option<()> {
    if code == SQLITE_OK { Some(()) } else { None }
}

struct Db(Sqlite);

impl Db {
    fn open(write:bool) -> Option<Self> {
        if unsafe { sqlite3_libversion_number() } < MIN_SQLITE { return None; }
        let mut handle = Db(ptr::null_mut());
        let rc = unsafe { sqlite3_open_v2(
            b"issue-copy.sqlite3\0".as_ptr(), &mut handle.0,
            (if write {OPEN_READWRITE} else {1}) | OPEN_PRIVATECACHE | OPEN_NOFOLLOW, ptr::null(),
        ) };
        sqlite_ok(rc)?;
        if handle.0.is_null() { return None; }
        // Bound materialisation of the fixed schema-description SQL before allocation.
        unsafe {sqlite3_limit(handle.0,0,262144);sqlite3_limit(handle.0,1,65536);}
        if unsafe { sqlite3_db_readonly(handle.0, b"main\0".as_ptr()) } != (if write{0}else{1}) { return None; }
        sqlite_ok(unsafe { sqlite3_busy_timeout(handle.0, 100) })?;
        handle.control(b"PRAGMA trusted_schema=OFF\0")?;
        if write{handle.control(b"PRAGMA query_only=OFF\0")?}else{handle.control(b"PRAGMA query_only=ON\0")?}
        handle.control(b"PRAGMA foreign_keys=ON\0")?;
        if handle.scalar(b"PRAGMA foreign_keys\0",None)?!=Some(1){return None;}
        if handle.scalar(b"PRAGMA trusted_schema\0", None)? != Some(0)
            || handle.scalar(b"PRAGMA query_only\0", None)? != Some(if write{0}else{1}) { return None; }
        Some(handle)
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
        if !self.0.is_null() { unsafe { sqlite3_close(self.0); } }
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
 fn close(mut self)->Option<()>{let v=self.0;self.0=ptr::null_mut();sqlite_ok(unsafe{sqlite3_close(v)})}
 fn check_schema(&self,write:bool)->Option<()>{
  if write{self.control(b"BEGIN IMMEDIATE\0")?}else{self.control(b"BEGIN DEFERRED\0")?}
  if self.scalar(b"PRAGMA main.application_id\0",None)?!=Some(APP_ID)||self.scalar(b"PRAGMA main.user_version\0",None)?!=Some(6){return None;}
  let s=self.prepare(SCHEMA,true)?;
  unsafe{
   if sqlite3_step(s.0)!=SQLITE_ROW || sqlite3_column_type(s.0,0)!=3 || sqlite3_column_bytes(s.0,0)!=CATALOG_SIZE as i32{return None;}
   let p=sqlite3_column_text(s.0,0);if p.is_null()||sha(std::slice::from_raw_parts(p,CATALOG_SIZE))?!=PIN||sqlite3_step(s.0)!=SQLITE_DONE{return None;}
  }s.finish()
 }
 fn check(&self,name:&[u8],tok:&[u8],required:i64)->Option<String>{
  if !tok.starts_with(b"rva_api_")||tok.len()!=51||!tok[8..].iter().all(|c|alnum(*c)){return Some("401".to_string())}
  let mut input=b"RattleVCS Forge service bearer credential v1\0forge-api\0".to_vec();input.extend_from_slice(tok);let dig=sha(&input)?;
  let now=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();if now>i64::MAX as u64{return None;}
  let s=self.prepare(QUERY,true)?;unsafe {
   sqlite_ok(sqlite3_bind_text(s.0,1,name.as_ptr(),name.len() as i32,None))?;
   sqlite_ok(sqlite3_bind_int64(s.0,2,now as i64))?;
   sqlite_ok(sqlite3_bind_blob(s.0,3,dig.as_ptr(),32,None))?;
   let rc=sqlite3_step(s.0);
   if rc==SQLITE_DONE{s.finish()?;return Some("401".to_string())}
   if rc!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=3||sqlite3_column_type(s.0,1)!=1||sqlite3_column_type(s.0,2)!=4{return None;}
   if sqlite3_column_bytes(s.0,0)!=22||sqlite3_column_bytes(s.0,2)!=32{return None;}
   let ident=sqlite3_column_text(s.0,0);let check=sqlite3_column_blob(s.0,2);
   if ident.is_null()||check.is_null()||CRYPTO_memcmp(check,dig.as_ptr(),32)!=0{return None;}
   let id=std::slice::from_raw_parts(ident,22); if !id.iter().all(|v|alnum(*v)){return None;}
   let id=str::from_utf8(id).ok()?.to_string();let mask=sqlite3_column_int64(s.0,1);
   if mask<1||mask>1023||sqlite3_step(s.0)!=SQLITE_DONE{return None;}s.finish()?;
   if mask&required==0{return Some("403".to_string())}
   Some(format!("agent:{}",id))
  }
 }
}
enum Val<'a>{Text(&'a str),Num(i64)}
impl Db{
 fn bound<'a>(&self,sql:&[u8],args:&[Val<'a>],r:bool)->Option<Stmt>{
  let s=self.prepare(sql,r)?;
  for (i,v) in args.iter().enumerate(){let idx=i as i32+1;unsafe{match v{
   Val::Text(t)=>sqlite_ok(sqlite3_bind_text(s.0,idx,t.as_bytes().as_ptr(),t.len() as i32,None))?,
   Val::Num(n)=>sqlite_ok(sqlite3_bind_int64(s.0,idx,*n))?,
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
fn fixture()->bool{
 use std::os::unix::fs::MetadataExt;
 let dir=match std::fs::canonicalize("."){Ok(x)=>x,Err(_)=>return false};
 if dir.parent()!=Some(std::path::Path::new("/tmp"))||!dir.file_name().and_then(|v|v.to_str()).map_or(false,|x|x.starts_with("rv-issue-write-lab-")){return false}
 let d=match std::fs::symlink_metadata(&dir){Ok(x)=>x,Err(_)=>return false};
 if !d.is_dir()||d.mode()&0o777!=0o700{return false}
 for name in ["issue-copy.sqlite3",".rv-fixture-only"]{let m=match std::fs::symlink_metadata(name){Ok(x)=>x,Err(_)=>return false};if !m.is_file()||m.nlink()!=1||m.uid()!=d.uid()||m.mode()&0o077!=0{return false}}
 std::fs::read(".rv-fixture-only").ok().as_deref()==Some(b"Local synthetic disposable issue transaction fixture v1\n")
}
// Fixed enum maps outside this helper determine all SQL literals; no user field selects an event or table.
fn publish(db:&Db,slug:&str,who:&str,actor:&str,entity:&str,pay:&str,now:i64,op:u8)->Option<bool>{
 use Val::{Text as T,Num as N};let kind=match op{0=>"issue.opened",1=>"issue.reply.created",2=>"issue.closed",3=>"issue.reopened",4=>"pr.reply.created",5=>"pr.closed",_=>return None};
 if db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1\0",&[T(slug)])?>=8192||db.number(b"SELECT count(*) FROM main.forge_events\0",&[])?>=32768{return Some(false)}
 // Caller owns BEGIN IMMEDIATE throughout: neither subscription nor credential may change before outbox commit.
 let candidates=format!("FROM main.forge_wake_subscriptions s JOIN main.forge_wake_filters f ON f.subscription_id=s.id AND f.kind='{}' ",kind);
 let active="JOIN main.agent_credentials c ON c.id=s.agent_id AND c.slug=s.slug AND c.audience=s.audience JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision ";
 let filt="WHERE s.slug=?1 AND s.disabled_at IS NULL AND (s.entity IS NULL OR s.entity=?2)";
 let extra=" AND c.issued_at<=?3 AND c.expires_at>?3 AND (c.scope_mask & 16)!=0 AND s.agent_id<>?4";
 if db.number(format!("SELECT count(*) {}{}\0",candidates,filt).as_bytes(),&[T(slug),T(entity)])?>32{return Some(false)}
 let recv=format!("{}{}{}{}",candidates,active,filt,extra);
 let ctx=[T(slug),T(entity),N(now),T(who)];
 let eligible=db.number(format!("SELECT count(*) {}\0",recv).as_bytes(),&ctx)?;
 if eligible>0{
  let full=db.number(format!("SELECT count(*) {} AND (SELECT count(*) FROM main.forge_wake_jobs j WHERE j.slug=s.slug AND j.agent_id=s.agent_id AND j.state IN ('pending','leased'))>=256\0",recv).as_bytes(),&ctx)?;
  if full>0||db.number(b"SELECT count(*) FROM main.forge_wake_jobs WHERE slug=?1\0",&[T(slug)])?+eligible>16384||db.number(b"SELECT count(*) FROM main.forge_wake_jobs\0",&[])?+eligible>65536{return Some(false)}
 }
 let mut raw=[0u8;16];std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut raw).ok()?;let mut eid=String::new();for b in raw.iter(){eid.push_str(&format!("{:02x}",b))}
 db.exec(b"INSERT INTO main.forge_events(event_id,slug,kind,actor,entity,payload,origin_agent,causation_id,hop,created_at) VALUES(?1,?2,?8,?3,?4,?5,?6,NULL,0,?7)\0",&[T(&eid),T(slug),T(actor),T(entity),T(pay),T(who),N(now),T(kind)])?;
 if eligible>0{
  let q=format!("INSERT INTO main.forge_wake_jobs(slug,agent_id,event_id,subscription_id,state) SELECT s.slug,s.agent_id,?5,s.id,'pending' {} ORDER BY s.id\0",recv);
  db.exec(q.as_bytes(),&[T(slug),T(entity),N(now),T(who),T(&eid)])?;
  if db.number(b"SELECT changes()\0",&[])?!=eligible{return None}
 }
 Some(true)
}
impl Db{
 fn text(&self,sql:&[u8],args:&[Val])->Option<String>{
  let s=self.bound(sql,args,true)?;unsafe{
   if sqlite3_step(s.0)!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=3{return None}
   let n=sqlite3_column_bytes(s.0,0);if n<2||n>32768{return None}
   let p=sqlite3_column_text(s.0,0);if p.is_null(){return None}
   let ans=str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string();
   if sqlite3_step(s.0)!=SQLITE_DONE{return None}s.finish()?;Some(ans)
  }
 }
}
fn apply(slug:&str,token:&str,op:u8,title:&str,body:&str,mut n:i64)->Option<String>{
 use Val::{Text as T,Num as N};
 if !fixture()||!slug_ok(slug.as_bytes()){return None}
 let db=Db::open(true)?;db.check_schema(true)?;
 let actor=db.check(slug.as_bytes(),token.as_bytes(),if op>=4{256}else{64})?;if !actor.starts_with("agent:"){return Some(actor)}
 let who=&actor[6..];if db.number(b"SELECT count(*) FROM main.forge_wake_subscriptions WHERE slug=?1 AND agent_id=?2 AND disabled_at IS NULL\0",&[T(slug),T(who)])?>0{return Some("403".into())}
 let now=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;let mut reply=0i64;let mut clean=String::new();
 if op==0{
  let t=match field(title,false){Some(v)=>v,None=>return Some("400".into())};let b=match field(body,true){Some(v)=>v,None=>return Some("400".into())};
  if db.number(b"SELECT count(*) FROM main.issues WHERE slug=?1\0",&[T(slug)])?>=512||db.number(b"SELECT count(*) FROM main.issues\0",&[])?>=4096{return Some("400".into())}
  n=db.number(b"SELECT coalesce(max(number),0) FROM main.issues WHERE slug=?1\0",&[T(slug)])?.checked_add(1)?;if n<=0||n>2147483647{return Some("400".into())}
  db.exec(b"INSERT INTO main.issues(slug,number,title,body,author,status,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,'open',?6,?6)\0",&[T(slug),N(n),T(&t),T(&b),T(&actor),N(now)])?;
 }else if op==4||op==5{
  if n<=0||n>2147483647{return Some("400".into())}
  if db.number(b"SELECT count(*) FROM main.pull_requests WHERE slug=?1 AND number=?2\0",&[T(slug),N(n)])?!=1{return Some("403".into())}
  let free=db.number(b"SELECT count(*) FROM main.pull_requests p WHERE p.slug=?1 AND p.number=?2 AND p.status='open' AND NOT EXISTS(SELECT 1 FROM main.pull_request_merges m WHERE m.slug=p.slug AND m.pr_number=p.number AND (?3=4 OR m.state='pending'))\0",&[T(slug),N(n),N(op as i64)])?==1;
  if !free{return Some("400".into())}
  if op==4 {
   if body.len()>2048||body.chars().all(|c|separator(c)||matches!(c,'\t'|'\r'|'\n')){return Some("400".into())}
   clean=match field(body,true){Some(v)=>v,None=>return Some("400".into())};
   if db.number(b"SELECT count(*) FROM main.pull_request_comments WHERE slug=?1 AND pr_number=?2\0",&[T(slug),N(n)])?>=128||db.number(b"SELECT count(*) FROM main.pull_request_comments\0",&[])?>=16384{return Some("400".into())}
   reply=db.number(b"SELECT coalesce(max(number),0) FROM main.pull_request_comments WHERE slug=?1 AND pr_number=?2\0",&[T(slug),N(n)])?.checked_add(1)?;if reply<=0||reply>2147483647{return None}
   db.exec(b"INSERT INTO main.pull_request_comments(slug,pr_number,number,author,body,created_at) VALUES(?1,?2,?3,?4,?5,?6)\0",&[T(slug),N(n),N(reply),T(&actor),T(&clean),N(now)])?;
   db.exec(b"UPDATE main.pull_requests SET updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),N(now)])?;
  }else{
   db.exec(b"UPDATE main.pull_requests SET status='closed',closed_by=?3,updated_at=max(updated_at,?4) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),T(&actor),N(now)])?;
  }
 }else{
  if n<=0||n>2147483647{return Some("400".into())}
  if db.number(b"SELECT count(*) FROM main.issues WHERE slug=?1 AND number=?2\0",&[T(slug),N(n)])?!=1{return Some("403".into())}
  let open=db.number(b"SELECT count(*) FROM main.issues WHERE slug=?1 AND number=?2 AND status='open'\0",&[T(slug),N(n)])?==1;
  if (op==1||op==2)&&!open||op==3&&open{return Some("400".into())}
  if op==1 {
   if body.len()>2048 || body.chars().all(|c|separator(c)||matches!(c,'\t'|'\r'|'\n')){return Some("400".into())}
   clean=match field(body,true){Some(v)=>v,None=>return Some("400".into())};
   if db.number(b"SELECT count(*) FROM main.issue_comments WHERE slug=?1 AND issue_number=?2\0",&[T(slug),N(n)])?>=128 || db.number(b"SELECT count(*) FROM main.issue_comments\0",&[])?>=16384{return Some("400".into())}
   reply=db.number(b"SELECT coalesce(max(number),0) FROM main.issue_comments WHERE slug=?1 AND issue_number=?2\0",&[T(slug),N(n)])?.checked_add(1)?;if reply<=0||reply>2147483647{return None}
   db.exec(b"INSERT INTO main.issue_comments(slug,issue_number,number,author,body,created_at) VALUES(?1,?2,?3,?4,?5,?6)\0",&[T(slug),N(n),N(reply),T(&actor),T(&clean),N(now)])?;
   db.exec(b"UPDATE main.issues SET updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),N(now)])?;
  }else if op==2{
   db.exec(b"UPDATE main.issues SET status='closed',closed_by=?4,closed_at=?3,updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),N(now),T(&actor)])?;
  }else if op==3{
   db.exec(b"UPDATE main.issues SET status='open',closed_by=NULL,closed_at=NULL,updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),N(now)])?;
  }else{return None}
 }
 let family=if op>=4{"pr"}else{"issue"};let entity=format!("{}:{}",family,n);
 let pay=if op==1||op==4{format!("{{\"{}\":{},\"reply\":{}}}",family,n,reply)}else{format!("{{\"{}\":{}}}",family,n)};
 if !publish(&db,slug,who,&actor,&entity,&pay,now,op)?{return Some("409".into())}
 let out=if op==1||op==4{format!("{{\"number\":{},\"author\":{},\"body\":{},\"created_at\":{}}}",reply,json::quote(&actor),json::quote(&clean),now)}else if op==5{db.text(b"SELECT json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'source',i.source,'target',i.target,'source_oid',i.source_oid,'target_oid',i.target_oid,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'merged_oid',i.merged_oid,'merged_by',i.merged_by,'closed_by',i.closed_by,'comment_count',(SELECT count(*) FROM main.pull_request_comments c WHERE c.slug=i.slug AND c.pr_number=i.number),'merge_state',coalesce(m.state,'none')) FROM main.pull_requests i LEFT JOIN main.pull_request_merges m ON m.slug=i.slug AND m.pr_number=i.number WHERE i.slug=?1 AND i.number=?2\0",&[T(slug),N(n)])?}else{
  db.text(b"SELECT json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'closed_by',i.closed_by,'closed_at',i.closed_at,'comment_count',(select count(*) from main.issue_comments c where c.slug=i.slug and c.issue_number=i.number)) FROM main.issues i WHERE i.slug=?1 and i.number=?2\0",&[T(slug),N(n)])?
 };
 db.control(b"COMMIT\0")?;db.close()?;Some(format!("200 {}",out))
}
use std::net::{TcpListener,TcpStream};use std::time::{Instant,Duration};
type Reply=(u16,String);
fn answer(status:u16,body:&str)->Reply{(status,body.to_string())}
fn bad_json()->Reply{answer(400,r#"{"error":"invalid JSON"}"#)}
fn bad_view()->Reply{answer(400,r#"{"error":"invalid operation or unavailable object"}"#)}
fn unavailable()->Reply{answer(503,r#"{"error":"service unavailable"}"#)}
fn no_auth()->Reply{answer(401,r#"{"error":"authentication required"}"#)}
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
  raw.extend_from_slice(&buf[..n]);
  if let Some(i)=raw.windows(4).position(|w|w==b"\r\n\r\n"){
   if i>8192{return None;}
   let tail=raw.split_off(i+4);raw.truncate(i);return Some((raw,tail));
  }
  if raw.len()>8192{return None}
 }
}
fn input_body(stream:&mut TcpStream,mut initial:Vec<u8>,size:usize)->Option<Vec<u8>>{
 if size>32768||initial.len()>size{return None}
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
fn check_live(slug:&str,tok:&str,required:i64)->Option<String>{
 let db=Db::open(false)?;db.check_schema(false)?;let r=db.check(slug.as_bytes(),tok.as_bytes(),required)?;
 db.control(b"COMMIT\0")?;db.close()?;Some(r)
}
fn http(stream:&mut TcpStream,head:&[u8],initial:Vec<u8>,host:&str,slug:&str)->Reply{
 if !head.is_ascii(){return bad_head()}
 let s=match str::from_utf8(head){Ok(x)=>x,Err(_)=>return bad_head()};
 let mut lines=s.split("\r\n");let first=lines.next().unwrap_or("");let mut parts=first.split(' ');
 let verb=parts.next().unwrap_or("");
 let path=parts.next().unwrap_or("");
 if parts.next()!=Some("HTTP/1.1")||parts.next().is_some(){return bad_head();}
 let op=match path.strip_prefix(&format!("/repos/{}/api/v1/",slug)){Some("issue_create")=>0u8,Some("issue_comment")=>1,Some("issue_close")=>2,Some("issue_reopen")=>3,Some("pr_comment")=>4,Some("pr_close")=>5,_=>return not_found()};
 let mut seen_host=false;let mut origin=false;let mut auth=None;let mut count=0;
 let mut len:Option<&str>=None;let mut ct:Option<&str>=None;let mut encoded=false;
 for line in lines{
  count+=1;if count>48||line.starts_with(' ')||line.starts_with('\t'){return bad_head()}
  let (k,v)=match line.split_once(':'){Some(x)=>x,None=>return bad_head()};
  if k.is_empty()||!k.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')||v.bytes().any(|c|c<32||c>=127){return bad_head()}
  let v=v.trim_matches(' ');
  if k.eq_ignore_ascii_case("host"){if seen_host||v!=host{return untrusted()}seen_host=true;}
  else if k.eq_ignore_ascii_case("origin"){if origin||v!=format!("http://{}",host){return untrusted()}origin=true;}
  else if k.eq_ignore_ascii_case("authorization"){if auth.is_some(){return no_auth()}auth=Some(v);}
  else if k.eq_ignore_ascii_case("transfer-encoding")||k.eq_ignore_ascii_case("content-encoding"){encoded=true;}
  else if k.eq_ignore_ascii_case("content-length"){if len.is_some(){encoded=true;}len=Some(v);}
  else if k.eq_ignore_ascii_case("content-type"){if ct.is_some(){encoded=true;}ct=Some(v);}
 }
 if !seen_host{return bad_head()}
 let token=match auth.and_then(|a|a.strip_prefix("Bearer ")){Some(t)=>t,None=>return no_auth()};
 let transport=check_live(slug,token,if op>=4{256}else{64});if transport.is_none(){return unavailable()}if transport.as_deref()==Some("401"){return no_auth()}
 let params=if verb=="POST"{
  let kind=ct.map(|v|v.to_ascii_lowercase());
  if encoded||!(kind.as_deref()==Some("application/json")||kind.as_deref()==Some("application/json; charset=utf-8")){
   return bad_json();
  }
  let n=match len {
   Some(s) if s.len()<=6&&!s.is_empty()&&s.bytes().all(|c|c.is_ascii_digit())=>match s.parse::<usize>(){
    Ok(n)=>n,Err(_)=>return bad_json(),},
   _=>return bad_json(),
  };
  if n>32768{return answer(413,r#"{"error":"too large"}"#);}
  match input_body(stream,initial,n).and_then(|body|json::params(&body)){
   Some(fields)=>fields,None=>return bad_json(),
  }
 }else{return method_denied()};
 if transport.as_deref()==Some("403"){return denied()}
 let mut title=None;let mut body=None;let mut number=None;
 for (k,v) in params {match (k.as_str(),v){("title",json::Field::Text(t)) if op==0=>title=Some(t),("body",json::Field::Text(t)) if op<2||op==4=>body=Some(t),("number",json::Field::Int(i)) if op!=0&&i>0&&i<=2147483647=>number=Some(i),_=>return bad_view()}}
 if op==0&&title.is_none() || (op<2||op==4)&&body.is_none() || op!=0&&number.is_none(){return bad_view()}
 let out=apply(slug,token,op,title.as_deref().unwrap_or(""),body.as_deref().unwrap_or(""),number.unwrap_or(0));
 match out.as_deref(){Some("400")=>bad_view(),Some("401")=>no_auth(),Some("403")=>denied(),Some("409")=>answer(409,r#"{"error":"notification unavailable; comment not saved"}"#),Some(o) if o.starts_with("200 ")=>answer(200,&o[4..]),_=>unavailable()}
}
fn serve(slug:&str,count:usize)->bool{
 if !slug_ok(slug.as_bytes())||count==0||count>128||!fixture(){return false}
 let listener=match TcpListener::bind("127.0.0.1:0"){Ok(s)=>s,Err(_)=>return false};
 let host=match listener.local_addr(){Ok(h)=>h.to_string(),Err(_)=>return false};
 if listener.set_nonblocking(true).is_err(){return false}
 println!("LISTEN {}",host);if io::stdout().flush().is_err(){return false}
 let mut done=0;let lifetime=Instant::now();while done<count&&lifetime.elapsed()<Duration::from_secs(60){
  match listener.accept(){Ok((mut stream,_))=>{
   done+=1;let (code,body)=match packet(&mut stream){Some((head,tail))=>http(&mut stream,&head,tail,&host,slug),None=>bad_head()};
   let reason=match code{200=>"OK",401=>"Unauthorized",403=>"Forbidden",404=>"Not Found",405=>"Method Not Allowed",409=>"Conflict",413=>"Content Too Large",503=>"Service Unavailable",_=>"Bad Request"};
   let auth_header=if code==401{"WWW-Authenticate: Bearer\r\n"}else{""};
   let _=stream.set_write_timeout(Some(Duration::from_secs(2)));
   let _=stream.write_all(format!("HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{}\r\n{}",code,reason,body.len(),auth_header,body).as_bytes());
  },Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),Err(_)=>return false}
 }done==count
}
fn main()->ExitCode{let a:Vec<String>=std::env::args().collect();if a.len()==4&&a[1]=="--serve-fixture"&&serve(&a[2],a[3].parse::<usize>().unwrap_or(0)){ExitCode::SUCCESS}else{ExitCode::from(3)}}
