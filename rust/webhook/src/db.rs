// SPDX-License-Identifier: MIT
//! Read/write fixture SQL substrate derived from sealed-review issue root writer.
#[derive(Copy,Clone)]
pub enum Audience {Api,Mcp}
impl Audience{
    fn prefix(self)->&'static [u8]{match self{Self::Api=>b"rva_api_",Self::Mcp=>b"rva_mcp_"}}
    fn label(self)->&'static str{match self{Self::Api=>"forge-api",Self::Mcp=>"forge-mcp"}}
}
#[derive(PartialEq,Eq)]
pub struct Principal{pub id:String,pub mask:i64,pub generation:i64}
pub fn now()->Option<i64>{
    i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()
}
use std::ffi::c_void;
use std::{ptr, str};
use std::time::{Duration,Instant,SystemTime,UNIX_EPOCH};
use crate::Fixture;

type Sqlite = *mut c_void;
type Statement = *mut c_void;
type Destruct = Option<unsafe extern "C" fn(*mut c_void)>;

unsafe extern "C" {
    fn sqlite3_libversion_number() -> i32;
    fn sqlite3_open_v2(path: *const u8, out: *mut Sqlite, flags: i32, vfs: *const u8) -> i32;
    fn sqlite3_close(db: Sqlite) -> i32;
    fn sqlite3_db_readonly(db: Sqlite, name: *const u8) -> i32;
    fn sqlite3_limit(db:Sqlite,category:i32,value:i32)->i32;
    fn sqlite3_file_control(db:Sqlite,name:*const u8,op:i32,arg:*mut c_void)->i32;
    fn sqlite3_progress_handler(db:Sqlite,ops:i32,cb:Option<unsafe extern "C" fn(*mut c_void)->i32>,ctx:*mut c_void);
    fn sqlite3_busy_timeout(db: Sqlite, ms: i32) -> i32;
    fn sqlite3_prepare_v2(db: Sqlite, sql: *const u8, bytes: i32, stmt: *mut Statement, tail: *mut *const u8) -> i32;
    fn sqlite3_stmt_readonly(stmt: Statement) -> i32;
    fn sqlite3_bind_text(stmt: Statement, i: i32, value: *const u8, bytes: i32, drop: Destruct) -> i32;
    fn sqlite3_bind_blob(stmt:Statement,i:i32,p:*const u8,n:i32,drop:Destruct)->i32;
    fn sqlite3_bind_null(stmt:Statement,i:i32)->i32;
    fn sqlite3_bind_int64(stmt:Statement,i:i32,n:i64)->i32;
    fn sqlite3_column_blob(stmt:Statement,i:i32)->*const u8;
    fn sqlite3_column_text(stmt:Statement,i:i32)->*const u8;
    fn sqlite3_column_bytes(stmt:Statement,i:i32)->i32;
    fn EVP_Q_digest(ctx:*mut c_void,algo:*const u8,props:*const u8,p:*const u8,n:usize,out:*mut u8,l:*mut usize)->i32;
    pub(crate) fn CRYPTO_memcmp(a:*const u8,b:*const u8,n:usize)->i32;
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
const QUERY:&[u8]=b"SELECT c.id,c.scope_mask,c.digest,c.generation FROM main.agent_credentials c JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.session_revision=c.issuer_revision AND u.role='owner' WHERE c.slug=?1 AND c.audience=?4 AND c.issued_at<=?2 AND c.expires_at>?2 AND c.digest=?3 LIMIT 2\0";

fn sqlite_ok(code: i32) -> Option<()> {
    if code == SQLITE_OK { Some(()) } else { None }
}

pub struct Db(Sqlite, Box<Instant>);
unsafe extern "C" fn budget(raw:*mut c_void)->i32{
 if raw.is_null(){return 1} if Instant::now()>=unsafe{*raw.cast::<Instant>()}{1}else{0}
}

impl Db {
    pub fn open(fence:&Fixture,write:bool) -> Option<Self> {
        if unsafe { sqlite3_libversion_number() } < MIN_SQLITE { return None; }
        fence.live()?;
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
        unsafe{sqlite3_progress_handler(handle.0,1000,Some(budget),(&mut *handle.1 as *mut Instant).cast());}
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
        handle.identity(fence)?;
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
    pub fn identity(&self,fence:&Fixture)->Option<()>{
        fence.live()?;
        self.same_file()
    }
    fn same_file(&self)->Option<()>{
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

    pub fn control(&self, sql: &[u8]) -> Option<()> {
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
pub fn slug_ok(x:&[u8])->bool{!x.is_empty()&&x.len()<=63&&x.first()!=Some(&b'-')&&x.last()!=Some(&b'-')&&x.iter().all(|v|v.is_ascii_lowercase()||v.is_ascii_digit()||*v==b'-')}
impl Db{
 pub fn close(mut self)->Option<()>{unsafe{sqlite3_progress_handler(self.0,0,None,ptr::null_mut());}sqlite_ok(unsafe{sqlite3_close(self.0)})?;self.0=ptr::null_mut();Some(())}
 pub fn check_schema(&self,write:bool)->Option<()>{
  if write{self.control(b"BEGIN IMMEDIATE\0")?}else{self.control(b"BEGIN DEFERRED\0")?}
  if self.scalar(b"PRAGMA main.application_id\0",None)?!=Some(APP_ID)||self.scalar(b"PRAGMA main.user_version\0",None)?!=Some(6){return None;}
  let s=self.prepare(SCHEMA,true)?;
  unsafe{
   if sqlite3_step(s.0)!=SQLITE_ROW || sqlite3_column_type(s.0,0)!=3 || sqlite3_column_bytes(s.0,0)!=CATALOG_SIZE as i32{return None;}
   let p=sqlite3_column_text(s.0,0);if p.is_null()||sha(std::slice::from_raw_parts(p,CATALOG_SIZE))?!=PIN||sqlite3_step(s.0)!=SQLITE_DONE{return None;}
  }s.finish()
 }
 pub fn auth(&self,name:&[u8],tok:&[u8],aud:Audience)->Option<Option<Principal>>{
  if !tok.starts_with(aud.prefix())||tok.len()!=51||!tok[8..].iter().all(|c|alnum(*c)){return Some(None)}
  let mut input=b"RattleVCS Forge service bearer credential v1\0".to_vec();
  input.extend_from_slice(aud.label().as_bytes());input.push(0);input.extend_from_slice(tok);
  let dig=sha(&input)?;
  let now=now()?;
  let s=self.prepare(QUERY,true)?;unsafe {
   sqlite_ok(sqlite3_bind_text(s.0,1,name.as_ptr(),name.len() as i32,None))?;
   sqlite_ok(sqlite3_bind_int64(s.0,2,now))?;
   sqlite_ok(sqlite3_bind_blob(s.0,3,dig.as_ptr(),32,None))?;
   sqlite_ok(sqlite3_bind_text(s.0,4,aud.label().as_bytes().as_ptr(),aud.label().len() as i32,None))?;
   let rc=sqlite3_step(s.0);
   if rc==SQLITE_DONE{s.finish()?;return Some(None)}
   if rc!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=3||sqlite3_column_type(s.0,1)!=1||sqlite3_column_type(s.0,2)!=4{return None}
   if sqlite3_column_bytes(s.0,0)!=22||sqlite3_column_bytes(s.0,2)!=32{return None}
   let ident=sqlite3_column_text(s.0,0);let check=sqlite3_column_blob(s.0,2);
   if ident.is_null()||check.is_null()||CRYPTO_memcmp(check,dig.as_ptr(),32)!=0{return None}
   let id=std::slice::from_raw_parts(ident,22);
   if !id.iter().all(|v|alnum(*v)){return None}
   let id=str::from_utf8(id).ok()?.to_string();
   let mask=sqlite3_column_int64(s.0,1);
   if sqlite3_column_type(s.0,3)!=1{return None}
   let generation=sqlite3_column_int64(s.0,3);
   if mask<1||mask>1023||!(0..=2147483647).contains(&generation)||sqlite3_step(s.0)!=SQLITE_DONE{return None}s.finish()?;
   Some(Some(Principal{id,mask,generation}))
  }
 }

}
pub enum Val<'a>{Text(&'a str),Num(i64),Blob(&'a [u8]),Null}
impl Db{
 fn bound<'a>(&self,sql:&[u8],args:&[Val<'a>],r:bool)->Option<Stmt>{
  let s=self.prepare(sql,r)?;
  for (i,v) in args.iter().enumerate(){let idx=i as i32+1;unsafe{match v{
   Val::Text(t)=>sqlite_ok(sqlite3_bind_text(s.0,idx,t.as_bytes().as_ptr(),t.len() as i32,None))?,
   Val::Num(n)=>sqlite_ok(sqlite3_bind_int64(s.0,idx,*n))?,
   Val::Blob(b)=>sqlite_ok(sqlite3_bind_blob(s.0,idx,b.as_ptr(),i32::try_from(b.len()).ok()?,None))?,
   Val::Null=>sqlite_ok(sqlite3_bind_null(s.0,idx))?,
  }}}Some(s)
 }
 pub fn number(&self,sql:&[u8],args:&[Val])->Option<i64>{
   let s=self.bound(sql,args,true)?;unsafe{
    if sqlite3_step(s.0)!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=SQLITE_INTEGER{return None}
    let v=sqlite3_column_int64(s.0,0);if sqlite3_step(s.0)!=SQLITE_DONE{return None} s.finish()?;Some(v)
   }
 }
 pub fn exec(&self,sql:&[u8],args:&[Val])->Option<()>{
   let s=self.bound(sql,args,false)?;if unsafe{sqlite3_step(s.0)}!=SQLITE_DONE{return None}s.finish()
 }
}
impl Db{
 pub fn text(&self,sql:&[u8],args:&[Val])->Option<String>{
  let s=self.bound(sql,args,true)?;unsafe{
   if sqlite3_step(s.0)!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=3{return None}
   let n=sqlite3_column_bytes(s.0,0);if n<2||n>32768{return None}
   let p=sqlite3_column_text(s.0,0);if p.is_null(){return None}
   let ans=str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string();
   if sqlite3_step(s.0)!=SQLITE_DONE{return None}s.finish()?;Some(ans)
  }
 }
}

// Native runner receipt helper: DB rows never expose protected digests or
// other identity metadata to the route. SHA-256/constant-time via OpenSSL.
impl Db{
 pub fn identify_and_size(&self,fence:&Fixture)->Option<()>{
  self.identity(fence)?;
  let pages=self.scalar(b"PRAGMA main.page_count\0",None)??;
  let page=self.scalar(b"PRAGMA main.page_size\0",None)??;
  if pages<1||!(512..=65536).contains(&page)||pages.checked_mul(page)?>64*1024*1024{return None}
  Some(())
 }
 pub fn lease_state(&self,sql:&[u8],args:&[Val],generation:i64,token:&str)->Option<Option<String>>{
  let s=self.bound(sql,args,true)?;
  let mut raw=b"Forge wake job lease v1\0".to_vec();raw.extend_from_slice(token.as_bytes());
  let digest=sha(&raw)?;
  unsafe{
   let rc=sqlite3_step(s.0);
   if rc==SQLITE_DONE{s.finish()?;return Some(None)}
   if rc!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=3{return None}
   let n=sqlite3_column_bytes(s.0,0);
   let value=sqlite3_column_text(s.0,0);
   if value.is_null()||!(6..=9).contains(&n){return None}
   let state=str::from_utf8(std::slice::from_raw_parts(value,n as usize)).ok()?.to_string();
   let known=matches!(state.as_str(),"leased"|"completed"|"failed");
   let valid_time=state!="leased"||(sqlite3_column_type(s.0,1)==1&&sqlite3_column_int64(s.0,1)>now()?);
   let authentic=if sqlite3_column_type(s.0,2)==4&&sqlite3_column_bytes(s.0,2)==32{
       let d=sqlite3_column_blob(s.0,2);!d.is_null()&&CRYPTO_memcmp(d,digest.as_ptr(),32)==0
   }else{false};
   let permitted=known&&valid_time&&sqlite3_column_type(s.0,3)==1&&sqlite3_column_int64(s.0,3)==generation&&authentic;
   if sqlite3_step(s.0)!=SQLITE_DONE{return None}
   s.finish()?;
   Some(permitted.then_some(state))
  }
 }
 pub fn job_status(&self,sql:&[u8],args:&[Val])->Option<Option<String>>{
  let s=self.bound(sql,args,true)?;
  unsafe{
   let rc=sqlite3_step(s.0);
   if rc==SQLITE_DONE{s.finish()?;return Some(None)}
   if rc!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=3{return None}
   let n=sqlite3_column_bytes(s.0,0);let p=sqlite3_column_text(s.0,0);
   if p.is_null()||!(2..=256).contains(&n){return None}
   let value=str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string();
   if sqlite3_step(s.0)!=SQLITE_DONE{return None}
   s.finish()?;
   Some(Some(value))
  }
 }
}
// SPDX-License-Identifier: MIT
// Concatenated to the sealed SQLite adapter. EVP SHA-256 remains the same
// implementation the native and .29 receipt verifier already use.
unsafe extern "C"{fn RAND_priv_bytes(out:*mut u8,len:i32)->i32;}

pub fn wake_hex(s:&str)->bool{
 s.len()==32&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}
pub fn new_wake_token()->Option<(String,[u8;32])>{
 const HEX:&[u8;16]=b"0123456789abcdef";
 let mut r=[0u8;16];
 if unsafe{RAND_priv_bytes(r.as_mut_ptr(),16)}!=1{return None}
 let mut raw=b"Forge wake job lease v1\0".to_vec();
 for byte in r {raw.push(HEX[(byte>>4) as usize]);raw.push(HEX[(byte&15) as usize]);}
 let digest=sha(&raw)?;
 let token=str::from_utf8(raw.get(raw.len().checked_sub(32)?..)?).ok()?.to_string();
 Some((token,digest))
}
fn wake_id(s:&str)->bool{
 !s.is_empty()&&s.len()<=10&&s.as_bytes().first()!=Some(&b'0')&&s.bytes().all(|b|b.is_ascii_digit())&&
 s.parse::<i32>().ok().is_some_and(|n|n>0)
}
fn wake_entity(s:&str,kind:&str)->bool{
 let mut p=s.split(':');
 let family=p.next().unwrap_or("");
 if !p.next().is_some_and(wake_id){return false}
 match kind{
  "discussion.category.created"=>family=="category"&&p.next().is_none(),
  "discussion.topic.created"|"discussion.answer.changed"|"discussion.lock.changed"=>family=="topic"&&p.next().is_none(),
  "discussion.reply.created"=>family=="reply"&&p.next().is_some_and(wake_id)&&p.next().is_none(),
  "discussion.content.hidden"|"discussion.mention.created"=>match family{
   "topic"=>p.next().is_none(),"reply"=>p.next().is_some_and(wake_id)&&p.next().is_none(),_=>false,
  },
  "pr.opened"|"pr.closed"|"pr.merged"|"pr.reply.created"|"pr.mention.created"=>family=="pr"&&p.next().is_none(),
  "issue.opened"|"issue.closed"|"issue.reopened"|"issue.reply.created"|"issue.mention.created"=>family=="issue"&&p.next().is_none(),
  _=>false,
 }
}
pub struct WakeCandidate {pub id:i64,pub attempts:i64,pub until:Option<i64>,pub event_id:String,pub kind:String,pub entity:String}
impl Db{
 pub fn wake_candidate(&self,sql:&[u8],args:&[Val])->Option<Option<WakeCandidate>>{
  let s=self.bound(sql,args,true)?;
  unsafe{
   let rc=sqlite3_step(s.0);
   if rc==SQLITE_DONE{s.finish()?;return Some(None)}
   if rc!=SQLITE_ROW{return None}
   let read_text=|i:i32,cap:i32|->Option<String>{
    if sqlite3_column_type(s.0,i)!=3{return None}
    let n=sqlite3_column_bytes(s.0,i);
    let p=sqlite3_column_text(s.0,i);
    if !(1..=cap).contains(&n)||p.is_null(){return None}
    Some(str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string())
   };
   if sqlite3_column_type(s.0,0)!=1||sqlite3_column_type(s.0,2)!=1{return None}
   let id=sqlite3_column_int64(s.0,0);
   let attempts=sqlite3_column_int64(s.0,2);
   let state=read_text(1,7)?;
   let until=match (state.as_str(),sqlite3_column_type(s.0,3)){
    ("leased",1) if attempts>0=>Some(sqlite3_column_int64(s.0,3)),
    ("pending",5)=>None,_=>return None
   };
   let event_id=read_text(4,32)?;let kind=read_text(5,32)?;let entity=read_text(6,27)?;
   if id<=0||!(0..=5).contains(&attempts)||!wake_hex(&event_id)||!wake_entity(&entity,&kind)||
      sqlite3_step(s.0)!=SQLITE_DONE{return None}
   s.finish()?;
   Some(Some(WakeCandidate{id,attempts,until,event_id,kind,entity}))
  }
 }
}
// SPDX-License-Identifier: MIT
// Uses the existing pinned, bounded SQLite VFS adapter and system OpenSSL.
unsafe extern "C"{
 fn HMAC(md:*const c_void,key:*const u8,klen:i32,bytes:*const u8,len:usize,out:*mut u8,olen:*mut u32)->*mut u8;
 fn EVP_sha256()->*const c_void;
 fn EVP_EncodeBlock(out:*mut u8,src:*const u8,slen:i32)->i32;
}
pub fn hmac(key:&[u8],bytes:&[u8])->Option<[u8;32]>{
 let mut mac=[0u8;32];let mut size=0;
 if unsafe{HMAC(EVP_sha256(),key.as_ptr(),i32::try_from(key.len()).ok()?,bytes.as_ptr(),bytes.len(),
                mac.as_mut_ptr(),&mut size)}.is_null()||size!=32{return None}
 Some(mac)
}
pub fn hex(bytes:&[u8])->String{
 const A:&[u8;16]=b"0123456789abcdef";
 let mut out=String::new();for b in bytes{out.push(A[(b>>4) as usize] as char);out.push(A[(b&15) as usize] as char)}
 out
}
pub fn url64(raw:&[u8;32])->Option<String>{
 let mut bytes=[0u8;45];
 if unsafe{EVP_EncodeBlock(bytes.as_mut_ptr(),raw.as_ptr(),32)}!=44||bytes[43]!=b'='{return None}
 let mut out=String::new();for b in &bytes[..43]{out.push(match b{b'+'=>'-',b'/'=>'_',c=>*c as char})}
 Some(out)
}
pub fn fresh()->Option<String>{
 let mut bytes=[0u8;16];if unsafe{RAND_priv_bytes(bytes.as_mut_ptr(),16)}!=1{return None}Some(hex(&bytes))
}
pub fn tokenword(s:&str)->bool{s.len()==43&&s.as_bytes().iter().all(|c|alnum(*c))}
impl Db {
 pub fn rowv(&self,sql:&[u8],args:&[Val],width:i32,cap:usize)->Option<Vec<Vec<String>>>{
  if !(1..=12).contains(&width)||cap>65{return None}
  let st=self.bound(sql,args,true)?;let mut out=Vec::new();
  unsafe{
   loop{
    let rc=sqlite3_step(st.0);
    if rc==SQLITE_DONE{break}
    if rc!=SQLITE_ROW||out.len()>=cap{return None}
    let mut row=Vec::new();
    for i in 0..width{
     let v=match sqlite3_column_type(st.0,i){
      1=>sqlite3_column_int64(st.0,i).to_string(),
      3=>{
       let n=sqlite3_column_bytes(st.0,i);let p=sqlite3_column_text(st.0,i);
       if !(0..=512).contains(&n)||p.is_null(){return None}
       str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string()
      },
      _=>return None,
     };
     row.push(v);
    }
    out.push(row);
   }
  }
  st.finish()?;
  Some(out)
 }
 pub fn owner(&self,slug:&str,token:&str,csrf:&str)->Option<Option<String>>{
  if !tokenword(token)||!tokenword(csrf){return Some(None)}
  let dig=sha(token.as_bytes())?;
  let st=self.bound(b"SELECT users.username,users.session_revision,sessions.csrf,sessions.digest FROM main.repositories r,main.sessions
   JOIN main.users ON users.username=sessions.username AND users.session_revision=sessions.session_revision
   WHERE r.slug=?1 AND sessions.digest=?2 AND sessions.expires_at>?3 AND users.role='owner' LIMIT 2\0",&[Val::Text(slug),Val::Blob(&dig),Val::Num(now()?)],true)?;
  unsafe{
   let rc=sqlite3_step(st.0);
   if rc==SQLITE_DONE{st.finish()?;return Some(None)}
   if rc!=SQLITE_ROW||sqlite3_column_type(st.0,0)!=3||sqlite3_column_type(st.0,1)!=1||
       sqlite3_column_type(st.0,2)!=3||sqlite3_column_bytes(st.0,2)!=43||
       sqlite3_column_type(st.0,3)!=4||sqlite3_column_bytes(st.0,3)!=32{return None}
   let n=sqlite3_column_bytes(st.0,0);let p=sqlite3_column_text(st.0,0);
   if !(1..=32).contains(&n)||p.is_null(){return None}
   let name=str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string();
   let rev=sqlite3_column_int64(st.0,1);
   let proof=sqlite3_column_text(st.0,2);let witness=sqlite3_column_blob(st.0,3);
   if rev<0||!name.as_bytes()[0].is_ascii_lowercase()||
      !name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||matches!(b,b'_'|b'-'|b'.'))||proof.is_null()||witness.is_null(){return None}
   let granted=CRYPTO_memcmp(proof,csrf.as_ptr(),43)==0&&CRYPTO_memcmp(witness,dig.as_ptr(),32)==0;
   if sqlite3_step(st.0)!=SQLITE_DONE{return None}
   st.finish()?;
   Some(granted.then_some(format!("{name}:{rev}")))
  }
 }
}
pub fn pin(bytes:&[u8])->Option<String>{Some(hex(&sha(bytes)?))}
