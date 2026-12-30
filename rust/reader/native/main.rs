// SPDX-License-Identifier: MIT
//! Rust Streamable HTTP MCP read service with inherited repository custody.
#[path="../pure/lib.rs"]
mod pure;
#[path = "../../owner_watchdog.rs"]
mod owner_watchdog;
mod catalogue;
mod edge;
mod storage;
mod policy;
mod one_tool;
mod db_io;
mod mention_io;
mod read_db;
mod read_all;
mod read_git;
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
const OPEN_READONLY: i32 = 0x0000_0001;
const OPEN_PRIVATECACHE: i32 = 0x0004_0000;
const OPEN_NOFOLLOW: i32 = 0x0100_0000;
const MIN_SQLITE: i32 = 3_046_001; // Tested minimum, not an assertion about older releases.
const APP_ID:i64=0x52564647;
const SCHEMA:&[u8]=b"SELECT group_concat(hex(CAST(type AS BLOB)) || ':' || hex(CAST(name AS BLOB)) || ':' || hex(CAST(tbl_name AS BLOB)) || ':' || coalesce(hex(CAST(sql AS BLOB)),'') ,'|') FROM (SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name)\0";
const CATALOG_SIZE:usize=43045;
const PIN:[u8;32]=[142, 11, 18, 55, 179, 105, 183, 185, 0, 141, 107, 211, 96, 168, 4, 243, 73, 155, 87, 9, 87, 73, 119, 6, 46, 44, 105, 97, 14, 255, 184, 125];
const QUERY:&[u8]=b"SELECT c.id,c.scope_mask,c.digest FROM main.agent_credentials c JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.session_revision=c.issuer_revision AND u.role='owner' WHERE c.slug=?1 AND c.audience=?4 AND c.issued_at<=?2 AND c.expires_at>?2 AND c.digest=?3 LIMIT 2\0";

fn sqlite_ok(code: i32) -> Option<()> {
    if code == SQLITE_OK { Some(()) } else { None }
}

// The boxed deadline outlives every prepared statement and callback on this
// connection. SQLite owns neither the pointer nor its allocation.
#[derive(PartialEq,Eq)]
struct Principal{id:String,mask:i64}
struct Db(Sqlite,Box<Instant>);
unsafe extern "C" fn query_budget(raw:*mut c_void)->i32 {
 if raw.is_null(){return 1}
 if Instant::now()>=unsafe{*raw.cast::<Instant>()}{1}else{0}
}


impl Db {
    fn open(fence:&edge::Fence)->Option<Self>{Self::open_bounded(fence,None)}
    fn open_bounded(fence:&edge::Fence,startup_stop:Option<Instant>) -> Option<Self> {
        fence.live()?;
        if unsafe { sqlite3_libversion_number() } < MIN_SQLITE { return None; }
        let mut handle = Db(ptr::null_mut(),Box::new(startup_stop.unwrap_or_else(||Instant::now()+Duration::from_millis(250))));
        let rc = unsafe { sqlite3_open_v2(
            fence.db_name.as_ptr(), &mut handle.0,
            OPEN_READONLY | OPEN_PRIVATECACHE | OPEN_NOFOLLOW, ptr::null(),
        ) };
        sqlite_ok(rc)?;
        if handle.0.is_null() { return None; }
        // Bound materialisation of the fixed schema-description SQL before allocation.
        unsafe {sqlite3_limit(handle.0,0,262144);sqlite3_limit(handle.0,1,65536);}
        if unsafe { sqlite3_db_readonly(handle.0, b"main\0".as_ptr()) } != 1 { return None; }
        sqlite_ok(unsafe { sqlite3_busy_timeout(handle.0, 100) })?;
        unsafe{sqlite3_progress_handler(handle.0,1000,Some(query_budget),(&mut *handle.1 as *mut Instant).cast());}
        handle.control(b"PRAGMA trusted_schema=OFF\0")?;
        handle.control(b"PRAGMA query_only=ON\0")?;
        handle.control(b"PRAGMA foreign_keys=ON\0")?;
        if handle.scalar(b"PRAGMA foreign_keys\0",None)?!=Some(1){return None;}
        if handle.scalar(b"PRAGMA trusted_schema\0", None)? != Some(0)
            || handle.scalar(b"PRAGMA query_only\0", None)? != Some(1) { return None; }
        handle.identity(fence)?;
        Some(handle)
    }

    fn identity(&self,fence:&edge::Fence)->Option<()> {
        // SQLite Unix VFS: current name must still refer to its opened file.
        let mut moved=1i32;
        sqlite_ok(unsafe{sqlite3_file_control(self.0,b"main\0".as_ptr(),20,(&mut moved as *mut i32).cast())})?;
        if moved!=0{return None}
        fence.live()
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
 fn close(mut self)->Option<()>{unsafe{sqlite3_progress_handler(self.0,0,None,ptr::null_mut());}sqlite_ok(unsafe{sqlite3_close(self.0)})?;self.0=ptr::null_mut();Some(())}
 fn check_schema(&self)->Option<()>{
  self.control(b"BEGIN DEFERRED\0")?;
  if self.scalar(b"PRAGMA main.application_id\0",None)?!=Some(APP_ID)||self.scalar(b"PRAGMA main.user_version\0",None)?!=Some(6){return None;}
  catalogue::verify(self)
 }
 fn check(&self,name:&[u8],tok:&[u8])->Option<Option<Principal>>{
  let audience=match tok.get(..8){Some(b"rva_mcp_")=>b"forge-mcp",Some(b"rva_api_")=>b"forge-api",_=>return Some(None)};
  if tok.len()!=51||!tok[8..].iter().all(|c|alnum(*c)){return Some(None)}
  let mut input=b"RattleVCS Forge service bearer credential v1\0".to_vec();
  input.extend_from_slice(audience);input.push(0);input.extend_from_slice(tok);
  let dig=sha(&input);input.fill(0);let dig=dig?;
  let now=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();if now>i64::MAX as u64{return None;}
  let s=self.prepare(QUERY,true)?;unsafe {
   sqlite_ok(sqlite3_bind_text(s.0,1,name.as_ptr(),name.len() as i32,None))?;
   sqlite_ok(sqlite3_bind_int64(s.0,2,now as i64))?;
   sqlite_ok(sqlite3_bind_blob(s.0,3,dig.as_ptr(),32,None))?;
   sqlite_ok(sqlite3_bind_text(s.0,4,audience.as_ptr(),audience.len() as i32,None))?;
   let rc=sqlite3_step(s.0);
   if rc==SQLITE_DONE{s.finish()?;return Some(None)}
   if rc!=SQLITE_ROW||sqlite3_column_type(s.0,0)!=3||sqlite3_column_type(s.0,1)!=1||sqlite3_column_type(s.0,2)!=4{return None;}
   if sqlite3_column_bytes(s.0,0)!=22||sqlite3_column_bytes(s.0,2)!=32{return None;}
   let ident=sqlite3_column_text(s.0,0);let check=sqlite3_column_blob(s.0,2);
   if ident.is_null()||check.is_null()||CRYPTO_memcmp(check,dig.as_ptr(),32)!=0{return None;}
   let id=std::slice::from_raw_parts(ident,22); if !id.iter().all(|v|alnum(*v)){return None;}
   let id=str::from_utf8(id).ok()?.to_string();let mask=sqlite3_column_int64(s.0,1);
   if mask<1||mask>1023||sqlite3_step(s.0)!=SQLITE_DONE{return None;}s.finish()?;
   Some(Some(Principal{id,mask}))
  }
 }
}

use std::net::{TcpListener,TcpStream};
use std::time::{Instant,Duration};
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

type Reply=(u16,String);
fn answer(status:u16,json:&str)->Reply{(status,json.to_string())}
fn no_auth()->Reply{answer(401,r#"{"error":"authentication required"}"#)}
fn unavailable()->Reply{answer(503,r#"{"error":"service unavailable"}"#)}
fn untrusted()->Reply{answer(403,r#"{"error":"untrusted origin"}"#)}
fn bad_head()->Reply{answer(400,r#"{"error":"invalid request"}"#)}
fn bad_body()->Reply{answer(400,r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"invalid JSON"}}"#)}
fn check_live(fence:&edge::Fence,token:&str)->Option<Option<Principal>>{
    let db=Db::open(fence)?;
    db.check_schema()?;
    let found=db.check(fence.slug.as_bytes(),token.as_bytes())?;
    db.identity(fence)?;
    db.control(b"COMMIT\0")?;
    db.close()?;
    fence.live()?;
    Some(found)
}

fn field(dst:&mut Option<String>, raw:&str)->bool{
    if dst.is_some(){return false}
    *dst=Some(raw.to_string());true
}
fn accepts(h:&str)->(bool,bool){
    let mut json=false;let mut sse=false;
    for item in h.split(','){
        let mut split=item.split(';');
        let mime=split.next().unwrap_or("").trim();
        let mut active=true;
        for param in split {
            if let Some((key,v))=param.trim().split_once('='){
                if !key.trim().eq_ignore_ascii_case("q"){continue}
                let v=v.trim();
                if v=="0"||v.strip_prefix("0.").map(|x|x.bytes().all(|d|d==b'0')).unwrap_or(false){active=false}
            }
        }
        if active&&mime.eq_ignore_ascii_case("application/json"){json=true}
        if active&&mime.eq_ignore_ascii_case("text/event-stream"){sse=true}
    }
    (json,sse)
}
fn http(stream:&mut TcpStream,head:&[u8],initial:Vec<u8>,fence:&edge::Fence,cookie:i64,policy:&policy::Policy)->Reply{
    if !head.is_ascii(){return bad_head()}
    let header=match str::from_utf8(head){Ok(s)=>s,Err(_)=>return bad_head()};
    let mut lines=header.split("\r\n");
    let mut command=lines.next().unwrap_or("").split(' ');
    let verb=command.next().unwrap_or("");
    let path=command.next().unwrap_or("");
    if command.next()!=Some("HTTP/1.1")||command.next().is_some(){return bad_head()}
    let ready=path=="/__rv_mcp_cutover_ready";
    let api=path==format!("/repos/{}/api-read-v1",fence.slug);
    if !ready&&!api&&path!=format!("/repos/{}/mcp-read-v2",fence.slug){
        return answer(404,r#"{"error":"not found"}"#)
    }
    let mut host=None;let mut origin=None;let mut auth=None;let mut protocol=None;let mut edge=None;
    let mut content_length=None;let mut content_type=None;let mut framed_bad=false;let mut revision_bad=false;
    let mut accept_json=false;let mut accept_sse=false;
    for (index,line) in lines.enumerate() {
        if index>=48||line.starts_with(' ')||line.starts_with('\t'){return bad_head()}
        let (key,raw)=match line.split_once(':'){Some(x)=>x,None=>return bad_head()};
        if key.is_empty()||!key.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')||
            raw.bytes().any(|b| b<32||b>=127){return bad_head()}
        let value=raw.trim_matches(' ');
        if key.eq_ignore_ascii_case("host"){
            if !field(&mut host,value){return untrusted()}
        }else if key.eq_ignore_ascii_case("origin"){
            if !field(&mut origin,value){return untrusted()}
        }else if key.eq_ignore_ascii_case("authorization"){
            if !field(&mut auth,value){return no_auth()}
        }else if key.eq_ignore_ascii_case("x-rattle-edge-key"){
            if !field(&mut edge,value){return untrusted()}
        }else if ["forwarded","x-forwarded-for","x-forwarded-host","x-forwarded-proto","x-real-ip","proxy-authorization","cookie"]
            .iter().any(|v|key.eq_ignore_ascii_case(v)){
            return untrusted()
        }else if key.eq_ignore_ascii_case("mcp-protocol-version"){
            if !field(&mut protocol,value){revision_bad=true}
        }else if key.eq_ignore_ascii_case("content-length"){
            if !field(&mut content_length,value){framed_bad=true}
        }else if key.eq_ignore_ascii_case("content-type"){
            if !field(&mut content_type,value){framed_bad=true}
        }else if key.eq_ignore_ascii_case("transfer-encoding")||key.eq_ignore_ascii_case("content-encoding"){
            framed_bad=true
        }else if key.eq_ignore_ascii_case("accept"){
            let (j,s)=accepts(value);accept_json|=j;accept_sse|=s;
        }
    }
    if host.as_deref()!=Some(fence.host.as_str())||
        origin.as_deref().map(|o|o!=fence.origin).unwrap_or(false){return untrusted()}
    if !edge.as_deref().map(|v|fence.matches(v.as_bytes())).unwrap_or(false){return untrusted()}
    if ready {
        if verb!="GET"||auth.is_some()||content_length.is_some()||origin.is_some()||framed_bad||!initial.is_empty(){return bad_head()}
        if readiness(fence,cookie){return answer(200,r#"{"ready":true}"#)}
        return unavailable()
    }
    let token=match auth.as_deref().and_then(|a|a.strip_prefix("Bearer ")){
        Some(t) if t.len()==51&&t.as_bytes().starts_with(if api{b"rva_api_"}else{b"rva_mcp_"})&&t.as_bytes()[8..].iter().all(|b|alnum(*b))=>t,
        _=>return no_auth(),
    };
    let principal=match check_live(fence,token){Some(Some(p))=>p,Some(None)=>return no_auth(),None=>return unavailable()};
    if verb!="POST"{return answer(405,r#"{"error":"stateless POST only"}"#)}
    if !accept_json||!accept_sse{
        return answer(406,r#"{"error":"Accept application/json and text/event-stream"}"#)
    }
    if revision_bad||protocol.as_deref().map(|p|p!="2025-11-25").unwrap_or(false){
        return answer(400,r#"{"error":"unsupported protocol revision"}"#)
    }
    let ct=content_type.map(|c|c.to_ascii_lowercase());
    if framed_bad||!matches!(ct.as_deref(),Some("application/json")|Some("application/json; charset=utf-8")){
        return bad_body()
    }
    let length=match content_length.as_deref(){
        Some(s) if !s.is_empty()&&s.len()<=6&&s.bytes().all(|b|b.is_ascii_digit())=>
            match s.parse::<usize>(){Ok(n)=>n,Err(_)=>return bad_body()},
        _=>return bad_body(),
    };
    if length>32768{return answer(413,r#"{"error":"too large"}"#)}
    let body=match input_body(stream,initial,length){Some(bytes)=>bytes,None=>return bad_body()};
    // One immutable B domain for old protocol lifecycle. A typed
    // Delegate may invoke only a selected, authorized read operation.
    // Never accept an operation or scope from the host's request parser.
    let request=policy.request();
    let result=match request.reply(&body){
        Some(policy::Outcome::Pure(r))=>r,
        Some(policy::Outcome::Delegate)=>read_all::reply(&request,&body,fence,token,&principal).unwrap_or_else(unavailable),
        None=>unavailable(),
    };
    // Revalidate the live principal against the old authentication contract.
    match check_live(fence,token){
        Some(Some(p)) if p==principal=>result,
        Some(_)=>no_auth(),
        None=>unavailable(),
    }
}

fn schema_cookie(fence:&edge::Fence)->Option<i64>{
 // This phase has no open transaction, no writer and no HTTP listener.
 let start=Instant::now();let prep=start+Duration::from_millis(1600);
 let mut db=Db::open_bounded(fence,Some(prep))?;
 // Warm SQLite parsing only. No scalar/row result from this phase is trusted.
 db.prepare(catalogue::ROWS,true)?.finish()?;
 if Instant::now()>=prep{return None}
 *db.1=(Instant::now()+Duration::from_millis(250)).min(start+Duration::from_millis(1850));
 db.check_schema()?;
 let version=db.scalar(b"PRAGMA main.schema_version\0",None)??;
 db.identity(fence)?;db.control(b"COMMIT\0")?;db.close()?;
 if Instant::now()>=start+Duration::from_millis(1850){return None}Some(version)
}
fn readiness(fence:&edge::Fence,cookie:i64)->bool{
 (||{
  let db=Db::open(fence)?;
  db.control(b"BEGIN DEFERRED\0")?;
  let ok=db.scalar(b"PRAGMA main.application_id\0",None)?==Some(APP_ID)&&
     db.scalar(b"PRAGMA main.user_version\0",None)?==Some(6)&&
     db.scalar(b"PRAGMA main.schema_version\0",None)?==Some(cookie);
  db.identity(fence)?;db.control(b"COMMIT\0")?;db.close()?;
  Some(ok)
 })()==Some(true)
}
fn send(stream:&mut TcpStream,(code,body):Reply){
    let reason=match code{
        200=>"OK",202=>"Accepted",401=>"Unauthorized",403=>"Forbidden",404=>"Not Found",
        405=>"Method Not Allowed",406=>"Not Acceptable",413=>"Content Too Large",
        503=>"Service Unavailable",_=>"Bad Request"
    };
    let extra=match code{
        401=>"WWW-Authenticate: Bearer\r\n",405=>"Allow: POST\r\n",_=>"",
    };
    let response=format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\nConnection: close\r\n{}\r\n{}",
        code,reason,body.len(),extra,body);
    let until=Instant::now()+Duration::from_secs(2);
    for chunk in response.as_bytes().chunks(16384){
        let mut sent=0;
        while sent<chunk.len(){
            let Some(left)=until.checked_duration_since(Instant::now()) else{return};
            if left.is_zero()||stream.set_write_timeout(Some(left)).is_err(){return}
            match stream.write(&chunk[sent..]){
                Ok(n) if n>0=>sent+=n,
                Err(e) if e.kind()==io::ErrorKind::Interrupted=>{},
                _=>return,
            }
        }
    }
}
fn serve(slug:&str,authority:&str,owner:(&str,&[String]))->Option<()>{
    if unsafe{geteuid()}==0||!slug_ok(slug.as_bytes()){return None}
    let fence=edge::Fence::start(slug,authority,Some(owner))?;
    if !fence.has_packed(){return None}
    let policy=policy::Policy::new().ok()?;
    // Do not advertise capability before checking the pinned descriptors.
    // Synthetic self-check is not a credential or repository grant.
    read_all::ready(&policy)?;
    let cookie=schema_cookie(&fence)?;
    let server=TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).ok()?;
    server.set_nonblocking(true).ok()?;
    if !fence.announce_owner(server.local_addr().ok()?.port())?{return None}
    let mut remaining=512;let clock=Instant::now();
    while remaining>0&&clock.elapsed()<owner_watchdog::WORKER_TIMEOUT&&fence.owner_alive(){
        match server.accept(){
            Ok((mut s,_))=>{
                remaining-=1;
                let result=match packet(&mut s){Some((h,b))=>http(&mut s,&h,b,&fence,cookie,&policy),None=>bad_head()};
                if fence.owner_alive(){send(&mut s,result)}
            }
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
            Err(_)=>return None,
        }
    }
    Some(())
}
unsafe extern "C" { fn geteuid()->u32; }
fn main()->ExitCode{
    let args=std::env::args().collect::<Vec<_>>();
    // Keep the 19 owner arguments and the RVR1 readiness/lifetime ABI.
    if args.len()==24&&args[1]=="--serve-owned-eleven-read-reader-v1"&&
       serve(&args[2],&args[3],(&args[4],&args[5..])).is_some(){return ExitCode::SUCCESS}
    ExitCode::from(3)
}
