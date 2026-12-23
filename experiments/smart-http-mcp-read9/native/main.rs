// SPDX-License-Identifier: MIT
//! Isolated Rattle-first Streamable HTTP MCP slice, not a live Forge server.
mod json;
mod issue;
mod mcp;
mod read_domain;
mod tool_schema;
mod branch_policy;
mod graph_links;
mod named_refs;
mod oid;
mod packed_refs;
mod printable;
mod refs;
mod storage;
mod zlib;
const MAX:usize=16777216;
fn starts(v:&[u8],p:&[u8])->bool{v.starts_with(p)}
fn add(o:&mut Vec<u8>,b:&[u8]){o.extend_from_slice(b);}
fn newline(v:&[u8],start:usize)->usize{v[start..].iter().position(|c|*c==b'\n').map_or(v.len(),|i|start+i)}
fn hex_id(v:&[u8])->bool{v.len()==40&&v.iter().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(c))&&v.iter().any(|&c|c!=b'0')}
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
const OPEN_READONLY: i32 = 0x0000_0001;
const OPEN_PRIVATECACHE: i32 = 0x0004_0000;
const OPEN_NOFOLLOW: i32 = 0x0100_0000;
const MIN_SQLITE: i32 = 3_046_001; // Tested minimum, not an assertion about older releases.
const APP_ID:i64=0x52564647;
const SCHEMA:&[u8]=b"SELECT group_concat(hex(CAST(type AS BLOB)) || ':' || hex(CAST(name AS BLOB)) || ':' || hex(CAST(tbl_name AS BLOB)) || ':' || coalesce(hex(CAST(sql AS BLOB)),'') ,'|') FROM (SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name)\0";
const CATALOG_SIZE:usize=43045;
const PIN:[u8;32]=[142, 11, 18, 55, 179, 105, 183, 185, 0, 141, 107, 211, 96, 168, 4, 243, 73, 155, 87, 9, 87, 73, 119, 6, 46, 44, 105, 97, 14, 255, 184, 125];
const QUERY:&[u8]=b"SELECT c.id,c.scope_mask,c.digest FROM main.agent_credentials c JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.session_revision=c.issuer_revision AND u.role='owner' WHERE c.slug=?1 AND c.audience='forge-mcp' AND c.issued_at<=?2 AND c.expires_at>?2 AND c.digest=?3 LIMIT 2\0";

fn sqlite_ok(code: i32) -> Option<()> {
    if code == SQLITE_OK { Some(()) } else { None }
}

#[derive(PartialEq,Eq)]
struct Principal {id:String,mask:i64}
struct Db(Sqlite);

impl Db {
    fn open() -> Option<Self> {
        if unsafe { sqlite3_libversion_number() } < MIN_SQLITE { return None; }
        let mut handle = Db(ptr::null_mut());
        let rc = unsafe { sqlite3_open_v2(
            b"auth.sqlite3\0".as_ptr(), &mut handle.0,
            OPEN_READONLY | OPEN_PRIVATECACHE | OPEN_NOFOLLOW, ptr::null(),
        ) };
        sqlite_ok(rc)?;
        if handle.0.is_null() { return None; }
        // Bound materialisation of the fixed schema-description SQL before allocation.
        unsafe {sqlite3_limit(handle.0,0,262144);sqlite3_limit(handle.0,1,65536);}
        if unsafe { sqlite3_db_readonly(handle.0, b"main\0".as_ptr()) } != 1 { return None; }
        sqlite_ok(unsafe { sqlite3_busy_timeout(handle.0, 100) })?;
        handle.control(b"PRAGMA trusted_schema=OFF\0")?;
        handle.control(b"PRAGMA query_only=ON\0")?;
        handle.control(b"PRAGMA foreign_keys=ON\0")?;
        if handle.scalar(b"PRAGMA foreign_keys\0",None)?!=Some(1){return None;}
        if handle.scalar(b"PRAGMA trusted_schema\0", None)? != Some(0)
            || handle.scalar(b"PRAGMA query_only\0", None)? != Some(1) { return None; }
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
 fn check_schema(&self)->Option<()>{
  self.control(b"BEGIN DEFERRED\0")?;
  if self.scalar(b"PRAGMA main.application_id\0",None)?!=Some(APP_ID)||self.scalar(b"PRAGMA main.user_version\0",None)?!=Some(6){return None;}
  let s=self.prepare(SCHEMA,true)?;
  unsafe{
   if sqlite3_step(s.0)!=SQLITE_ROW || sqlite3_column_type(s.0,0)!=3 || sqlite3_column_bytes(s.0,0)!=CATALOG_SIZE as i32{return None;}
   let p=sqlite3_column_text(s.0,0);if p.is_null()||sha(std::slice::from_raw_parts(p,CATALOG_SIZE))?!=PIN||sqlite3_step(s.0)!=SQLITE_DONE{return None;}
  }s.finish()
 }
 fn check(&self,name:&[u8],tok:&[u8])->Option<Option<Principal>>{
  if !tok.starts_with(b"rva_mcp_")||tok.len()!=51||!tok[8..].iter().all(|c|alnum(*c)){return Some(None)}
  let mut input=b"RattleVCS Forge service bearer credential v1\0forge-mcp\0".to_vec();input.extend_from_slice(tok);let dig=sha(&input)?;
  let now=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();if now>i64::MAX as u64{return None;}
  let s=self.prepare(QUERY,true)?;unsafe {
   sqlite_ok(sqlite3_bind_text(s.0,1,name.as_ptr(),name.len() as i32,None))?;
   sqlite_ok(sqlite3_bind_int64(s.0,2,now as i64))?;
   sqlite_ok(sqlite3_bind_blob(s.0,3,dig.as_ptr(),32,None))?;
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
fn check_live(slug:&str,token:&str)->Option<Option<Principal>>{
    let db=Db::open()?;
    db.check_schema()?;
    let found=db.check(slug.as_bytes(),token.as_bytes())?;
    db.control(b"COMMIT\0")?;
    db.close()?;
    Some(found)
}

// The transport is independent of fixture data, credentials, and files.
struct Envelope { host:String, origin:String, edge_key:Option<String> }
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
fn http(stream:&mut TcpStream,head:&[u8],initial:Vec<u8>,wire:&Envelope,slug:&str,qa:bool)->Reply{
    if !head.is_ascii(){return bad_head()}
    let header=match str::from_utf8(head){Ok(s)=>s,Err(_)=>return bad_head()};
    let mut lines=header.split("\r\n");
    let mut command=lines.next().unwrap_or("").split(' ');
    let verb=command.next().unwrap_or("");
    let path=command.next().unwrap_or("");
    if command.next()!=Some("HTTP/1.1")||command.next().is_some(){return bad_head()}
    if path!=format!("/repos/{}/mcp-read-v2",slug){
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
        }else if key.eq_ignore_ascii_case("x-rattle-mcp-edge-key"){
            if !field(&mut edge,value){return untrusted()}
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
    if host.as_deref()!=Some(wire.host.as_str())||
        origin.as_deref().map(|o|o!=wire.origin).unwrap_or(false){return untrusted()}
    match (&wire.edge_key,&edge){
        (None,None)=>(),
        (Some(want),Some(got)) if got.len()==want.len()&&
            unsafe{CRYPTO_memcmp(want.as_ptr(),got.as_ptr(),want.len())}==0=>(),
        _=>return untrusted(),
    }
    let token=match auth.as_deref().and_then(|a|a.strip_prefix("Bearer ")){
        Some(t) if t.len()==51&&t.as_bytes().starts_with(b"rva_mcp_")&&t.as_bytes()[8..].iter().all(|b|alnum(*b))=>t,
        _=>return no_auth(),
    };
    let principal=match check_live(slug,token){Some(Some(p))=>p,Some(None)=>return no_auth(),None=>return unavailable()};
    if verb!="POST"{return answer(405,r#"{"error":"stateless POST only"}"#)}
    if !accept_json||!accept_sse{
        return answer(406,r#"{"error":"Accept application/json and text/event-stream"}"#)
    }
    if revision_bad||protocol.as_deref().map(|p|p!=mcp::VERSION).unwrap_or(false){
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
    let result=mcp::dispatch(&body,slug,token,&principal,qa);
    mcp::rechecked(&principal,slug,token,result)
}

fn private_file(name:&str,cap:usize)->Option<Vec<u8>>{
    use std::fs::OpenOptions;
    use std::os::unix::fs::{MetadataExt,OpenOptionsExt};
    unsafe extern "C" {fn geteuid()->u32;}
    let f=OpenOptions::new().read(true).custom_flags(0o400000|0o4000|0o2000000).open(name).ok()?;
    let m=f.metadata().ok()?;
    if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{geteuid()}||m.mode()&0o777!=0o600||m.len()>cap as u64{return None}
    let mut data=Vec::new();f.take(cap as u64+1).read_to_end(&mut data).ok()?;
    if data.len()!=m.len() as usize{return None}
    Some(data)
}
fn enrollment(slug:&str)->bool{
    use std::os::unix::fs::MetadataExt;
    unsafe extern "C" {fn geteuid()->u32;}
    let meta=match std::fs::symlink_metadata("."){Ok(m)=>m,Err(_)=>return false};
    if !meta.is_dir()||meta.uid()!=unsafe{geteuid()}||meta.mode()&0o777!=0o700{return false}
    private_file(".rv-native-mcp-read9",100)==Some(format!("Rattle standalone MCP read9 fixture v2\n{}\n",slug).into_bytes())
}
fn envelope(local:String,public:Option<&str>)->Option<Envelope>{
    if let Some(o)=public {
        let port=o.strip_prefix("https://127.0.0.1:")?;
        let parsed=port.parse::<u16>().ok()?;
        if parsed<=1024||parsed.to_string()!=port{return None}
        let key=private_file(".rv-native-mcp-edge-key",65)?;
        if key.len()!=65||key[64]!=b'\n'||!key[..64].iter().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(b)){return None}
        return Some(Envelope{host:format!("127.0.0.1:{}",parsed),origin:o.to_string(),
                             edge_key:Some(str::from_utf8(&key[..64]).ok()?.to_string())})
    }
    Some(Envelope{host:local.clone(),origin:format!("http://{}",local),edge_key:None})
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
    let _=stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _=stream.write_all(format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\nConnection: close\r\n{}\r\n{}",
        code,reason,body.len(),extra,body).as_bytes());
}
fn serve(slug:&str,count:usize,public:Option<&str>,qa:bool)->Option<()>{
    if !slug_ok(slug.as_bytes())||count==0||count>192||!enrollment(slug)||storage::Repo::open(slug).is_none(){return None}
    let db=Db::open()?;db.check_schema()?;db.control(b"COMMIT\0")?;db.close()?;
    let server=TcpListener::bind("127.0.0.1:0").ok()?;
    let addr=server.local_addr().ok()?.to_string();
    let wire=envelope(addr.clone(),public)?;
    server.set_nonblocking(true).ok()?;
    println!("LISTEN {}",addr);
    io::stdout().flush().ok()?;
    let mut remaining=count;let clock=Instant::now();
    while remaining>0&&clock.elapsed()<Duration::from_secs(60){
        match server.accept(){
            Ok((mut s,_))=>{
                remaining-=1;
                let result=match packet(&mut s){Some((h,b))=>http(&mut s,&h,b,&wire,slug,qa),None=>bad_head()};
                send(&mut s,result)
            }
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
            Err(_)=>return None,
        }
    }
    Some(())
}
fn main()->ExitCode{
    let args=std::env::args().collect::<Vec<_>>();
    if (args.len()==4||args.len()==5)&&args[1]=="--serve-fixture"&&
        serve(&args[2],args[3].parse::<usize>().unwrap_or(0),args.get(4).map(String::as_str),false).is_some(){
        return ExitCode::SUCCESS
    }
    if args.len()==3&&args[1]=="--serve-race-fixture"&&serve(&args[2],1,None,true).is_some(){
        return ExitCode::SUCCESS
    }
    ExitCode::from(3)
}
