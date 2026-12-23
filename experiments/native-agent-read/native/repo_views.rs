// SPDX-License-Identifier: MIT
// Extended from the sealed fixture-only agent_meta source; .29 schema-6 read views.
mod branch_policy;
mod graph_links;
mod json;
mod named_refs;
mod oid;
mod packed_refs;
mod refs;
mod storage;
mod issue;
mod printable;
mod zlib;
// Reuse frozen Rattle Git validators. Their original crate-root utility contract.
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
const QUERY:&[u8]=b"SELECT c.id,c.scope_mask,c.digest FROM main.agent_credentials c JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.session_revision=c.issuer_revision AND u.role='owner' WHERE c.slug=?1 AND c.audience='forge-api' AND c.issued_at<=?2 AND c.expires_at>?2 AND c.digest=?3 LIMIT 2\0";

fn sqlite_ok(code: i32) -> Option<()> {
    if code == SQLITE_OK { Some(()) } else { None }
}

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
   Some(format!("200 {{\"slug\":\"{}\",\"visibility\":\"private\",\"actor\":\"agent:{}\"}}",str::from_utf8(name).ok()?,id))
  }
 }
}
fn fixture_marker()->bool {
 use std::fs::OpenOptions;
 use std::os::unix::fs::{MetadataExt,OpenOptionsExt};
 let file=match OpenOptions::new().read(true).custom_flags(0o400000|0o4000|0o2000000).open(".rv-machine-meta-lab"){Ok(f)=>f,Err(_)=>return false};
 let meta=match file.metadata(){Ok(m)=>m,Err(_)=>return false};
 if !meta.is_file()||meta.nlink()!=1||meta.mode()&0o022!=0||meta.len()>64{return false}
 let mut v=Vec::new();file.take(65).read_to_end(&mut v).is_ok()&&v.as_slice()==b"Rattle service metadata isolated fixture v1\n"
}
fn run()->Option<String>{
 if !fixture_marker(){return None;}
 let mut input=[0u8;132];let mut v=std::io::stdin().take(133);let mut n=0;
 while n<input.len(){let k=v.read(&mut input[n..]).ok()?;if k==0{break}n+=k;}
 let mut extra=[0;1];if v.read(&mut extra).ok()?!=0||n<6||&input[..4]!=b"RMI1"{return None;}
 let a=input[4] as usize;let b=input[5] as usize;if a+b+6!=n||!slug_ok(&input[6..6+a]){return None;}
 let db=Db::open()?;db.check_schema()?;let answer=db.check(&input[6..6+a],&input[6+a..n],1)?;db.control(b"COMMIT\0")?;db.close()?;Some(answer)
}
fn cli()->ExitCode{match run(){Some(s)=>{println!("{}",s);ExitCode::SUCCESS},None=>{println!("503");ExitCode::from(3)}}}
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
 let db=Db::open()?;db.check_schema()?;let r=db.check(slug.as_bytes(),tok.as_bytes(),required)?;
 db.control(b"COMMIT\0")?;db.close()?;Some(r)
}
fn auth_error(result:Option<String>)->Result<String,Reply>{
 match result {
  Some(v) if v.starts_with("200 ")=>Ok(v[4..].to_string()),
  Some(v) if v=="401"=>Err(no_auth()),
  Some(v) if v=="403"=>Err(denied()),
  _=>Err(unavailable()),
 }
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Op{Info,Branches,Browse,IssueList,IssueGet,PrList,PrGet,DiscList,DiscGet}
fn parse_args(args:json::Params)->Option<storage::Browse>{
 let mut branch="main".to_string();let mut path=String::new();let mut tip=None;let mut file=false;let mut history=false;
 for (key,value) in args{
  let value=match value{json::Field::Text(v)=>v,_=>return None};
  match key.as_str(){
   "branch"=>branch=value,"path"=>path=value,"section"=>{if value=="file"{file=true}else if value=="history"{history=true}else if value!="tree"{return None}},
   "expected_tip"=>tip=Some(value),_=>return None,
  }
 }
 storage::Browse::new(branch,path,tip,file,history)
}
fn http(stream:&mut TcpStream,head:&[u8],initial:Vec<u8>,host:&str,slug:&str,qa_barrier:bool)->Reply{
 if !head.is_ascii(){return bad_head()}
 let s=match str::from_utf8(head){Ok(x)=>x,Err(_)=>return bad_head()};
 let mut lines=s.split("\r\n");let first=lines.next().unwrap_or("");let mut parts=first.split(' ');
 let verb=parts.next().unwrap_or("");
 let path=parts.next().unwrap_or("");
 if parts.next()!=Some("HTTP/1.1")||parts.next().is_some(){return bad_head();}
 let base=format!("/repos/{}/api/v1",slug);
 let op=match path.strip_prefix(&base){
  Some("")=>Op::Info,Some("/repo_branches")=>Op::Branches,Some("/repo_browse")=>Op::Browse,Some("/issue_list")=>Op::IssueList,Some("/issue_get")=>Op::IssueGet,Some("/pr_list")=>Op::PrList,Some("/pr_get")=>Op::PrGet,Some("/discussion_list")=>Op::DiscList,Some("/discussion_get")=>Op::DiscGet,
  _=>return not_found(),
 };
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
 // Baseline checks transport identity first. Missing scope is reported
 // after syntactically validating POST JSON, not treated as unauthenticated.
 let pr_route=matches!(op,Op::PrList|Op::PrGet);let disc_route=matches!(op,Op::DiscList|Op::DiscGet);let collab_route=pr_route||disc_route||matches!(op,Op::IssueList|Op::IssueGet);let required=if pr_route{128}else if disc_route{2}else if collab_route{32}else{1};
 let first_auth=check_live(slug,token,required);
 if first_auth.as_deref()==Some("401"){return no_auth()}
 if first_auth.is_none(){return unavailable()}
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
 }else if verb=="GET"&&matches!(op,Op::Info|Op::Branches){
  if encoded||len.is_some()||!initial.is_empty(){return bad_head();}
  Vec::new()
 }else{return method_denied()};
 let identity=match auth_error(first_auth){Ok(body)=>body,Err(r)=>return r};
 if collab_route{
  let get=matches!(op,Op::IssueGet|Op::PrGet|Op::DiscGet);let mut cat=0u32;let mut num=0u32;let mut edge=0u32;let mut limit=20u8;
  for (key,val) in params{
   let n=match val{
    json::Field::Int(x) if x>0&&x<=2147483647=>x as u32,
    json::Field::Null if disc_route&&!get&&key=="category_number"=>continue,
    json::Field::Null if key==if get{"after"}else{"before"}=>continue,
    _=>return bad_view(),
   };
   if key=="limit"&&n<=50{limit=n as u8}
   else if key==if get{"after"}else{"before"}{edge=n}
   else if get&&key=="number"{num=n}
   else if disc_route&&!get&&key=="category_number"{cat=n}
   else{return bad_view()}
  }
  if get&&num==0{return bad_view()}
  let read_now=||{let db=Db::open()?;db.check_schema()?;
    let auth=db.check(slug.as_bytes(),token.as_bytes(),required)?;
    let out=if auth==format!("200 {}",identity){
      if disc_route{issue::discussion(&db,slug.as_bytes(),get,num,cat,edge,limit)?}else{issue::issue(&db,slug.as_bytes(),pr_route,if get{2}else{1},num,edge,limit)?}
    }else if auth=="401"||auth=="403"{auth}else{return None};db.control(b"COMMIT\0")?;db.close()?;Some(out)};
  let work=read_now();
  if qa_barrier&&work.as_ref().map(|s|s.starts_with("200 ")).unwrap_or(false){
   println!("ISSUE READY");let mut release=[0;1];
   if io::stdout().flush().is_err()||io::stdin().read_exact(&mut release).is_err()||release!=*b"G"{return unavailable()}
  }
  let work=if disc_route&&work.as_ref().map(|s|s.starts_with("200 ")).unwrap_or(false){read_now()}else{work};
  return match auth_error(check_live(slug,token,required)){
   Ok(w) if w==identity=>match work{
    Some(r) if r.starts_with("200 ")=>answer(200,&r[4..]),
    Some(r) if r=="403"=>denied(),Some(r) if r=="401"=>no_auth(),Some(r) if r=="400"=>bad_view(),_=>unavailable()},
   Ok(_)=>no_auth(),Err(reply)=>reply,
  };
 }
 if op==Op::Info{
  if !params.is_empty(){return bad_view()}
  return match auth_error(check_live(slug,token,required)){Ok(other) if other==identity=>(200,other),Ok(_)=>no_auth(),Err(r)=>r};
 }
 if op==Op::Branches&&!params.is_empty(){return bad_view()}
 let selected=if op==Op::Browse{
  match parse_args(params){Some(spec)=>Some(spec),None=>return bad_view()}
 }else{None};
 let until=storage::budget();
 let work=(||{
  let repo=storage::Repo::open(slug)?;
  let rows=repo.refs(until)?;
  let answer=if let Some(spec)=selected{
   repo.tree(&rows,&spec,until)?
  }else{storage::json_branches(&rows)};
  Some((repo,rows,answer))
 })();
 // Explicit single-request fixture synchronization is not part of HTTP.
 // It lets the synthetic oracle change a grant/tip after work but before
 // either fresh check, without timing guesses.
 if qa_barrier&&work.is_some(){
  println!("VIEW READY");
  let mut release=[0;1];
  if io::stdout().flush().is_err()||io::stdin().read_exact(&mut release).is_err()||release!=*b"G"{
   return unavailable();
  }
 }
 let work=work.and_then(|(repo,rows,body)|{repo.still(&rows,until,slug)?;Some(body)});
 // Fresh exact repo.read+owner issuer-revision check, after protected
 // filesystem work, before any result bytes or state are exposed.
 match auth_error(check_live(slug,token,required)){
  Ok(v) if v==identity=>match work{Some(body)=>(200,body),None=>bad_view()},
  Ok(_)=>no_auth(),
  Err(r)=>r,
 }
}
fn serve(slug:&str,count:usize,qa_barrier:bool)->bool{
 if !slug_ok(slug.as_bytes())||count==0||count>128||!fixture_marker()||storage::Repo::open(slug).is_none(){return false}
 let listener=match TcpListener::bind("127.0.0.1:0"){Ok(s)=>s,Err(_)=>return false};
 let host=match listener.local_addr(){Ok(h)=>h.to_string(),Err(_)=>return false};
 if listener.set_nonblocking(true).is_err(){return false}
 println!("LISTEN {}",host);if io::stdout().flush().is_err(){return false}
 let mut done=0;let lifetime=Instant::now();while done<count&&lifetime.elapsed()<Duration::from_secs(60){
  match listener.accept(){Ok((mut stream,_))=>{
   done+=1;let (code,body)=match packet(&mut stream){Some((head,tail))=>http(&mut stream,&head,tail,&host,slug,qa_barrier),None=>bad_head()};
   let reason=match code{200=>"OK",401=>"Unauthorized",403=>"Forbidden",404=>"Not Found",405=>"Method Not Allowed",413=>"Content Too Large",503=>"Service Unavailable",_=>"Bad Request"};
   let auth_header=if code==401{"WWW-Authenticate: Bearer\r\n"}else{""};
   let _=stream.set_write_timeout(Some(Duration::from_secs(2)));
   let _=stream.write_all(format!("HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{}\r\n{}",code,reason,body.len(),auth_header,body).as_bytes());
  },Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),Err(_)=>return false}
 }done==count
}
fn main()->ExitCode{
 let a:Vec<String>=std::env::args().collect();
 if a.len()==1{return cli()}
 if a.len()==4&&a[1]=="--serve-fixture"&&serve(&a[2],a[3].parse::<usize>().unwrap_or(0),false){return ExitCode::SUCCESS}
 if a.len()==3&&a[1]=="--serve-race-fixture"&&serve(&a[2],1,true){return ExitCode::SUCCESS}
 ExitCode::from(3)
}
