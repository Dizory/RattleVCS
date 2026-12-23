// SPDX-License-Identifier: MIT
//! Detached write-intent fence candidate for exact public Forge .29 schema 6.
//! No Basic password, HTTP, arbitrary repo, or object ingest.
use std::ffi::{c_void,CString};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self,Read,Write};
use std::os::unix::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt}};
use std::path::{Path,PathBuf};
use std::process::ExitCode;
use std::time::{Duration,Instant,SystemTime,UNIX_EPOCH};
mod guest;
mod refs_fixture;
use guest::{PolicyInput,Worker};
use std::{env,ptr,slice};

type DB=*mut c_void;
type St=*mut c_void;
type Destructor=Option<unsafe extern "C" fn(*mut c_void)>;

extern "C" {
    fn geteuid() -> u32;
    fn sqlite3_libversion_number() -> i32;
    fn sqlite3_open_v2(name:*const u8,out:*mut DB,flags:i32,vfs:*const u8)->i32;
    fn sqlite3_close(db:DB)->i32;
    fn sqlite3_db_readonly(db:DB, name:*const u8)->i32;
    fn sqlite3_busy_timeout(db:DB, ms:i32)->i32;
    fn sqlite3_exec(db:DB,sql:*const u8,callback:*const c_void,ctx:*mut c_void,err:*mut *mut u8)->i32;
    fn sqlite3_prepare_v2(db:DB,sql:*const u8,bytes:i32,stmt:*mut St,tail:*mut *const u8)->i32;
    fn sqlite3_stmt_readonly(stmt:St)->i32;
    fn sqlite3_bind_text(stmt:St,i:i32,value:*const u8,bytes:i32,d:Destructor)->i32;
    fn sqlite3_bind_blob(stmt:St,i:i32,value:*const u8,bytes:i32,d:Destructor)->i32;
    fn sqlite3_step(stmt:St)->i32;
    fn sqlite3_column_type(stmt:St,i:i32)->i32;
    fn sqlite3_column_int64(stmt:St,i:i32)->i64;
    fn sqlite3_column_bytes(stmt:St,i:i32)->i32;
    fn sqlite3_column_text(stmt:St,i:i32)->*const u8;
    fn sqlite3_column_blob(stmt:St,i:i32)->*const u8;
    fn sqlite3_finalize(stmt:St)->i32;

    fn EVP_Q_digest(libctx:*mut c_void,name:*const u8,propq:*const u8,input:*const u8,count:usize,
                    result:*mut u8,length:*mut usize)->i32;
    fn CRYPTO_memcmp(a:*const u8,b:*const u8,bytes:usize)->i32;
    fn OPENSSL_cleanse(data:*mut u8,bytes:usize);
}

const OK:i32=0;
const INTEGER:i32=1;
const TEXT:i32=3;
const BLOB:i32=4;
const NULL:i32=5;
const ROW:i32=100;
const DONE:i32=101;
const READONLY:i32=0x1;
const READWRITE:i32=0x2;
#[cfg(target_arch="x86_64")] const NOFOLLOW_FD:i32=0o400000;
#[cfg(target_arch="aarch64")] const NOFOLLOW_FD:i32=0o100000;
const READWRITE_CREATE:i32=0x6;
const PRIVATE_CACHE:i32=0x0004_0000;
const NOFOLLOW:i32=0x0100_0000;
const SCHEMA:&str=include_str!("schema6-public029.sql");
const APP_ID:i64=0x5256_4647;
const VERSION:i64=6;
const SCHEMA_QUERY:&[u8]=b"SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name\0";
const HEADER:&[u8]=b"RVACL1\0";
const MAX_INPUT:usize=7+3+63+32+47;

fn ok(code:i32)->Option<()> { (code==OK).then_some(()) }

struct Db(DB);
impl Db {
    fn open(input:&CString,flags:i32)->Option<Self>{
        if unsafe{sqlite3_libversion_number()} < 3_046_001 {return None;}
        let mut db=Db(ptr::null_mut());
        ok(unsafe{sqlite3_open_v2(input.as_ptr().cast(),&mut db.0,flags|PRIVATE_CACHE|NOFOLLOW,ptr::null())})?;
        if db.0.is_null(){return None;}
        ok(unsafe{sqlite3_busy_timeout(db.0,200)})?;
        db.exec("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
        Some(db)
    }
    fn exec(&self,sql:&str)->Option<()>{
        let text=CString::new(sql).ok()?;
        ok(unsafe{sqlite3_exec(self.0,text.as_ptr().cast(),ptr::null(),ptr::null_mut(),ptr::null_mut())})
    }
    fn finalize(mut self)->Option<()> {
        ok(unsafe{sqlite3_close(self.0)})?;
        self.0=ptr::null_mut();
        Some(())
    }
    fn query(&self,sql:&[u8])->Option<Statement<'_>> {
        let mut stmt=Statement{_db:self,p:ptr::null_mut()};
        ok(unsafe{sqlite3_prepare_v2(self.0,sql.as_ptr(),sql.len().try_into().ok()?,&mut stmt.p,ptr::null_mut())})?;
        if stmt.p.is_null() || unsafe{sqlite3_stmt_readonly(stmt.p)} != 1 {return None;}
        Some(stmt)
    }
    fn integer(&self,sql:&[u8])->Option<i64>{
        let stmt=self.query(sql)?;
        if stmt.step()!=ROW||stmt.kind(0)!=INTEGER{return None;}
        let n=unsafe{sqlite3_column_int64(stmt.p,0)};
        if stmt.step()!=DONE{return None;}
        stmt.finish()?;
        Some(n)
    }
}
impl Drop for Db {
    fn drop(&mut self){
        if !self.0.is_null(){unsafe{sqlite3_close(self.0);}}
    }
}

struct Statement<'a>{_db:&'a Db,p:St}
impl Statement<'_>{
    fn step(&self)->i32{unsafe{sqlite3_step(self.p)}}
    fn kind(&self,i:i32)->i32{unsafe{sqlite3_column_type(self.p,i)}}
    fn integer(&self,i:i32)->Option<i64>{
        if self.kind(i)!=INTEGER{return None;}
        Some(unsafe{sqlite3_column_int64(self.p,i)})
    }

    // Use documented SQLITE_STATIC=NULL. Slices are bound/read only in
    // functions where their borrows outlive statement scope and finalization.
    fn bind_text(&self,i:i32,data:&[u8])->Option<()>{
        ok(unsafe{sqlite3_bind_text(self.p,i,data.as_ptr(),data.len().try_into().ok()?,None)})
    }
    fn bind_blob(&self,i:i32,data:&[u8])->Option<()>{
        ok(unsafe{sqlite3_bind_blob(self.p,i,data.as_ptr(),data.len().try_into().ok()?,None)})
    }
    // Copy normally tiny data before sqlite3_step can invalidate C's pointer.
    // A tight per-field ceiling bounds the exact-schema scan.
    fn field(&self,i:i32,expected:i32,limit:usize)->Option<Vec<u8>>{
        if self.kind(i)!=expected{return None;}
        let pointer=unsafe{
            if expected==TEXT{sqlite3_column_text(self.p,i)}else{sqlite3_column_blob(self.p,i)}
        };
        let len:usize=unsafe{sqlite3_column_bytes(self.p,i)}.try_into().ok()?;
        if len>limit || pointer.is_null(){return None;}
        Some(unsafe{slice::from_raw_parts(pointer,len)}.to_vec())
    }
    fn finish(mut self)->Option<()>{
        let rc=unsafe{sqlite3_finalize(self.p)};
        self.p=ptr::null_mut();
        ok(rc)
    }
}
impl Drop for Statement<'_>{
    fn drop(&mut self){
        if !self.p.is_null(){unsafe{sqlite3_finalize(self.p);}}
    }
}

struct Anchor{path:PathBuf,dir:File,file:File}
fn daemon_file(meta:&Metadata, dir:bool)->bool{
    meta.uid()==unsafe{geteuid()} && if dir { meta.is_dir()&&meta.mode()&0o7777==0o700 }
    else { meta.is_file()&&meta.mode()&0o7777==0o600&&meta.nlink()==1 }
}
fn identity(left:&Metadata,right:&Metadata)->bool{
    (left.dev(),left.ino())==(right.dev(),right.ino())
}

impl Anchor{
    fn open(path:PathBuf)->Option<Self>{
        if !path.is_absolute() || path.file_name()? != "auth.sqlite3" || path.canonicalize().ok()? != path{return None;}
        let dir_path=path.parent()?;
        let fd=|p:&Path, directory:bool| -> Option<File>{
            let meta=fs::symlink_metadata(p).ok()?;
            if !daemon_file(&meta,directory){return None;}
            // Linux O_NOFOLLOW|O_NONBLOCK, in addition to the path/metadata
            // rule. SQLite gets the same operator path independently.
            let file=OpenOptions::new().read(true).custom_flags(NOFOLLOW_FD|0o4000).open(p).ok()?;
            let data=file.metadata().ok()?;
            (daemon_file(&data,directory)&&identity(&meta,&data)).then_some(file)
        };
        let dir=fd(dir_path,true)?;
        let file=fd(&path,false)?;
        let anchor=Self{path,dir,file};
        anchor.verify()?;
        Some(anchor)
    }
    fn verify(&self)->Option<()>{
        if self.path.canonicalize().ok()? != self.path {return None;}
        for (p,held,directory) in [(self.path.parent()?,&self.dir,true),(&self.path,&self.file,false)] {
            let meta=fs::symlink_metadata(p).ok()?;
            if !daemon_file(&meta,directory)||!identity(&meta,&held.metadata().ok()?){return None;}
        }
        Some(())
    }
}

fn verify_schema(db:&Db)->Option<()>{
    if db.integer(b"PRAGMA application_id\0")?!=APP_ID || db.integer(b"PRAGMA user_version\0")?!=VERSION{
        return None;
    }
    // Match Store.__init__'s complete sqlite_schema comparison against the
    // known public .29 DDL. The reference connection is always :memory:.
    let baseline=Db::open(&CString::new(":memory:").ok()?,READWRITE_CREATE)?;
    baseline.exec(SCHEMA)?;
    let expected=baseline.query(SCHEMA_QUERY)?;
    let actual=db.query(SCHEMA_QUERY)?;
    let mut count=0;
    loop{
        let step=expected.step();
        if step!=actual.step(){return None;}
        if step==DONE{break;}
        count+=1;
        if count>512||step!=ROW{return None;}
        for i in 0..4 {
            let kind=expected.kind(i);
            if kind!=actual.kind(i){return None;}
            if kind==NULL && i==3{continue;}
            if kind!=TEXT || expected.field(i,TEXT,32768)?!=actual.field(i,TEXT,32768)?{return None;}
        }
    }
    actual.finish()?;
    expected.finish()?;
    baseline.finalize()
}

fn snapshot(db:&Db,queries:&[Vec<u8>;2],digest:&[u8;32],user:&[u8],slug:&[u8])->Option<PolicyInput>{
    let mut fields=PolicyInput{now:now()?,..PolicyInput::default()};
    let acl=db.query(&queries[0])?;
    acl.bind_text(1,user)?;
    acl.bind_text(2,slug)?;
    match acl.step(){
        DONE=>{},
        ROW=>{
            fields.role=acl.field(0,TEXT,16)?;
            if fields.role.is_empty(){return None;}
            if acl.kind(1)!=NULL {
                fields.grant=acl.field(1,TEXT,16)?;
                if fields.grant.is_empty(){return None;}
            }
            if acl.step()!=DONE{return None;}
        },
        _=>return None,
    };
    acl.finish()?;
    let pat=db.query(&queries[1])?;
    pat.bind_blob(1,digest)?;
    pat.bind_text(2,user)?;
    pat.bind_text(3,slug)?;
    match pat.step(){
        DONE=>{},
        ROW=>{
            let actual=pat.field(0,BLOB,32)?;
            fields.scope=pat.field(1,TEXT,8)?;
            fields.created=pat.integer(2)?;
            fields.expires=pat.integer(3)?;
            if actual.len()!=32||fields.scope.is_empty(){return None;}
            fields.matched=unsafe{CRYPTO_memcmp(actual.as_ptr(),digest.as_ptr(),digest.len())}==0;
            if pat.step()!=DONE{return None;}
        },
        _=>return None,
    };
    pat.finish()?;
    Some(fields)
}

struct Secret<const N:usize>([u8;N]);
impl<const N:usize> Drop for Secret<N>{
    fn drop(&mut self){unsafe{OPENSSL_cleanse(self.0.as_mut_ptr(),N);}}
}

fn sha256(raw:&[u8])->Option<Secret<32>>{
    let mut out=Secret([0;32]);
    let mut len=0;
    let rc=unsafe{
        EVP_Q_digest(ptr::null_mut(),b"SHA256\0".as_ptr(),ptr::null(),
                     raw.as_ptr(),raw.len(),out.0.as_mut_ptr(),&mut len)
    };
    (rc==1 && len==32).then_some(out)
}

fn safe_slug(raw:&[u8])->bool{
    let legal=|c:&u8|c.is_ascii_lowercase()||c.is_ascii_digit();
    raw.len()<=63 && raw.first().is_some_and(legal)&&raw.last().is_some_and(legal)
        && raw.iter().all(|c|legal(c)||*c==b'-')
}
fn safe_user(raw:&[u8])->bool{
    raw.len()<=32&&raw.first().is_some_and(u8::is_ascii_lowercase)
        && raw.iter().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||b"._-".contains(c))
}
fn safe_pat(raw:&[u8])->bool{
    raw.len()==47&&raw.starts_with(b"rvp_")&&raw[4..].iter().all(|c|c.is_ascii_alphanumeric()||b"_-".contains(c))
}

fn request(raw:&[u8])->Option<(&[u8],&[u8],&[u8])>{
    let raw=raw.strip_prefix(HEADER)?;
    let (&s,raw)=raw.split_first()?;
    let (&u,raw)=raw.split_first()?;
    let (&p,raw)=raw.split_first()?;
    let end=s as usize+u as usize;
    if end+p as usize!=raw.len(){return None;}
    let slug=&raw[..s as usize];
    let user=&raw[s as usize..end];
    let pat=&raw[end..];
    (safe_slug(slug)&&safe_user(user)&&safe_pat(pat)).then_some((slug,user,pat))
}

fn now()->Option<i64>{SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs().try_into().ok()}

fn authorize(db:&Db,user:&[u8],slug:&[u8],digest:&[u8;32],deadline:Instant)->Option<bool>{
    let worker=Worker::connect(deadline.min(Instant::now()+Duration::from_secs(2)))?;
    let fields=snapshot(db,&worker.statements,digest,user,slug)?;
    worker.decide(&fields)
}

fn open_guard(anchor:&Anchor,write:bool)->Option<Db>{
    anchor.verify()?;
    let db=Db::open(&CString::new(anchor.path.as_os_str().as_bytes()).ok()?,if write{READWRITE}else{READONLY})?;
    if unsafe{sqlite3_db_readonly(db.0,b"main\0".as_ptr())}!=i32::from(!write){return None;}
    db.exec(if write {"PRAGMA synchronous=FULL; BEGIN IMMEDIATE;"} else {"PRAGMA query_only=ON; BEGIN DEFERRED;"})?;
    verify_schema(&db)?;
    Some(db)
}

fn finish(anchor:&Anchor,db:Db)->Option<()>{
    db.exec("COMMIT;")?;
    db.finalize()?;
    anchor.verify()
}

fn read_input(source:&mut impl Read,framed_only:bool)->Option<Secret<{MAX_INPUT+1}>>{
    let mut data=Secret([0;MAX_INPUT+1]);
    if framed_only{
        source.read_exact(&mut data.0[..10]).ok()?;
        let end=10+data.0[7] as usize+data.0[8] as usize+data.0[9] as usize;
        if end>MAX_INPUT{return None;}
        source.read_exact(&mut data.0[10..end]).ok()?;
        data.0[MAX_INPUT]=end as u8;
        return Some(data);
    }
    let mut n=0;
    while n<MAX_INPUT {
        let next=source.read(&mut data.0[n..MAX_INPUT]).ok()?;
        if next==0{break;}
        n+=next;
    }
    if n==MAX_INPUT && source.read(&mut [0u8;1]).ok()?!=0{return None;}
    data.0[MAX_INPUT]=n as u8;
    Some(data)
}

fn selected<'a>(bytes:&'a Secret<{MAX_INPUT+1}>)->Option<(&'a[u8],&'a[u8],&'a[u8])>{
    request(&bytes.0[..bytes.0[MAX_INPUT] as usize])
}

#[cfg(feature="qa-hooks")]
fn barrier(point:&str,source:&mut impl Read)->Option<()>{
    if std::env::var("RV_WRITE_FENCE_PAUSE").ok().as_deref()==Some(point){
        let mut output=io::stdout().lock();
        output.write_all(b"RWF1 READY\n").ok()?;
        output.flush().ok()?;
        let mut signal=[0u8;1];
        source.read_exact(&mut signal).ok()?;
        if signal!=*b"G"||source.read(&mut [0u8;1]).ok()?!=0{return None;}
    }
    Some(())
}

#[cfg(not(feature="qa-hooks"))]
fn barrier(_: &str,_: &mut impl Read)->Option<()> {Some(())}

fn qa_mode()->bool{
    cfg!(feature="qa-hooks")&&matches!(std::env::var("RV_WRITE_FENCE_PAUSE").ok().as_deref(),Some("before-db"|"intent"|"renamed"))
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum ResultKind{Allow,Deny,Durable,NoReceipt,NotPublished,Published,Uncertain,Refused}

fn process()->Option<ResultKind>{
    let mut args=env::args_os().skip(1);
    let op=args.next()?;
    if op=="inspect-fixture"{
        let fixture=PathBuf::from(args.next()?);
        if args.next().is_some(){return None;}
        return Some(match refs_fixture::inspect(&fixture).ok()? {
            refs_fixture::Seen::None=>ResultKind::NoReceipt,
            refs_fixture::Seen::Held=>ResultKind::NotPublished,
            refs_fixture::Seen::Published=>ResultKind::Published,
            refs_fixture::Seen::Unknown=>ResultKind::Uncertain,
        })
    }
    let dry=op=="check-write-pat";
    if !dry&&op!="publish-fixture"{return None;}
    let path=PathBuf::from(args.next()?);
    let fixture=if dry{None}else{Some(PathBuf::from(args.next()?))};
    if args.next().is_some(){return None;}
    let mut source=io::stdin().lock();
    let bytes=match read_input(&mut source,!dry&&qa_mode()){Some(x)=>x,None=>return Some(ResultKind::Deny)};
    let (slug,user,pat)=match selected(&bytes){Some(x)=>x,None=>return Some(ResultKind::Deny)};
    let digest=sha256(pat)?;
    let anchor=Anchor::open(path)?;
    if dry{
        let db=open_guard(&anchor,false)?;
        let allow=authorize(&db,user,slug,&digest.0,Instant::now()+Duration::from_secs(20))?;
        finish(&anchor,db)?;
        return Some(if allow{ResultKind::Allow}else{ResultKind::Deny});
    }
    push(&anchor,fixture.as_deref()?,slug,user,&digest.0,None,Instant::now()+Duration::from_secs(20),
         |point|barrier(point,&mut source))
}

fn push(
    anchor:&Anchor,
    root_path:&Path,
    slug:&[u8],
    user:&[u8],
    digest:&[u8;32],
    plan:Option<([u8;20],[u8;20])>,
    deadline:Instant,
    mut sync:impl FnMut(&str)->Option<()>,
)->Option<ResultKind>{
    if slug!=b"push-demo"{return Some(ResultKind::Deny);}
    if Instant::now()>=deadline{return None;}
    let root=refs_fixture::Fixture::open(root_path).ok()?;
    if let Some((old,new))=plan{
        if !root.agrees(&old,&new){return None;}
    }
    sync("before-db")?;
    if Instant::now()>=deadline{return None;}
    let db=open_guard(anchor,true)?;
    if !authorize(&db,user,slug,digest,deadline)?{
        finish(&anchor,db)?;
        return Some(ResultKind::Deny);
    }
    // Only here does the one same process create main.lock. SQLite’s
    // writer transaction stays alive until after the final in-process CAS.
    let mut stage=root.prepare().ok()?;
    sync("intent")?;
    anchor.verify()?;
    // Recheck after staging/barrier. No other SQLite writer has been able
    // to revoke/change policy; this also re-samples wall time for expiration.
    if !authorize(&db,user,slug,digest,deadline)?{
        stage.cancel().ok()?;
        finish(&anchor,db)?;
        return Some(ResultKind::Deny);
    }
    // Once rename is attempted, any subsequent error leaves durable intent
    // for offline reconciliation, not a positive result or a replay hint.
    if Instant::now()>=deadline{stage.cancel().ok()?;return None;}
    match stage.rename(){
        Ok(())=>{},
        Err(_)=>return Some(ResultKind::Uncertain),
    }
    if sync("renamed").is_none()||stage.durable().is_err(){
        return Some(ResultKind::Uncertain);
    }
    if finish(anchor,db).is_none(){return Some(ResultKind::Uncertain);}
    Some(ResultKind::Durable)
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum FixtureOutcome{Permitted,Durable,Denied,Refused,Uncertain}

/// Only a pre-marked, private synthetic Git bare fixture with a protected
/// approved plan, and slug push-demo. Holds SQLite write intent through
/// in-process CAS/dir fsync. No network, password or arbitrary callback API.
pub fn publish_fixture(
    db:&Path,root:&Path,slug:&[u8],user:&[u8],pat:&[u8],
    expected_old:[u8;20],candidate_new:[u8;20],deadline:Instant,
)->FixtureOutcome{
    if slug!=b"push-demo"||!safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied;}
    let result=(||{
        let anchor=Anchor::open(db.to_owned())?;
        let digest=sha256(pat)?;
        push(&anchor,root,slug,user,&digest.0,Some((expected_old,candidate_new)),deadline,|_|Some(()))
    })();
    match result {
        Some(ResultKind::Durable)=>FixtureOutcome::Durable,
        Some(ResultKind::Deny)=>FixtureOutcome::Denied,
        Some(ResultKind::Uncertain)=>FixtureOutcome::Uncertain,
        _=>FixtureOutcome::Refused,
    }
}

/// Preliminary only. A read snapshot cannot authorize a future publication.
pub fn permit_write_fixture(db:&Path,slug:&[u8],user:&[u8],pat:&[u8],deadline:Instant)->FixtureOutcome{
    if slug!=b"push-demo"||!safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied;}
    let eligible=(||{
        if Instant::now()>=deadline{return None;}
        let anchor=Anchor::open(db.to_owned())?;
        let digest=sha256(pat)?;
        let store=open_guard(&anchor,false)?;
        let active=authorize(&store,user,slug,&digest.0,deadline)?;
        finish(&anchor,store)?;
        Some(active)
    })();
    match eligible{
        Some(true)=>FixtureOutcome::Permitted,
        Some(false)=>FixtureOutcome::Denied,
        None=>FixtureOutcome::Refused,
    }
}

pub fn cli()->ExitCode{
    let (line,status)=match process().unwrap_or(ResultKind::Refused){
        ResultKind::Allow=>(b"+allow\n".as_slice(),0),
        ResultKind::Deny=>(b"+deny\n".as_slice(),0),
        ResultKind::Durable=>(b"PUBLISHED_DURABLE\n".as_slice(),0),
        ResultKind::NoReceipt=>(b"NO_RECEIPT\n".as_slice(),10),
        ResultKind::NotPublished=>(b"PREPARED_NOT_PUBLISHED_NEEDS_OFFLINE_CLEANUP\n".as_slice(),12),
        ResultKind::Published=>(b"PUBLISHED_RECEIPT_SYNCED\n".as_slice(),0),
        ResultKind::Uncertain=>(b"DURABILITY_UNKNOWN_RECONCILE\n".as_slice(),13),
        ResultKind::Refused=>(b"FIXTURE_REFUSED\n".as_slice(),14),
    };
    if io::stdout().write_all(line).is_ok(){ExitCode::from(status)}else{ExitCode::from(2)}
}
