// SPDX-License-Identifier: MIT
//! Checked SQLite ABI for private .29 LFS authentication.
use crate::{files,auth_witness::AuthWitness,acl::{self,Decision,PolicyInput},Fail,Result};
use std::{ffi::{c_void,CString},
 os::unix::{ffi::OsStrExt,fs::MetadataExt},path::{Path,PathBuf},
 ptr,slice,time::{Instant,SystemTime,UNIX_EPOCH}};
type DB=*mut c_void;
type St=*mut c_void;
type Destructor=Option<unsafe extern "C" fn(*mut c_void)>;

extern "C" {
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
const READWRITE_CREATE:i32=0x6;
const PRIVATE_CACHE:i32=0x0004_0000;
const NOFOLLOW:i32=0x0100_0000;
const SCHEMA:&str=include_str!("schema6-public029.sql");
const APP_ID:i64=0x5256_4647;
const VERSION:i64=6;
const SCHEMA_QUERY:&[u8]=b"SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name\0";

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

struct Anchor{path:PathBuf,witness:AuthWitness}
impl Anchor{
    fn open(path:PathBuf)->Option<Self>{
        let witness=AuthWitness::open(&path).ok()?;
        let anchor=Self{path,witness};
        anchor.verify()?;
        Some(anchor)
    }
    fn verify(&self)->Option<()>{
        self.witness.path().ok()?;
        let p=self.witness.checked_parent().ok()?.metadata().ok()?;
        let f=self.witness.metadata().ok()?;
        // Preserve .29 private same-group rule and conservative file cap.
        if p.gid()!=f.gid()||f.len()>64*1024*1024{return None;}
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

fn snapshot(db:&Db,digest:&[u8;32],user:&[u8],slug:&[u8])->Option<PolicyInput>{
    let mut fields=PolicyInput{now:now()?,..PolicyInput::default()};
    let acl=db.query(acl::ACL)?;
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
    let pat=db.query(acl::PAT)?;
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

pub struct Secret<const N:usize>(pub [u8;N]);
impl<const N:usize> Drop for Secret<N>{
    fn drop(&mut self){unsafe{OPENSSL_cleanse(self.0.as_mut_ptr(),N);}}
}

pub fn sha256(raw:&[u8])->Option<Secret<32>>{
    let mut out=Secret([0;32]);
    let mut len=0;
    let rc=unsafe{
        EVP_Q_digest(ptr::null_mut(),b"SHA256\0".as_ptr(),ptr::null(),
                     raw.as_ptr(),raw.len(),out.0.as_mut_ptr(),&mut len)
    };
    (rc==1 && len==32).then_some(out)
}

pub fn safe_slug(raw:&[u8])->bool{
    let legal=|c:&u8|c.is_ascii_lowercase()||c.is_ascii_digit();
    raw.len()<=63 && raw.first().is_some_and(legal)&&raw.last().is_some_and(legal)
        && raw.iter().all(|c|legal(c)||*c==b'-')
}
pub fn safe_user(raw:&[u8])->bool{
    raw.len()<=32&&raw.first().is_some_and(u8::is_ascii_lowercase)
        && raw.iter().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||b"._-".contains(c))
}
pub fn safe_pat(raw:&[u8])->bool{
    raw.len()==47&&raw.starts_with(b"rvp_")&&raw[4..].iter().all(|c|c.is_ascii_alphanumeric()||b"_-".contains(c))
}

fn now()->Option<i64>{SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs().try_into().ok()}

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


/// A credential's plaintext never moves into argv, storage, or output.
pub struct Credential { pub user:Vec<u8>, digest:Secret<32> }
impl Credential {
 pub fn parse(user:&[u8],pat:&[u8])->Result<Self>{
     if !safe_user(user)||!safe_pat(pat){return Err(Fail(401));}
     Ok(Self{user:user.to_vec(),digest:sha256(pat).ok_or(Fail(503))?})
 }
}
pub struct Gate(Anchor);
impl Gate {
 pub fn open(db:&Path)->Result<Self>{
     let a=Anchor::open(db.to_owned()).ok_or(Fail(503))?;
     let db=open_guard(&a,false).ok_or(Fail(503))?;
     finish(&a,db).ok_or(Fail(503))?;
     Ok(Self(a))
 }
 pub fn id(&self)->Result<files::Id>{self.0.verify().ok_or(Fail(503))?;
     Ok(files::Id::of(&self.0.witness.metadata().map_err(|_|Fail(503))?))}
 pub fn check(&self,who:&Credential,slug:&str,write:bool,until:Instant)->Result<()> {
     self.guard(who,slug,write,false,until,|_|Ok(()))
 }
 pub fn commit<T>(&self,who:&Credential,slug:&str,until:Instant,f:impl FnOnce()->Result<T>)->Result<T>{
     self.guard(who,slug,true,true,until,|_|f())
 }
 pub fn locks<T>(&self,who:&Credential,slug:&str,write:bool,mutating:bool,until:Instant,f:impl FnOnce(bool)->Result<T>)->Result<T>{
     self.guard(who,slug,write,mutating,until,f)
 }
 fn guard<T>(&self,who:&Credential,slug:&str,write:bool,tx_write:bool,until:Instant,f:impl FnOnce(bool)->Result<T>)->Result<T>{
     if Instant::now()>=until{return Err(Fail(408));}
     let db=open_guard(&self.0,tx_write).ok_or(Fail(503))?;
     let mut fields=snapshot(&db,&who.digest.0,&who.user,slug.as_bytes()).ok_or(Fail(503))?;
     fields.write=write;
     let status=acl::decide(&fields).ok_or(Fail(503))?;
     self.0.verify().ok_or(Fail(503))?;
     if Instant::now()>=until{return Err(Fail(408));}
     match status{
      Decision::Allowed=>{}, Decision::BadCredential=>return Err(Fail(401)),
      Decision::Hidden=>return Err(Fail(404)), Decision::Forbidden=>return Err(Fail(403)),
     }
     if write&&rv_owner_custody::repository_archived_at(&self.0.path,slug).ok_or(Fail(503))?{
      return Err(Fail(403));
     }
     // This closure runs in the process and stack holding SQLite's write
     // transaction, including link/rename and their required fsyncs.
     let result=f(fields.role==b"owner")?;
     finish(&self.0,db).ok_or(Fail(503))?;
     Ok(result)
 }
}
struct Ctx(*mut c_void);
extern "C" {
 fn EVP_MD_CTX_new()->*mut c_void;
 fn EVP_MD_CTX_free(ctx:*mut c_void);
 fn EVP_sha256()->*const c_void;
 fn EVP_DigestInit_ex(ctx:*mut c_void,md:*const c_void,eng:*mut c_void)->i32;
 fn EVP_DigestUpdate(ctx:*mut c_void,data:*const u8,len:usize)->i32;
 fn EVP_DigestFinal_ex(ctx:*mut c_void,out:*mut u8,len:*mut u32)->i32;
}
impl Drop for Ctx{fn drop(&mut self){unsafe{EVP_MD_CTX_free(self.0)}}}
pub struct Digest(Ctx);
impl Digest {
 pub fn new()->Result<Self>{
    let ctx=Ctx(unsafe{EVP_MD_CTX_new()});
    if ctx.0.is_null()||unsafe{EVP_DigestInit_ex(ctx.0,EVP_sha256(),ptr::null_mut())}!=1{return Err(Fail(503));}
    Ok(Self(ctx))
 }
 pub fn update(&mut self,data:&[u8])->Result<()>{
    if unsafe{EVP_DigestUpdate(self.0.0,data.as_ptr(),data.len())}!=1{return Err(Fail(503));}
    Ok(())
 }
 pub fn finish(self)->Result<[u8;32]>{
    let mut raw=[0;32];let mut n=0;
    if unsafe{EVP_DigestFinal_ex(self.0.0,raw.as_mut_ptr(),&mut n)}!=1||n!=32{return Err(Fail(503));}
    Ok(raw)
 }
}
pub fn clear(bytes:&mut [u8]){unsafe{OPENSSL_cleanse(bytes.as_mut_ptr(),bytes.len());}}
