// SPDX-License-Identifier: MIT
//! Detached reusable FF fence candidate for exact public Forge .29 schema 6.
//! No Basic password, HTTP, arbitrary repo, or object ingest.
use std::ffi::{c_void,CString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::{Duration,Instant,SystemTime,UNIX_EPOCH};
mod guest;
mod files;
pub use files::install_loose;
mod branch_rule;
mod core;
mod graph;
mod packed;
mod admission;
#[path="../../../repository_limits.rs"]
pub mod repository_limits;
pub use admission::{Admission,PublishGate,CatalogueReadMember,ReadGate};
pub use admission::{LargeAdmission,LargeReadGate,LargeWriteAdmission,ClassicRosterWriter};
pub use packed::PackedObjects;
mod refs;
mod policy;
mod ledger;
mod stop_census;
mod inspect_stop;
mod stop_full_scope;
mod stop_pr_history;
pub use inspect_stop::{inspect_stop_state,with_inspected_stop_state,with_inspected_full_anchor_state,with_inspected_application_state,combine_stopped_full_anchor_digests,full_stopped_inspection_stage};
mod copy_push;
pub use copy_push::{PushLane,Action as PushAction,WakeError};
mod cold_mcp_acl;
mod cold_collab;
pub use cold_collab::{CollabQuery, CollabReply};
pub use cold_mcp_acl::{ColdError,ColdRead,ColdMcpTrust,OWNER_WRITE,API_WRITE};
pub use admission::{RosterMember,RosterSelector};
mod pr_sql;
mod pr_agent_review;
#[path="../../../pr_review_note.rs"]
mod pr_review_note;
pub use pr_agent_review::AgentReview;
pub use pr_review_note::ReviewKind;
#[path="../../../pr_revisions.rs"]
mod pr_revisions;
#[path="../../../browser_pr.rs"]
pub mod browser_pr;
#[path="../../../browser_branch.rs"]
pub mod browser_branch;
#[path="../../../browser_fork.rs"]
pub mod browser_fork;
mod fork;
mod repository_archive;
pub use repository_archive::{repository_archived,repository_archived_at};
pub use fork::{permit_repository_copy,publish_repository_copy};
mod fork_transfer;
pub use fork_transfer::{permit_fork_transfer,publish_fork_transfer};
#[path="../../../browser_edit.rs"]
pub mod browser_edit;
mod file_edit;
pub use file_edit::publish_file_edit;
mod branch_create;
pub mod branch_delete;
pub mod ssh_access;
#[path="../../../ssh_keys.rs"]
mod ssh_keys;
mod automation;
mod dispatch;
pub use dispatch::Outbox;
pub use automation::{published_releases, PublishedRelease};
pub use branch_create::create_browser_branch;
mod pr_registered;
mod pr_draft;
pub mod lfs_locks;
mod pr_closes;
pub use pr_registered::{PrCall,PrReply,PrAudience,PrPrincipal,transport_pr_principal,pending_pr_guard,reconcile_pr_registered,call_pr_registered,open_browser_pr,merge_browser_pr,merge_commit_browser_pr,squash_browser_pr,change_browser_pr_source};
pub use ledger::NamedRecovery;
use guest::{PolicyInput,Worker};
use std::{ptr,slice};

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
    fn sqlite3_bind_int64(stmt:St,i:i32,value:i64)->i32;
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

#[allow(dead_code)]
#[path="../../auth_witness.rs"]
mod auth_witness;
struct Anchor{path:PathBuf,pin:auth_witness::AuthWitness}
impl Anchor {
    fn open(path:PathBuf)->Option<Self>{
        let pin=auth_witness::AuthWitness::open(&path).ok()?;
        let anchor=Self{path,pin};
        anchor.verify()?;
        Some(anchor)
    }
    fn verify(&self)->Option<()>{
        self.pin.path().ok().map(|_|())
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

fn acl_snapshot(db:&Db,query:&[u8],user:&[u8],slug:&[u8])->Option<PolicyInput>{
    let mut fields=PolicyInput{now:now()?,..PolicyInput::default()};
    let acl=db.query(query)?;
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
    Some(fields)
}
fn snapshot(db:&Db,queries:&[Vec<u8>;2],digest:&[u8;32],user:&[u8],slug:&[u8])->Option<PolicyInput>{
    let mut fields=acl_snapshot(db,&queries[0],user,slug)?;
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

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum FixtureOutcome{Permitted,Durable,AlreadyDurable,Denied,Refused,Uncertain}
pub type Oid=[u8;20];

fn ordinary_permit(anchor:&Anchor,slug:&[u8],user:&[u8],digest:&[u8;32],deadline:Instant)->Option<bool>{
    if Instant::now()>=deadline{return None;}
    let db=open_guard(anchor,false)?;
    let allowed=authorize(&db,user,slug,digest,deadline)?;
    finish(anchor,db)?;
    Some(allowed&&!repository_archived_at(&anchor.path,std::str::from_utf8(slug).ok()?)?)
}

pub fn permit_registered(claim:&Admission,user:&[u8],pat:&[u8],deadline:Instant)->FixtureOutcome{
    if !safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied;}
    let result=(||{
        claim.verify().ok()?;
        let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
        let digest=sha256(pat)?;
        ordinary_permit(&anchor,claim.slug().as_bytes(),user,&digest.0,deadline)
    })();
    match result{Some(true)=>FixtureOutcome::Permitted,Some(false)=>FixtureOutcome::Denied,None=>FixtureOutcome::Refused}
}

pub fn permit_read_registered(claim:&Admission,user:&[u8],pat:&[u8],deadline:Instant)->FixtureOutcome{
 if !safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied}
 let result=(||{
  claim.verify().ok()?;
  let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
  let digest=sha256(pat)?;
  let db=open_guard(&anchor,false)?;
  let worker=Worker::connect(deadline.min(Instant::now()+Duration::from_secs(2)))?;
  let fields=snapshot(&db,&worker.statements,&digest.0,user,claim.slug().as_bytes())?;
  let allowed=worker.permission(&fields,false)?;
  finish(&anchor,db)?;claim.verify().ok()?;Some(allowed)
 })();
 match result{Some(true)=>FixtureOutcome::Permitted,Some(false)=>FixtureOutcome::Denied,None=>FixtureOutcome::Refused}
}

// Naming, ancestry, bounded clone export and live write ACL are native Rust
// decisions. The sole filesystem writer is the same process owning both
// the repo lease and the SQLite revocation fence.
fn publish(
    anchor:&Anchor,claim:&Admission,gate:&PublishGate<'_>,user:&[u8],proof:GitProof<'_>,branch:&str,
    old:Option<Oid>,new:Oid,expected_pack:Option<[u8;32]>,deadline:Instant,mut barrier:impl FnMut(&str)->Option<()>,
)->Option<FixtureOutcome>{
    let until=deadline.min(Instant::now()+Duration::from_secs(30));
    gate.verify(claim).ok()?;
    if branch.len()>192||old==Some(new)
      ||old==Some([0;20])||new==[0;20]{return Some(FixtureOutcome::Refused);}
    if !proof.permit(anchor,claim,user,until)?{return Some(FixtureOutcome::Denied);}
    let target=refs::Fixture::open(claim).ok()?;
    let guest=core::Core::open().ok()?;
    let branch_policy=policy::Policy::open().ok()?;
    let packs=if claim.initial_main()||claim.dynamic_new(){PackedObjects::open_initial(target.objects(),until)}else{PackedObjects::open(target.objects(),until)}.ok()?;
    // The first write has no older receipt to supply this expected physical
    // identity. A long-running host must present its operator-side startup
    // pin here, not accept the just-opened snapshot across the call seam.
    if expected_pack.is_some_and(|expected|expected!=packs.pin()){return Some(FixtureOutcome::Refused);}
    let journal=ledger::Journal{f:&target,guest:&guest,policy:&branch_policy,packs:&packs,until};
    // A previous PR operation may have committed its SQLite intent before
    // a crash. Only joint recovery may settle an interrupted PR publication.
    let snapshot=open_guard(anchor,false)?;
    snapshot.signed_id()?;
    if pr_sql::pending(&snapshot,claim.slug())?.is_some()||
       journal.validate_reviewed(&snapshot,claim.slug()).is_err(){return Some(FixtureOutcome::Uncertain);}
    let current=match journal.recover(false){
        Ok(Ok(c))=>c,
        Ok(Err(_))|Err(_)=>return Some(FixtureOutcome::Uncertain),
    };
    finish(anchor,snapshot)?;
    if !claim.followup_main()&&current.replay(branch,old,new,user){
        return Some(if proof.permit(anchor,claim,user,until)?{FixtureOutcome::AlreadyDurable}else{FixtureOutcome::Denied});
    }
    if !automation::direct(claim,branch)?{return Some(FixtureOutcome::Refused);}
    if current.snap.tip(branch).map(|r|r.value)!=old||current.consumed>=ledger::LIMIT||current.tombstoned(branch){return Some(FixtureOutcome::Refused);}
    if claim.dynamic_new(){
        if current.snap.refs.is_empty(){
            if branch!="main"||old.is_some()||current.consumed!=0{return Some(FixtureOutcome::Refused);}
        }else if !claim.named_dynamic()&&(branch!="main"||old.is_none()){return Some(FixtureOutcome::Refused);}
    }
    if claim.followup_main(){
        if branch!="main"||old.is_none()||current.snap.refs.len()!=1||current.consumed!=1||
           !claim.followup_ready().ok()?{return Some(FixtureOutcome::Refused);}
    }else if claim.initial_main()&&(branch!="main"||old.is_some()||!current.snap.refs.is_empty()||current.consumed!=0){
        return Some(FixtureOutcome::Refused);
    }
    current.snap.check_candidate(branch,&branch_policy,until).ok()?;
    let old_oid=old.unwrap_or([0;20]);
    let graph=if (claim.initial_main()&&!claim.followup_main())||(claim.dynamic_new()&&current.snap.refs.is_empty()){
        graph::check_initial(target.objects(),target.mid,new,&guest,&packs,until,!claim.named_dynamic())
    }else if old.is_none(){
        graph::check_new_branch_retaining(target.objects(),target.mid,current.snap.refs.values().map(|r|r.value),
            current.snap.archives.values().map(|r|r.value),new,&guest,&packs,until)
    }else{
        graph::check(target.objects(),target.mid,current.snap.retained_tips(),old_oid,new,&guest,&packs,until)
    }.ok()?;
    barrier("before-db")?;
    if journal.snapshot().ok()?!=current.snap||Instant::now()>=until{return None;}
    let db=open_guard(anchor,true)?;
    db.signed_id()?;
    if pr_sql::pending(&db,claim.slug())?.is_some(){return Some(FixtureOutcome::Uncertain);}
    if !proof.authorize(&db,claim,user,until)?{
        finish(anchor,db)?;return Some(FixtureOutcome::Denied);
    }
    graph.recheck(target.objects(),target.mid,old_oid,new,&packs,until).ok()?;
    // From attempts to prepare the durable intent onward, a failed
    // operation may require witness reconciliation; don't report no effect.
    let mut stage=match journal.prepare(&current,branch,new,user){
        Ok(s)=>s,
        Err(_)=>return Some(FixtureOutcome::Uncertain),
    };
    if barrier("prepared").is_none(){return Some(FixtureOutcome::Uncertain);}
    if anchor.verify().is_none()||stage.ready().is_err()||
       graph.recheck(target.objects(),target.mid,old_oid,new,&packs,until).is_err(){return Some(FixtureOutcome::Uncertain);}
    match proof.authorize(&db,claim,user,until){
        Some(true)=>{},
        Some(false)=>{
            if stage.cancel().is_err()||finish(anchor,db).is_none(){return Some(FixtureOutcome::Uncertain);}
            return Some(FixtureOutcome::Denied);
        },
        None=>return Some(FixtureOutcome::Uncertain),
    }
    if gate.verify(claim).is_err()||packs.verify_live(target.objects(),until).is_err()||stage.rename().is_err(){return Some(FixtureOutcome::Uncertain);}
    if barrier("renamed").is_none()||stage.durable().is_err()||finish(anchor,db).is_none(){
        return Some(FixtureOutcome::Uncertain);
    }
    automation::pushed(claim,branch,new,std::str::from_utf8(user).unwrap_or("git"));
    Some(FixtureOutcome::Durable)
}

enum GitProof<'a>{Pat(&'a [u8;32]),Ssh(&'a str)}
impl GitProof<'_>{
 fn permit(&self,anchor:&Anchor,claim:&Admission,user:&[u8],until:Instant)->Option<bool>{
  match self{
   Self::Pat(digest)=>ordinary_permit(anchor,claim.slug().as_bytes(),user,digest,until),
   Self::Ssh(id)=>ssh_access::permit_inner(anchor,claim,user,id,true,until),
  }
 }
 fn authorize(&self,db:&Db,claim:&Admission,user:&[u8],until:Instant)->Option<bool>{
  match self{
   Self::Pat(digest)=>authorize(db,user,claim.slug().as_bytes(),digest,until),
   Self::Ssh(id)=>ssh_access::authorized(db,claim,user,id,true,until),
  }
 }
}

/// Single trusted admitted repo and caller-held shared PR/Git gate.
pub fn publish_registered(claim:&Admission,gate:&PublishGate<'_>,user:&[u8],pat:&[u8],branch:&str,
    old:Option<Oid>,new:Oid,expected_pack:[u8;32],deadline:Instant)->FixtureOutcome{
    if !safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied;}
    (||{
        let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
        let digest=sha256(pat)?;
        publish(&anchor,claim,gate,user,GitProof::Pat(&digest.0),branch,old,new,Some(expected_pack),deadline,|phase| initial_qa(claim,phase))
    })().unwrap_or(FixtureOutcome::Refused)
}

#[cfg(feature="qa-hooks")]
fn initial_qa(claim:&Admission,phase:&str)->Option<()>{
    if claim.initial_main()&&std::env::var("RV_INITIAL_QA_PHASE").ok().as_deref()==Some(phase){
        use std::io::Write;
        println!("INITIAL-BARRIER {phase}");
        std::io::stdout().flush().ok()?;
        std::thread::sleep(std::time::Duration::from_secs(20));
        return None;
    }
    if claim.dynamic_new()&&matches!(phase,"prepared"|"renamed")&&
       std::env::var("RV_DYNAMIC_TEST_REPO").ok().as_deref()==Some(claim.slug())&&
       std::env::var("RV_DYNAMIC_TEST_PHASE").ok().as_deref()==Some(phase){
        use std::io::Write;
        println!("DYNAMIC-STOCK-FF-BARRIER {phase}");
        std::io::stdout().flush().ok()?;
        std::thread::sleep(std::time::Duration::from_secs(20));
        return None;
    }
    Some(())
}
#[cfg(not(feature="qa-hooks"))]
fn initial_qa(_: &Admission,_: &str)->Option<()>{Some(())}
/// May sync exactly witnessed landed receipts, never writes the ref.
pub fn reconcile_registered(claim:&Admission,gate:&PublishGate<'_>,deadline:Instant)->NamedRecovery{
    // The empty/first-write fixture modes have no PR publisher; require
    // no pending PR there without trying to attach its packed-only graph.
    if claim.initial_main()||(claim.dynamic_new()&&!claim.named_dynamic())||claim.followup_main(){
        if pending_pr_guard(claim)!=Some(true){return NamedRecovery::Ambiguous;}
    }else if reconcile_pr_registered(claim,gate,deadline).is_none(){
        return NamedRecovery::Ambiguous;
    }
    checked_registered(claim,gate,deadline).0
}

/// Inspect the same proven durable prefix under the same publication
/// gate before touching the object directory. Numbered records express
/// bounded retained evidence, not an enrollment or feature generation.
pub fn dynamic_receive_budget(claim:&Admission,gate:&PublishGate<'_>,deadline:Instant)->(NamedRecovery,bool){
    if !claim.dynamic_new(){return (NamedRecovery::Refused,false);}
    checked_registered(claim,gate,deadline)
}
fn checked_registered(claim:&Admission,gate:&PublishGate<'_>,deadline:Instant)->(NamedRecovery,bool){
    (||{
        let until=deadline.min(Instant::now()+Duration::from_secs(30));
        gate.verify(claim).ok()?;
        let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
        let target=refs::Fixture::open(claim).ok()?;
        let guest=core::Core::open().ok()?;
        let policy=policy::Policy::open().ok()?;
        let packs=match if claim.initial_main()||claim.dynamic_new(){PackedObjects::open_initial(target.objects(),until)}else{PackedObjects::open(target.objects(),until)}{
            Ok(p)=>p,Err(_)=>return Some((NamedRecovery::Ambiguous,false)),
        };
        let j=ledger::Journal{f:&target,guest:&guest,policy:&policy,packs:&packs,until};
        let snapshot=open_guard(&anchor,false)?;
        if j.validate_reviewed(&snapshot,claim.slug()).is_err(){return Some((NamedRecovery::Ambiguous,false));}
        let result=match j.recover(false){
            Ok(Ok(current))=>(NamedRecovery::Ready(current.snap.ready()),current.consumed<ledger::LIMIT),
            Ok(Err(e))=>(e,false),Err(_)=>(NamedRecovery::Ambiguous,false),
        };
        finish(&anchor,snapshot)?;
        Some(result)
    })().unwrap_or((NamedRecovery::Refused,false))
}
pub use admission::{enroll_ordinary_pair,preflight_ordinary_pair};

pub use admission::{copy_fresh,cold_ordinary};
