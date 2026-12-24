// SPDX-License-Identifier: MIT
//! Separate opt-in RPB1 projection. No Forge schema changes, webhook or shell.
use crate::{files::{self,bad,Stamp,Id},core,ledger,Admission,PublishGate,PackedObjects,
            Anchor,Db,ROW,DONE,BLOB,sha256,open_guard,finish,now,refs,policy,CRYPTO_memcmp};
use std::{collections::BTreeSet,ffi::{c_char,CString},fs::{File,Permissions},path::{Path,PathBuf},
          io::{self,Write},os::{fd::{AsRawFd,FromRawFd},unix::fs::{MetadataExt,PermissionsExt}},
          time::Instant};

const ENROLL:&str="enrollment";
const ACTIVE:&str="active";
const LEASE:u32=12;
const LIMIT:usize=5;
const MODE:u32=0o400;
const MAGIC:&str="RattleVCS COPY-born Git push MCP receiver 1";
const AUTH:&[u8]=b"SELECT c.digest,c.expires_at FROM agent_credentials c
 JOIN repositories r ON r.slug=c.slug JOIN users u ON u.username=c.issuer
 AND u.session_revision=c.issuer_revision AND u.role='owner'
 WHERE c.slug=?1 AND c.id=?2 AND c.audience='forge-mcp' AND c.scope_mask=16
 AND c.generation=?3 AND c.issued_at<=?4 AND c.expires_at>?4\0";
const ANON:i32=0o20000000|files::DIRECTORY;
extern "C"{
    fn getrandom(out:*mut u8,n:usize,flags:u32)->isize;
    fn openat(dir:i32,path:*const c_char,flags:i32,...)->i32;
    fn linkat(src:i32,source:*const c_char,out:i32,leaf:*const c_char,flags:i32)->i32;
}

fn hex(s:&str)->bool{s.len()==32&&s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))}
fn credential(s:&str)->bool{s.len()==22&&s.bytes().all(|c|c.is_ascii_alphanumeric()||b"_-".contains(&c))}
fn number(s:&str,limit:u32)->Option<u32>{
 let n=s.parse::<u32>().ok()?;(n<=limit&&n.to_string()==s).then_some(n)
}
fn eq(a:&[u8],b:&[u8])->bool{a.len()==b.len()&&unsafe{CRYPTO_memcmp(a.as_ptr(),b.as_ptr(),a.len())}==0}
fn leaf(d:&File,n:&str,mid:u64,cap:usize)->io::Result<(Vec<u8>,Stamp)>{
 let f=files::at(d,n,files::RD)?;
 let m=files::owned(&f,false,mid)?;
 if m.mode()&0o7777!=MODE||m.gid()!=d.metadata()?.gid(){return Err(bad());}
 files::content(&f,cap,mid)
}
fn anonymous(d:&File,mid:u64)->io::Result<File>{
 let fd=unsafe{openat(d.as_raw_fd(),b".\0".as_ptr().cast(),ANON|files::WR|files::CLOEXEC,0o600)};
 if fd<0{return Err(io::Error::last_os_error());}
 let f=unsafe{File::from_raw_fd(fd)};
 let m=f.metadata()?;
 if files::mount(&f)?!=mid||!m.is_file()||m.nlink()!=0||m.mode()&0o7777!=0o600
   ||m.uid()!=d.metadata()?.uid()||m.gid()!=d.metadata()?.gid(){return Err(bad());}
 Ok(f)
}
fn publish(d:&File,mid:u64,n:&str,data:&[u8])->io::Result<()>{
 let mut f=anonymous(d,mid)?;
 f.write_all(data)?;
 f.set_permissions(Permissions::from_mode(MODE))?;
 f.sync_all()?;
 let src=CString::new(format!("/proc/self/fd/{}",f.as_raw_fd())).map_err(|_|bad())?;
 let dest=CString::new(n).map_err(|_|bad())?;
 // All names are fixed or derived from bounded journal indices; do not replace.
 if unsafe{linkat(-100,src.as_ptr(),d.as_raw_fd(),dest.as_ptr(),0x400)}!=0{
  return Err(io::Error::last_os_error());
 }
 let (again,s)=leaf(d,n,mid,data.len())?;
 if again!=data||s.0!=Id::of(&f.metadata()?){return Err(bad());}
 d.sync_all()
}

#[derive(Clone)]
struct Recipient{id:String,generation:u32}
#[derive(Debug)]
pub enum WakeError{Denied,Conflict,Unavailable}
pub enum Action<'a>{Claim,Status(&'a str),Finish(&'a str,&'a str)}
pub struct PushLane{copy_selector:[u8;32],path:PathBuf,dir:File,mid:u64,id:Id,en:Stamp,active:Stamp,
                      grant:Option<Recipient>,floor:u32,pack:[u8;32],binding:Vec<u8>}
struct Event{n:u32,id:String,branch:String,old:Option<String>,new:String,actor:String}
impl Event{
 fn payload(&self,slug:&str)->String{
  let from=self.old.as_ref().map(|x|format!("\"{x}\"")).unwrap_or("null".to_owned());
  // Fixed ASCII: slug/user from live policies, branch from anchored Rattle
  // policy + explicit alphabet, and OIDs hex-encoded from the durable row.
  format!("{{\"kind\":\"git.push\",\"version\":1,\"event_id\":\"{}\",\"slug\":\"{slug}\",\"ref\":\"refs/heads/{}\",\"from\":{from},\"to\":\"{}\",\"actor\":\"{}\",\"source\":\"git-http\",\"change\":\"{}\"}}",
   self.id,self.branch,self.new,self.actor,if self.old.is_some(){"fast-forward"}else{"create"})
 }
}
#[derive(Clone)]
struct Lease{attempt:usize,until:i64,digest:[u8;32]}
struct Progress{last:Option<Lease>,ack:bool}
fn lease_name(e:&Event,a:usize)->String{format!("{:04}-lease-{a}",e.n)}
fn ack_name(e:&Event)->String{format!("{:04}-ack",e.n)}
fn witness(claim:&Admission,pack:[u8;32],stop:Instant)->io::Result<(u32,Vec<Event>)>{
 let target=refs::Fixture::open(claim)?;
 let guest=core::Core::open()?;
 let policy=policy::Policy::open()?;
 if !claim.dynamic_new(){return Err(bad());}
 let packs=PackedObjects::open_initial(target.objects(),stop)?;
 if packs.pin()!=pack{return Err(bad());}
 let j=ledger::Journal{f:&target,guest:&guest,policy:&policy,packs:&packs,until:stop};
 let (through,raw)=j.published()?;
 let mut ids=BTreeSet::new();
 let mut events=Vec::new();
 for row in raw{
  if !row.branch.bytes().all(|b|b.is_ascii_alphanumeric()||b"/_-".contains(&b)){return Err(bad());}
  let mut seed=b"RattleVCS RPB1 committed push event v1\0".to_vec();
  seed.extend_from_slice(claim.registration());seed.push(0);seed.extend_from_slice(&row.proof);
  let hash=sha256(&seed).ok_or_else(bad)?;
  let id=core::hex(&hash.0[..16]);
  if !ids.insert(id.clone()){return Err(bad());}
  events.push(Event{n:row.n,id,branch:row.branch,old:row.old.map(|d|core::hex(&d)),
                         new:core::hex(&row.new),actor:String::from_utf8(row.actor).map_err(|_|bad())?});
 }
 Ok((through,events))
}
fn active_grant(db:&Db,who:&Recipient,slug:&str,at:i64,key:Option<&str>)->Option<Option<i64>>{
 let stmt=db.query(AUTH)?;
 stmt.bind_text(1,slug.as_bytes())?;
 stmt.bind_text(2,who.id.as_bytes())?;
 crate::ok(unsafe{crate::sqlite3_bind_int64(stmt.p,3,i64::from(who.generation))})?;
 crate::ok(unsafe{crate::sqlite3_bind_int64(stmt.p,4,at)})?;
 let result=match stmt.step(){
  DONE=>None,
  ROW=>{
   let raw=stmt.field(0,BLOB,32)?;
   let expiry=stmt.integer(1)?;
   if raw.len()!=32||expiry<=at||stmt.step()!=DONE{return None;}
   if let Some(key)=key{
    let mut message=b"RattleVCS Forge service bearer credential v1\0forge-mcp\0".to_vec();
    message.extend_from_slice(key.as_bytes());
    let received=sha256(&message);
    unsafe{crate::OPENSSL_cleanse(message.as_mut_ptr(),message.len());}
    if eq(&raw,&received?.0){Some(expiry)}else{None}
   }else{Some(expiry)}
  },
  _=>return None,
 };
 stmt.finish()?;
 Some(result)
}
fn key_shape(key:&str)->bool{
 key.len()==51&&key.starts_with("rva_mcp_")&&key[8..].bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))
}
fn lease_digest(id:&str,token:&str)->Option<crate::Secret<32>>{
 let mut s=b"RattleVCS push sidecar lease v1\0".to_vec();
 s.extend_from_slice(id.as_bytes());s.extend_from_slice(token.as_bytes());
 let result=sha256(&s);
 unsafe{crate::OPENSSL_cleanse(s.as_mut_ptr(),s.len());}
 result
}
fn wal(e:&Event,d:&File,mid:u64,names:&mut BTreeSet<String>)->io::Result<Progress>{
 let mut last:Option<Lease>=None;
 for a in 1..=LIMIT{
  let n=lease_name(e,a);
  if !names.remove(&n){break;}
  let (raw,_)=leaf(d,&n,mid,76)?;
  if raw.len()!=76||&raw[..4]!=b"PWL1"||&raw[4..36]!=e.id.as_bytes(){return Err(bad());}
  let until=i64::from_be_bytes(raw[36..44].try_into().map_err(|_|bad())?);
  if until<=0||last.as_ref().is_some_and(|x|until<=x.until){return Err(bad());}
  last=Some(Lease{attempt:a,until,digest:raw[44..76].try_into().map_err(|_|bad())?});
 }
 let n=ack_name(e);
 let ack=names.remove(&n);
 if ack{
  let (b,_)=leaf(d,&n,mid,69)?;
  let l=last.as_ref().ok_or_else(bad)?;
  if b.len()!=69||&b[..4]!=b"PWA1"||&b[4..36]!=e.id.as_bytes()
    ||b[36] as usize!=l.attempt||!eq(&b[37..],&l.digest){return Err(bad());}
 }
 Ok(Progress{last,ack})
}
impl PushLane{
 pub fn open(claim:&Admission,gate:&PublishGate<'_>,pack:[u8;32],stop:Instant,path:&Path)->io::Result<Self>{
  gate.verify(claim)?;
  let copy_selector=claim.cold_boot_selector(gate)?;
  let dir=files::bare_dir(path)?;
  let mid=files::mount(&dir)?;
  let id=files::inode(&dir,true,mid)?;
  let native=files::inode(claim.side().0,true,claim.side().1)?;
  if native==id{return Err(bad());}
  let (raw,en)=leaf(&dir,ENROLL,mid,512)?;
  let manifest=std::str::from_utf8(&raw).map_err(|_|bad())?;
  let lines=manifest.split_terminator('\n').collect::<Vec<_>>();
  if !manifest.ends_with('\n')||lines.len()!=6||lines[0]!=MAGIC||lines[1]!=claim.slug()
    ||lines[2].as_bytes()!=claim.registration(){return Err(bad());}
  let floor=number(lines[3],ledger::LIMIT).ok_or_else(bad)?;
  let grant=match (lines[4],lines[5]){
   ("-","-")=>None,
   (id,g) if credential(id)=>Some(Recipient{id:id.to_owned(),generation:number(g,i32::MAX as u32).ok_or_else(bad)?}),
   _=>return Err(bad()),
  };
  drop(anonymous(&dir,mid)?); // The loan must support crash-safe adoption.
  let anchor=Anchor::open(claim.auth_path()?.to_owned()).ok_or_else(bad)?;
  let db=open_guard(&anchor,true).ok_or_else(bad)?;
  let (through,_)=witness(claim,pack,stop)?;
  let mut binding=b"CPW1".to_vec();
  binding.extend_from_slice(&copy_selector);
  binding.extend_from_slice(&sha256(&raw).ok_or_else(bad)?.0);
  for v in [id.0,id.1,native.0,native.1,claim.db_id()?.0,claim.db_id()?.1] {binding.extend_from_slice(&v.to_be_bytes());}
  if files::optional(&dir,ACTIVE)?.is_none(){
   if floor!=through||files::list(&dir,1)?!=[ENROLL]{return Err(bad());}
   if let Some(who)=&grant{
    if active_grant(&db,who,claim.slug(),now().ok_or_else(bad)?,None).ok_or_else(bad)?.is_none(){return Err(bad());}
   }
   publish(&dir,mid,ACTIVE,&binding)?;
  }
  let (got,active)=leaf(&dir,ACTIVE,mid,116)?;
  if got!=binding||floor>through{return Err(bad());}
  // An interrupted predecessor may already have linked a fully fsynced
  // inode. Adopt its verified name durably before announcing readiness.
  dir.sync_all()?;
  gate.verify(claim)?;
  finish(&anchor,db).ok_or_else(bad)?;
  Ok(Self{copy_selector,path:path.to_owned(),dir,mid,id,en,active,grant,floor,pack,binding})
 }

 fn verify(&self,claim:&Admission,gate:&PublishGate<'_>)->io::Result<()>{
  gate.verify(claim)?;
  if claim.cold_boot_selector(gate)?!=self.copy_selector{return Err(bad());}
  let dir=files::bare_dir(&self.path)?;
  let mid=files::mount(&dir)?;
  if mid!=self.mid||files::inode(&dir,true,mid)?!=self.id{return Err(bad());}
  if leaf(&self.dir,ENROLL,mid,512)?.1!=self.en||
     leaf(&self.dir,ACTIVE,mid,116)?!=(self.binding.clone(),self.active){return Err(bad());}
  Ok(())
 }


 pub fn authorize(&self,claim:&Admission,gate:&PublishGate<'_>,key:&str,stop:Instant)->Result<(),WakeError>{
  use WakeError::{Denied,Unavailable};
  let Some(who)=self.grant.as_ref().filter(|_|key_shape(key))else{return Err(Denied);};
  let fail=|_:io::Error|Unavailable;
  self.verify(claim,gate).map_err(fail)?;
  let anchor=Anchor::open(claim.auth_path().map_err(fail)?.to_owned()).ok_or(Unavailable)?;
  let db=open_guard(&anchor,false).ok_or(Unavailable)?;
  db.signed_id().ok_or(Unavailable)?;
  active_grant(&db,who,claim.slug(),now().ok_or(Unavailable)?,Some(key)).ok_or(Unavailable)?.ok_or(Denied)?;
  core::time(stop).map_err(fail)?;
  self.verify(claim,gate).map_err(fail)?;
  finish(&anchor,db).ok_or(Unavailable)
 }
 pub fn act(&self,claim:&Admission,gate:&PublishGate<'_>,key:&str,op:Action<'_>,stop:Instant)->Result<String,WakeError>{
  use WakeError::{Denied,Unavailable,Conflict};
  let who=self.grant.as_ref().ok_or(Denied)?;
  if !key_shape(key){return Err(Denied);}
  let fail=|_:io::Error|Unavailable;
  self.verify(claim,gate).map_err(fail)?;
  let anchor=Anchor::open(claim.auth_path().map_err(fail)?.to_owned()).ok_or(Unavailable)?;
  let db=open_guard(&anchor,true).ok_or(Unavailable)?;
  db.signed_id().ok_or(Unavailable)?;
  let at=now().ok_or(Unavailable)?;
  let expiry=active_grant(&db,who,claim.slug(),at,Some(key)).ok_or(Unavailable)?.ok_or(Denied)?;
  let (_through,history)=witness(claim,self.pack,stop).map_err(fail)?;
  let mut names=files::list(&self.dir,2+ledger::LIMIT as usize*(LIMIT+1)).map_err(fail)?
    .into_iter().collect::<BTreeSet<_>>();
  if !names.remove(ENROLL)||!names.remove(ACTIVE){return Err(Unavailable);}
  let mut settled=Vec::new();
  for e in history.into_iter().filter(|e|e.n>self.floor){
   let p=wal(&e,&self.dir,self.mid,&mut names).map_err(fail)?;
   settled.push((e,p));
  }
  if !names.is_empty(){return Err(Unavailable);}
  // Repair durability, not contents, of a validated pending directory
  // link if the old process died between linkat and parent fsync.
  self.dir.sync_all().map_err(fail)?;
  let current=now().ok_or(Unavailable)?;
  core::time(stop).map_err(fail)?;
  self.verify(claim,gate).map_err(fail)?;
  if current<at||active_grant(&db,who,claim.slug(),current,Some(key)).ok_or(Unavailable)?!=Some(expiry){
   return Err(Denied);
  }
  let result=match op{
   Action::Claim=>{
    let mut result="{\"job\":null}".to_owned();
    for (e,p) in settled{
     let prior=p.last.as_ref().map(|l|l.attempt).unwrap_or(0);
     if p.ack{continue;}
     if p.last.as_ref().is_some_and(|l|l.until>current){break;}
     if prior>=LIMIT{continue;}
     let until=(current+i64::from(LEASE)).min(expiry);
     if until<=current||p.last.as_ref().is_some_and(|l|until<=l.until){return Err(Unavailable);}
     let mut random=crate::Secret([0;16]);
     if unsafe{getrandom(random.0.as_mut_ptr(),16,1)}!=16{return Err(Unavailable);}
     let token=core::hex(&random.0);
     let digest=lease_digest(&e.id,&token).ok_or(Unavailable)?;
     let mut bytes=b"PWL1".to_vec();
     bytes.extend_from_slice(e.id.as_bytes());
     bytes.extend_from_slice(&until.to_be_bytes());
     bytes.extend_from_slice(&digest.0);
     publish(&self.dir,self.mid,&lease_name(&e,prior+1),&bytes).map_err(fail)?;
     result=format!("{{\"job\":{{\"attempt\":{},\"lease_until\":{until},\"lease\":\"{token}\",\"event\":{}}}}}",prior+1,e.payload(claim.slug()));
     break;
    }
    result
   },
   Action::Status(id)=>{
    if !hex(id){return Err(Conflict);}
    let (_,p)=settled.iter().find(|(e,_)|e.id==id).ok_or(Conflict)?;
    let (state,n,until)=match &p.last{
     Some(l) if p.ack=>("completed",l.attempt,None),
     Some(l) if l.until>current=>("leased",l.attempt,Some(l.until)),
     Some(l) if l.attempt==LIMIT=>("exhausted",l.attempt,None),
     Some(l)=>("pending",l.attempt,None),
     None=>("pending",0,None),
    };
    format!("{{\"event_id\":\"{id}\",\"state\":\"{state}\",\"attempts\":{n},\"lease_until\":{}}}",
      until.map(|u|u.to_string()).unwrap_or("null".to_owned()))
   },
   Action::Finish(id,token)=>{
    if !hex(id)||!hex(token){return Err(Conflict);}
    let (e,p)=settled.iter().find(|(e,_)|e.id==id).ok_or(Conflict)?;
    let last=p.last.as_ref().ok_or(Conflict)?;
    let actual=lease_digest(id,token).ok_or(Unavailable)?;
    if !eq(&actual.0,&last.digest)||(!p.ack&&last.until<=current){return Err(Conflict);}
    if !p.ack{
     let mut bytes=b"PWA1".to_vec();
     bytes.extend_from_slice(id.as_bytes());bytes.push(last.attempt as u8);bytes.extend_from_slice(&last.digest);
     publish(&self.dir,self.mid,&ack_name(e),&bytes).map_err(fail)?;
    }
    format!("{{\"event_id\":\"{id}\",\"state\":\"completed\"}}")
   },
  };
  self.verify(claim,gate).map_err(fail)?;
  finish(&anchor,db).ok_or(Unavailable)?;
  Ok(result)
 }
}
