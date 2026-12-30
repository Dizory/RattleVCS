// SPDX-License-Identifier: MIT
//! Bounded stopped-state LFS proof. No runtime boot, READY creation, repair,
//! credentials, or data output. Existing cold Forge admission is borrowed.
use super::*;
use std::{collections::BTreeSet,io};
const MAX_FILES:usize=64; // physical files across ORIGINAL + ACTIVE
const MAX_BYTES:u64=64*MIB;
const MAX_TIME:Duration=Duration::from_secs(30);
const SOURCE:&str="/srv/rattlevcs/legacy";
const WORK:&str="/srv/rattlevcs/active";
const ORIGINAL:&str="/srv/rattlevcs/lfs-original";
const ACTIVE:&str="/srv/rattlevcs/lfs-copy";
const ENROLL:&str="/srv/rattlevcs/lfs-enrollment";
fn bounded(a:&Quota,b:&Quota)->Result<()>{
 if a.files.checked_add(b.files).is_none_or(|n|n>MAX_FILES)||
    a.bytes.checked_add(b.bytes).is_none_or(|n|n>MAX_BYTES){return Err(Fail(503))}
 Ok(())
}
fn exact_mounts(paths:&[&Path],fds:&[&File])->Result<String>{
 let mut info=String::new();File::open("/proc/self/mountinfo")?.take(1_048_577).read_to_string(&mut info)?;
 if info.len()>1_048_576||paths.len()!=5||fds.len()!=5{return Err(Fail(503))}
 let mut found:Vec<(usize,&str,&Path)>=vec![];
 let mids=fds.iter().map(|f|files::mount(f)).collect::<io::Result<Vec<_>>>()?;
 for (i,x) in mids.iter().enumerate(){if mids[..i].contains(x){return Err(Fail(503))}}
 for line in info.lines(){
  let col=line.split_ascii_whitespace().collect::<Vec<_>>();if col.len()<10{return Err(Fail(503))}
  for (i,p) in paths.iter().enumerate(){
   let point=Path::new(col[4]);
   if point==*p{
    let ro=i==0||i==2;let backing=Path::new(col[3]);let opts=col[5].split(',').collect::<Vec<_>>();
    if col[0].parse::<u64>().ok()!=Some(mids[i])||opts.contains(&"ro")!=ro||opts.contains(&"rw")==ro||
       !backing.is_absolute()||col[3].contains('\\')||backing.components().any(|c|matches!(c,std::path::Component::ParentDir))||
       found.iter().any(|(j,dev,b)|*j==i||(*dev==col[2]&&(b.starts_with(backing)||backing.starts_with(b)))){return Err(Fail(503))}
    found.push((i,col[2],backing));
   }else if point.starts_with(p){return Err(Fail(503))}
  }
 }
 if found.len()!=5{return Err(Fail(503))}
 Ok(info)
}
fn forge_members(forge:&File,mid:u64,slugs:&BTreeSet<&str>)->Result<()>{
 let repos=files::directory(forge,"repos",mid)?;
 let names=files::list(&repos,slugs.len())?;
 let expected=slugs.iter().map(|name|format!("{name}.git")).collect::<Vec<_>>();
 if names!=expected{return Err(Fail(503))}
 Ok(())
}
fn lfs_members(v:&Layout,slugs:&BTreeSet<&str>)->Result<Vec<String>>{
 exact(&v.stage,vec![])?;
 let names=files::list(&v.repos,slugs.len())?;
 if names.iter().any(|n|!slugs.contains(n.as_str())){return Err(Fail(503))}
 Ok(names)
}
// Domain-separated, unambiguous length-framed witness. Do not include
// atime (reads may update it) or ephemeral namespace mount IDs. Mounts are
// independently checked and held stable throughout each proof invocation.
fn entry(w:&mut Vec<u8>,name:&str,m:&std::fs::Metadata,content:Option<&str>)->Result<()>{
 let len=u16::try_from(name.len()).map_err(|_|Fail(503))?;
 if name.len()>256||w.len()>65_536{return Err(Fail(503))}
 w.extend(len.to_be_bytes());w.extend_from_slice(name.as_bytes());w.push(if m.is_dir(){b'D'}else if m.is_file(){b'F'}else{return Err(Fail(503))});
 for n in [m.dev(),m.ino(),m.len(),m.nlink(),m.mode() as u64,m.uid() as u64,m.gid() as u64]{w.extend(n.to_be_bytes());}
 for n in [m.ctime(),m.ctime_nsec(),m.mtime(),m.mtime_nsec()]{w.extend(n.to_be_bytes());}
 if let Some(h)=content{if !m.is_file()||!good_oid(h){return Err(Fail(503))}w.extend_from_slice(h.as_bytes())}else if !m.is_dir(){return Err(Fail(503))}
 Ok(())
}
fn directory_entry(w:&mut Vec<u8>,name:&str,f:&File,mid:u64)->Result<()>{
 let m=files::owned(f,true,mid)?;entry(w,name,&m,None)
}
fn file_entry(w:&mut Vec<u8>,path:&str,d:&File,n:&str,mid:u64,mode:u32,cap:usize)->Result<Vec<u8>>{
 let (f,stamp)=leaf(d,n,mode,1,mid)?;
 let (raw,before)=files::content(&f,cap,mid)?;
 let meta=files::owned(&f,false,mid)?;
 if before!=stamp||Stamp::of(&meta)!=stamp||meta.mode()&0o7777!=mode{return Err(Fail(503))}
 let hash=core::hex(&auth::sha256(&raw).ok_or(Fail(503))?.0);
 entry(w,path,&meta,Some(&hash))?;
 // A name must still refer to the exact inode just read.
 if leaf(d,n,mode,1,mid)?.1!=stamp{return Err(Fail(503))}
 Ok(raw)
}
fn object_entry(w:&mut Vec<u8>,path:&str,repo:&File,key:&str,mid:u64,deadline:Instant,spent:&mut Quota)->Result<u64>{
 check_time(deadline)?;
 if !good_oid(key){return Err(Fail(503))}
 let (mut f,s)=leaf(repo,key,0o400,1,mid)?;
 spent.files=spent.files.checked_add(1).ok_or(Fail(503))?;
 spent.bytes=spent.bytes.checked_add(s.1).ok_or(Fail(503))?;
 bounded(spent,&Quota::default())?;
 if s.1>LIMIT||digest_stream(s.1,deadline,|p|Ok(f.read(p)?),None)?!=key{return Err(Fail(503))}
 let mut eof=[0u8;1];
 if f.read(&mut eof)?!=0{return Err(Fail(503))}
 let m=files::owned(&f,false,mid)?;
 if Stamp::of(&m)!=s||m.mode()&0o7777!=0o400||leaf(repo,key,0o400,1,mid)?.1!=s{return Err(Fail(503))}
 entry(w,path,&m,Some(key))?;Ok(s.1)
}
fn volume(w:&mut Vec<u8>,tag:&str,v:&Volume,locked:&Layout,slugs:&BTreeSet<&str>,end:Instant,spent:&mut Quota)->Result<Quota>{
 let live=v.layout()?;
 for (a,b) in [(&live.lock,&locked.lock),(&live.repos,&locked.repos),(&live.stage,&locked.stage)]{
  if id(a)?!=id(b)?{return Err(Fail(503))}
 }
 let names=lfs_members(&live,slugs)?;
 let m=v.mid;
 for(name,fd)in [("root",&v.root),("store",&v.store),("repos",&live.repos),("stage",&live.stage)]{
  directory_entry(w,&format!("{tag}/{name}"),fd,m)?;
 }
 file_entry(w,&format!("{tag}/binding-marker"),&v.root,LFS_MARK,m,0o600,128)?;
 let marker=file_entry(w,&format!("{tag}/store-marker"),&v.store,STORE_MARK,m,0o400,128)?;
 if marker!=MARK||!file_entry(w,&format!("{tag}/writer-lock"),&v.store,WRITER,m,0o600,0)?.is_empty(){return Err(Fail(503))}
 let mut q=Quota::default();
 for name in names{
  let dir=files::directory(&live.repos,&name,m)?;
  directory_entry(w,&format!("{tag}/repo/{name}"),&dir,m)?;
  let keys=files::list(&dir,MAX_FILES)?;
  let dir_stamp=Stamp::of(&dir.metadata()?);
  for key in &keys{
   q.files+=1;
   let size=object_entry(w,&format!("{tag}/repo/{name}/{key}"),&dir,key,m,end,spent)?;
   q.bytes=q.bytes.checked_add(size).ok_or(Fail(503))?;
   bounded(&q,&Quota::default())?;
  }
  if Stamp::of(&dir.metadata()?)!=dir_stamp||files::list(&dir,MAX_FILES)?!=keys||
     id(&files::directory(&live.repos,&name,m)?)?!=id(&dir)?{return Err(Fail(503))}
 }
 lfs_members(&v.layout()?,slugs)?;
 Ok(q)
}
fn snapshot(p:&CheckedPair,claim:&Admission,known:&BTreeSet<&str>,enrolled:&Path,end:Instant)->Result<[u8;32]>{
 check_time(end)?;claim.verify()?;markers(claim,&p.old,&p.new)?;p.gate.id()?;
 let current=files::bare_dir(enrolled)?;
 if files::mount(&current)?!=p.emid||id(&current)?!=id(&p.e)?{return Err(Fail(503))}
 exact(&p.e,vec!["binding",READY])?;
 if ready(&p.e,p.emid,&p.bound)?!=id(&leaf(&p.e,READY,0o400,1,p.emid)?.0)?{return Err(Fail(503))}
 let a=inventory(&p.orig,None,end)?;let b=inventory(&p.live,None,end)?;bounded(&a,&b)?;
 let mut w=b"RattleVCS stopped LFS witness v1\0".to_vec();
 directory_entry(&mut w,"enrollment",&p.e,p.emid)?;
 if file_entry(&mut w,"enrollment/binding",&p.e,"binding",p.emid,0o600,512)?!=p.bound||
 file_entry(&mut w,"enrollment/ready",&p.e,READY,p.emid,0o400,160)?!=ready_data(&p.bound)?{return Err(Fail(503))}
 let mut spent=Quota::default();
 let x=volume(&mut w,"original",&p.old,&p.orig,&BTreeSet::from([claim.slug()]),end,&mut spent)?;
 let y=volume(&mut w,"active",&p.new,&p.live,known,end,&mut spent)?;
 bounded(&x,&y)?;
 if (a.files,a.bytes,b.files,b.bytes)!=(x.files,x.bytes,y.files,y.bytes){return Err(Fail(503))}
 check_time(end)?;
 Ok(auth::sha256(&w).ok_or(Fail(503))?.0)
}
fn run<T>(claim:&Admission,original:&Path,active:&Path,enrollment:&Path,until:Instant,application:bool,
 consume:impl FnOnce([u8;32])->io::Result<T>)->io::Result<T>{
 let end=until.min(Instant::now()+MAX_TIME);
 let refusal=|_:Fail|io::Error::other("stopped LFS proof refused");
 let only_anchor=BTreeSet::from([claim.slug()]);
 let slugs=if application{claim.registered_slugs()?}else{vec![claim.slug().to_owned()]};
 let known=slugs.iter().map(String::as_str).collect::<BTreeSet<_>>();
 let prep=(||->Result<_>{
  if claim.dynamic_new()||claim.named_dynamic()||
     [claim.source_forge_path(),claim.copy_forge_path(),original,active,enrollment]!=
     [Path::new(SOURCE),Path::new(WORK),Path::new(ORIGINAL),Path::new(ACTIVE),Path::new(ENROLL)]{return Err(Fail(503))}
  check_time(end)?;claim.verify()?;
  let old=files::bare_dir(claim.source_forge_path())?;
  let new=files::bare_dir(claim.copy_forge_path())?;
  forge_members(&old,files::mount(&old)?,&only_anchor)?;
  forge_members(&new,files::mount(&new)?,&known)?;
  let p=checked_pair(claim,original,active,enrollment)?;
  let paths=[claim.source_forge_path(),claim.copy_forge_path(),original,active,enrollment];
  let witness=exact_mounts(&paths,&[&old,&new,&p.old.root,&p.new.root,&p.e])?;
  lfs_members(&p.orig,&only_anchor)?;lfs_members(&p.live,&known)?;
  exact(&p.e,vec!["binding",READY])?;
  if read_small(&p.e,"binding",p.emid,512)?!=p.bound{return Err(Fail(503))}
  ready(&p.e,p.emid,&p.bound)?;
  let a=inventory(&p.orig,None,end)?;let b=inventory(&p.live,None,end)?;bounded(&a,&b)?;
  same_archive(&p.orig,&p.live,&known,false,end)?;
  let digest=snapshot(&p,claim,&known,enrollment,end)?;
  Ok((p,old,new,witness,digest))
 })().map_err(refusal)?;
 let (p,old,new,witness,first)=prep;
 // All original/active LFS locks remain held across this callback.
 // Callers must not use the digest externally until this function succeeds.
 let value=consume(first)?;
 (||->Result<()>{
  let paths=[claim.source_forge_path(),claim.copy_forge_path(),original,active,enrollment];
  if exact_mounts(&paths,&[&old,&new,&p.old.root,&p.new.root,&p.e])?!=witness||
      snapshot(&p,claim,&known,enrollment,end)?!=first{return Err(Fail(503))}
  forge_members(&old,files::mount(&old)?,&only_anchor)?;
  forge_members(&new,files::mount(&new)?,&known)?;
  claim.verify()?;check_time(end)
 })().map_err(refusal)?;
 Ok(value)
}
/// Borrow a previously acquired stopped single-anchor Forge proof. Both LFS
/// leases are held until after the callback and second identical witness.
/// No repairs and no writes. No response should be published by the callback.
pub fn with_stopped_lfs_proof<T>(claim:&Admission,original:&Path,active:&Path,enrollment:&Path,until:Instant,
 consume:impl FnOnce([u8;32])->io::Result<T>)->io::Result<T>{
 run(claim,original,active,enrollment,until,false,consume)
}
pub fn with_stopped_application_lfs_proof<T>(claim:&Admission,original:&Path,active:&Path,enrollment:&Path,until:Instant,
 consume:impl FnOnce([u8;32])->io::Result<T>)->io::Result<T>{
 run(claim,original,active,enrollment,until,true,consume)
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn aggregate_budget_counts_physical_objects(){
  let a=Quota{files:32,bytes:32*MIB,..Quota::default()};
  let b=Quota{files:32,bytes:32*MIB,..Quota::default()};
  assert!(bounded(&a,&b).is_ok());
  assert!(bounded(&a,&Quota{files:33,..Quota::default()}).is_err());
  assert!(bounded(&a,&Quota{bytes:32*MIB+1,..Quota::default()}).is_err());
  assert!(bounded(&a,&Quota{bytes:u64::MAX,..Quota::default()}).is_err());
 }
}
