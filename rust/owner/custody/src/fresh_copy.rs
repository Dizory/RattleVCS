// SPDX-License-Identifier: MIT
//! Explicit operator-only fresh install. No migration, deletion, or retry.
use super::*;
use std::{collections::BTreeSet,ffi::CString,io::Write,os::unix::{ffi::OsStrExt,fs::PermissionsExt}};
#[path="../../host_layout.rs"]mod deployment;
unsafe extern "C"{fn geteuid()->u32;fn getegid()->u32;fn umask(mask:u32)->u32;}
fn group(f:&File)->io::Result<()>{
 if f.metadata()?.gid()!=unsafe{getegid()}{return Err(bad())}Ok(())
}
fn fresh_db(w:&AuthWitness,slug:&str,until:Instant)->io::Result<()>{
 use crate::{Db,READONLY,verify_schema};
 catalogue::rows(w,&[slug],until)?;
 let valid=||->Option<()>{
  let path=w.path().ok()?;
  let db=Db::open(&CString::new(path.as_os_str().as_bytes()).ok()?,READONLY)?;
  db.exec("PRAGMA query_only=ON; BEGIN DEFERRED;")?;
  verify_schema(&db)?;
  if db.integer(b"SELECT COUNT(*) FROM users\0")?!=1||
     db.integer(b"SELECT COUNT(*) FROM users WHERE role='owner' AND session_revision=0\0")?!=1{return None}
  // Schema was compared exactly before this fixed list. No grants, sessions,
  // customer issues, notifications, tokens, or workflow data may be copied.
  for name in ["sessions","repo_grants","personal_tokens","pull_requests","pull_request_comments",
   "pull_request_merges","issues","issue_comments","agent_credentials","discussion_categories",
   "discussion_topics","discussion_replies","discussion_moderation","forge_events","forge_wake_subscriptions",
   "forge_wake_filters","forge_wake_jobs","forge_webhooks","forge_webhook_filters","forge_webhook_deliveries",
   "forge_merge_event_gates","sqlite_sequence"]{
   core::time(until).ok()?;
   if db.integer(format!("SELECT COUNT(*) FROM {name}\0").as_bytes())?!=0{return None}
  }
  db.exec("COMMIT;")?;
  db.finalize()?;
  w.path().ok().map(|_|())
 };
 valid().ok_or_else(bad)
}
fn fresh_pack(slug:&str,tip:[u8;20],idx:&[u8],pack:&[u8])->io::Result<()>{
 use rv_kernel::{pack_reader,canonical,oid::digest_bytes};
 if idx.len()>4096||pack.len()>4096{return Err(bad())}
 let names=pack_reader::names(idx,pack).ok_or_else(bad)?;
 if names.len()!=60{return Err(bad())}
 let blob=canonical(b'B',format!("# {slug}\n").as_bytes()).ok_or_else(bad)?;
 let blobid=digest_bytes(&blob);
 let mut tree=b"100644 README.md\0".to_vec();tree.extend(blobid);
 let treeid=digest_bytes(&canonical(b'T',&tree).ok_or_else(bad)?);
 if blobid==tip||treeid==tip||treeid==blobid{return Err(bad())}
 let known:BTreeSet<_>=names.chunks_exact(20).map(|p|<[u8;20]>::try_from(p).unwrap()).collect();
 if known!=BTreeSet::from([blobid,treeid,tip])||
 pack_reader::read(idx,pack,&blobid)!=Some((3,format!("# {slug}\n").into_bytes()))||
 pack_reader::read(idx,pack,&treeid)!=Some((2,tree)){return Err(bad())}
 let (kind,body)=pack_reader::read(idx,pack,&tip).ok_or_else(bad)?;
 if kind!=1{return Err(bad())}
 let prefix=format!("tree {}\nauthor RattleVCS <noreply@localhost> ",core::hex(&treeid));
 let stamp=body.strip_prefix(prefix.as_bytes()).and_then(|b|b.split(|c|*c==b' ').next()).ok_or_else(bad)?;
 if stamp.is_empty()||stamp.len()>20||!stamp.iter().all(u8::is_ascii_digit)||
 stamp.len()>1&&stamp[0]==b'0'{return Err(bad())}
 let epoch=std::str::from_utf8(stamp).map_err(|_|bad())?.parse::<u64>().map_err(|_|bad())?;
 let person=format!("RattleVCS <noreply@localhost> {epoch} +0000");
 let expected=format!("tree {}\nauthor {person}\ncommitter {person}\n\nInitial commit\n",core::hex(&treeid));
 if body!=expected.as_bytes(){return Err(bad())}
 Ok(())
}
fn fresh_repo(repo:&File,slug:&str,mid:u64)->io::Result<()>{
 // Fresh production anchor requires the native init --with-readme output.
 // An arbitrary single-branch repository is NOT a fresh-install copy source.
 exact(repo,vec![".rv-forge-registration","HEAD","config","objects","refs","packed-refs"])?;
 registration(repo,slug,mid)?;
 if read(repo,"HEAD",mid,64)?!=b"ref: refs/heads/main\n"||
 read(repo,"config",mid,128)?!=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"{return Err(bad())}
 let refs=files::directory(repo,"refs",mid)?;exact(&refs,vec!["heads","tags"])?;
 for p in ["heads","tags"]{exact(&files::directory(&refs,p,mid)?,vec![])?;}
 let objects=files::directory(repo,"objects",mid)?;exact(&objects,vec!["info","pack"])?;
 exact(&files::directory(&objects,"info",mid)?,vec![])?;
 let packed=files::directory(&objects,"pack",mid)?;
 let names=files::list(&packed,2)?;
 if names.len()!=2{return Err(bad())}
 let stem=names[0].strip_suffix(".idx").ok_or_else(bad)?;
 let digest=stem.strip_prefix("pack-").and_then(|s|core::oid(s.as_bytes())).ok_or_else(bad)?;
 if names[1]!=format!("{stem}.pack"){return Err(bad())}
 let idx=read(&packed,&names[0],mid,4096)?;
 let pack=read(&packed,&names[1],mid,4096)?;
 if pack.len()<20||pack[pack.len()-20..]!=digest{return Err(bad())}
 let raw=read(repo,"packed-refs",mid,128)?;
 let tip=raw.strip_prefix(b"# pack-refs with: peeled fully-peeled sorted \n")
 .and_then(|x|x.strip_suffix(b" refs/heads/main\n")).and_then(core::oid).ok_or_else(bad)?;
 fresh_pack(slug,tip,&idx,&pack)
}
// Mount roots with identical underlying device may not alias any part of
// each other's backing directory. No path chosen from a request/manifest.
fn distinct_backings(fds:&[&File],paths:&[&Path])->io::Result<()>{
 let mut raw=String::new();File::open("/proc/self/mountinfo")?.take(1_048_577).read_to_string(&mut raw)?;
 if raw.len()>1_048_576||fds.len()!=paths.len(){return Err(bad())}
 let mut selected:Vec<(&str,&Path)>=Vec::new();
 for (f,p) in fds.iter().zip(paths){
  let mid=files::mount(f)?;
  let lines=raw.lines().map(|l|l.split_ascii_whitespace().collect::<Vec<_>>()).filter(|v|v.len()>=10&&v[0].parse::<u64>().ok()==Some(mid)).collect::<Vec<_>>();
  if lines.len()!=1||Path::new(lines[0][4])!=*p{return Err(bad())}
  let row=&lines[0];let backing=Path::new(row[3]);
  if !backing.is_absolute()||row[3].contains('\\')||backing.components().any(|c|matches!(c,std::path::Component::ParentDir)){return Err(bad())}
  for (dev,other) in &selected{
   if *dev==row[2]&&(backing.starts_with(other)||other.starts_with(backing)){return Err(bad())}
  }
  selected.push((row[2],backing));
 }
 Ok(())
}
struct Budget{n:usize,bytes:u64,until:Instant}
fn copy_children(a:&File,b:&File,am:u64,bm:u64,depth:u8,budget:&mut Budget,skip_lease:bool)->io::Result<()>{
 core::time(budget.until)?;let before=files::owned(a,true,am)?;group(a)?;group(b)?;
 if depth>16{return Err(bad())}
 let names=files::list(a,COPY_NODES.saturating_sub(budget.n))?;
 for n in names{
  if depth==0&&skip_lease&&n==LEASE{continue}
  core::time(budget.until)?;
  if n.is_empty()||!n.bytes().all(|c|c.is_ascii_alphanumeric()||b"._-".contains(&c))||budget.n>=COPY_NODES{return Err(bad())}
  budget.n+=1;
  let src=files::at(a,&n,files::RD)?;group(&src)?;let md=src.metadata()?;
  if md.is_dir(){
   files::owned(&src,true,am)?;
   let dst=files::mkdir(b,&n,bm)?;
   if id(&src)?==id(&dst)?{return Err(bad())}
   copy_children(&src,&dst,am,bm,depth+1,budget,false)?;
  }else{
   files::owned(&src,false,am)?;
   let mode=md.mode()&0o7777;
   if !matches!(mode,0o400|0o600){return Err(bad())}
   let bytes=files::content(&src,COPY_FILE,am)?.0;
   budget.bytes=budget.bytes.checked_add(bytes.len() as u64).ok_or_else(bad)?;
   if budget.bytes>COPY_BYTES{return Err(bad())}
   let mut dst=files::at(b,&n,files::WR|files::CREATE|files::EXCL)?;
   if id(&src)?==id(&dst)?{return Err(bad())}
   group(&dst)?;dst.write_all(&bytes)?;
   dst.set_permissions(std::fs::Permissions::from_mode(mode))?;dst.sync_all()?;
   let actual=files::get(b,&n,COPY_FILE,bm)?.0;
   if actual!=bytes{return Err(bad())}
  }
 }
 if Stamp::of(&src_meta(a,am)?)!=Stamp::of(&before){return Err(bad())}
 b.sync_all()
}
fn src_meta(f:&File,m:u64)->io::Result<std::fs::Metadata>{files::owned(f,true,m)}
/// Explicit, pre-enrollment fresh copy inside the fixed operator-granted
/// host layout. On any failure leave all partial files for manual inspection.
pub fn copy_fresh(source:&Path,target:&Path,state:&Path,control:&Path,slug:&str,until:Instant)->io::Result<()>{
 if unsafe{geteuid()}==0||!safe_slug(slug.as_bytes())||!deployment::permitted(source,target,state,control){return Err(bad())}
 let a=Volume::open(source)?;
 let b=files::bare_dir(target)?;let bm=files::mount(&b)?;
 let st=files::bare_dir(state)?;let ctl=files::bare_dir(control)?;
 let ids=[id(&a.fd)?,id(&b)?,id(&st)?,id(&ctl)?];
 if ids.iter().enumerate().any(|(i,x)|ids[..i].contains(x)){return Err(bad())}
 distinct_backings(&[&a.fd,&b,&st,&ctl],&[source,target,state,control])?;
 for f in [&a.fd,&b,&st,&ctl]{group(f)?;}
 exact(&b,vec![])?;exact(&st,vec![])?;exact(&ctl,vec![])?;
 a.cold_auth()?;a.marks()?;fresh_repo(&a.repo(slug)?,slug,a.mid)?;
 let db=AuthWitness::open(&source.join("auth/auth.sqlite3"))?;
 fresh_db(&db,slug,until)?;
 let expected=census(&a.fd,a.mid,until)?;
 a.verify()?;
 if !deployment::permitted(source,target,state,control)||id(&files::bare_dir(target)?)?!=id(&b)?{return Err(bad())}
 // Create the target lock only after all no-write preflight checks.
 unsafe{umask(0o077);}
 let lease=files::at(&b,LEASE,files::WR|files::CREATE|files::EXCL)?;
 files::lock(&lease)?;
 group(&lease)?;lease.sync_all()?;b.sync_all()?;
 exact(&b,vec![LEASE])?;
 let mut budget=Budget{n:1,bytes:0,until};
 copy_children(&a.fd,&b,a.mid,bm,0,&mut budget,true)?;
 a.verify()?;
 if census(&a.fd,a.mid,until)?!=expected||census(&b,bm,until)?!=expected||
    id(&files::bare_dir(target)?)?!=id(&b)?||id(&lock_file(&b,LEASE,bm)?)?!=id(&lease)?||
    !deployment::permitted(source,target,state,control){return Err(bad())}
 distinct_backings(&[&a.fd,&b,&st,&ctl],&[source,target,state,control])?;
 exact(&st,vec![])?;exact(&ctl,vec![])?;
 b.sync_all()
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn only_native_seed_pack(){
  use rv_kernel::{canonical,oid::digest_bytes,pack_writer,pack_reader};
  let blob=canonical(b'B',b"# fixture\n").unwrap();
  let bid=digest_bytes(&blob);
  let mut tr=b"100644 README.md\0".to_vec();tr.extend(bid);
  let tree=canonical(b'T',&tr).unwrap();let tid=digest_bytes(&tree);
  let person="RattleVCS <noreply@localhost> 42 +0000";
  let commit=canonical(b'C',format!("tree {}\nauthor {person}\ncommitter {person}\n\nInitial commit\n",core::hex(&tid)).as_bytes()).unwrap();
  let tip=digest_bytes(&commit);
  let mut frame=3u32.to_be_bytes().to_vec();
  for obj in [blob,tree,commit]{frame.extend((obj.len() as u32).to_be_bytes());frame.extend(obj)}
  let pack=pack_writer::write(&frame).unwrap();let idx=pack_reader::index_packet(&pack).unwrap();
  assert!(fresh_pack("fixture",tip,&idx,&pack).is_ok());
  assert!(fresh_pack("other",tip,&idx,&pack).is_err());
  assert!(fresh_pack("fixture",bid,&idx,&pack).is_err());
 }
 #[test]fn no_nonproduction_mount_selection(){
  let p=Path::new("/tmp/not-authorized");
  assert!(copy_fresh(p,p,p,p,"fixture",Instant::now()).is_err());
 }
}

#[path="cold_copy.rs"]mod cold_copy;
pub use cold_copy::cold_ordinary;
