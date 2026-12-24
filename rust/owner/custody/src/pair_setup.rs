// SPDX-License-Identifier: MIT
//! Explicit offline enrollment: only after exact content parity between an
//! immutable source and an independent writable .29 copy under BOTH locks.
//! Creates attestations only in two initially empty external directories.
use super::*;
use std::io::Write;
#[path="../../host_layout.rs"]mod deployment;
fn mount_roles(a:&Path,ai:u64,b:&Path,bi:u64)->io::Result<()>{
 if ai==bi{return Err(bad())}let mut t=String::new();File::open("/proc/self/mountinfo")?.take(1_048_577).read_to_string(&mut t)?;
 if t.len()>1_048_576{return Err(bad())}let mut count=[0;2];
 for line in t.lines(){let f:Vec<_>=line.split_ascii_whitespace().collect();if f.len()<10{return Err(bad())}
 for(i,(p,m,ro))in [(a,ai,true),(b,bi,false)].into_iter().enumerate(){let n=Path::new(f[4]);if n==p{
 if f[0].parse::<u64>().ok()!=Some(m)||f[5].split(',').any(|v|v==if ro{"rw"}else{"ro"})||
  !f[5].split(',').any(|v|v==if ro{"ro"}else{"rw"}){return Err(bad())}count[i]+=1
 }else if n.starts_with(p){return Err(bad())}}}
 if count==[1,1]{Ok(())}else{Err(bad())}
}
fn persist_empty(f:&File,n:&str)->io::Result<()>{let k=files::at(f,n,files::WR|files::CREATE|files::EXCL)?;k.sync_all()?;f.sync_all()}
fn fmt(i:Id)->String{format!("{} {}",i.0,i.1)}
fn ctl_file(f:&File,n:&str,v:&[u8])->io::Result<()>{let mut o=files::at(f,n,files::WR|files::CREATE|files::EXCL)?;o.write_all(v)?;o.sync_all()?;f.sync_all()}
// Retain the same two exclusive Forge leases throughout verification and,
// only for the explicit enroll operation, publication of the side records.
struct Prepared { a:Volume, b:Volume, journal:File, ctl:File, jm:u64, cm:u64, binding:String, plan:String }
fn prepare_ordinary_pair(source:&Path,target:&Path,state:&Path,control:&Path,slug:&str,until:Instant)->io::Result<Prepared>{
 unsafe extern "C"{fn geteuid()->u32;}
 if unsafe{geteuid()}==0||!safe_slug(slug.as_bytes()){return Err(bad())}
 if deployment::selected(source,target){if !deployment::permitted(source,target,state,control){return Err(bad())}}
 else{let lab=target.parent().and_then(Path::parent).ok_or_else(bad)?;
 if lab.parent()!=Some(Path::new("/tmp"))||!lab.file_name().and_then(|v|v.to_str()).is_some_and(|n|n.starts_with("rv-newrepo-"))||
 source!=lab.join("fixture/original")||target!=lab.join("fixture/copy")||state!=lab.join("fixture/enrollment")||control!=lab.join("control"){return Err(bad())}}
 let a=Volume::open(source)?;let b=Volume::open(target)?;mount_roles(source,a.mid,target,b.mid)?;
 let journal=files::bare_dir(state)?;let ctl=files::bare_dir(control)?;let jm=files::mount(&journal)?;let cm=files::mount(&ctl)?;
 let mut ids=std::collections::BTreeSet::new();for fd in [&a.fd,&b.fd,&journal,&ctl]{if !ids.insert((id(fd)?.0,id(fd)?.1)){return Err(bad())}}
 exact(&journal,vec![])?;exact(&ctl,vec![])?;a.cold_auth()?;b.cold_auth()?;
 let (mark,nonce)=a.marks()?;if b.marks()?!=(mark,nonce.clone()){return Err(bad())}
 let olddb=AuthWitness::open(&source.join("auth/auth.sqlite3"))?;let db=AuthWitness::open(&target.join("auth/auth.sqlite3"))?;
 if Id::of(&olddb.metadata()?)==Id::of(&db.metadata()?){return Err(bad())}
 catalogue::rows(&olddb,&[slug],until)?;catalogue::rows(&db,&[slug],until)?;
 let oldr=a.repo(slug)?;let r=b.repo(slug)?;let reg=registration(&r,slug,b.mid)?;
 if registration(&oldr,slug,a.mid)?!=reg||id(&oldr)?==id(&r)?||
 read(&r,"config",b.mid,128)?!=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"{return Err(bad())}
 let old=census(&a.fd,a.mid,until)?;if census(&b.fd,b.mid,until)?!=old{return Err(bad())}
 let reg=std::str::from_utf8(&reg).map_err(|_|bad())?;let n=std::str::from_utf8(&nonce).map_err(|_|bad())?;
 let binding=format!("RattleVCS Registered isolated cutover v1\n{slug}\n{}\n{}\n{}\n{}\n{reg}\n{n}{old}\n",fmt(a.id),fmt(b.id),fmt(id(&r)?),fmt(Id::of(&db.metadata()?)));
 let plan=format!("RATTLE-LOCAL-CATALOGUE-PLAN-V1\n{}\n{}\n{slug}\nowner-catalogue-v2\n{}\n{}\n{}\n{}\n{}\n",source.display(),target.display(),fmt(a.id),fmt(b.id),fmt(Id::of(&db.metadata()?)),fmt(id(&a.lease)?),fmt(id(&b.lease)?));
 a.verify()?;b.verify()?;mount_roles(source,a.mid,target,b.mid)?;
 Ok(Prepared{a,b,journal,ctl,jm,cm,binding,plan})
}
/// Exact same first-cold admission/census as enroll, with temporary leases
/// only. No side-record publication, no SQLite mutation, no grant issuance.
/// A successful result is not a future authorization: enroll repeats every
/// check and cannot reuse these descriptors after they have been dropped.
pub fn preflight_ordinary_pair(source:&Path,target:&Path,state:&Path,control:&Path,slug:&str,until:Instant)->io::Result<()>{
 let _verified=prepare_ordinary_pair(source,target,state,control,slug,until)?;
 Ok(())
}
pub fn enroll_ordinary_pair(source:&Path,target:&Path,state:&Path,control:&Path,slug:&str,until:Instant)->io::Result<()>{
 let p=prepare_ordinary_pair(source,target,state,control,slug,until)?;
 // A preflight is never consumed as a ticket; the live leases and exact
 // mount roles are verified here immediately before writing side records.
 p.a.verify()?;p.b.verify()?;mount_roles(source,p.a.mid,target,p.b.mid)?;
 persist_empty(&p.journal,GATE)?;persist_empty(&p.journal,INNER)?;files::mkdir(&p.journal,RECEIPTS,p.jm)?;
 files::write_once(&p.journal,"binding",p.jm,p.binding.as_bytes())?;files::mkdir(&p.ctl,"native-enrolled-v2",p.cm)?;
 ctl_file(&p.ctl,".rv-native-catalogue-plan",p.plan.as_bytes())?;
 ctl_file(&p.ctl,".rv-native-registered-binding",p.binding.as_bytes())?;p.journal.sync_all()?;p.ctl.sync_all()
}
