// SPDX-License-Identifier: MIT
//! Explicit PID1 operator launch. Read-only observation in a stopped, already
//! enrolled, fixed host-layout namespace. No copy, bind, chmod, enrollment,
//! data edit, or network before caller invokes the existing supervisor.
//! Minimal anchor profile only. No external provider or rollback authorization.
use crate::{launch_contract as contract,linux,pin};
use std::{ffi::CString,fs::{File,Metadata},io::{self,Read},os::{fd::{AsRawFd,FromRawFd},unix::{fs::MetadataExt,ffi::OsStrExt}},path::{Component,Path},time::{Duration,Instant}};
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
#[cfg(target_arch="x86_64")]const DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")]const DIRECTORY:i32=0o040000;
const CLOEXEC:i32=0o2000000;const NONBLOCK:i32=0o4000;
const WAIT:Duration=Duration::from_secs(300);
unsafe extern "C"{fn openat(dir:i32,name:*const std::os::raw::c_char,flags:i32,...)->i32;fn getegid()->u32;}
fn bad()->io::Error{linux::invalid()}
fn id(m:&Metadata)->contract::Identity{contract::Identity{dev:m.dev(),ino:m.ino()}}
fn stamp(m:&Metadata)->(u64,u64,u64,u32,u32,u32,u64,i64,i64,i64,i64){(m.dev(),m.ino(),m.len(),m.uid(),m.gid(),m.mode(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn leaf(dir:&File,name:&std::ffi::OsStr,flags:i32)->io::Result<File>{
 let b=name.as_bytes();if b.is_empty()||b.len()>255||b==b"."||b==b".."||b.contains(&b'/'){return Err(bad())}
 let c=CString::new(b).map_err(|_|bad())?;let fd=unsafe{openat(dir.as_raw_fd(),c.as_ptr(),flags|NOFOLLOW|CLOEXEC|NONBLOCK)};
 if fd<0{return Err(io::Error::last_os_error())}Ok(unsafe{File::from_raw_fd(fd)})
}
fn admin_dir(f:&File)->io::Result<()>{let m=f.metadata()?;if !m.is_dir()||m.uid()!=0||m.mode()&0o022!=0{return Err(bad())}Ok(())}
// All paths come from compiled literals, not from either plan text or HTTP.
fn fixed_parent(path:&str)->io::Result<(File,&std::ffi::OsStr)>{
 let mut parts=Path::new(path).components().peekable();if parts.next()!=Some(Component::RootDir){return Err(bad())}
 let mut parent=File::open("/")?;admin_dir(&parent)?;
 while let Some(c)=parts.next(){let Component::Normal(name)=c else{return Err(bad())};
  if parts.peek().is_none(){return Ok((parent,name))}
  parent=leaf(&parent,name,DIRECTORY)?;admin_dir(&parent)?;
 }Err(bad())
}
fn fixed_dir(path:&str)->io::Result<File>{let (d,n)=fixed_parent(path)?;leaf(&d,n,DIRECTORY)}
fn limited(f:&mut File,cap:usize)->io::Result<Vec<u8>>{let mut b=Vec::new();f.take(cap as u64+1).read_to_end(&mut b)?;if b.len()>cap{return Err(bad())}Ok(b)}
fn proc_read(path:&str,cap:usize)->io::Result<Vec<u8>>{limited(&mut File::open(path)?,cap)}
fn mount_id(f:&File)->io::Result<u64>{let b=proc_read(&format!("/proc/self/fdinfo/{}",f.as_raw_fd()),4096)?;let s=std::str::from_utf8(&b).map_err(|_|bad())?;let mut rows=s.lines().filter_map(|l|l.strip_prefix("mnt_id:"));let n=rows.next().ok_or_else(bad)?.trim().parse::<u64>().map_err(|_|bad())?;if n==0||rows.next().is_some(){return Err(bad())}Ok(n)}
fn read_verified(dir:&File,name:&std::ffi::OsStr,cap:usize,uid:u32,gid:u32,modes:&[u32])->io::Result<(Vec<u8>,contract::ObservedConfig)>{
 let mut f=leaf(dir,name,0)?;let m=f.metadata()?;let mid=mount_id(&f)?;
 if !m.is_file()||m.uid()!=uid||m.gid()!=gid||m.nlink()!=1||!modes.contains(&(m.mode()&0o7777))||m.len()>cap as u64{return Err(bad())}
 let b=limited(&mut f,cap)?;let again=leaf(dir,name,0)?;
 if b.len() as u64!=m.len()||stamp(&m)!=stamp(&f.metadata()?)||stamp(&m)!=stamp(&again.metadata()?)||mount_id(&again)?!=mid||mount_id(&f)?!=mid{return Err(bad())}
 Ok((b,contract::ObservedConfig{regular:true,uid:m.uid(),gid:m.gid(),mode:m.mode(),nlink:m.nlink(),len:m.len(),id:id(&m),mount_id:mid}))
}
fn config(path:&str)->io::Result<(Vec<u8>,contract::ObservedConfig)>{let (d,n)=fixed_parent(path)?;read_verified(&d,n,4096,0,0,&[0o444])}
fn side(dir:&File,name:&str,cap:usize)->io::Result<Vec<u8>>{let (b,w)=read_verified(dir,std::ffi::OsStr::new(name),cap,65532,65532,&[0o400,0o600])?;if w.mount_id!=mount_id(dir)?{return Err(bad())}Ok(b)}
#[derive(PartialEq,Eq)]struct Snapshot{
 plan:Vec<u8>,permit:Vec<u8>,plan_file:contract::ObservedConfig,permit_file:contract::ObservedConfig,
 current:contract::ProcessWitness,mounts:Vec<u8>,stats:[contract::ObservedStat;6],
 journal:Vec<u8>,registry:Vec<u8>,enrollment:Vec<u8>,owner:[u8;32],reader:[u8;32],matched:contract::Matched,
}
fn observe(start:Instant)->io::Result<Snapshot>{
 let current=contract::observe_pid1().ok_or_else(bad)?;
 let (plan,plan_file)=config(contract::PLAN_PATH)?;let (permit,permit_file)=config(contract::PERMIT_PATH)?;
 let mounts=proc_read("/proc/self/mountinfo",1<<20)?;
 let dirs=contract::PATHS.iter().map(|p|fixed_dir(p)).collect::<io::Result<Vec<_>>>()?;
 let stats: [contract::ObservedStat;6]=dirs.iter().map(|d|{let m=d.metadata()?;Ok(contract::ObservedStat{is_dir:m.is_dir(),uid:m.uid(),gid:m.gid(),mode:m.mode(),id:id(&m)})}).collect::<io::Result<Vec<_>>>()?.try_into().map_err(|_|bad())?;
 let journal=side(&dirs[2],"binding",512)?;let registry=side(&dirs[3],".rv-native-registered-binding",512)?;
 let enrollment=side(&dirs[5],".rv-cutover-enrollment",4096)?;
 let owner=pin::source_digest(Path::new("/usr/local/bin/rv-owner-service"))?;
 let reader=pin::source_digest(Path::new("/usr/local/bin/rv-mcp-reader"))?;
 if mounts!=proc_read("/proc/self/mountinfo",1<<20)?||current!=contract::observe_pid1().ok_or_else(bad)?{return Err(bad())}
 let matched=contract::match_contract(&plan,&permit,&current,&mounts,&stats,&journal,&registry,&enrollment,owner,reader,plan_file,permit_file,start.elapsed()).ok_or_else(bad)?;
 Ok(Snapshot{plan,permit,plan_file,permit_file,current,mounts,stats,journal,registry,enrollment,owner,reader,matched})
}
/// Exact opt-in for a PID1 already enrolled by a deliberate operator in this
/// namespace. The returned canonical CLI is then parsed and admitted by the
/// same existing native supervisor, not a bypass. No permit can survive
/// container recreation. Unknown or invalid existing records fail closed.
pub fn wait()->io::Result<Vec<String>>{
 if std::process::id()!=1||linux::uid()!=65532||unsafe{getegid()}!=65532{return Err(bad())}
 linux::initialize()?;let start=Instant::now();
 loop{
  if linux::stopped()||start.elapsed()>=WAIT{return Err(bad())}
  // Wait only on an absent plan/permit. Once both exist, every other error
  // is a real refusal (not a loop retry or automatic migration/rebind).
  let p=config(contract::PLAN_PATH);let q=config(contract::PERMIT_PATH);
  for result in [&p,&q]{if let Err(e)=result{if e.kind()!=io::ErrorKind::NotFound{return Err(bad())}}}
  match (p,q){
   (Err(_),_)|(_,Err(_))=>{},
   (Ok(_),Ok(_))=>{let a=observe(start)?;let b=observe(start)?;if a!=b||linux::stopped(){return Err(bad())}
    let mut args=b.matched.candidate_supervisor_argv();if args.is_empty(){return Err(bad())}args.remove(0);
    // The launcher is intentionally unavailable without the separate
    // authenticated verified-stop protocol, which must be reviewed/tested.
    args.insert(0,"--verified-stop".into());return Ok(args)
   }
  }
  std::thread::sleep(Duration::from_millis(250));
 }
}

// Separate full profile: read the same minimal grant without changing its
// entrypoint and require an independently sealed extension of that grant.
#[derive(PartialEq,Eq)]
struct FullSnapshot{
 base:Snapshot,plan:Vec<u8>,permit:Vec<u8>,plan_file:contract::ObservedConfig,permit_file:contract::ObservedConfig,
 network:contract::Identity,stats:[contract::ObservedStat;7],mids:[u64;7],
 programs:[[u8;32];3],record_files:Vec<contract::ObservedConfig>,args:Vec<String>,
}
struct GrantBytes(Vec<Vec<u8>>);
impl Drop for GrantBytes{fn drop(&mut self){for r in &mut self.0{r.fill(0)}}}
fn dir_empty(root:&File,name:&str)->io::Result<()>{
 let d=leaf(root,std::ffi::OsStr::new(name),DIRECTORY)?;let m=d.metadata()?;
 if !m.is_dir()||m.uid()!=65532||m.gid()!=65532||m.mode()&0o7777!=0o700||mount_id(&d)?!=mount_id(root)?{return Err(bad())}
 if std::fs::read_dir(format!("/proc/self/fd/{}",d.as_raw_fd()))?.next().is_some(){return Err(bad())}Ok(())
}
fn full_observe(start:Instant)->io::Result<FullSnapshot>{
 use contract::full;
 let base=observe(start)?;
 let (plan,plan_file)=config(full::PLAN)?;let (permit,permit_file)=config(full::PERMIT)?;
 let network=id(&std::fs::metadata("/proc/self/ns/net")?);
 let paths=contract::PATHS.iter().chain(full::EXTRA.iter());
 let dirs=paths.map(|p|fixed_dir(p)).collect::<io::Result<Vec<_>>>()?;
 let mut stats=Vec::new();let mut mids=Vec::new();
 for d in &dirs[6..]{let m=d.metadata()?;stats.push(contract::ObservedStat{is_dir:m.is_dir(),uid:m.uid(),gid:m.gid(),mode:m.mode(),id:id(&m)});mids.push(mount_id(d)?);}
 let stats:[contract::ObservedStat;7]=stats.try_into().map_err(|_|bad())?;
 let mids:[u64;7]=mids.try_into().map_err(|_|bad())?;
 let auth=leaf(&dirs[4],std::ffi::OsStr::new("auth"),DIRECTORY)?;let a=auth.metadata()?;
 if !a.is_dir()||a.uid()!=65532||a.gid()!=65532||a.mode()&0o7777!=0o700||mount_id(&auth)?!=mount_id(&dirs[4])?{return Err(bad())}
 // This profile is narrowly anchored to one repository. A future
 // multi-member launch requires separately enrolled and sealed member grants.
 dir_empty(&dirs[3],"native-enrolled-v2")?;dir_empty(&dirs[3],"native-journals-v2")?;
 // Edge temporary spool must begin empty. Existing group/lease shutdown
 // still governs rolling epochs; no removal or repair is performed here.
 if std::fs::read_dir(format!("/proc/self/fd/{}",dirs[12].as_raw_fd()))?.next().is_some(){return Err(bad())}
 let mut bytes=GrantBytes(Vec::new());let mut record_files=Vec::new();
 for(i,name,cap)in full::RECORDS{
  let (mut b,w)=read_verified(&dirs[i],std::ffi::OsStr::new(name),cap,65532,65532,&[0o600])?;
  if w.mount_id!=mount_id(&dirs[i])?{b.fill(0);return Err(bad())}
  bytes.0.push(b);record_files.push(w);
 }
 let programs:[ [u8;32];3]=full::programs().iter().map(|p|pin::source_digest(Path::new(p))).collect::<io::Result<Vec<_>>>()?.try_into().map_err(|_|bad())?;
 let args=full::verify(&base.matched,&base.plan,&base.permit,&base.enrollment,&plan,&permit,&base.mounts,network,&stats,mids,id(&a),programs,&bytes.0,
 [base.plan_file,base.permit_file,plan_file,permit_file]).ok_or_else(bad)?;
 if base.mounts!=proc_read("/proc/self/mountinfo",1<<20)?||network!=id(&std::fs::metadata("/proc/self/ns/net")?)||
   base.current!=contract::observe_pid1().ok_or_else(bad)?||start.elapsed()>=WAIT{return Err(bad())}
 Ok(FullSnapshot{base,plan,permit,plan_file,permit_file,network,stats,mids,programs,record_files,args})
}
pub fn wait_full()->io::Result<Vec<String>>{
 if std::process::id()!=1||linux::uid()!=65532||unsafe{getegid()}!=65532{return Err(bad())}
 linux::initialize()?;let start=Instant::now();
 loop{
  if linux::stopped()||start.elapsed()>=WAIT{return Err(bad())}
  let mut ready=true;
  for path in [contract::PLAN_PATH,contract::PERMIT_PATH,contract::full::PLAN,contract::full::PERMIT]{match config(path){
   Ok(_)=>{},Err(e) if e.kind()==io::ErrorKind::NotFound=>ready=false,Err(_)=>return Err(bad())
  }}
  if ready{
   let a=full_observe(start)?;let b=full_observe(start)?;
   if a!=b||linux::stopped(){return Err(bad())}
   let mut args=b.args;args.remove(0);args.insert(0,"--verified-stop".into());return Ok(args)
  }
  std::thread::sleep(Duration::from_millis(250));
 }
}

// V2 extends the already enrolled base contract with independent, sealed
// browser trust. V1 and minimal startup retain their exact prior grammar.
#[derive(PartialEq,Eq)]
struct FullV2Snapshot{
 base:Snapshot,plan:Vec<u8>,permit:Vec<u8>,plan_file:contract::ObservedConfig,permit_file:contract::ObservedConfig,
 network:contract::Identity,stats:[contract::ObservedStat;8],mids:[u64;8],
 programs:[[u8;32];3],record_files:Vec<contract::ObservedConfig>,marker_file:Option<contract::ObservedConfig>,args:Vec<String>,
}
fn full_v2_observe(start:Instant)->io::Result<FullV2Snapshot>{
 use contract::full::{self,v2};
 let base=observe(start)?;
 let (plan,plan_file)=config(v2::PLAN)?;let (permit,permit_file)=config(v2::PERMIT)?;
 let network=id(&std::fs::metadata("/proc/self/ns/net")?);
 let paths=contract::PATHS.iter().chain(v2::EXTRA.iter());
 let dirs=paths.map(|p|fixed_dir(p)).collect::<io::Result<Vec<_>>>()?;
 let mut stats=Vec::new();let mut mids=Vec::new();
 for d in &dirs[6..]{let m=d.metadata()?;stats.push(contract::ObservedStat{is_dir:m.is_dir(),uid:m.uid(),gid:m.gid(),mode:m.mode(),id:id(&m)});mids.push(mount_id(d)?);}
 let stats:[contract::ObservedStat;8]=stats.try_into().map_err(|_|bad())?;
 let mids:[u64;8]=mids.try_into().map_err(|_|bad())?;
 let auth=leaf(&dirs[4],std::ffi::OsStr::new("auth"),DIRECTORY)?;let a=auth.metadata()?;
 if !a.is_dir()||a.uid()!=65532||a.gid()!=65532||a.mode()&0o7777!=0o700||mount_id(&auth)?!=mount_id(&dirs[4])?{return Err(bad())}
 dir_empty(&dirs[3],"native-enrolled-v2")?;dir_empty(&dirs[3],"native-journals-v2")?;
 if std::fs::read_dir(format!("/proc/self/fd/{}",dirs[12].as_raw_fd()))?.next().is_some(){return Err(bad())}
 let mut bytes=GrantBytes(Vec::new());let mut record_files=Vec::new();
 for(i,name,cap)in v2::RECORDS{
  let (mut b,w)=read_verified(&dirs[i],std::ffi::OsStr::new(name),cap,65532,65532,&[0o600])?;
  if w.mount_id!=mount_id(&dirs[i])?{b.fill(0);return Err(bad())}
  bytes.0.push(b);record_files.push(w);
 }
 // Only a genuinely absent leaf represents no operator-issued merge scope.
 // A stale marker, symlink, permission error or partially read record is a
 // refusal, not a way to silently downgrade the browser's scope policy.
 let marker_name=std::ffi::OsStr::new(v2::MARK);
 let marker_file=match leaf(&dirs[13],marker_name,0){
  Err(e) if e.kind()==io::ErrorKind::NotFound=>None,
  Err(_)=>return Err(bad()),
  Ok(observed)=>{
   let (mut b,w)=read_verified(&dirs[13],marker_name,512,65532,65532,&[0o600])?;
   if w.id!=id(&observed.metadata()?)||w.mount_id!=mount_id(&observed)?||w.mount_id!=mount_id(&dirs[13])?{b.fill(0);return Err(bad())}
   bytes.0.push(b);Some(w)
  }
 };
 let programs:[[u8;32];3]=full::programs().iter().map(|p|pin::source_digest(Path::new(p))).collect::<io::Result<Vec<_>>>()?.try_into().map_err(|_|bad())?;
 let args=v2::verify(&base.matched,&base.plan,&base.permit,&base.enrollment,&plan,&permit,&base.mounts,network,&stats,mids,id(&a),programs,
  &bytes.0[..v2::RECORDS.len()],bytes.0.get(v2::RECORDS.len()).map(Vec::as_slice),
  [base.plan_file,base.permit_file,plan_file,permit_file]).ok_or_else(bad)?;
 if base.mounts!=proc_read("/proc/self/mountinfo",1<<20)?||network!=id(&std::fs::metadata("/proc/self/ns/net")?)||
   base.current!=contract::observe_pid1().ok_or_else(bad)?||start.elapsed()>=WAIT{return Err(bad())}
 Ok(FullV2Snapshot{base,plan,permit,plan_file,permit_file,network,stats,mids,programs,record_files,marker_file,args})
}
pub fn wait_full_v2()->io::Result<Vec<String>>{
 if std::process::id()!=1||linux::uid()!=65532||unsafe{getegid()}!=65532{return Err(bad())}
 linux::initialize()?;let start=Instant::now();
 loop{
  if linux::stopped()||start.elapsed()>=WAIT{return Err(bad())}
  let mut ready=true;
  for path in [contract::PLAN_PATH,contract::PERMIT_PATH,contract::full::v2::PLAN,contract::full::v2::PERMIT]{match config(path){
   Ok(_)=>{},Err(e) if e.kind()==io::ErrorKind::NotFound=>ready=false,Err(_)=>return Err(bad())
  }}
  if ready{
   let a=full_v2_observe(start)?;let b=full_v2_observe(start)?;
   if a!=b||linux::stopped(){return Err(bad())}
   let mut args=b.args;args.remove(0);args.insert(0,"--verified-stop".into());return Ok(args)
  }
  std::thread::sleep(Duration::from_millis(250));
 }
}
#[path="docker_launch.rs"] pub mod docker;
