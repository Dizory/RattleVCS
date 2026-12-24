// SPDX-License-Identifier: MIT
//! Optional operator-only host adapter. It does not open a second owner,
//! accept a path via HTTP, or include credentials in a command line.
use rv_owner_bridge::pin::Program;
use rv_owner_custody::Admission;
use crate::linux;
use std::{fs::File,path::PathBuf,sync::Arc};
use std::{io::{self,Read},net::Shutdown,os::{fd::AsRawFd,unix::{net::UnixStream,process::CommandExt}},
 path::Path,process::{Child,Stdio},time::{Duration,Instant}};
unsafe extern "C"{fn fcntl(fd:i32,cmd:i32,...)->i32;}
fn refused()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"isolated event hook enrollment unavailable")}
pub struct LiveHook{child:Child,owner:UnixStream}
impl LiveHook{
 pub fn start(claim:&Admission,program:&Program,trust:&Path)->io::Result<Self>{
  // Never synthesize owner/lease values or independently reopen a Forge.
  // roster_write_bundle validates the real paired or COPY-born selector.
  if !trust.is_absolute()||trust.canonicalize()?.as_path()!=trust{return Err(refused())}
  let (old,copy,lock,path,values,_)={
   let gate=claim.enter()?;
   claim.roster_write_bundle(&gate)?
  };
  // No lock retained during startup or long-running child. All dispatch
  // transactions reacquire the existing lock through checked custody.
  drop(lock);
  let (mut owner,peer)=UnixStream::pair()?;
  owner.set_read_timeout(Some(Duration::from_secs(8)))?;
  let keep=[old.as_raw_fd(),copy.as_raw_fd(),peer.as_raw_fd()];
  let mut cmd=program.command()?;
  cmd.current_dir(trust).env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
     .arg("--serve-owned-live-webhook-v1").arg(claim.slug())
     .args(keep.iter().map(|n|n.to_string())).arg(path)
     .args(values.map(|n|n.to_string()));
  unsafe{cmd.pre_exec(move||{for fd in keep{if fcntl(fd,2,0i32)<0{return Err(io::Error::last_os_error())}}Ok(())});}
  let mut child=cmd.spawn()?;drop((old,copy,peer));
  let mut ack=[0u8;4];
  if owner.read_exact(&mut ack).is_err()||&ack!=b"RVW1"||!matches!(child.try_wait(),Ok(None)){
   let _=child.kill();let _=child.wait();return Err(refused());
  }
  Ok(Self{child,owner})
 }
 pub fn alive(&mut self)->bool{matches!(self.child.try_wait(),Ok(None))}
 /// Withdraw immediately before handing back an uncertain owner. No queue
 /// changes, no retry, and no credentials leave the operator's directory.
 pub fn withdraw(&self){let _=self.owner.shutdown(Shutdown::Both);}
}
impl Drop for LiveHook{
 fn drop(&mut self){
  self.withdraw();let until=Instant::now()+Duration::from_secs(8);
  while self.alive()&&Instant::now()<until{std::thread::sleep(Duration::from_millis(8))}
  if self.alive(){let _=self.child.kill();let _=self.child.wait();}
 }
}

pub mod register;

pub(crate) struct BoundTrust{pub(crate) path:PathBuf,pub(crate) slug:String,held:File}
impl BoundTrust{
 pub(crate) fn new(path:PathBuf,slug:String)->io::Result<Self>{
  let held=linux::repo_root(&path)?;
  linux::private_directory(&held,linux::mount(&held)?)?;
  Ok(Self{path,slug,held})
 }
 pub(crate) fn verify(&self)->io::Result<()>{linux::same_directory(&self.held,&self.path)}
}
pub(crate) fn roster_trusts(root:&Path,anchor:&Arc<Admission>,siblings:&[Admission])->io::Result<Vec<BoundTrust>>{
 let dir=linux::repo_root(root)?;let mount=linux::mount(&dir)?;
 linux::private_directory(&dir,mount)?;
 // Deliberately only 2 configured hook children for a bounded local QA
 // profile; each name must be an actual registered, admitted repository.
 let mut names=linux::bounded_names(&dir,2)?;
 if names.is_empty(){return Err(refused())}
 names.sort_unstable();
 let mut out=Vec::with_capacity(names.len());
 for slug in names {
  if slug!=anchor.slug()&&!siblings.iter().any(|m|m.slug()==slug&&m.named_dynamic()&&anchor.same_roster(m)){return Err(refused())}
  let path=root.join(&slug);let held=linux::child_dir(&dir,&slug,linux::device(&dir)?)?;
  linux::private_directory(&held,mount)?;linux::same_directory(&held,&path)?;
  out.push(BoundTrust{path,slug,held});
 }
 linux::same_directory(&dir,root)?;
 Ok(out)
}
