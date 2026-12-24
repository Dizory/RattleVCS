// SPDX-License-Identifier: MIT
//! Boot-time PR lane opt-in pinned to the same registered repository and object catalogue.
use super::linux;
use rv_owner_custody::Admission;
use std::{fs::File,io,path::{Path,PathBuf},os::unix::fs::MetadataExt};
fn bad()->io::Error{io::Error::new(io::ErrorKind::PermissionDenied,"PR lane not admitted")}
pub struct Grant{path:PathBuf,dir:File,bytes:Vec<u8>,w:linux::Witness,pub pin:[u8;32],pub config:rv_owner_pr::Config}
impl Grant{
 pub fn checked(p:&Path,claim:&Admission,pin:[u8;32],config:rv_owner_pr::Config)->io::Result<Self>{
  if !config.open&&!config.ff_merge||p.canonicalize()?!=p{return Err(bad())}
  let _g=claim.enter()?;claim.verify()?;let dir=linux::repo_root(p)?;linux::private_directory(&dir,linux::mount(&dir)?)?;
  let (bytes,w)=Self::read(&dir)?;
  let raw=std::str::from_utf8(claim.registration()).map_err(|_|bad())?;
  let hex:String=pin.iter().map(|n|format!("{n:02x}")).collect();
  let expect=format!("RV-RUST-REGISTERED-PR-V1\n{}\n{}\n{}\n{}\n{}\n",claim.slug(),raw,hex,config.open as u8,config.ff_merge as u8);
  if bytes!=expect.as_bytes(){return Err(bad())}
  Ok(Self{path:p.into(),dir,bytes,w,pin,config})
 }
 fn read(d:&File)->io::Result<(Vec<u8>,linux::Witness)>{
  let f=linux::observed_leaf(d,".rv-rust-pr-lane-v1",linux::device(d)?)?;let m=f.metadata()?;let dm=d.metadata()?;
  if linux::mount(&f)?!=linux::mount(d)?||!m.is_file()||m.nlink()!=1||m.uid()!=dm.uid()||m.gid()!=dm.gid()||m.mode()&0o7777!=0o600{return Err(bad())}
  linux::read_observed(&f,512)
 }
 /// Keep a descriptor to the same operator grant that enabled the real lane.
 pub fn pinned_merge(&self,claim:&Admission)->io::Result<File>{
  if !self.config.ff_merge{return Err(bad())}
  self.current(claim)?;
  let f=linux::observed_leaf(&self.dir,".rv-rust-pr-lane-v1",linux::device(&self.dir)?)?;
  let(bytes,w)=linux::read_observed(&f,512)?;
  if bytes!=self.bytes||w!=self.w{return Err(bad())}
  self.current(claim)?;Ok(f)
 }
 pub fn current(&self,claim:&Admission)->io::Result<()>{
  claim.verify()?;let d=linux::repo_root(&self.path)?;linux::private_directory(&d,linux::mount(&d)?)?;
  if d.metadata()?.ino()!=self.dir.metadata()?.ino()||linux::mount(&d)?!=linux::mount(&self.dir)?||linux::device(&d)?!=linux::device(&self.dir)?{return Err(bad())}
  let(b,w)=Self::read(&d)?;if b!=self.bytes||w!=self.w{return Err(bad())}Ok(())
 }
}
