// SPDX-License-Identifier: MIT
//! Read-only native Classic Large Git lane, borrowing the sole active
//! Large owner read gate. No standalone endpoint, write CAS or journal.
use rv_large::{LargeRepo,Profile,files,Oid,repo::{Snapshot,PreparedDownload,ViewSection,RepoView}};
use rv_owner_custody::{LargeReadGate,PackedObjects,FixtureOutcome};
use std::{fs::File,io,os::unix::fs::MetadataExt,time::Instant};

fn bad()->io::Error{io::ErrorKind::InvalidData.into()}
fn permit(gate:&LargeReadGate<'_>,user:&[u8],pat:&[u8],until:Instant)->io::Result<()>{
 match gate.permit_read(user,pat,until){
  FixtureOutcome::Permitted=>Ok(()),FixtureOutcome::Denied=>Err(io::ErrorKind::PermissionDenied.into()),_=>Err(bad())
 }
}
fn open(gate:&LargeReadGate<'_>)->io::Result<(File,File,LargeRepo)>{
 let fd=gate.repo()?;
 let mid=files::mount(&fd)?;
 let objects=files::directory(&fd,"objects",mid)?;
 let repo=LargeRepo::registered(fd.try_clone()?,gate.registration())?;
 gate.verify()?;Ok((fd,objects,repo))
}
fn root_id(f:&File)->io::Result<(u64,u64)>{let m=f.metadata()?;Ok((m.dev(),m.ino()))}

/// Explicit operator-selected type, derived from a gate whose admission
/// cannot be used with any ordinary write route.
pub struct ClassicReadOnly{root:(u64,u64),pack_pin:[u8;32]}
impl ClassicReadOnly{
 pub fn from_owner(gate:&LargeReadGate<'_>,until:Instant)->io::Result<Self>{
  let (fd,objects,repo)=open(gate)?;
  if repo.profile!=Profile::Classic{return Err(bad());}
  // .29 Large does not store packs. Capture the precise empty info/pack
  // witness without opening an ordinary packed repo or widening its caps.
  let pack=PackedObjects::open_initial(&objects,until)?;
  if pack.count()!=0{return Err(bad());}
  pack.verify_live(&objects,until)?;
  gate.verify()?;
  Ok(Self{root:root_id(&fd)?,pack_pin:pack.pin()})
 }
 pub fn pack_pin(&self)->[u8;32]{self.pack_pin}
 fn scoped(&self,gate:&LargeReadGate<'_>,until:Instant)->io::Result<(File,File,LargeRepo,PackedObjects)>{
  gate.verify()?;
  let (fd,objects,repo)=open(gate)?;
  if root_id(&fd)?!=self.root||repo.profile!=Profile::Classic{return Err(bad());}
  let packs=PackedObjects::open_initial(&objects,until)?;
  if packs.count()!=0||packs.pin()!=self.pack_pin{return Err(bad());}
  packs.verify_live(&objects,until)?;
  gate.verify()?;
  Ok((fd,objects,repo,packs))
 }
 /// Caller acquires same actual read gate once and supplies current
 /// authenticated credentials; we independently refresh PAT scope twice.
 pub fn advertisement(&self,gate:&LargeReadGate<'_>,user:&[u8],pat:&[u8],expected:&Snapshot,until:Instant)->io::Result<Snapshot>{
  permit(gate,user,pat,until)?;
  let (_,objects,repo,pin)=self.scoped(gate,until)?;
  let prepared=repo.prepare_advertisement(expected,until)?;
  let (_,fresh_objects,fresh,live)=self.scoped(gate,until)?;
  pin.verify_live(&objects,until)?;live.verify_live(&fresh_objects,until)?;
  let (answer,pack)=prepared.finish(&fresh,until,||permit(gate,user,pat,until).is_ok())?;
  gate.verify()?;
  if pack.is_some(){return Err(bad());}
  Ok(answer)
 }
 pub fn export(&self,gate:&LargeReadGate<'_>,user:&[u8],pat:&[u8],expected:&Snapshot,wants:&[String],until:Instant)->io::Result<(File,usize)>{
  permit(gate,user,pat,until)?;
  let (_,objects,repo,pin)=self.scoped(gate,until)?;
  let prepared=repo.prepare_pinned_export(expected,wants,until)?;
  let (_,fresh_objects,fresh,live)=self.scoped(gate,until)?;
  pin.verify_live(&objects,until)?;live.verify_live(&fresh_objects,until)?;
  let (_,pack)=prepared.finish(&fresh,until,||permit(gate,user,pat,until).is_ok())?;
  gate.verify()?;
  pack.ok_or_else(bad)
 }
 pub fn view(&self,gate:&LargeReadGate<'_>,user:&[u8],pat:&[u8],branch:&str,tip:Option<Oid>,section:ViewSection,path:&str,until:Instant)->io::Result<RepoView>{
  permit(gate,user,pat,until)?;
  let (_,objects,repo,pin)=self.scoped(gate,until)?;
  let prepared=repo.prepare_view(branch,tip,section,path,until)?;
  let (_,fresh_objects,fresh,live)=self.scoped(gate,until)?;
  pin.verify_live(&objects,until)?;live.verify_live(&fresh_objects,until)?;
  let result=prepared.finish(&fresh,until,||permit(gate,user,pat,until).is_ok())?;
  gate.verify()?;Ok(result)
 }
 pub fn download(&self,gate:&LargeReadGate<'_>,user:&[u8],pat:&[u8],branch:&str,tip:Oid,path:Option<&str>,until:Instant)->io::Result<(File,usize,Oid)>{
  permit(gate,user,pat,until)?;
  let (_,objects,repo,pin)=self.scoped(gate,until)?;
  let prepared:PreparedDownload=repo.prepare_download(branch,tip,path,until)?;
  let (_,fresh_objects,fresh,live)=self.scoped(gate,until)?;
  pin.verify_live(&objects,until)?;live.verify_live(&fresh_objects,until)?;
  let result=prepared.finish(&fresh,until,||permit(gate,user,pat,until).is_ok())?;
  gate.verify()?;Ok(result)
 }
}
pub mod wire;
