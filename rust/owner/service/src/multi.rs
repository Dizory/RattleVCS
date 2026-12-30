// SPDX-License-Identifier: MIT
//! Explicit ordinary multi-Git roster under the one existing cold holder.
//! No request can choose a filesystem path or broaden this roster.
use crate::{gitread,guest,http,linux,packed,push,wire,service};
use rv_owner_bridge::{OwnerLanes,pin::Program};
use rv_owner_custody as fence;
use std::{collections::{BTreeMap,BTreeSet},fs::File,io,path::{Path,PathBuf},sync::{Arc,atomic::AtomicBool},time::Instant};
fn bad()->io::Error{io::Error::other("registered multi-owner startup refused")}
struct Member{git:http::Smart,cache:Arc<service::RefCache>,mcp:Option<service::Mcp>}
pub(super) struct WriterConfig{pub program:PathBuf,pub sha:[u8;32],pub mask:i64,pub api_mask:i64}
pub(super) struct Roster{pub enabled:bool,others:BTreeMap<String,Member>,classic:BTreeMap<String,crate::classic_shared::ClassicLane>,mcp_required:bool}
fn private_child(root:&File,path:&Path,name:&str)->io::Result<(File,PathBuf)>{
 let f=linux::child_dir(root,name,linux::device(root)?)?;
 linux::private_directory(&f,linux::mount(root)?)?;
 let loc=path.join(name);linux::same_directory(&f,&loc)?;
 Ok((f,loc))
}
impl Roster{
 pub fn open(enabled:bool,classic_enabled:bool,classic_writer:Option<&str>,siblings:Vec<fence::Admission>,anchor:&Arc<fence::Admission>,halted:Arc<AtomicBool>,until:Instant)->io::Result<Self>{
  if (!enabled&&!siblings.is_empty())||siblings.len()>7{return Err(bad())}
  if classic_writer.is_some()&&!classic_enabled{return Err(bad())}
  let mut names=BTreeSet::from([anchor.registration().to_vec()]);let mut others=BTreeMap::new();let mut classic=BTreeMap::new();
  for claim in siblings{
   if !claim.named_dynamic()||!anchor.same_roster(&claim)||!names.insert(claim.registration().to_vec()){return Err(bad())}
   let claim=Arc::new(claim);let slug=claim.slug().to_owned();
   if claim.is_roster_classic()?{
    let write=classic_writer==Some(slug.as_str());
    if !classic_enabled||classic.insert(slug,crate::classic_shared::ClassicLane::open(claim,write,until)?).is_some(){return Err(bad())}
    continue;
   }
   let gate=claim.enter()?;
   let repo=gitread::Source::new_profile(claim.repo_path().to_owned(),&slug,claim.registration(),true)?;
   let rv=guest::Guest;let wire=wire::NamedWire::new(guest::Guest);let packed_guest=guest::Guest;
   let incoming=push::Incoming{index:guest::Guest,reader:guest::Guest};
   let anchored=repo.storage(until)?;let (object_root,_)=repo.objects()?;
   let packs=fence::PackedObjects::open_initial(&object_root,until)?;let pin=packs.pin();packs.verify_live(&object_root,until)?;
   let known=match fence::reconcile_registered(&claim,&gate,until){fence::NamedRecovery::Ready(map)=>map,_=>return Err(bad())};
   claim.receipts_complete_publish(&gate,pin,until)?;
   let snap=repo.capture(&rv,until).map_err(|_|bad())?;
   if snap.effective!=known{return Err(bad())}
   wire.advertise(&snap,false,until)?;
   let cat=packed::Catalogue::load(&packed_guest,&anchored,until)?;
   if !snap.tips.is_empty(){let all=snap.tips.iter().copied().collect::<Vec<_>>();repo.pack(&all,&rv,&cat,until).map_err(|_|bad())?;}
   if !repo.capture(&rv,until).map_err(|_|bad())?.same_ref_namespace(&snap)||repo.storage(until)?.baseline!=anchored.baseline{return Err(bad())}
   drop((gate,cat,packs));
   let cache=Arc::new(service::RefCache{expected:Arc::new(std::sync::Mutex::new(known)),halted:halted.clone()});
   let git=http::Smart{slug:slug.clone(),repo,expected:cache.expected.clone(),rv,wire,incoming,claim,packed_guest,packed_baseline:anchored.baseline,writer_pack_pin:pin,write_halted:halted.clone(),multi_mode:true};
   if others.insert(slug,Member{git,cache,mcp:None}).is_some(){return Err(bad())}
  }
  if classic_writer.is_some_and(|s|!classic.contains_key(s)){return Err(bad())}
  anchor.verify()?;Ok(Self{enabled,others,classic,mcp_required:false})
 }
 #[allow(clippy::too_many_arguments)]
 pub fn attach_mcp(&mut self,root:Option<&Path>,edge:&service::Key,reader:&Path,reader_sha:[u8;32],worker_host:&str,public_host:&str,
                   writer:Option<&WriterConfig>,pr:Option<rv_owner_pr::Config>,until:Instant)->io::Result<()>{
  self.mcp_required=true;
  if self.others.is_empty(){return if root.is_none(){Ok(())}else{Err(bad())};}
  let root=root.ok_or_else(bad)?;
  let trusted=linux::repo_root(root)?;linux::private_directory(&trusted,linux::mount(&trusted)?)?;
  let roster=linux::bounded_names(&trusted,7)?.into_iter().collect::<BTreeSet<_>>();
  if roster!=self.others.keys().cloned().collect(){return Err(bad())}
  for (slug,m) in &mut self.others{
   let (dir,at)=private_child(&trusted,root,slug)?;
   let mut names=BTreeSet::from(["reader".to_owned()]);
   if writer.is_some(){names.insert("writer".to_owned());}
   if pr.is_some(){names.insert("pr".to_owned());}
   if linux::bounded_names(&dir,3)?.into_iter().collect::<BTreeSet<_>>()!=names{return Err(bad())}
   let (read_fd,read_path)=private_child(&dir,&at,"reader")?;
   let key=service::Key::from_trust(&read_path)?;if !edge.same(&key){return Err(bad())}
   let claim=m.git.claim.clone();
   let (life,socket)=service::ReaderLife::start(&claim,&read_path,Program::from_operator(reader,reader_sha)?,worker_host,&key,until)?;
   linux::same_directory(&read_fd,&read_path)?;
   let mut lanes=if let Some(spec)=writer{
    let (writer_fd,writer_path)=private_child(&dir,&at,"writer")?;
    let out=OwnerLanes::with_writer(claim.clone(),socket,&writer_path,Program::from_operator(&spec.program,spec.sha)?,worker_host,spec.mask,spec.api_mask,true,until)?;
    linux::same_directory(&writer_fd,&writer_path)?;out
   }else{OwnerLanes::read_only(claim.clone(),socket)};
   if let Some(config)=pr{
    let (pr_fd,pr_path)=private_child(&dir,&at,"pr")?;
    lanes=lanes.enable_pr(&pr_path,m.git.writer_pack_pin,config)?.with_effects(m.cache.clone());
    linux::same_directory(&pr_fd,&pr_path)?;
   }
   linux::same_directory(&dir,&at)?;
   m.mcp=Some(service::Mcp::new(claim,life,lanes,public_host.to_owned(),key)?);
  }
  linux::same_directory(&trusted,root)
 }
 pub fn has_mcp(&self,path:&str)->bool{self.others.values().any(|m|m.mcp.as_ref().is_some_and(|lane|lane.matches(path)))}
 pub fn mcp_for(&mut self,path:&str)->Option<&mut service::Mcp>{self.others.values_mut().filter_map(|m|m.mcp.as_mut()).find(|lane|lane.matches(path))}
 pub fn alive(&mut self)->bool{!self.mcp_required||self.others.values_mut().all(|m|m.mcp.as_mut().is_some_and(service::Mcp::alive))}
 pub fn claims(&self)->Vec<Arc<fence::Admission>>{self.others.values().map(|m|m.git.claim.clone()).collect()}
 pub fn classic_for(&self,path:&str)->Option<&crate::classic_shared::ClassicLane>{
  let (slug,_)=path.strip_prefix("/git/")?.split_once(".git/")?;
  self.classic.get(slug)
 }
 pub fn select<'a>(&'a self,anchor:&'a http::Smart,path:&str)->Option<&'a http::Smart>{
  let (slug,_)=path.strip_prefix("/git/")?.split_once(".git/")?;
  self.select_named(anchor,slug)
 }
 pub fn select_named<'a>(&'a self,anchor:&'a http::Smart,slug:&str)->Option<&'a http::Smart>{
  if slug==anchor.slug{Some(anchor)}else{self.others.get(slug).map(|m|&m.git)}
 }
 pub fn final_checks(&self,anchor:&http::Smart,until:Instant,strict_receipts:bool)->io::Result<()>{
  anchor.final_check(until,strict_receipts)?;
  for m in self.others.values(){m.git.final_check(until,strict_receipts)?;}
  for m in self.classic.values(){m.final_check(until)?;}Ok(())
 }
}
