// SPDX-License-Identifier: MIT
//! Host-only adaptation of the already verified smart packed read catalogue.
//! The exact RPO1 guest owns PACK/IDX syntax, all decompression/delta logic
//! and ordinary Git integrity. This host pins what the guest saw to the
//! named writer's anchored filesystem and durable terminal witness.
use crate::{core,files::{self,bad,Id,Stamp},sha256,Oid};
use std::{cell::Cell,collections::BTreeMap,fs::File,io,path::PathBuf,process::Command,time::Instant};

const PAIR_PIN:&str="f8689f72795ff75a45621e4a76511a77960565eae9e05cee63485c458db8fad7";
const PACK_BYTES:usize=512*1024;
const IDX_BYTES:usize=64*1024;
const META_BYTES:usize=512*1024;
const MAX_PAIRS:usize=4;
const TOTAL_PAIR_BYTES:usize=2*1024*1024;
const MAX_NAMES:usize=512;
const REPLAY_BYTES:usize=32*1024*1024;
use rv_kernel::ordinary_limits::body_limit;

#[derive(Default)]
struct Parts {
 idx:Option<(File,Stamp)>,
 pack:Option<(File,Stamp)>,
}
struct Storage {
 root:Id,
 stamps:BTreeMap<String,Stamp>,
 paths:BTreeMap<String,Parts>,
 bytes:u64,
}
fn opened(dir:&File,name:&str,mid:u64,cap:usize)->io::Result<(File,Stamp)>{
 let file=files::at(dir,name,files::RD)?;
 let stamp=Stamp::of(&files::owned(&file,false,mid)?);
 if stamp.1>cap as u64{return Err(bad());}
 Ok((file,stamp))
}
fn capture(objects:&File,mid:u64,until:Instant,initial:bool)->io::Result<Storage>{
 let root=files::inode(objects,true,mid)?;
 let info=files::directory(objects,"info",mid)?;
 let pack=files::directory(objects,"pack",mid)?;
 let dir_stamp=|dir:&File|Ok::<Stamp,io::Error>(Stamp::of(&files::owned(dir,true,mid)?));
 let info_stamp=dir_stamp(&info)?;
 let pack_stamp=dir_stamp(&pack)?;
 let mut stamps=BTreeMap::from([("info".to_owned(),info_stamp),("pack".to_owned(),pack_stamp)]);
 let mut paths=BTreeMap::<String,Parts>::new();
 let mut pair_bytes=0u64;
 let mut side_bytes=0u64;
 for name in files::list(&info,2)?{
  core::time(until)?;
  if !matches!(name.as_str(),"packs"|"commit-graph"){return Err(bad());}
  let (_,stamp)=opened(&info,&name,mid,META_BYTES)?;
  stamps.insert(format!("info/{name}"),stamp);
  side_bytes+=stamp.1;
 }
 // At most six physical files per canonical stem, no arbitrary
 // auxiliary names/multi-pack index, alternates or promise.
 for name in files::list(&pack,MAX_PAIRS*6)?{
  core::time(until)?;
  let (stem,suffix)=name.split_once('.').ok_or_else(bad)?;
  let raw_id=stem.strip_prefix("pack-").ok_or_else(bad)?;
  core::oid(raw_id.as_bytes()).ok_or_else(bad)?;
  let cap=match suffix{
   "idx"=>IDX_BYTES,
   "pack"=>PACK_BYTES,
   "bitmap"|"rev"|"mtimes"|"keep"=>META_BYTES,
   _=>return Err(bad()),
  };
  let (file,stamp)=opened(&pack,&name,mid,cap)?;
  if stamps.insert(format!("pack/{name}"),stamp).is_some(){return Err(bad());}
  let parts=paths.entry(raw_id.to_owned()).or_default();
  match suffix{
   "idx" if parts.idx.is_none()=>{pair_bytes+=stamp.1;parts.idx=Some((file,stamp));},
   "pack" if parts.pack.is_none()=>{pair_bytes+=stamp.1;parts.pack=Some((file,stamp));},
   "bitmap"|"rev"|"mtimes"|"keep"=>side_bytes+=stamp.1,
   _=>return Err(bad()),
  }
  if paths.len()>MAX_PAIRS||pair_bytes>TOTAL_PAIR_BYTES as u64||side_bytes>META_BYTES as u64{return Err(bad());}
 }
 if (initial&&(!paths.is_empty()||stamps.len()!=2))||(!initial&&paths.is_empty())||side_bytes>META_BYTES as u64||
    paths.values().any(|p|p.idx.is_none()||p.pack.is_none()){return Err(bad());}
 for (name,old) in [("info",info_stamp),("pack",pack_stamp)]{
  let current=files::directory(objects,name,mid)?;
  if dir_stamp(&current)?!=old{return Err(bad());}
 }
 core::time(until)?;
 Ok(Storage{root,stamps,paths,bytes:pair_bytes+side_bytes})
}
fn fingerprint(root:Id,stamps:&BTreeMap<String,Stamp>)->io::Result<[u8;32]>{
 let mut bytes=b"Rattle packed write object inventory v1\0".to_vec();
 for v in [root.0,root.1]{bytes.extend_from_slice(&v.to_be_bytes());}
 for (path,s) in stamps{
  bytes.extend_from_slice(&(path.len() as u16).to_be_bytes());
  bytes.extend_from_slice(path.as_bytes());
  for v in [s.0.0,s.0.1,s.1]{bytes.extend_from_slice(&v.to_be_bytes());}
  for v in [s.2,s.3,s.4,s.5]{bytes.extend_from_slice(&v.to_be_bytes());}
 }
 Ok(sha256(&bytes).ok_or_else(bad)?.0)
}
struct Pair{frame:Vec<u8>,names:Vec<Oid>}
/// Local, bounded operation snapshot. Object lookups are for a verified
/// source graph, not a user-facing arbitrary object endpoint.
pub struct PackedObjects{
 mid:u64,
 storage:Storage,
 pairs:Vec<Pair>,
 budget:Cell<usize>,
 merge_cache:Option<rv_kernel::merge::PackedCache>,
 count:usize,
 pin:[u8;32],initial:bool,
}
impl PackedObjects{
 pub fn open(objects:&File,until:Instant)->io::Result<Self>{
  Self::open_mode(objects,until,false)
 }
 pub fn open_initial(objects:&File,until:Instant)->io::Result<Self>{
  Self::open_mode(objects,until,true)
 }
 fn open_mode(objects:&File,until:Instant,initial:bool)->io::Result<Self>{
  let mid=files::mount(objects)?;
  let storage=capture(objects,mid,until,initial)?;
  let pin=fingerprint(storage.root,&storage.stamps)?;
  let mut cat=Self{mid,storage,pairs:Vec::new(),budget:Cell::new(REPLAY_BYTES),merge_cache:None,count:0,pin,initial};
  for (key,parts) in &cat.storage.paths{
   let (idx,iw)=parts.idx.as_ref().ok_or_else(bad)?;
   let (pack,pw)=parts.pack.as_ref().ok_or_else(bad)?;
   let (idx,idx_now)=files::content(idx,IDX_BYTES,mid)?;
   let (pack,pack_now)=files::content(pack,PACK_BYTES,mid)?;
   if &idx_now!=iw||&pack_now!=pw||pack.len()<32||core::hex(&pack[pack.len()-20..])!=*key{return Err(bad());}
   let mut frame=Vec::with_capacity(12+idx.len()+pack.len());
   frame.extend_from_slice(b"RPO1");
   frame.extend_from_slice(&(idx.len() as u32).to_be_bytes());
   frame.extend_from_slice(&(pack.len() as u32).to_be_bytes());
   frame.extend_from_slice(&idx);frame.extend_from_slice(&pack);
   let out=cat.call(&frame,"list",None,2+MAX_NAMES*20,until)?;
   if out.get(..2)!=Some(&[b'+',0])||(out.len()-2)%20!=0{return Err(bad());}
   let mut names=Vec::<Oid>::new();
   for chunk in out[2..].chunks_exact(20){
    let next=chunk.try_into().map_err(|_|bad())?;
    if next==[0;20]||names.last().is_some_and(|prev|prev>=&next){return Err(bad());}
    names.push(next);
   }
   cat.count+=names.len();
   if cat.count>MAX_NAMES{return Err(bad());}
   cat.pairs.push(Pair{frame,names});
  }
  cat.verify_live(objects,until)?;
  Ok(cat)
 }
 fn call(&self,frame:&[u8],verb:&str,id:Option<&Oid>,limit:usize,until:Instant)->io::Result<Vec<u8>>{
  self.budget.set(self.budget.get().checked_sub(frame.len()).ok_or_else(bad)?);
  core::pair(frame,verb,id,limit,until)
 }
 pub(crate) fn retain_merge_reads(&mut self){self.merge_cache=Some(Default::default());}
 pub fn count(&self)->usize{self.count}
 pub(crate) fn contains(&self,id:&Oid)->bool{
  self.pairs.iter().any(|p|p.names.binary_search(id).is_ok())
 }
 pub fn stored_bytes(&self)->u64{self.storage.bytes}
 pub fn pin(&self)->[u8;32]{self.pin}
 pub fn verify_live(&self,objects:&File,until:Instant)->io::Result<()>{
  let live=capture(objects,self.mid,until,self.initial)?;
  if live.root!=self.storage.root||live.stamps!=self.storage.stamps||live.bytes!=self.storage.bytes{return Err(bad());}
  Ok(())
 }
 pub fn object(&self,id:&Oid,kind:&[u8],until:Instant)->io::Result<Vec<u8>>{
  let backing=self.pairs.iter().find(|p|p.names.binary_search(id).is_ok()).ok_or_else(bad)?;
  let want=match kind{b"commit"=>1,b"tree"=>2,b"blob"=>3,_=>return Err(bad())};
  core::time(until)?;
  if let Some(raw)=self.merge_cache.as_ref().and_then(|cache|cache.get(*id,want)){return Ok(raw);}
  let mut out=self.call(&backing.frame,"get",Some(id),body_limit(kind)+2,until)?;
  if out.get(..2)!=Some(&[b'+',want]){return Err(bad());}
  let raw=out.split_off(2);
  if let Some(cache)=&self.merge_cache{cache.remember(*id,want,&raw);}
  Ok(raw)
 }
}
