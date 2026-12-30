// SPDX-License-Identifier: MIT
//! Capture anchored immutable PACK/IDX pairs and bind their identities to
//! ordinary Git publication and recovery. The native kernel checks objects.
use crate::{core,files::{self,bad,Id,Stamp},sha256,Oid};
use std::{cell::Cell,collections::BTreeMap,fs::File,io,time::Instant};

use rv_kernel::{ordinary_limits::{
 body_limit, INCOMING_PACK as PACK_BYTES, PACK_INDEX as IDX_BYTES,
 PACK_AUX_BYTES as META_BYTES, PACK_PAIRS as MAX_PAIRS,
 PACK_PAIRS_BYTES as TOTAL_PAIR_BYTES, STORED_OBJECTS as MAX_NAMES,
 PACK_READ_WORK,
}, pack_reader::VerifiedPack};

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
/// Local, bounded operation snapshot. Object lookups are for a verified
/// source graph, not a user-facing arbitrary object endpoint.
pub struct PackedObjects{
 mid:u64,
 storage:Storage,
 pairs:Vec<VerifiedPack>,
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
  let mut cat=Self{mid,storage,pairs:Vec::new(),budget:Cell::new(PACK_READ_WORK),merge_cache:None,count:0,pin,initial};
  for (key,parts) in &cat.storage.paths{
   let (idx,iw)=parts.idx.as_ref().ok_or_else(bad)?;
   let (pack,pw)=parts.pack.as_ref().ok_or_else(bad)?;
   let (idx,idx_now)=files::content(idx,IDX_BYTES,mid)?;
   let (pack,pack_now)=files::content(pack,PACK_BYTES,mid)?;
   if &idx_now!=iw||&pack_now!=pw||pack.len()<32||core::hex(&pack[pack.len()-20..])!=*key{return Err(bad());}
   let pair=VerifiedPack::open(idx,pack).ok_or_else(bad)?;
   cat.count+=pair.count();
   if cat.count>MAX_NAMES{return Err(bad());}
   cat.pairs.push(pair);
  }
  cat.verify_live(objects,until)?;
  Ok(cat)
 }
 pub(crate) fn retain_merge_reads(&mut self){self.merge_cache=Some(Default::default());}
 pub fn count(&self)->usize{self.count}
 pub(crate) fn contains(&self,id:&Oid)->bool{
  self.pairs.iter().any(|p|p.contains(id))
 }
 pub fn stored_bytes(&self)->u64{self.storage.bytes}
 pub fn pin(&self)->[u8;32]{self.pin}
 pub fn verify_live(&self,objects:&File,until:Instant)->io::Result<()>{
  let live=capture(objects,self.mid,until,self.initial)?;
  if live.root!=self.storage.root||live.stamps!=self.storage.stamps||live.bytes!=self.storage.bytes{return Err(bad());}
  Ok(())
 }
 pub fn object(&self,id:&Oid,kind:&[u8],until:Instant)->io::Result<Vec<u8>>{
  let backing=self.pairs.iter().find(|p|p.contains(id)).ok_or_else(bad)?;
  let want=match kind{b"commit"=>1,b"tree"=>2,b"blob"=>3,_=>return Err(bad())};
  core::time(until)?;
  if let Some(raw)=self.merge_cache.as_ref().and_then(|cache|cache.get(*id,want)){return Ok(raw);}
  let (actual,raw)=backing.read(id,&self.budget).ok_or_else(bad)?;
  if actual!=want||raw.len()>body_limit(kind){return Err(bad());}
  core::time(until)?;
  if let Some(cache)=&self.merge_cache{cache.remember(*id,want,&raw);}
  Ok(raw)
 }
}
