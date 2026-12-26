// SPDX-License-Identifier: MIT
//! Host graph wiring only, fed by checked immutable objects from one repo.
//! Existing Rattle D/H/LC/LT/G/W performs decoding, object/link parsing,
//! byte identity, FF relation and export feasibility. No arbitrary input plan.
use crate::{core::{self,Core},files::{self,bad,Stamp},PackedObjects};
use std::collections::{BTreeMap,BTreeSet};
use std::fs::File;
use std::io;
use std::time::Instant;

const COUNT:usize=128;
use rv_kernel::ordinary_limits::{canonical_limit,LOOSE_BYTES as COMPRESSED,METADATA_BYTES as OBJECT};
const TREE_ROWS:usize=64;
const GRAPH:usize=1024*1024;
const STORED_COUNT:usize=512;
const STORED_BYTES:u64=8*1024*1024;
type Id=[u8;20];

#[derive(Clone,Copy,PartialEq,Eq)]
enum Kind{Commit,Tree,Blob}
impl Kind{
 fn wire(self)->&'static [u8]{match self{Self::Commit=>b"commit",Self::Tree=>b"tree",Self::Blob=>b"blob"}}
}
struct Node{raw:Vec<u8>,stamp:Option<Stamp>,parents:Vec<Id>,kind:Kind}
pub struct Proof{seen:BTreeMap<Id,Option<Stamp>>,old:Id,new:Id,storage:[u8;32]}
impl Proof{
 pub fn recheck(&self,objects:&File,mid:u64,old:Id,new:Id,packed:&PackedObjects,deadline:Instant)->io::Result<()>{
  if self.old!=old||self.new!=new||self.storage!=packed.pin(){return Err(bad());}
  packed.verify_live(objects,deadline)?;
  for (id,stamp) in &self.seen{
   core::time(deadline)?;
   let found=loose(objects,mid,*id)?.map(|f|files::owned(&f,false,mid).map(|v|Stamp::of(&v))).transpose()?;
   // A verified packed entry cannot silently acquire a new loose shadow.
   if found!=*stamp{return Err(bad());}
  }
  Ok(())
 }
}
fn width(name:&str,count:usize)->bool{
 name.len()==count&&name.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))
}
fn inventory(objects:&File,mid:u64,packed:&PackedObjects,deadline:Instant)->io::Result<()>{
 packed.verify_live(objects,deadline)?;
 let mut count=packed.count();let mut bytes=packed.stored_bytes();
 if count>STORED_COUNT||bytes>STORED_BYTES{return Err(bad());}
 for prefix in files::list(objects,258)?{
  core::time(deadline)?;
  if prefix=="info"||prefix=="pack"{continue;}
  if !width(&prefix,2){return Err(bad());}
  let dir=files::directory(objects,&prefix,mid)?;
  for leaf in files::list(&dir,STORED_COUNT)?{
   core::time(deadline)?;
   if !width(&leaf,38){return Err(bad());}
   let fd=files::at(&dir,&leaf,files::RD)?;
   let m=files::owned(&fd,false,mid)?;
   if m.len()==0||m.len()>COMPRESSED as u64{return Err(bad());}
   count+=1;bytes+=m.len();
   if count>STORED_COUNT||bytes>STORED_BYTES{return Err(bad());}
  }
 }
 Ok(())
}
fn loose(repo:&File,mid:u64,oid:Id)->io::Result<Option<File>>{
 let name=core::hex(&oid);
 let fan=match files::directory(repo,&name[..2],mid){
  Ok(d)=>d,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e),
 };
 files::optional(&fan,&name[2..])
}
fn get(repo:&File,mid:u64,oid:Id,kind:Kind,core:&Core,packed:&PackedObjects,stop:Instant)->io::Result<(Vec<u8>,Option<Stamp>,usize)>{
 let tag=kind.wire();
 let (raw,stamp)=if let Some(file)=loose(repo,mid,oid)?{
  let (compressed,stamp)=files::content(&file,COMPRESSED,mid)?;
  if compressed.is_empty(){return Err(bad());}
  (core.call(b"D",&compressed,canonical_limit(tag),stop)?,Some(stamp))
 }else{
  let body=packed.object(&oid,tag,stop)?;
  let mut raw=format!("{} {}\0",std::str::from_utf8(tag).map_err(|_|bad())?,body.len()).into_bytes();
  raw.extend_from_slice(&body);
  (raw,None)
 };
 // The RPO1 reader already verifies OIDs; match the shared canonical
 // header/body frame as consumed by the unchanged Rattle graph/writer.
 if raw.len()>canonical_limit(tag)||core.call(b"H",&raw,20,stop)?!=oid{return Err(bad());}
 let nul=raw.iter().take(32).position(|&c|c==0).ok_or_else(bad)?;
 if nul<=tag.len()+1||!raw.starts_with(tag)||raw[tag.len()]!=b' ' {return Err(bad());}
 let digits=&raw[tag.len()+1..nul];
 if digits.len()>8||digits.len()>1&&digits[0]==b'0'||!digits.iter().all(|c|c.is_ascii_digit()){return Err(bad());}
 let size=std::str::from_utf8(digits).map_err(|_|bad())?.parse::<usize>().map_err(|_|bad())?;
 if raw.len()!=nul+1+size{return Err(bad());}
 Ok((raw,stamp,nul+1))
}
fn graph(rows:&BTreeMap<Id,Node>,old:Id,new:Id,guest:&Core,until:Instant)->io::Result<()>{
 let mut seen=BTreeMap::<Id,u16>::new();
 let mut path=BTreeSet::new();
 let mut stack=vec![(new,false)];
 let mut bytes=Vec::new();
 while let Some((id,leave))=stack.pop(){
  core::time(until)?;
  if seen.contains_key(&id){continue;}
  let node=rows.get(&id).ok_or_else(bad)?;
  if node.kind!=Kind::Commit{return Err(bad());}
  if !leave{
   if !path.insert(id){return Err(bad());}
   stack.push((id,true));
   stack.extend(node.parents.iter().rev().map(|x|(*x,false)));
  }else{
   path.remove(&id);
   let mut parents=node.parents.iter().map(|p|seen.get(p).copied().ok_or_else(bad)).collect::<io::Result<Vec<u16>>>()?;
   parents.sort_unstable();
   bytes.push(parents.len().try_into().map_err(|_|bad())?);
   for v in parents{bytes.extend_from_slice(&v.to_be_bytes());}
   seen.insert(id,seen.len() as u16);
  }
  if stack.len()>COUNT*16{return Err(bad());}
 }
 let mut ask=Vec::new();
 for id in [old,new]{ask.extend_from_slice(&seen.get(&id).ok_or_else(bad)?.to_be_bytes());}
 ask.extend_from_slice(&bytes);
 if guest.call(b"G",&ask,1,until)?!=[2]{return Err(bad());}
 Ok(())
}

pub fn check(objects:&File,mid:u64,roots:impl Iterator<Item=Id>,old:Id,new:Id,guest:&Core,packed:&PackedObjects,until:Instant)->io::Result<Proof>{
 if old==new||new==[0;20]{return Err(bad());}
 inventory(objects,mid,packed,until)?;
 let mut stack=roots.map(|tip|(tip,Kind::Commit)).collect::<Vec<_>>();
 if stack.is_empty()||stack.len()>COUNT{return Err(bad());}
 if old!=[0;20]{stack.push((new,Kind::Commit));}
 let mut nodes=BTreeMap::<Id,Node>::new();
 let mut size=4;
 while let Some((id,kind))=stack.pop(){
  core::time(until)?;
  if let Some(present)=nodes.get(&id){
   if present.kind!=kind{return Err(bad());}continue;
  }
  if nodes.len()>=COUNT{return Err(bad());}
  let (raw,stamp,offset)=get(objects,mid,id,kind,guest,packed,until)?;
  size+=4+raw.len();if size>GRAPH{return Err(bad());}
  let mut parents=Vec::new();
  match kind{
   Kind::Commit=>{
    let links=guest.call(b"LC",&raw[offset..],345,until)?;
    if links.len()<25||links[4]>16||links.len()!=25+links[4] as usize*20{return Err(bad());}
    let cursor=u32::from_be_bytes(links[..4].try_into().map_err(|_|bad())?) as usize;
    let tree:Id=links[5..25].try_into().map_err(|_|bad())?;
    if cursor<2||cursor>raw.len()-offset||tree==[0;20]{return Err(bad());}
    stack.push((tree,Kind::Tree));
    for row in links[25..].chunks_exact(20){
     let parent:Id=row.try_into().map_err(|_|bad())?;
     if parent==[0;20]{return Err(bad());}
     parents.push(parent);stack.push((parent,Kind::Commit));
    }
   },
   Kind::Tree=>{
    let rows=guest.call(b"LT",&raw[offset..],OBJECT,until)?;
    if rows.len()<4{return Err(bad());}
    let count=u32::from_be_bytes(rows[..4].try_into().map_err(|_|bad())?) as usize;
    if count>TREE_ROWS{return Err(bad());}
    let mut seen_names=BTreeSet::new();
    let mut at=4;
    for _ in 0..count {
     let head=rows.get(at..at+2).ok_or_else(bad)?;let n=head[1] as usize;
     let mode=match head[0]{0=>Kind::Tree,1|2=>Kind::Blob,_=>return Err(bad())};
     if n==0{return Err(bad());}
     let name=rows.get(at+2..at+2+n).ok_or_else(bad)?;
     if name==b"."||name==b".."||!name.iter().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(b))||
        !seen_names.insert(name){return Err(bad());}
     at+=n+2;
     let child:Id=rows.get(at..at+20).ok_or_else(bad)?.try_into().map_err(|_|bad())?;
     if child==[0;20]{return Err(bad());}
     stack.push((child,mode));
     at+=20;
    }
    if at!=rows.len(){return Err(bad());}
   },
   Kind::Blob=>{},
  }
  if stack.len()>COUNT*16{return Err(bad());}
  nodes.insert(id,Node{raw,stamp,parents,kind});
 }
 if old==[0;20]{
  // Creation imports nothing: the target must already be a commit in
  // the verified ancestry of an advertised local branch.
  if nodes.get(&new).map(|n|n.kind)!=Some(Kind::Commit){return Err(bad());}
 }else{
  graph(&nodes,old,new,guest,until)?;
 }
 // Keep the admitted closure within the already supported clone wire.
 let mut in_pack=(nodes.len() as u32).to_be_bytes().to_vec();
 for node in nodes.values(){
  in_pack.extend_from_slice(&(node.raw.len() as u32).to_be_bytes());
  in_pack.extend_from_slice(&node.raw);
 }
 let wire=guest.call(b"W",&in_pack,2*1024*1024,until)?;
 if wire.len()<32||!wire.starts_with(b"PACK\0\0\0\x02")||
    u32::from_be_bytes(wire[8..12].try_into().map_err(|_|bad())?) as usize!=nodes.len(){return Err(bad());}
 Ok(Proof{seen:nodes.into_iter().map(|(id,n)|(id,n.stamp)).collect(),old,new,storage:packed.pin()})
}
