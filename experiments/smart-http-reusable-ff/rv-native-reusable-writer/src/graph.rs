// SPDX-License-Identifier: MIT
//! Host graph wiring only, fed by checked immutable objects from one repo.
//! Existing Rattle D/H/LC/LT/G/W performs decoding, object/link parsing,
//! byte identity, FF relation and export feasibility. No arbitrary input plan.
use crate::{core::{self,Core},files::{self,bad,Stamp}};
use std::collections::{BTreeMap,BTreeSet};
use std::fs::File;
use std::io;
use std::time::Instant;

const COUNT:usize=128;
const OBJECT:usize=1024*1024;
const GRAPH:usize=1024*1024;
const STORED_COUNT:usize=512;
const STORED_BYTES:u64=8*1024*1024;
type Id=[u8;20];

#[derive(Clone,Copy,PartialEq,Eq)]
enum Kind{Commit,Tree,Blob}
impl Kind{
 fn wire(self)->&'static [u8]{match self{Self::Commit=>b"commit",Self::Tree=>b"tree",Self::Blob=>b"blob"}}
}
struct Node{raw:Vec<u8>,stamp:Stamp,parents:Vec<Id>,kind:Kind}
pub struct Proof{seen:BTreeMap<Id,Stamp>,old:Id,new:Id}
impl Proof{
 pub fn recheck(&self,objects:&File,mid:u64,old:Id,new:Id,deadline:Instant)->io::Result<()>{
  if self.old!=old||self.new!=new{return Err(bad());}
  for (id,stamp) in &self.seen{
   core::time(deadline)?;
   let name=core::hex(id);let fan=files::directory(objects,&name[..2],mid)?;
   let object=files::at(&fan,&name[2..],files::RD)?;
   if Stamp::of(&files::owned(&object,false,mid)?)!=*stamp{return Err(bad());}
  }
  Ok(())
 }
}
fn width(name:&str,count:usize)->bool{
 name.len()==count&&name.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))
}
pub fn inventory(objects:&File,mid:u64,deadline:Instant)->io::Result<()>{
 let mut count=0;let mut bytes=0u64;
 for prefix in files::list(objects,258)?{
  core::time(deadline)?;
  if prefix=="info"||prefix=="pack"{
   let dir=files::directory(objects,&prefix,mid)?;
   if !files::list(&dir,1)?.is_empty(){return Err(bad());}
   continue;
  }
  if !width(&prefix,2){return Err(bad());}
  let dir=files::directory(objects,&prefix,mid)?;
  for leaf in files::list(&dir,STORED_COUNT)?{
   core::time(deadline)?;
   if !width(&leaf,38){return Err(bad());}
   let fd=files::at(&dir,&leaf,files::RD)?;
   let m=files::owned(&fd,false,mid)?;
   if m.len()==0||m.len()>OBJECT as u64{return Err(bad());}
   count+=1;bytes+=m.len();
   if count>STORED_COUNT||bytes>STORED_BYTES{return Err(bad());}
  }
 }
 Ok(())
}

fn get(repo:&File,mid:u64,oid:Id,kind:Kind,core:&Core,stop:Instant)->io::Result<(Vec<u8>,Stamp,usize)>{
 let name=core::hex(&oid);let fan=files::directory(repo,&name[..2],mid)?;
 let (compressed,stamp)=files::get(&fan,&name[2..],OBJECT,mid)?;
 let raw=core.call(b"D",&compressed,OBJECT,stop)?;
 if core.call(b"H",&raw,20,stop)?!=oid{return Err(bad());}
 let nul=raw.iter().position(|&c|c==0).ok_or_else(bad)?;
 let tag=kind.wire();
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

pub fn check(objects:&File,mid:u64,old:Id,new:Id,guest:&Core,until:Instant)->io::Result<Proof>{
 if old==new||old==[0;20]||new==[0;20]{return Err(bad());}
 inventory(objects,mid,until)?;
 let mut stack=vec![(new,Kind::Commit)];
 let mut nodes=BTreeMap::<Id,Node>::new();
 let mut size=4;
 while let Some((id,kind))=stack.pop(){
  core::time(until)?;
  if let Some(present)=nodes.get(&id){
   if present.kind!=kind{return Err(bad());}continue;
  }
  if nodes.len()>=COUNT{return Err(bad());}
  let (raw,stamp,offset)=get(objects,mid,id,kind,guest,until)?;
  size+=4+raw.len();if size>GRAPH{return Err(bad());}
  let mut parents=Vec::new();
  match kind{
   Kind::Commit=>{
    let links=guest.call(b"LC",&raw[offset..],345,until)?;
    if links.len()<25||links[4]>16||links.len()!=25+links[4] as usize*20{return Err(bad());}
    stack.push((links[5..25].try_into().map_err(|_|bad())?,Kind::Tree));
    for row in links[25..].chunks_exact(20){
     let parent:Id=row.try_into().map_err(|_|bad())?;
     parents.push(parent);stack.push((parent,Kind::Commit));
    }
   },
   Kind::Tree=>{
    let rows=guest.call(b"LT",&raw[offset..],GRAPH,until)?;
    if rows.len()<4{return Err(bad());}
    let count=u32::from_be_bytes(rows[..4].try_into().map_err(|_|bad())?) as usize;
    if count>COUNT{return Err(bad());}
    let mut at=4;
    for _ in 0..count {
     let head=rows.get(at..at+2).ok_or_else(bad)?;let n=head[1] as usize;
     let mode=match head[0]{0=>Kind::Tree,1|2=>Kind::Blob,_=>return Err(bad())};
     if n==0{return Err(bad());}
     at+=n+2;
     stack.push((rows.get(at..at+20).ok_or_else(bad)?.try_into().map_err(|_|bad())?,mode));
     at+=20;
    }
    if at!=rows.len(){return Err(bad());}
   },
   Kind::Blob=>{},
  }
  if stack.len()>COUNT*16{return Err(bad());}
  nodes.insert(id,Node{raw,stamp,parents,kind});
 }
 graph(&nodes,old,new,guest,until)?;
 // Keep the admitted closure within the already supported clone wire.
 let mut in_pack=(nodes.len() as u32).to_be_bytes().to_vec();
 for node in nodes.values(){
  in_pack.extend_from_slice(&(node.raw.len() as u32).to_be_bytes());
  in_pack.extend_from_slice(&node.raw);
 }
 let wire=guest.call(b"W",&in_pack,2*1024*1024,until)?;
 if wire.len()<32||!wire.starts_with(b"PACK\0\0\0\x02")||
    u32::from_be_bytes(wire[8..12].try_into().map_err(|_|bad())?) as usize!=nodes.len(){return Err(bad());}
 Ok(Proof{seen:nodes.into_iter().map(|(id,n)|(id,n.stamp)).collect(),old,new})
}
