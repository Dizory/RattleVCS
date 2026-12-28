// SPDX-License-Identifier: MIT
//! Same-repo read snapshot. Rattle PACK/IDX body/delta/identity is imported
//! byte for byte from the existing RPO1 decoder; no system Git or process.
use super::{Repo,dir_at,file_at,hex,mount,owner,read};
use crate::{hex_id,pack};
use std::{cell::Cell,fs::{self,File},os::{fd::AsRawFd,unix::fs::MetadataExt},time::Instant};

const MAX_PAIRS:usize=4;
const MAX_NAMES:usize=512;
const PAIRS:usize=2*1024*1024;
const AUX:usize=512*1024;
const REPLAY:usize=32*1024*1024;

#[derive(Clone,Copy,PartialEq,Eq)]
struct Stamp{dev:u64,ino:u64,size:u64,mode:u32,ct:i64,ctn:i64,mt:i64,mtn:i64}
fn id(f:&File,mid:u64,dir:bool)->Option<Stamp>{
 let m=owner(f,mid)?;
 if m.is_dir()!=dir{return None}
 Some(Stamp{dev:m.dev(),ino:m.ino(),size:m.len(),mode:m.mode(),ct:m.ctime(),ctn:m.ctime_nsec(),mt:m.mtime(),mtn:m.mtime_nsec()})
}
type Checked=Vec<(String,Stamp)>;
#[derive(Default)]
struct Mat{stem:String,idx:Vec<u8>,pack:Vec<u8>,names:Vec<u8>}
type View=(Checked,Vec<Mat>);
fn dir_names(d:&File,cap:usize,until:Instant)->Option<Vec<String>>{
 let mut out=Vec::new();
 for row in fs::read_dir(format!("/proc/self/fd/{}/.",d.as_raw_fd())).ok()?{
  if Instant::now()>=until||out.len()>=cap{return None}
  out.push(row.ok()?.file_name().into_string().ok()?);
 }
 out.sort_unstable();Some(out)
}
fn scan(repo:&Repo,until:Instant,load:bool)->Option<View>{
 let object=&repo.objects;let mid=repo.mid;
 if mount(object)?!=mid{return None}
 let info=dir_at(object,"info",mid)?;let packed=dir_at(object,"pack",mid)?;
 let start=id(object,mid,true)?;let info_stamp=id(&info,mid,true)?;let pack_stamp=id(&packed,mid,true)?;
 let mut marks=vec![("objects".to_string(),start),("info".to_string(),info_stamp),("pack".to_string(),pack_stamp)];
 let mut aux=0usize;let mut bytes=0usize;
 for name in dir_names(&info,2,until)?{
  if name!="packs"&&name!="commit-graph"{return None}
  let f=file_at(&info,&name).ok()?;let s=id(&f,mid,false)?;
  aux=aux.checked_add(usize::try_from(s.size).ok()?)?;
  if aux>AUX{return None}
  marks.push((format!("info/{}",name),s));
 }
 let mut out:Vec<Mat>=Vec::new();
 let mut stem_names:Vec<(String,u8)>=Vec::new();
 for name in dir_names(&packed,MAX_PAIRS*6,until)?{
  let (stem,suffix)=name.split_once('.')?;
  if !hex_id(stem.strip_prefix("pack-")?.as_bytes()){return None}
  let (cap,slot)=match suffix{
   "idx"=>(pack::MAX_IDX,1),"pack"=>(pack::MAX_PACK,2),
   "bitmap"|"rev"|"mtimes"|"keep"=>(AUX,0),_=>return None,
  };
  let f=file_at(&packed,&name).ok()?;let s=id(&f,mid,false)?;
  let size=usize::try_from(s.size).ok()?;
  if size>cap{return None}
  let at=if let Some(k)=stem_names.iter().position(|r|r.0==stem){k}else{
   if stem_names.len()>=MAX_PAIRS{return None}
   stem_names.push((stem.to_string(),0));
   if load{out.push(Mat{stem:stem.to_string(),..Mat::default()});}
   stem_names.len()-1
  };
  if slot==0{aux=aux.checked_add(size)?;if aux>AUX{return None}}
  else{
   bytes=bytes.checked_add(size)?;if bytes>PAIRS||stem_names[at].1&slot!=0{return None}
   stem_names[at].1|=slot;
   if load{
    let data=read(&f,cap,mid)?;
    if id(&f,mid,false)?!=s{return None}
    if slot==1{out[at].idx=data}else{out[at].pack=data}
   }
  }
  marks.push((format!("pack/{}",name),s));
 }
 if stem_names.iter().any(|r|r.1!=3)||Instant::now()>=until{return None}
 if start!=id(object,mid,true)?||info_stamp!=id(&dir_at(object,"info",mid)?,mid,true)?
  ||pack_stamp!=id(&dir_at(object,"pack",mid)?,mid,true)?{return None}
 Some((marks,out))
}

pub struct Catalogue{marks:Checked,rows:Vec<Mat>,work:Cell<usize>,merge_cache:Option<rv_kernel::merge::PackedCache>}
impl Catalogue{
 pub fn load(repo:&Repo,until:Instant)->Option<Self>{
  let (marks,mut rows)=scan(repo,until,true)?;
  let mut work=REPLAY;let mut names=0usize;
  for row in &mut rows{
   if Instant::now()>=until||row.pack.len()<32||
     hex(&row.pack[row.pack.len()-20..])!=row.stem.strip_prefix("pack-")?{return None}
   work=work.checked_sub(row.idx.len()+row.pack.len())?;
   let ids=pack::names(&row.idx,&row.pack)?;
   if ids.len()%20!=0{return None}
   names=names.checked_add(ids.len()/20)?;
   if names>MAX_NAMES{return None}
   row.names=ids;
  }
  let image=Self{marks,rows,work:Cell::new(work),merge_cache:None};
  if !image.still(repo,until){return None}
  Some(image)
 }
 pub(crate) fn retain_merge_reads(&mut self){self.merge_cache=Some(Default::default());}
 pub(super) fn stored(&self)->(usize,usize){
  self.rows.iter().fold((0,0),|(count,bytes),r|(count+r.names.len()/20,bytes+r.idx.len()+r.pack.len()))
 }
 pub fn still(&self,repo:&Repo,until:Instant)->bool{
  scan(repo,until,false).is_some_and(|(marks,_)|marks==self.marks)
 }
 // No external OID endpoint: callers derive these 40-hex strings only
 // from the authorized ref, verified commit parents, or verified trees.
 pub(super) fn object(&self,id:&str,kind:&[u8],until:Instant)->Option<Vec<u8>>{
  if !hex_id(id.as_bytes())||Instant::now()>=until{return None}
  let nib=|b:u8|if b.is_ascii_digit(){b-b'0'}else{b-b'a'+10};
  let mut name=[0u8;20];
  for (i,p) in id.as_bytes().chunks_exact(2).enumerate(){name[i]=(nib(p[0])<<4)|nib(p[1]);}
  let want=if kind==b"commit"{1}else if kind==b"tree"{2}else if kind==b"blob"{3}else{return None};
  if let Some(raw)=self.merge_cache.as_ref().and_then(|cache|cache.get(name,want)){return Some(raw);}
  for row in &self.rows{
   // Catalogue is sorted by Git OID. No decode for an unrelated pair.
   let mut lo=0;let mut hi=row.names.len()/20;
   while lo<hi{
    let mid=lo+(hi-lo)/2;
    if row.names[mid*20..(mid+1)*20]<name[..]{lo=mid+1}else{hi=mid}
   }
   if row.names.get(lo*20..(lo+1)*20)!=Some(name.as_slice()){continue}
   self.work.set(self.work.get().checked_sub(row.idx.len()+row.pack.len())?);
   let (typ,raw)=pack::read(&row.idx,&row.pack,&name)?;
   if typ!=want||raw.len()>crate::ordinary_limits::body_limit(kind)||Instant::now()>=until{return None}
   if let Some(cache)=&self.merge_cache{cache.remember(name,want,&raw);}
   return Some(raw)
  }
  None
 }
}
