// SPDX-License-Identifier: MIT
//! Private prepared source downloads. Archives are deterministic ZIP stored
//! (no compression). Unicode 15.0 NFC+casefold collision keys match the legacy runtime.
use super::{LargeRepo,Snapshot,Graph,Node,graph,metadata,Oid,Stamp};
use crate::{files::bad,stream::{self,Kind},core::time};
use std::{collections::{BTreeMap,BTreeSet}, fs::File,io::{self,Write,Seek},time::Instant};

const RAW:usize=32*1024*1024;
const CONTENT:usize=56*1024*1024;
const ZIP:usize=64*1024*1024;
extern "C"{fn crc32(crc:u64,buf:*const u8,len:u32)->u64;}

pub struct PreparedDownload{
 file:File,size:usize,tip:Oid,dirs:[(u64,u64);4],snap:Snapshot,witnesses:BTreeMap<Oid,Stamp>,until:Instant,
}
impl PreparedDownload{
 pub fn finish(mut self,fresh:&LargeRepo,until:Instant,authorize:impl FnOnce()->bool)->io::Result<(File,usize,Oid)>{
  let until=self.until.min(until);time(until)?;
  if fresh.dir_ids()?!=self.dirs||fresh.snapshot(until)?!=self.snap{return Err(bad());}
  for (id,stamp) in self.witnesses{time(until)?;if Stamp::of(&fresh.lookup(id)?.metadata()?)!=stamp{return Err(bad());}}
  if !authorize(){return Err(io::ErrorKind::PermissionDenied.into());}
  if self.file.metadata()?.len()!=self.size as u64{return Err(bad());}
  self.file.rewind()?;time(until)?;Ok((self.file,self.size,self.tip))
 }
}

fn rows(id:Oid,n:&Node,until:Instant)->io::Result<Vec<(Vec<u8>,Oid,u8)>>{
 if n.kind!=Kind::Tree{return Err(bad());}
 let mut req=vec![b'T'];req.extend(metadata(id,n,until)?);
 let out=rv_kernel::graph_links::packet(&req).ok_or_else(bad)?;
 let count=u32::from_be_bytes(out[1..5].try_into().map_err(|_|bad())?) as usize;
 let mut p=5;let mut result=Vec::new();
 for _ in 0..count {
  let mode=out[p];let len=out[p+1] as usize;p+=2;
  let raw=out[p..p+len].to_vec();p+=len;
  let id=out[p..p+20].try_into().map_err(|_|bad())?;p+=20;
  result.push((raw,id,mode));
 }
 if p!=out.len(){return Err(bad());}Ok(result)
}

fn portable(raw:&[u8])->io::Result<(String,String)>{
 if !rv_kernel::graph_links::name_ok(raw){return Err(bad());}
 let s=std::str::from_utf8(raw).map_err(|_|bad())?;
 if s.ends_with([' ','.'])||s.contains(['<','>',':','"','/','\\','|','?','*'])||s.chars().any(super::unicode::unsafe_category){return Err(bad());}
 let key=super::unicode::portable_key(s);
 let stem=key.split('.').next().unwrap_or("").trim_end_matches(' ');
 let serial=stem.strip_prefix("com").or_else(||stem.strip_prefix("lpt"));
 if matches!(stem,"con"|"prn"|"aux"|"nul"|"clock$"|"conin$"|"conout$")||key=="git~1"||key==".git"||
  serial.is_some_and(|s|s.chars().count()==1&&s.chars().next().is_some_and(|c|c.is_ascii_digit()||matches!(c,'¹'|'²'|'³'))){return Err(bad());}
 Ok((s.to_owned(),key))
}
fn put(w:&mut File,b:&[u8],n:&mut usize,max:usize,until:Instant)->io::Result<()>{
 time(until)?;*n=n.checked_add(b.len()).filter(|&v|v<=max).ok_or_else(bad)?;w.write_all(b)
}
fn u16v(b:&mut Vec<u8>,v:u16){b.extend(v.to_le_bytes());}
fn u32v(b:&mut Vec<u8>,v:u32){b.extend(v.to_le_bytes());}
struct ZipWriter<'a>{
 file:&'a mut File,at:usize,content:usize,files:usize,entries:usize,central:Vec<u8>,until:Instant,
}
impl ZipWriter<'_>{
 fn entry(&mut self,path:&str,id:Oid,mode:u8,graph:&Graph)->io::Result<()>{
  let n=graph.get(&id).ok_or_else(bad)?;
  let is_dir=mode==0;
  let size=if is_dir{0}else{n.size};
  self.entries+=1;self.files+=usize::from(!is_dir);self.content+=size;
  if self.entries>2048||self.files>1024||self.content>CONTENT||path.len()>4094{return Err(bad());}
  let name=if is_dir{format!("{path}/")}else{path.to_owned()};
  let mut crc=0u64;
  if !is_dir{
   if n.kind!=Kind::Blob{return Err(bad());}
   if stream::inspect(&n.file,id,Kind::Blob,self.until,|b|{crc=unsafe{crc32(crc,b.as_ptr(),b.len() as u32)};Ok(())})?!=size{return Err(bad());}
  }
  let offset=self.at as u32;
  let mut body=Vec::new();
  u32v(&mut body,0x04034b50);u16v(&mut body,20);u16v(&mut body,0x800);
  u16v(&mut body,0);u16v(&mut body,0);u16v(&mut body,33);
  u32v(&mut body,crc as u32);u32v(&mut body,size as u32);u32v(&mut body,size as u32);
  u16v(&mut body,name.len() as u16);u16v(&mut body,0);body.extend(name.as_bytes());
  put(self.file,&body,&mut self.at,ZIP,self.until)?;
  if !is_dir{
   let until=self.until;
   stream::inspect(&n.file,id,Kind::Blob,until,|b|put(self.file,b,&mut self.at,ZIP,until))?;
  }
  let b=&mut self.central;
  u32v(b,0x02014b50);u16v(b,0x0314);u16v(b,20);u16v(b,0x800);u16v(b,0);
  u16v(b,0);u16v(b,33);u32v(b,crc as u32);u32v(b,size as u32);u32v(b,size as u32);
  u16v(b,name.len() as u16);u16v(b,0);u16v(b,0);u16v(b,0);u16v(b,0);
  u32v(b,if is_dir{0o40755u32<<16|0x10}else if mode==2{0o100755u32<<16}else{0o100644u32<<16});u32v(b,offset);
  b.extend(name.as_bytes());if b.len()>10*1024*1024{return Err(bad());}
  Ok(())
 }
 fn walk(&mut self,id:Oid,parent:&str,depth:usize,g:&Graph)->io::Result<()>{
  if depth>=64{return Err(bad());}
  let n=g.get(&id).ok_or_else(bad)?;let mut names=BTreeSet::new();
  for (raw,child,mode) in rows(id,n,self.until)?{
   let (name,key)=portable(&raw)?;
   if !names.insert(key){return Err(bad());}
   let path=if parent.is_empty(){name}else{format!("{parent}/{name}")};
   self.entry(&path,child,mode,g)?;
   if mode==0{self.walk(child,&path,depth+1,g)?;}
  }
  Ok(())
 }
 fn done(mut self)->io::Result<usize>{
  let start=self.at;let size=self.central.len();
  put(self.file,&self.central,&mut self.at,ZIP,self.until)?;
  let mut end=Vec::new();u32v(&mut end,0x06054b50);u16v(&mut end,0);u16v(&mut end,0);
  u16v(&mut end,self.entries as u16);u16v(&mut end,self.entries as u16);
  u32v(&mut end,size as u32);u32v(&mut end,start as u32);u16v(&mut end,0);
  put(self.file,&end,&mut self.at,ZIP,self.until)?;
  Ok(self.at)
 }
}
impl LargeRepo{
 /// Raw blob or ZIP of the exact authorized branch tip; named path only,
 /// no external object selection. Only release through PreparedDownload.
 pub fn prepare_download(&self,branch:&str,tip:Oid,path:Option<&str>,until:Instant)->io::Result<PreparedDownload>{
  if !super::branch(branch)||tip==[0;20]{return Err(bad());}
  stream::disk_budget(self.objects())?;
  let snap=self.snapshot(until)?;
  if snap.heads.get(branch)!=Some(&tip){return Err(bad());}
  let g=graph([tip].into_iter(),self.profile,until,|id|self.lookup(id))?;
  let mut id=g.get(&tip).and_then(|n|n.edges.first()).ok_or_else(bad)?.0;
  let mut file=self.scratch()?;
  let size=if let Some(path)=path{
   if path.is_empty()||path.len()>4094||path.split('/').count()>64{return Err(bad());}
   for p in path.split('/'){
    if !rv_kernel::graph_links::name_ok(p.as_bytes())||p.chars().any(|c|c.is_control()){return Err(bad());}
    let n=g.get(&id).ok_or_else(bad)?;
    id=rows(id,n,until)?.into_iter().find(|r|r.0==p.as_bytes()).ok_or_else(bad)?.1;
   }
   let n=g.get(&id).ok_or_else(bad)?;let mut size=0;
   if n.kind!=Kind::Blob{return Err(bad());}
   if stream::inspect(&n.file,id,Kind::Blob,until,|b|put(&mut file,b,&mut size,RAW,until))?!=size{return Err(bad());}
   size
  }else{
   let mut z=ZipWriter{file:&mut file,at:0,content:0,files:0,entries:0,central:vec![],until};
   z.walk(id,"",0,&g)?;z.done()?
  };
  if self.snapshot(until)?!=snap{return Err(bad());}
  file.rewind()?;
  Ok(PreparedDownload{file,size,tip,dirs:self.dir_ids()?,snap,witnesses:g.into_iter().map(|(id,n)|(id,n.stamp)).collect(),until})
 }
}

#[cfg(test)]
mod portable_tests {
 use super::portable;
 #[test] fn portable_legacy_utf8() {
  for (left,right) in [("Straße","STRASSE"),("Café","Cafe\u{301}"),("K","K"),("각","각"),("Ключ","КЛЮЧ")] {
   assert_eq!(portable(left.as_bytes()).unwrap().1,portable(right.as_bytes()).unwrap().1);
  }
  for s in [".git","GIT~1","COM¹.a","LPT0","conout$","a\u{202e}b","a\u{0085}","bad.","bad ","foo\\bar","a/b",".","..","a:b"] { assert!(portable(s.as_bytes()).is_err(),"{s:?}"); }
  assert!(portable(&[0xff]).is_err());
  assert_eq!(portable("Чертёж.step".as_bytes()).unwrap().0,"Чертёж.step");
 }
}
