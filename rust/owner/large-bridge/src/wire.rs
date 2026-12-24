// SPDX-License-Identifier: MIT
//! Small stateless upload-pack v0/v1 adapter. No receive-pack entry point.
//! Full reachable pack export even when haves are present; incremental
//! delta negotiation is not claimed. No arbitrary OID authorization.
use crate::{ClassicReadOnly,bad};
use rv_large::{repo::{Snapshot,hex,oid},Oid};
use rv_owner_custody::LargeReadGate;
use std::{collections::{BTreeMap,BTreeSet},fs::File,io,time::Instant};

const CONTROL:usize=256*1024;
fn packet(payload:&[u8])->io::Result<Vec<u8>>{
 if payload.len()+4>65520{return Err(bad());}
 let mut output=format!("{:04x}",payload.len()+4).into_bytes();output.extend_from_slice(payload);Ok(output)
}
fn names(s:&Snapshot)->BTreeMap<String,Oid>{
 let mut out=BTreeMap::new();
 for (key,id) in &s.heads{out.insert(format!("refs/heads/{key}"),*id);}
 for (key,id) in &s.tags{out.insert(format!("refs/tags/{key}"),*id);}
 out
}
pub enum UploadReply{Continue{packet:Vec<u8>},Pack{prefix:Vec<u8>,file:File,size:usize}}
impl ClassicReadOnly{
 pub fn upload_advertisement(&self,gate:&LargeReadGate<'_>,user:&[u8],pat:&[u8],expected:&Snapshot,v1:bool,until:Instant)->io::Result<Vec<u8>>{
  let active=self.advertisement(gate,user,pat,expected,until)?;
  let mut out=packet(b"# service=git-upload-pack\n")?;out.extend_from_slice(b"0000");
  if v1{out.extend(packet(b"version 1\n")?);}
  let caps="ofs-delta symref=HEAD:refs/heads/main agent=rv-native-rust/0.1.0";
  let mut first=true;
  if let Some(tip)=active.heads.get("main"){
   out.extend(packet(format!("{} HEAD\0{caps}\n",hex(tip)).as_bytes())?);
   first=false;
  }
  for (name,id) in names(&active){
   let line=if first{first=false;format!("{} {name}\0{caps}\n",hex(&id))}else{format!("{} {name}\n",hex(&id))};
   out.extend(packet(line.as_bytes())?);
  }
  out.extend_from_slice(b"0000");
  Ok(out)
 }
 /// Expected refs comes from the owner's pinned roster/request capture,
 /// never request JSON. Haves are syntax-validated but not used to pick
 /// object IDs. Only explicitly advertised wants can select graph roots.
 pub fn upload(&self,gate:&LargeReadGate<'_>,user:&[u8],pat:&[u8],expected:&Snapshot,input:&[u8],until:Instant)->io::Result<UploadReply>{
  let (wanted,done)=select(expected,input)?;
  if !done{
   self.advertisement(gate,user,pat,expected,until)?;
   return Ok(UploadReply::Continue{packet:b"0008NAK\n".to_vec()});
  }
  let (file,size)=self.export(gate,user,pat,expected,&wanted,until)?;
  Ok(UploadReply::Pack{prefix:b"0008NAK\n".to_vec(),file,size})
 }
}

fn select(expected:&Snapshot,mut input:&[u8])->io::Result<(Vec<String>,bool)>{
 if input.is_empty()||input.len()>CONTROL{return Err(bad());}
 let choices=names(expected);
 let mut wants=BTreeSet::<String>::new();let mut done=false;let mut passed_flush=false;let mut packets=0usize;
 while !input.is_empty(){
  packets+=1;
  if packets>4096||input.len()<4||done{return Err(bad());}
  let raw=std::str::from_utf8(&input[..4]).map_err(|_|bad())?;
  if !raw.bytes().all(|b|b.is_ascii_hexdigit()){return Err(bad());}
  let count=usize::from_str_radix(raw,16).map_err(|_|bad())?;
  if count==0{input=&input[4..];passed_flush=true;continue}
  if count<4||count>input.len()||count>65520{return Err(bad());}
  let line=&input[4..count];input=&input[count..];
  let line=line.strip_suffix(b"\n").ok_or_else(bad)?;
  if line==b"done" {
   if !passed_flush{return Err(bad());}
   done=true;continue
  }
  if let Some(v)=line.strip_prefix(b"want "){
   if passed_flush||v.len()<40{return Err(bad());}
   let id=oid(&v[..40])?;
   if v.len()>40{
    if !wants.is_empty()||v[40]!=b' '||!v[41..].iter().all(|b|(33..=126).contains(b)||*b==b' '){return Err(bad());}
    for cap in v[41..].split(|b|*b==b' '){
     if cap!=b"ofs-delta"&&!(cap.starts_with(b"agent=")&&cap.len()<=128){return Err(bad());}
    }
   }
   let name=choices.iter().find(|(_,value)|**value==id).map(|(name,_)|name.clone()).ok_or_else(bad)?;
   wants.insert(name);
   if wants.len()>32{return Err(bad());}
  }else if let Some(v)=line.strip_prefix(b"have "){
   if !passed_flush{return Err(bad());}
   oid(v)?;
  }else{return Err(bad());}
 }
 if wants.is_empty()||!passed_flush{return Err(bad());}
 Ok((wants.into_iter().collect(),done))
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn denies_unadvertised_and_accepts_pinned(){
  let snap=Snapshot{heads:BTreeMap::from([("main".to_owned(),[1;20])]),tags:BTreeMap::new()};
  let mut valid=packet(format!("want {} ofs-delta agent=git/2.56.1\n",hex(&[1;20])).as_bytes()).unwrap();
  valid.extend(b"00000009done\n");
  assert_eq!(select(&snap,&valid).unwrap(),(vec!["refs/heads/main".to_owned()],true));
  let mut invalid=packet(format!("want {}\n",hex(&[2;20])).as_bytes()).unwrap();invalid.extend(b"00000009done\n");
  assert!(select(&snap,&invalid).is_err());
  assert!(select(&snap,b"fff").is_err());
 }
}
