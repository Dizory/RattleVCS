// SPDX-License-Identifier: MIT
//! Transport for the unchanged Rattle branch predicate.
use crate::{core,branch_rule,files::bad};
use std::{io,time::Instant};

pub struct Policy;
impl Policy {
 pub fn open()->io::Result<Self>{Ok(Self)}
 fn ask(&self,op:u8,groups:&[&[&str]],until:Instant)->io::Result<bool>{
  let mut raw=b"RBP1".to_vec();raw.push(op);
  for group in groups {
   raw.extend_from_slice(&u16::try_from(group.len()).map_err(|_|bad())?.to_be_bytes());
   for name in *group {
    if name.len()>192{return Err(bad());}
    raw.extend_from_slice(&(name.len() as u16).to_be_bytes());
    raw.extend_from_slice(name.as_bytes());
   }
  }
  if raw.len()>272*1024{return Err(bad());}
  core::time(until)?;
  match branch_rule::decide(&raw).ok_or_else(bad)?.as_slice(){
   b"RBP1\x01"=>Ok(true),
   b"RBP1\x00"=>Ok(false),
   _=>Err(bad()),
  }
 }
 pub fn good(&self,name:&str,until:Instant)->io::Result<bool>{
  self.ask(b'V',&[&[name]],until)
 }
 pub fn inventory(&self,refs:&[&str],dirs:&[&str],until:Instant)->io::Result<bool>{
  if refs.len()>128||dirs.len()>1280{return Err(bad());}
  self.ask(b'I',&[refs,dirs],until)
 }
}
