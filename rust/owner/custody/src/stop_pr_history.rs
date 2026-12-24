// SPDX-License-Identifier: MIT
//! A historical terminal PR is not inferred from tip equality. Require a
//! unique exact RPP1 report plus matching finalized SQL row and source/target
//! tips from chronological replay of all receipts. No recovery or writes.
use crate::{files::bad,pr_sql::Row,Oid};
use std::{collections::{BTreeMap,BTreeSet},io};
#[derive(Clone,Debug,PartialEq,Eq)]
struct Verified {
 attempt:String,source:String,target:String,from:Oid,base:Oid,merged_by:String,
}
#[derive(Default,Debug,PartialEq,Eq)]
pub(crate) struct History{numbers:BTreeMap<u32,Verified>,attempts:BTreeSet<String>}
impl History{
 pub(crate) fn len(&self)->usize{self.numbers.len()}
 pub(crate) fn published(&mut self,number:u32,attempt:&str,branch:&str,old:Option<Oid>,new:Oid,terminal:Option<u8>,row:&Row,prior:&BTreeMap<String,Oid>)->io::Result<()>{
  let author=row.merged_by.as_ref().filter(|s|!s.is_empty()).ok_or_else(bad)?;
  if terminal!=Some(b'p')||number==0||attempt.len()!=22||!attempt.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'))||
    row.source==row.target||row.target!=branch||row.from!=new||Some(row.base)!=old||row.status!="merged"||row.merged!=Some(new)||
    old==Some(new)||new==[0;20]||old==Some([0;20])||
    prior.get(&row.source).copied()!=Some(new)||prior.get(branch).copied()!=old||
    self.numbers.contains_key(&number)||self.attempts.contains(attempt){return Err(bad());}
  self.numbers.insert(number,Verified{attempt:attempt.to_owned(),source:row.source.clone(),target:row.target.clone(),from:row.from,base:row.base,merged_by:author.clone()});
  self.attempts.insert(attempt.to_owned());Ok(())
 }
}
#[cfg(test)]
mod tests{
 use super::*;
 fn row()->Row{Row{source:"topic".into(),target:"main".into(),from:[2;20],base:[1;20],status:"merged".into(),merged:Some([2;20]),merged_by:Some("owner".into())}}
 fn prior()->BTreeMap<String,Oid>{BTreeMap::from([("topic".into(),[2;20]),("main".into(),[1;20])])}
 const ATTEMPT:&str="abcdefghijklmnopqrstuv";
 fn record(h:&mut History,n:u32,a:&str,r:&Row,terminal:Option<u8>,p:&BTreeMap<String,Oid>)->io::Result<()>{h.published(n,a,"main",Some([1;20]),[2;20],terminal,r,p)}
 #[test]fn exact_completed_publication_and_unique_attempt(){
  let mut h=History::default();assert!(record(&mut h,1,ATTEMPT,&row(),Some(b'p'),&prior()).is_ok());
  assert!(record(&mut h,2,ATTEMPT,&row(),Some(b'p'),&prior()).is_err());
  assert!(record(&mut h,1,"bcdefghijklmnopqrstuvw",&row(),Some(b'p'),&prior()).is_err());assert_eq!(h.len(),1);
 }
 #[test]fn refuses_missing_or_aborted_terminal(){
  for t in [None,Some(b'a')]{assert!(record(&mut History::default(),1,ATTEMPT,&row(),t,&prior()).is_err());}
 }
 #[test]fn refuses_wrong_rows_and_source_history(){
  let mut wrong=row();wrong.source="main".into();
  let mut stale=row();stale.from=[3;20];
  let mut base=row();base.base=[3;20];
  let mut status=row();status.status="open".into();
  let mut merged=row();merged.merged=None;
  let mut author=row();author.merged_by=Some("".into());
  let mut target=row();target.target="other".into();
  for r in [wrong,stale,base,status,merged,author,target]{assert!(record(&mut History::default(),1,ATTEMPT,&r,Some(b'p'),&prior()).is_err());}
  let mut p=prior();p.insert("topic".into(),[3;20]);assert!(record(&mut History::default(),1,ATTEMPT,&row(),Some(b'p'),&p).is_err());
 }
}
