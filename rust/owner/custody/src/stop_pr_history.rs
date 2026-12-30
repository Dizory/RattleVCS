// SPDX-License-Identifier: MIT
//! A historical terminal PR is not inferred from tip equality. Require a
//! unique exact RPP report plus matching SQL row and source/target tips
//! from chronological replay. A prior resolution can advance the source
//! without changing the opening pair in that row.
use crate::{files::bad,ledger::ResolutionReceipt,pr_sql::Row,Oid};
use std::{collections::{BTreeMap,BTreeSet},io};
#[derive(Clone,Debug,PartialEq,Eq)]
struct Verified {
 attempt:String,source:String,target:String,from:Oid,base:Oid,result:Oid,merged_by:String,
}
#[derive(Default,Debug,PartialEq,Eq)]
pub(crate) struct History{numbers:BTreeMap<u32,Verified>,attempts:BTreeSet<String>,resolutions:BTreeMap<u32,ResolutionReceipt>}
impl History{
 pub(crate) fn len(&self)->usize{self.numbers.len()}
 pub(crate) fn is_resolved(&self,number:u32)->bool{self.resolutions.contains_key(&number)}
 pub(crate) fn resolution(&mut self,receipt:ResolutionReceipt,terminal:Option<u8>,row:&Row,prior:&BTreeMap<String,Oid>)->io::Result<()>{
  let number=receipt.txn.number;
  if !receipt.matches(row)||prior.get(&row.source)!=Some(&row.from)||prior.get(&row.target)!=Some(&row.base)||
     !matches!(row.status.as_str(),"open"|"closed"|"merged")||self.numbers.contains_key(&number)||
     self.resolutions.contains_key(&number)||![Some(b'p'),Some(b'a')].contains(&terminal){return Err(bad());}
  if terminal==Some(b'p'){self.resolutions.insert(number,receipt);}
  Ok(())
 }
 // The ledger has already checked the immutable opening pair and the exact
 // revision against its successful prefix. Cross-check the reconstructed live
 // tips and uniqueness here, including when a later attempt merged the PR.
 pub(crate) fn versioned_resolution(&self,receipt:&ResolutionReceipt,terminal:Option<u8>,row:&Row,prior:&BTreeMap<String,Oid>)->io::Result<()>{
  if prior.get(&row.source)!=Some(&receipt.from)||prior.get(&row.target)!=Some(&receipt.txn.base)||
     self.numbers.contains_key(&receipt.txn.number)||!matches!(terminal,Some(b'p'|b'a')){return Err(bad());}
  Ok(())
 }
 pub(crate) fn versioned_merge(&mut self,txn:&crate::ledger::PrTxn,branch:&str,old:Oid,source:Oid,new:Oid,
                              terminal:Option<u8>,row:&Row,prior:&BTreeMap<String,Oid>)->io::Result<()>{
  if prior.get(&row.source)!=Some(&source)||prior.get(branch)!=Some(&old)||
     self.numbers.contains_key(&txn.number)||self.attempts.contains(&txn.attempt){return Err(bad());}
  match terminal{
   Some(b'a')=>{self.attempts.insert(txn.attempt.clone());Ok(())},
   Some(b'p')=>self.record(txn.number,&txn.attempt,new,row),
   _=>Err(bad()),
  }
 }
 fn reviewed_source(&self,number:u32,row:&Row)->io::Result<Oid>{
  match self.resolutions.get(&number){
   Some(receipt) if receipt.txn.action==crate::browser_pr::SourceAction::Resolve&&receipt.matches(row)=>Ok(receipt.value),
   Some(_)=>Err(bad()),
   None=>Ok(row.from),
  }
 }
 // Only a proved reviewed publication cancellation can reach here. The inspector already
 // requires zero pending/blocked intents and event gates in the whole DB.
 // The PR may since have been retried, with a different attempt id.
 pub(crate) fn cancelled(&mut self,txn:&crate::ledger::PrTxn,branch:&str,old:Oid,source:Oid,row:&Row,prior:&BTreeMap<String,Oid>)->io::Result<()>{
  if txn.method.generated()==self.is_resolved(txn.number)||row.source==row.target||row.target!=branch||row.base!=old||self.reviewed_source(txn.number,row)?!=source||
    prior.get(&row.source)!=Some(&source)||prior.get(branch)!=Some(&old)||
    self.numbers.contains_key(&txn.number)||!self.attempts.insert(txn.attempt.clone()){return Err(bad());}
  Ok(())
 }
 pub(crate) fn published(&mut self,number:u32,attempt:&str,branch:&str,old:Option<Oid>,source:Oid,new:Oid,terminal:Option<u8>,row:&Row,prior:&BTreeMap<String,Oid>)->io::Result<()>{
  if terminal!=Some(b'p')||number==0||attempt.len()!=22||!attempt.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'))||
    row.source==row.target||row.target!=branch||self.reviewed_source(number,row)?!=source||Some(row.base)!=old||row.status!="merged"||row.merged!=Some(new)||
    (self.is_resolved(number)&&new!=source)||old==Some(new)||old==Some(source)||source==[0;20]||new==[0;20]||old==Some([0;20])||
    prior.get(&row.source).copied()!=Some(source)||prior.get(branch).copied()!=old||
    self.numbers.contains_key(&number)||self.attempts.contains(attempt){return Err(bad());}
  self.record(number,attempt,new,row)
 }
 fn record(&mut self,number:u32,attempt:&str,new:Oid,row:&Row)->io::Result<()>{
  let author=row.merged_by.as_ref().filter(|s|!s.is_empty()).ok_or_else(bad)?;
  if row.status!="merged"||row.merged!=Some(new){return Err(bad());}
  self.numbers.insert(number,Verified{attempt:attempt.to_owned(),source:row.source.clone(),target:row.target.clone(),from:row.from,base:row.base,result:new,merged_by:author.clone()});
  self.attempts.insert(attempt.to_owned());Ok(())
 }
}
#[cfg(test)]
mod tests{
 use super::*;
 fn row()->Row{Row{source:"topic".into(),target:"main".into(),from:[2;20],base:[1;20],status:"merged".into(),merged:Some([2;20]),merged_by:Some("owner".into())}}
 fn prior()->BTreeMap<String,Oid>{BTreeMap::from([("topic".into(),[2;20]),("main".into(),[1;20])])}
 const ATTEMPT:&str="abcdefghijklmnopqrstuv";
 fn record(h:&mut History,n:u32,a:&str,r:&Row,terminal:Option<u8>,p:&BTreeMap<String,Oid>)->io::Result<()>{h.published(n,a,"main",Some([1;20]),[2;20],[2;20],terminal,r,p)}
 #[test]fn a_merge_commit_is_distinct_from_both_reviewed_tips(){
  let mut h=History::default();
  let mut r=row();r.merged=Some([3;20]);
  let mut txn=crate::ledger::PrTxn{number:1,attempt:ATTEMPT.into(),method:crate::ledger::PrMergeKind::ThreeWay,revision:None};
  h.cancelled(&txn,"main",[1;20],[2;20],&r,&prior()).unwrap();
  assert_eq!(h.len(),0);
  assert!(h.cancelled(&txn,"main",[1;20],[2;20],&r,&prior()).is_err());
  txn.attempt="bcdefghijklmnopqrstuvw".into();
  assert!(h.published(1,&txn.attempt,"main",Some([1;20]),[3;20],[3;20],Some(b'p'),&r,&prior()).is_err());
  h.published(1,&txn.attempt,"main",Some([1;20]),[2;20],[3;20],Some(b'p'),&r,&prior()).unwrap();
  assert_eq!(h.len(),1);
 }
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
 #[test]fn resolution_requires_chronological_receipt_and_keeps_the_reviewed_pair(){
  let mut h=History::default();
  let mut r=row();r.merged=Some([3;20]);
  let receipt=ResolutionReceipt{txn:crate::ledger::ResolutionTxn{action:crate::browser_pr::SourceAction::Resolve,number:1,base:[1;20],revision:None},branch:"topic".into(),from:[2;20],value:[3;20]};
  let mut advanced=prior();
  advanced.insert("topic".into(),[3;20]);
  assert!(h.published(1,ATTEMPT,"main",Some([1;20]),[3;20],[3;20],Some(b'p'),&r,&advanced).is_err());
  assert!(h.resolution(receipt.clone(),Some(b'p'),&r,&advanced).is_err());
  h.resolution(receipt.clone(),Some(b'a'),&r,&prior()).unwrap();
  assert!(!h.is_resolved(1));
  h.resolution(receipt.clone(),Some(b'p'),&r,&prior()).unwrap();
  assert!(h.resolution(receipt,Some(b'p'),&r,&prior()).is_err());
  assert_eq!(h.len(),0);
  assert!(h.published(1,ATTEMPT,"main",Some([1;20]),[3;20],[3;20],Some(b'p'),&r,&prior()).is_err());
  let cancelled=crate::ledger::PrTxn{number:1,attempt:"bcdefghijklmnopqrstuvw".into(),method:crate::ledger::PrMergeKind::FastForward,revision:None};
  h.cancelled(&cancelled,"main",[1;20],[3;20],&r,&advanced).unwrap();
  h.published(1,ATTEMPT,"main",Some([1;20]),[3;20],[3;20],Some(b'p'),&r,&advanced).unwrap();
  assert_eq!(h.len(),1);
 }
 #[test]fn clean_update_requires_a_new_review_for_the_final_merge(){
  let mut h=History::default();
  let mut row=row();row.merged=Some([3;20]);
  let receipt=ResolutionReceipt{
   txn:crate::ledger::ResolutionTxn{action:crate::browser_pr::SourceAction::Update,number:1,base:[1;20],revision:None},
   branch:"topic".into(),from:[2;20],value:[3;20]
  };
  h.resolution(receipt,Some(b'p'),&row,&prior()).unwrap();
  let mut advanced=prior();
  advanced.insert("topic".into(),[3;20]);
  assert!(h.published(1,ATTEMPT,"main",Some([1;20]),[3;20],[3;20],Some(b'p'),&row,&advanced).is_err());
  let txn=crate::ledger::PrTxn{number:1,attempt:ATTEMPT.into(),method:crate::ledger::PrMergeKind::FastForward,revision:Some(1)};
  h.versioned_merge(&txn,"main",[1;20],[3;20],[3;20],Some(b'p'),&row,&advanced).unwrap();
  assert_eq!(h.len(),1);
 }
 #[test]fn versioned_cancel_can_be_followed_by_a_new_attempt_at_updated_tips(){
  let mut h=History::default();
  let mut r=row();
  r.merged=Some([5;20]);
  let mut txn=crate::ledger::PrTxn{number:1,attempt:ATTEMPT.into(),method:crate::ledger::PrMergeKind::FastForward,revision:Some(2)};
  let before=BTreeMap::from([("topic".into(),[3;20]),("main".into(),[4;20])]);
  h.versioned_merge(&txn,"main",[4;20],[3;20],[3;20],Some(b'a'),&r,&before).unwrap();
  assert!(h.versioned_merge(&txn,"main",[4;20],[3;20],[3;20],Some(b'a'),&r,&before).is_err());
  let mut after=before.clone();
  after.insert("topic".into(),[5;20]);
  txn.attempt="bcdefghijklmnopqrstuvw".into();
  txn.revision=Some(3);
  assert!(h.versioned_merge(&txn,"main",[4;20],[5;20],[5;20],Some(b'p'),&r,&before).is_err());
  h.versioned_merge(&txn,"main",[4;20],[5;20],[5;20],Some(b'p'),&r,&after).unwrap();
  assert_eq!(h.len(),1);
 }

}
