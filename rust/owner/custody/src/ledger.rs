// SPDX-License-Identifier: MIT
//! Repo/DB/full-branch/parent-inode bound append-only journal. No valid
//! terminal state inferred from tip equality; only a physical inode witness.
use crate::{core::{self,Core},files::{self,bad,Id},policy::Policy,refs::{self,Fixture,Ref,Snapshot},safe_user,Oid,PackedObjects};
use std::{collections::BTreeMap,fs::File,io::{self,Write},time::Instant};

pub const LIMIT:u32=32;
const RECORD:usize=421;
const REF:usize=53;
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum NamedRecovery{
 Ready(BTreeMap<String,Oid>), PreparedNeedsCleanup, Ambiguous, Refused,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct PrTxn{pub number:u32,pub attempt:String,pub three_way:bool}
impl PrTxn{
 fn encode(&self)->io::Result<Vec<u8>>{
  let a=self.attempt.as_bytes();
  if !(1..=2147483647).contains(&self.number)||a.len()!=22||
   !a.iter().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_')){return Err(bad());}
  let mut raw=self.number.to_be_bytes().to_vec();raw.extend_from_slice(a);Ok(raw)
 }
 fn from_bytes(raw:&[u8],three_way:bool)->io::Result<Self>{
  if raw.len()!=26{return Err(bad());}
  let p=Self{number:u32::from_be_bytes(raw[..4].try_into().unwrap()),three_way,
      attempt:std::str::from_utf8(&raw[4..]).map_err(|_|bad())?.to_owned()};
  if p.encode()?.as_slice()!=raw{return Err(bad());}Ok(p)
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct ResolutionTxn{pub number:u32,pub base:Oid}
impl ResolutionTxn{
 fn encode(self)->io::Result<Vec<u8>>{
  if !(1..=2147483647).contains(&self.number)||self.base==[0;20]{return Err(bad());}
  let mut raw=self.number.to_be_bytes().to_vec();
  raw.extend_from_slice(&self.base);
  Ok(raw)
 }
 fn from_bytes(raw:&[u8])->io::Result<Self>{
  if raw.len()!=24{return Err(bad());}
  let txn=Self{number:u32::from_be_bytes(raw[..4].try_into().unwrap()),base:raw[4..].try_into().unwrap()};
  txn.encode()?;
  Ok(txn)
 }
}
#[derive(Clone)]
enum Actor{Git(Vec<u8>),Pr(PrTxn),Resolution(ResolutionTxn)}
#[derive(Clone)]
struct Intent{n:u32,root:Id,db:Id,parent:Id,branch:String,old:Option<Ref>,new:Ref,actor:Actor,packs:[u8;32]}
impl Intent{
 fn bytes(&self)->Vec<u8>{
  let (tag,actor)=match &self.actor{
   Actor::Git(name)=>(b"RPB1",name.clone()),
   Actor::Pr(p)=>(if p.three_way{b"RPP2"}else{b"RPP1"},p.encode().expect("validated durable PR identity")),
   Actor::Resolution(r)=>(b"RPR1",r.encode().expect("validated durable resolution identity")),
  };
  let mut body=tag.to_vec();
  body.extend_from_slice(&self.n.to_be_bytes());
  for i in [self.root,self.db,self.parent]{body.extend_from_slice(&i.0.to_be_bytes());body.extend_from_slice(&i.1.to_be_bytes());}
  encode_ref(&mut body,self.old);
  encode_ref(&mut body,Some(self.new));
  body.push(actor.len() as u8);body.extend_from_slice(&actor);body.resize(195,0);
  body.extend_from_slice(&(self.branch.len() as u16).to_be_bytes());
  body.extend_from_slice(self.branch.as_bytes());body.resize(389,0);
  body.extend_from_slice(&self.packs);
  body
 }
 fn read(bytes:&[u8])->io::Result<Self>{
  if bytes.len()!=RECORD||!matches!(&bytes[..4],b"RPB1"|b"RPP1"|b"RPP2"|b"RPR1"){return Err(bad());}
  let pr=bytes.starts_with(b"RPP");
  let n=u32::from_be_bytes(bytes[4..8].try_into().unwrap());
  let root=id(&bytes[8..24]);let db=id(&bytes[24..40]);let parent=id(&bytes[40..56]);
  let old=decode_ref(&bytes[56..109])?;
  let new=decode_ref(&bytes[109..162])?.filter(|r|r.loose).ok_or_else(bad)?;
  let a_len=bytes[162] as usize;
  let n_len=u16::from_be_bytes(bytes[195..197].try_into().unwrap()) as usize;
  if !(1..=LIMIT).contains(&n)||!(1..=32).contains(&a_len)||!(1..=192).contains(&n_len)
   ||bytes[163+a_len..195].iter().any(|&v|v!=0)
   ||bytes[197+n_len..389].iter().any(|&v|v!=0)
   ||new.inode.0!=root.0||parent.0!=root.0||[root.1,db.1,parent.1,new.inode.1].contains(&0)
   ||old.is_some_and(|r|r.inode.0!=root.0||r.value==new.value||r.inode==new.inode){return Err(bad());}
  let branch=std::str::from_utf8(&bytes[197..197+n_len]).map_err(|_|bad())?.to_owned();
  let actor=&bytes[163..163+a_len];
  let actor=if pr{
   if old.is_none(){return Err(bad());}
   Actor::Pr(PrTxn::from_bytes(actor,bytes.starts_with(b"RPP2"))?)
  }else if bytes.starts_with(b"RPR1"){
   let txn=ResolutionTxn::from_bytes(actor)?;
   if old.map_or(true,|r|r.value==txn.base)||new.value==txn.base{return Err(bad());}
   Actor::Resolution(txn)
  }else{
   if !safe_user(actor){return Err(bad());}Actor::Git(actor.to_vec())
  };
  Ok(Self{n,root,db,parent,old,new,branch,actor,packs:bytes[389..].try_into().unwrap()})
 }
 fn terminal(&self,phase:u8)->Vec<u8>{
  let mut out=vec![phase];out.extend_from_slice(&self.bytes());out
 }
}
fn id(raw:&[u8])->Id{
 Id(u64::from_be_bytes(raw[..8].try_into().unwrap()),u64::from_be_bytes(raw[8..16].try_into().unwrap()))
}
fn encode_ref(out:&mut Vec<u8>,value:Option<Ref>){
 if let Some(r)=value{
  out.push(if r.loose{2}else{1});
  out.extend_from_slice(&r.value);
  for n in [r.inode.0,r.inode.1]{out.extend_from_slice(&n.to_be_bytes());}
  for n in [r.mtime.0,r.mtime.1]{out.extend_from_slice(&n.to_be_bytes());}
 }else{out.resize(out.len()+REF,0);}
}
fn decode_ref(bytes:&[u8])->io::Result<Option<Ref>>{
 if bytes.len()!=REF{return Err(bad());}
 if bytes[0]==0{
  return if bytes.iter().all(|&v|v==0){Ok(None)}else{Err(bad())};
 }
 if !matches!(bytes[0],1|2){return Err(bad());}
 let value:Oid=bytes[1..21].try_into().unwrap();
 let inode=id(&bytes[21..37]);
 let t=|i|i64::from_be_bytes(bytes[i..i+8].try_into().unwrap());
 let mtime=(t(37),t(45));
 if value==[0;20]||inode.1==0||!(0..1_000_000_000).contains(&mtime.1){return Err(bad());}
 Ok(Some(Ref{value,inode,mtime,loose:bytes[0]==2}))
}
/// Verify exact complete protected journal records without fsync, recovery,
/// publication or manufacturing a missing terminal. Full graph/branch history
/// is still checked by the existing journal validator at cold admission.
pub(crate) fn complete_receipts(dir:&File,mid:u64,root:Id,db:Id,pin:[u8;32],dynamic:bool,named_dynamic:bool,until:Instant)->io::Result<()> {
 use std::os::unix::fs::MetadataExt;
 let names=files::list(dir,2*LIMIT as usize)?;
 if names.len()%2!=0{return Err(bad());}
 let count=(names.len()/2) as u32;
 for n in 1..=count {
  core::time(until)?;
  let intent=filename(n,b'i');let published=filename(n,b'p');let aborted=filename(n,b'a');
  if !names.contains(&intent)||names.contains(&published)==names.contains(&aborted){return Err(bad());}
  let f=files::at(dir,&intent,files::RD)?;
  if files::owned(&f,false,mid)?.mode()&0o7777!=0o400{return Err(bad());}
  let row=Intent::read(&files::content(&f,RECORD,mid)?.0)?;
  if row.n!=n||row.root!=root||row.db!=db||row.packs!=pin{return Err(bad());}
  if dynamic&&!dynamic_row(&row,named_dynamic){return Err(bad());}
  let (terminal,phase)=if names.contains(&published){(published,b'p')}else{(aborted,b'a')};
  let t=files::at(dir,&terminal,files::RD)?;
  if files::owned(&t,false,mid)?.mode()&0o7777!=0o400||files::content(&t,RECORD+1,mid)?.0!=row.terminal(phase){return Err(bad());}
 }
 if files::list(dir,2*LIMIT as usize)?!=names{return Err(bad());}
 core::time(until)
}
fn dynamic_row(r:&Intent,named:bool)->bool{
 if !named{return r.branch=="main"&&matches!(&r.actor,Actor::Git(_))&&(r.n==1)==r.old.is_none();}
 if r.n==1{return r.branch=="main"&&r.old.is_none()&&matches!(&r.actor,Actor::Git(_));}
 if r.branch=="main"&&r.old.is_none(){return false;}
 matches!(&r.actor,Actor::Git(_))||r.old.is_some()
}
fn filename(n:u32,phase:u8)->String{format!("{n:04}.{}",phase as char)}
fn entry(name:&str)->io::Result<u32>{
 let b=name.as_bytes();
 if b.len()!=6||b[4]!=b'.'||!b[..4].iter().all(u8::is_ascii_digit)||!matches!(b[5],b'i'|b'p'|b'a'){return Err(bad());}
 name[..4].parse::<u32>().ok().filter(|n|(1..=LIMIT).contains(n)).ok_or_else(bad)
}
pub struct Current{pub snap:Snapshot,pub consumed:u32,pub stock_witness:bool,last:BTreeMap<String,Intent>,resolutions:BTreeMap<u32,ResolutionReceipt>}
impl Current{
 pub(crate) fn resolution(&self,number:u32)->Option<&ResolutionReceipt>{self.resolutions.get(&number)}
 pub fn replay(&self,branch:&str,old:Option<Oid>,new:Oid,actor:&[u8])->bool{
  self.last.get(branch).is_some_and(|r|r.old.map(|old|old.value)==old&&r.new.value==new&&
      self.snap.tip(branch)==Some(r.new)&&matches!(&r.actor,Actor::Git(name) if name==actor))
 }
}
pub struct Journal<'a>{
 pub f:&'a Fixture<'a>,pub guest:&'a Core,pub policy:&'a Policy,pub packs:&'a PackedObjects,pub until:Instant,
}
pub(crate) struct PrLatest{
 pub txn:PrTxn,pub branch:String,pub old:Oid,pub source:Oid,pub value:Oid,pub witness:Id,pub phase:PrPhase,
 pub resolved:Option<ResolutionReceipt>,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ResolutionReceipt{
 pub txn:ResolutionTxn,pub branch:String,pub from:Oid,pub value:Oid,
}
impl ResolutionReceipt{
 pub(crate) fn matches(&self,row:&crate::pr_sql::Row)->bool{
  row.source!=row.target&&row.source==self.branch&&row.from==self.from&&row.base==self.txn.base
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum PrPhase{Staged,Landed,Aborted}
impl Journal<'_>{
 // RPP1 directly points at the reviewed source. RPP2 binds it through
 // the second parent after validating the exact original first parent.
 fn reviewed_source(&self,txn:&PrTxn,old:Oid,result:Oid)->io::Result<Oid>{
  if txn.three_way {Ok(crate::graph::merge_record(self,old,result)?.source)}else{Ok(result)}
 }
 fn last_intent(&self)->io::Result<Option<(Intent,Option<u8>)>>{
  let names=files::list(&self.f.ledger,2*LIMIT as usize)?;
  names.iter().map(|n|entry(n)).collect::<io::Result<Vec<u32>>>()?
   .into_iter().max().map(|n|self.select(n)).transpose()
 }
 fn resolution_receipt(&self,r:&Intent,txn:ResolutionTxn)->io::Result<ResolutionReceipt>{
  let from=r.old.ok_or_else(bad)?.value;
  let record=crate::graph::resolution_record(self,from,r.new.value)?;
  if record.source!=txn.base||
     record.message!=rv_kernel::merge::commit_message(&crate::browser_pr::resolution_subject(txn.number),"").as_bytes()||
     record.browser_actor().is_none(){return Err(bad());}
  Ok(ResolutionReceipt{txn,branch:r.branch.clone(),from,value:r.new.value})
 }
 fn phase(&self,row:&Intent,terminal:Option<u8>)->io::Result<PrPhase>{
  let snap=self.snapshot()?;
  let staged=snap.locks.len()==1&&snap.locks.get(&row.branch).copied()==Some(row.new)&&snap.tip(&row.branch)==row.old;
  let landed=snap.locks.is_empty()&&snap.tip(&row.branch)==Some(row.new);
  let aborted=snap.locks.is_empty()&&snap.tip(&row.branch)==row.old;
  match terminal{
   None if staged=>Ok(PrPhase::Staged),
   None|Some(b'p') if landed=>Ok(PrPhase::Landed),
   Some(b'a') if aborted||staged=>Ok(PrPhase::Aborted),
   _=>Err(bad()),
  }
 }
 pub(crate) fn latest_resolution(&self)->io::Result<Option<(ResolutionReceipt,PrPhase)>>{
  let Some((r,terminal))=self.last_intent()? else{return Ok(None);};
  let Actor::Resolution(txn)=r.actor else{return Ok(None);};
  Ok(Some((self.resolution_receipt(&r,txn)?,self.phase(&r,terminal)?)))
 }
 pub(crate) fn latest_pr(&self)->io::Result<Option<PrLatest>>{
  let Some((row,terminal))=self.last_intent()? else{return Ok(None);};
  let Actor::Pr(ref txn)=row.actor else{return Ok(None);};
  let phase=self.phase(&row,terminal)?;
  let old=row.old.ok_or_else(bad)?.value;
  let source=self.reviewed_source(txn,old,row.new.value)?;
  let mut resolved=None;
  // RPP1 uses a resolution only if an earlier durable receipt identifies it.
  if !txn.three_way{
   for n in 1..row.n{
    let (prior,state)=self.select(n)?;
    if let Actor::Resolution(r)=prior.actor{
     if r.number==txn.number&&state==Some(b'p'){
      if resolved.is_some(){return Err(bad());}
      resolved=Some(self.resolution_receipt(&prior,r)?);
     }
    }
   }
  }
  Ok(Some(PrLatest{txn:txn.clone(),branch:row.branch,old,source,value:row.new.value,witness:row.new.inode,phase,resolved}))
 }
 pub fn snapshot(&self)->io::Result<Snapshot>{
  self.f.verify()?;
  self.packs.verify_live(self.f.objects(),self.until)?;
  let snap=self.f.snapshot(self.guest,self.policy,self.until)?;
  self.packs.verify_live(self.f.objects(),self.until)?;
  Ok(snap)
 }
 fn select(&self,n:u32)->io::Result<(Intent,Option<u8>)>{self.select_mode(n,true)}
 fn select_mode(&self,n:u32,sync:bool)->io::Result<(Intent,Option<u8>)>{
  let base=&self.f.ledger;let mid=self.f.state_mid;
  let file=files::at(base,&filename(n,b'i'),files::RD)?;
  use std::os::unix::fs::MetadataExt;
  if files::owned(&file,false,mid)?.mode()&0o7777!=0o400{return Err(bad());}
  let r=Intent::read(&files::content(&file,RECORD,mid)?.0)?;
  if r.n!=n||r.root!=self.f.root_id()?||r.db!=self.f.db||r.packs!=self.packs.pin()||!self.policy.good(&r.branch,self.until)?{return Err(bad());}
  if self.f.dynamic_new()&&!dynamic_row(&r,self.f.named_dynamic()){return Err(bad());}
  if self.f.initial_main()&&(
   r.branch!="main"||!matches!(&r.actor,Actor::Git(_))||
   match r.n{1=>r.old.is_some(),2=>!self.f.followup_main()||r.old.is_none(),_=>true}){return Err(bad());}
  if sync{file.sync_all()?;}
  let mut pending=None;
  for phase in [b'p',b'a']{
   if let Some(f)=files::optional(base,&filename(n,phase))?{
    if pending.is_some()||files::owned(&f,false,mid)?.mode()&0o7777!=0o400
     ||files::content(&f,RECORD+1,mid)?.0!=r.terminal(phase){return Err(bad());}
    if sync{f.sync_all()?;}
    pending=Some(phase);
   }
  }
  Ok((r,pending))
 }
 fn terminal(&self,r:&Intent,phase:u8)->io::Result<()>{
  let (again,status)=self.select(r.n)?;
  if status.is_some()||again.bytes()!=r.bytes(){return Err(bad());}
  files::write_once(&self.f.ledger,&filename(r.n,phase),self.f.state_mid,&r.terminal(phase))?;
  Ok(())
 }
 fn sync_parent(&self,r:&Intent)->io::Result<()>{self.f.sync_parent(&r.branch,r.parent)}
 fn abort_lock(&self,r:&Intent)->io::Result<()>{
  let (dir,leaf)=self.f.parent(&r.branch,false)?;
  if files::inode(&dir,true,self.f.mid)?!=r.parent{return Err(bad());}
  files::unlink_same(&dir,&format!("{leaf}.lock"),self.f.mid,r.new.inode)
 }
 /// Strictly stopped, already seeded ordinary anchor only. Check every
 /// terminal and the complete branch lineage against the immutable original
 /// baseline. Unlike recover/select this never fsyncs, repairs or removes.
 pub(crate) fn inspect_ordinary_complete(&self,baseline:&Snapshot)->io::Result<Snapshot>{
  self.inspect_complete(baseline,None).map(|(snap,_)|snap)
 }
 pub(crate) fn inspect_full_ordinary_complete(&self,baseline:&Snapshot,db:&crate::Db,slug:&str)->io::Result<(Snapshot,crate::stop_pr_history::History)>{
  self.inspect_complete(baseline,Some((db,slug)))
 }
 fn inspect_complete(&self,baseline:&Snapshot,pr:Option<(&crate::Db,&str)>)->io::Result<(Snapshot,crate::stop_pr_history::History)>{
  if self.f.dynamic_new()||self.f.initial_main()||self.f.followup_main()||!baseline.locks.is_empty(){return Err(bad())}
  let snap=self.snapshot()?;if !snap.locks.is_empty(){return Err(bad())}
  let listed=files::list(&self.f.ledger,2*LIMIT as usize)?;
  if listed.len()%2!=0{return Err(bad())}
  let count=(listed.len()/2) as u32;
  let mut expected=baseline.ready();
  let mut history=crate::stop_pr_history::History::default();
  let mut tips=BTreeMap::<String,(Option<Ref>,Id)>::new();
  for n in 1..=count{
   core::time(self.until)?;
   let (r,state)=self.select_mode(n,false)?;
   if expected.get(&r.branch).copied()!=r.old.map(|v|v.value){return Err(bad())}
   if let Actor::Resolution(txn)=r.actor{
    let (db,slug)=pr.ok_or_else(bad)?;
    let row=crate::pr_sql::row(db,slug,txn.number).flatten().ok_or_else(bad)?;
    if !self.policy.good(&row.target,self.until)?{return Err(bad())}
    history.resolution(self.resolution_receipt(&r,txn)?,state,&row,&expected)?;
   }
   if let Actor::Pr(txn)=&r.actor{
    let (db,slug)=pr.ok_or_else(bad)?;
    let row=crate::pr_sql::row(db,slug,txn.number).flatten().ok_or_else(bad)?;
    if !self.policy.good(&row.source,self.until)?{return Err(bad())}
    let old=r.old.ok_or_else(bad)?.value;
    let source=self.reviewed_source(txn,old,r.new.value)?;
    if state==Some(b'a')&&(txn.three_way||history.is_resolved(txn.number)){
     history.cancelled(txn,&r.branch,old,source,&row,&expected)?;
    }else{
     history.published(txn.number,&txn.attempt,&r.branch,Some(old),source,r.new.value,state,&row,&expected)?;
    }
   }
   if tips.get(&r.branch).is_some_and(|(old,parent)|*old!=r.old||*parent!=r.parent){return Err(bad())}
   let result=match state{Some(b'p')=>{expected.insert(r.branch.clone(),r.new.value);Some(r.new)},
    Some(b'a')=>r.old,_=>return Err(bad())};
   tips.insert(r.branch,(result,r.parent));
  }
  if snap.ready()!=expected{return Err(bad())}
  for (branch,(witness,parent)) in tips{
   if snap.tip(&branch)!=witness{return Err(bad())}
   let (dir,_)=self.f.parent(&branch,false)?;
   if files::inode(&dir,true,self.f.mid)?!=parent{return Err(bad())}
  }
  if files::list(&self.f.ledger,2*LIMIT as usize)?!=listed||self.snapshot()?!=snap{return Err(bad())}
  if let Some((db,_))=pr{
   // One physically anchored catalogue; no unreceipted historical merges.
   if db.integer(b"SELECT count(*) FROM main.pull_requests WHERE status='merged'\0")!=Some(history.len() as i64){return Err(bad())}
  }
  Ok((snap,history))
 }
 pub fn recover(&self,offline_abort:bool)->io::Result<Result<Current,NamedRecovery>>{
  enum Plan{Finish(Intent),Abort(Intent,bool),Wait}
  let mut snap=self.snapshot()?;
  let listed=files::list(&self.f.ledger,2*LIMIT as usize)?;
  let mut high=0;
  for item in &listed{high=high.max(entry(item)?);}
  if self.f.dynamic_new()&&high==0&&!snap.refs.is_empty(){return Err(bad());}
  if self.f.followup_main(){
   if !(1..=2).contains(&high){return Err(bad());}
  }else if self.f.initial_main()&&(high>1||(high==0&&!snap.refs.is_empty())){return Err(bad());}
  let mut tips=BTreeMap::<String,(Option<Ref>,Id)>::new();
  let mut last=BTreeMap::new();
  let mut resolutions=BTreeMap::new();
  let mut records=0;let mut stock_witness=false;
  let mut plan=None;
  for n in 1..=high{
   core::time(self.until)?;
   let (r,state)=self.select(n)?;
   if self.f.followup_main()&&n==1&&state!=Some(b'p'){return Err(bad());}
   if self.f.named_dynamic()&&!tips.contains_key(&r.branch)&&r.old.is_some(){return Err(bad());}
   if tips.get(&r.branch).is_some_and(|(old,parent)|*old!=r.old||*parent!=r.parent){return Err(bad());}
   if let Actor::Resolution(txn)=r.actor{
    if resolutions.contains_key(&txn.number){return Err(bad());}
    let receipt=self.resolution_receipt(&r,txn)?;
    let landed=state.is_none()&&n==high&&snap.tip(&r.branch)==Some(r.new)&&snap.locks.is_empty()&&!offline_abort;
    if state==Some(b'p')||landed{resolutions.insert(txn.number,receipt);}
   }
   let known=r.branch.clone();
   tips.insert(known.clone(),(r.old,r.parent));
   records+=1;
   if state.is_some(){records+=1;}
   match state{
    Some(b'p')=>{stock_witness|=matches!(&r.actor,Actor::Git(_));tips.insert(known.clone(),(Some(r.new),r.parent));last.insert(known,r);},
    Some(b'a') if n!=high||snap.locks.is_empty()=>{},
    Some(b'a')|None if n==high=>{
     let locked=snap.locks.get(&r.branch).copied();
     if state.is_none()&&snap.tip(&r.branch)==Some(r.new)&&snap.locks.is_empty()&&!offline_abort{
      tips.insert(known.clone(),(Some(r.new),r.parent));
      stock_witness|=matches!(&r.actor,Actor::Git(_));last.insert(known,r.clone());
      plan=Some(Plan::Finish(r));
     }else if snap.tip(&r.branch)==r.old&&locked==Some(r.new)&&snap.locks.len()==1{
      plan=Some(if offline_abort{Plan::Abort(r,state.is_none())}else{Plan::Wait});
     }else{return Err(bad());}
    },
    _=>return Err(bad()),
   }
  }
  if records!=listed.len()||(!snap.locks.is_empty()&&plan.is_none()){return Err(bad());}
  for (branch,(witness,parent)) in tips {
   if snap.tip(&branch)!=witness{return Err(bad());}
   let (dir,_)=self.f.parent(&branch,false)?;
   if files::inode(&dir,true,self.f.mid)?!=parent{return Err(bad());}
  }
  // Do not mutate an otherwise attributable latest receipt until all
  // journal rows and all recorded branch witnesses are consistent.
  if self.snapshot()?!=snap{return Err(bad());}
  match plan{
   Some(Plan::Wait)=>return Ok(Err(NamedRecovery::PreparedNeedsCleanup)),
   Some(Plan::Finish(r))=>{
    self.sync_parent(&r)?;
    if self.snapshot()?!=snap{return Err(bad());}
    self.terminal(&r,b'p')?;
   },
   Some(Plan::Abort(r,write))=>{
    self.sync_parent(&r)?;
    if self.snapshot()?!=snap{return Err(bad());}
    if write{self.terminal(&r,b'a')?;}
    self.abort_lock(&r)?;
    if snap.locks.remove(&r.branch)!=Some(r.new){return Err(bad());}
    snap.entries=snap.entries.checked_sub(1).ok_or_else(bad)?;
   },
   None=>{},
  }
  self.f.ledger.sync_all()?;
  if self.snapshot()?!=snap{return Err(bad());}
  Ok(Ok(Current{snap,consumed:high,stock_witness,last,resolutions}))
 }
 pub fn prepare(&self,cur:&Current,branch:&str,new:Oid,actor:&[u8])->io::Result<Stage<'_>>{
  if !safe_user(actor){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::Git(actor.to_vec()))
 }
 pub(crate) fn prepare_pr(&self,cur:&Current,branch:&str,new:Oid,txn:&PrTxn)->io::Result<Stage<'_>>{
  txn.encode()?;
  if cur.snap.tip(branch).is_none(){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::Pr(txn.clone()))
 }
 pub(crate) fn prepare_resolution(&self,cur:&Current,branch:&str,new:Oid,txn:ResolutionTxn)->io::Result<Stage<'_>>{
  txn.encode()?;
  if cur.resolution(txn.number).is_some()||new==txn.base||
     cur.snap.tip(branch).map_or(true,|r|r.value==txn.base||r.value==new){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::Resolution(txn))
 }
 fn prepare_actor(&self,cur:&Current,branch:&str,new:Oid,actor:Actor)->io::Result<Stage<'_>>{
  if cur.consumed>=LIMIT||self.snapshot()?!=cur.snap{return Err(bad());}
  cur.snap.check_candidate(branch,self.policy,self.until)?;
  let (dir,leaf)=self.f.parent(branch,true)?;
  let parent=files::inode(&dir,true,self.f.mid)?;
  let before=self.snapshot()?;
  // Only missing prefix directories may be added by the operation above.
  let mut allowed=cur.snap.dirs.clone();
  for (i,_) in branch.rmatch_indices('/'){
   let path=&branch[..i];
   let identity=*before.dirs.get(path).ok_or_else(bad)?;
   if allowed.insert(path.to_owned(),identity).is_some_and(|was|was!=identity){return Err(bad());}
  }
  if before.dirs!=allowed||before.refs!=cur.snap.refs||before.packed!=cur.snap.packed||!before.locks.is_empty(){return Err(bad());}
  let n=cur.consumed+1;
  for phase in [b'i',b'p',b'a']{
   if files::optional(&self.f.ledger,&filename(n,phase))?.is_some(){return Err(bad());}
  }
  let lock=format!("{leaf}.lock");
  let mut stage=files::at(&dir,&lock,files::WR|files::CREATE|files::EXCL)?;
  let inode=files::inode(&stage,false,self.f.mid)?;
  let mut clean=PreIntent{dir:&dir,name:&lock,mid:self.f.mid,inode,owned:true};
  stage.write_all(format!("{}\n",core::hex(&new)).as_bytes())?;
  stage.sync_all()?;
  dir.sync_all()?;
  let at=refs::candidate(&files::at(&dir,&lock,files::RD)?,self.f.mid)?;
  if at.value!=new||at.inode!=inode{return Err(bad());}
  let r=Intent{n,root:self.f.root_id()?,db:self.f.db,parent,branch:branch.to_owned(),
     old:before.tip(branch),new:at,actor,packs:self.packs.pin()};
  clean.owned=false;drop(clean);
  files::write_once(&self.f.ledger,&filename(n,b'i'),self.f.state_mid,&r.bytes())?;
  Ok(Stage{j:self,r,dir,leaf,lock,before,moved:false})
 }
}
struct PreIntent<'a>{dir:&'a File,name:&'a str,mid:u64,inode:Id,owned:bool}
impl Drop for PreIntent<'_>{
 fn drop(&mut self){if self.owned{let _=files::unlink_same(self.dir,self.name,self.mid,self.inode);}}
}
pub struct Stage<'a>{j:&'a Journal<'a>,r:Intent,dir:File,lock:String,leaf:String,before:Snapshot,moved:bool}
impl Stage<'_>{
 pub(crate) fn witness(&self)->Id{self.r.new.inode}
 fn check_parent(&self)->io::Result<()>{
  let (again,_)=self.j.f.parent(&self.r.branch,false)?;
  if files::inode(&again,true,self.j.f.mid)?!=self.r.parent||
     files::inode(&self.dir,true,self.j.f.mid)?!=self.r.parent{return Err(bad());}
  Ok(())
 }
 pub fn ready(&self)->io::Result<()>{
  let (same,phase)=self.j.select(self.r.n)?;
  if phase.is_some()||same.bytes()!=self.r.bytes()||self.moved{return Err(bad());}
  let mut now=self.j.snapshot()?;
  if now.locks.remove(&self.r.branch)!=Some(self.r.new){return Err(bad());}
  now.entries=now.entries.checked_sub(1).ok_or_else(bad)?;
  if now!=self.before{return Err(bad());}
  self.check_parent()
 }
 pub fn cancel(&self)->io::Result<()>{
  self.ready()?;
  self.j.terminal(&self.r,b'a')?;
  self.j.abort_lock(&self.r)
 }
 pub fn rename(&mut self)->io::Result<()>{
  core::time(self.j.until)?;
  self.check_parent()?;
  // An absent loose target (including a flat packed old target) cannot be
  // overwritten, even if changed by an unsupported independent writer.
  files::rename(&self.dir,&self.lock,&self.leaf,!self.r.old.is_some_and(|r|r.loose))?;
  self.moved=true;Ok(())
 }
 pub fn durable(&self)->io::Result<()>{
  self.dir.sync_all()?;
  self.check_parent()?;
  let mut now=self.j.snapshot()?;
  if !self.moved||!now.locks.is_empty()||now.refs.remove(&self.r.branch)!=Some(self.r.new){return Err(bad());}
  if let Some(old)=self.r.old{now.refs.insert(self.r.branch.clone(),old);}
  if !self.r.old.is_some_and(|r|r.loose){now.entries=now.entries.checked_sub(1).ok_or_else(bad)?;}
  if now!=self.before{return Err(bad());}
  self.j.terminal(&self.r,b'p')
 }
}

pub(crate) struct Published{pub n:u32,pub branch:String,pub old:Option<Oid>,pub new:Oid,pub actor:Vec<u8>,pub proof:Vec<u8>}
impl Journal<'_>{
 pub(crate) fn published(&self)->io::Result<(u32,Vec<Published>)>{
  let names=files::list(&self.f.ledger,2*LIMIT as usize)?;
  for name in &names{
   let n=entry(name)?;
   if !names.contains(&filename(n,b'p'))&&!names.contains(&filename(n,b'a')){return Err(bad());}
  }
  let current=self.recover(false)?.map_err(|_|bad())?;
  let mut rows=Vec::new();
  for n in 1..=current.consumed{
   let (p,outcome)=self.select(n)?;
   if outcome==Some(b'p'){
    let proof=p.bytes();
    if let Actor::Git(actor)=p.actor{
     rows.push(Published{n,branch:p.branch,old:p.old.map(|x|x.value),new:p.new.value,actor,proof});
    }
   }
  }
  Ok((current.consumed,rows))
 }
}

#[cfg(test)]
mod resolution_tests{
 use super::*;
 fn resolution()->Intent{
  let reference=|value,inode|Ref{value:[value;20],inode:Id(1,inode),mtime:(8,0),loose:true};
  Intent{n:2,root:Id(1,2),db:Id(3,4),parent:Id(1,5),branch:"topic".into(),
   old:Some(reference(2,6)),new:reference(3,7),
   actor:Actor::Resolution(ResolutionTxn{number:42,base:[1;20]}),packs:[9;32]}
 }
 #[test]
 fn receipt_binds_the_original_pair_and_result_without_changing_record_size(){
  let raw=resolution().bytes();
  assert_eq!(raw.len(),RECORD);
  assert_eq!(&raw[..4],b"RPR1");
  assert_eq!(&raw[57..77],&[2;20]);
  assert_eq!(&raw[110..130],&[3;20]);
  assert_eq!(raw[162],24);
  assert_eq!(&raw[163..167],&42u32.to_be_bytes());
  assert_eq!(&raw[167..187],&[1;20]);
  assert_eq!(Intent::read(&raw).unwrap().bytes(),raw);
  for malformed in [0u32,2147483648]{
   let mut changed=raw.clone();
   changed[163..167].copy_from_slice(&malformed.to_be_bytes());
   assert!(Intent::read(&changed).is_err());
  }
  for base in [0,2,3]{
   let mut changed=raw.clone();
   changed[167..187].fill(base);
   assert!(Intent::read(&changed).is_err());
  }
 }
 #[test]
 fn resolution_receipt_is_never_an_acknowledged_stock_push(){
  let r=resolution();
  let mut snap=Snapshot::default();
  snap.refs.insert(r.branch.clone(),r.new);
  let current=Current{snap,last:BTreeMap::from([(r.branch.clone(),r)]),resolutions:BTreeMap::new(),consumed:2,stock_witness:true};
  assert!(!current.replay("topic",Some([2;20]),[3;20],b"alice"));
 }
}
