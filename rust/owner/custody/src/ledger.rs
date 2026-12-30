// SPDX-License-Identifier: MIT
//! Repo/DB/full-branch/parent-inode bound append-only journal. No valid
//! terminal state inferred from tip equality; only a physical inode witness.
use crate::browser_pr::SourceAction;
use crate::{core::{self,Core},files::{self,bad,Id},policy::Policy,refs::{self,Fixture,Ref,Snapshot},safe_user,Oid,PackedObjects};
use std::{collections::BTreeMap,fs::File,io::{self,Write},time::Instant};

pub const LIMIT:u32=rv_kernel::ordinary_limits::BRANCH_TRANSACTIONS;
const MAX_REVIEW_REVISION:u32=32;
const RECORD:usize=crate::browser_fork::RECEIPT_BYTES;
const REF:usize=53;
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum NamedRecovery{
 Ready(BTreeMap<String,Oid>), PreparedNeedsCleanup, Ambiguous, Refused,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum PrMergeKind{FastForward,ThreeWay,Squash}
impl PrMergeKind{
 pub(crate) fn generated(self)->bool{self!=Self::FastForward}
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct PrTxn{pub number:u32,pub attempt:String,pub method:PrMergeKind,pub revision:Option<u32>}
impl PrTxn{
 fn encode(&self)->io::Result<Vec<u8>>{
  let a=self.attempt.as_bytes();
  if !(1..=2147483647).contains(&self.number)||a.len()!=22||
   !a.iter().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_')){return Err(bad());}
  let mut raw=self.number.to_be_bytes().to_vec();
  raw.extend_from_slice(a);
  encode_revision(&mut raw,self.revision)?;
  Ok(raw)
 }
 fn from_bytes(raw:&[u8],method:PrMergeKind,versioned:bool)->io::Result<Self>{
  let revision=decode_revision(raw,26,versioned)?;
  let p=Self{number:u32::from_be_bytes(raw[..4].try_into().unwrap()),method,revision,
      attempt:std::str::from_utf8(&raw[4..26]).map_err(|_|bad())?.to_owned()};
  if p.encode()?.as_slice()!=raw{return Err(bad());}Ok(p)
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct ResolutionTxn{pub action:SourceAction,pub number:u32,pub base:Oid,pub revision:Option<u32>}
impl ResolutionTxn{
 // A clean branch update shares the source publication machinery, but it
 // can neither consume a conflict receipt nor be replayed as a Git push.
 fn tag(&self)->&'static [u8;4]{
  match (self.action,self.revision.is_some()){
   (SourceAction::Resolve,false)=>b"RPR1",(SourceAction::Resolve,true)=>b"RPR2",
   (SourceAction::Update,false)=>b"RPU1",(SourceAction::Update,true)=>b"RPU2",
  }
 }
 fn encode(self)->io::Result<Vec<u8>>{
  if !(1..=2147483647).contains(&self.number)||self.base==[0;20]{return Err(bad());}
  let mut raw=self.number.to_be_bytes().to_vec();
  raw.extend_from_slice(&self.base);
  encode_revision(&mut raw,self.revision)?;
  Ok(raw)
 }
 fn from_bytes(raw:&[u8],tag:&[u8])->io::Result<Self>{
  let action=match tag{
   b"RPR1"|b"RPR2"=>SourceAction::Resolve,b"RPU1"|b"RPU2"=>SourceAction::Update,_=>return Err(bad()),
  };
  let revision=decode_revision(raw,24,matches!(tag,b"RPR2"|b"RPU2"))?;
  let txn=Self{action,number:u32::from_be_bytes(raw[..4].try_into().unwrap()),base:raw[4..24].try_into().unwrap(),revision};
  txn.encode()?;
  Ok(txn)
 }
}
fn encode_revision(raw:&mut Vec<u8>,revision:Option<u32>)->io::Result<()>{
 if let Some(n)=revision{
  if !(1..=MAX_REVIEW_REVISION).contains(&n){return Err(bad());}
  raw.extend_from_slice(&n.to_be_bytes());
 }
 Ok(())
}
fn decode_revision(raw:&[u8],original:usize,versioned:bool)->io::Result<Option<u32>>{
 if raw.len()!=original+if versioned{4}else{0}{return Err(bad());}
 Ok(versioned.then(||u32::from_be_bytes(raw[original..].try_into().unwrap())))
}
#[derive(Clone)]
enum Actor{Git(Vec<u8>),BrowserBranch(Vec<u8>),Delete{user:Vec<u8>,archive:Id},WebEdit(Vec<u8>),Template(Vec<u8>),Fork{user:Vec<u8>,source:[u8;32]},ForkSync(Vec<u8>),
 ForkReview{user:Vec<u8>,source:[u8;32],base:Oid},Pr(PrTxn),Resolution(ResolutionTxn)}
#[derive(Clone)]
struct Intent{n:u32,root:Id,db:Id,parent:Id,branch:String,old:Option<Ref>,new:Ref,actor:Actor,packs:[u8;32]}
impl Intent{
 fn deleted(&self)->Option<Id>{match self.actor{Actor::Delete{archive,..}=>Some(archive),_=>None}}
 fn landed_ref(&self)->Option<Ref>{self.deleted().is_none().then_some(self.new)}
 fn bytes(&self)->Vec<u8>{
  let (tag,actor)=match &self.actor{
   Actor::Git(name)=>(b"RPB1",name.clone()),
   Actor::BrowserBranch(name)=>(b"RPB2",name.clone()),
   Actor::Delete{user,..}=>(b"RPD1",user.clone()),
   Actor::WebEdit(name)=>(b"RPE1",name.clone()),
   Actor::Template(name)=>(b"RPT1",name.clone()),
   Actor::Fork{user,..}=>(b"RPF1",user.clone()),
   Actor::ForkSync(name)=>(b"RPF2",name.clone()),
   Actor::ForkReview{user,..}=>(b"RPF3",user.clone()),
   Actor::Pr(p)=>(match (p.revision.is_some(),p.method){
    (false,PrMergeKind::FastForward)=>b"RPP1",(false,PrMergeKind::ThreeWay)=>b"RPP2",
    (true,PrMergeKind::FastForward)=>b"RPP3",(true,PrMergeKind::ThreeWay)=>b"RPP4",
    (false,PrMergeKind::Squash)=>b"RPP5",(true,PrMergeKind::Squash)=>b"RPP6",
   },p.encode().expect("validated durable PR identity")),
   Actor::Resolution(r)=>(r.tag(),r.encode().expect("validated durable source update identity")),
  };
  let mut body=tag.to_vec();
  body.extend_from_slice(&self.n.to_be_bytes());
  for i in [self.root,self.db,self.parent]{body.extend_from_slice(&i.0.to_be_bytes());body.extend_from_slice(&i.1.to_be_bytes());}
  encode_ref(&mut body,self.old);
  if let Actor::Fork{source,..}=&self.actor{body[crate::browser_fork::SOURCE_FIELD].copy_from_slice(source);}
  if let Actor::ForkReview{source,base,..}=&self.actor{
   body[crate::browser_fork::SOURCE_FIELD].copy_from_slice(source);
   body[88..108].copy_from_slice(base);
  }
  if let Some(archive)=self.deleted(){
   body.extend_from_slice(&archive.0.to_be_bytes());
   body.extend_from_slice(&archive.1.to_be_bytes());
   body.resize(162,0);
  }else{encode_ref(&mut body,Some(self.new));}
  body.push(actor.len() as u8);body.extend_from_slice(&actor);body.resize(195,0);
  body.extend_from_slice(&(self.branch.len() as u16).to_be_bytes());
  body.extend_from_slice(self.branch.as_bytes());body.resize(389,0);
  body.extend_from_slice(&self.packs);
  body
 }
 fn read(bytes:&[u8])->io::Result<Self>{
  if bytes.len()!=RECORD||!matches!(&bytes[..4],b"RPB1"|b"RPB2"|b"RPD1"|b"RPE1"|b"RPT1"|b"RPF1"|b"RPF2"|b"RPF3"|b"RPP1"|b"RPP2"|b"RPP3"|b"RPP4"|b"RPP5"|b"RPP6"|b"RPR1"|b"RPR2"|b"RPU1"|b"RPU2"){return Err(bad());}
  let pr=bytes.starts_with(b"RPP");
  let n=u32::from_be_bytes(bytes[4..8].try_into().unwrap());
  let root=id(&bytes[8..24]);let db=id(&bytes[24..40]);let parent=id(&bytes[40..56]);
  let fork=bytes.starts_with(b"RPF1");
  let review=bytes.starts_with(b"RPF3");
  let delete=bytes.starts_with(b"RPD1");
  let old=if fork||review{
   let start=if fork{88}else{108};
   if bytes[start..109].iter().any(|&v|v!=0){return Err(bad());}
   None
  }else{decode_ref(&bytes[56..109])?};
  let archive=delete.then(||id(&bytes[109..125]));
  let new=if let Some(archive)=archive{
   if archive.0!=root.0||archive.1==0||bytes[125..162].iter().any(|&v|v!=0){return Err(bad());}
   old.filter(|r|r.loose).ok_or_else(bad)?
  }else{decode_ref(&bytes[109..162])?.filter(|r|r.loose).ok_or_else(bad)?};
  let a_len=bytes[162] as usize;
  let n_len=u16::from_be_bytes(bytes[195..197].try_into().unwrap()) as usize;
  if !(1..=LIMIT).contains(&n)||!(1..=32).contains(&a_len)||!(1..=192).contains(&n_len)
   ||bytes[163+a_len..195].iter().any(|&v|v!=0)
   ||bytes[197+n_len..389].iter().any(|&v|v!=0)
   ||new.inode.0!=root.0||parent.0!=root.0||[root.1,db.1,parent.1,new.inode.1].contains(&0)
   ||!delete&&old.is_some_and(|r|r.inode.0!=root.0||r.value==new.value||r.inode==new.inode){return Err(bad());}
  let branch=std::str::from_utf8(&bytes[197..197+n_len]).map_err(|_|bad())?.to_owned();
  let actor=&bytes[163..163+a_len];
  let actor=if pr{
   if old.is_none(){return Err(bad());}
   let method=match &bytes[..4]{
    b"RPP2"|b"RPP4"=>PrMergeKind::ThreeWay,
    b"RPP5"|b"RPP6"=>PrMergeKind::Squash,
    _=>PrMergeKind::FastForward,
   };
   Actor::Pr(PrTxn::from_bytes(actor,method,matches!(&bytes[..4],b"RPP3"|b"RPP4"|b"RPP6"))?)
  }else if bytes.starts_with(b"RPR")||bytes.starts_with(b"RPU"){
   let txn=ResolutionTxn::from_bytes(actor,&bytes[..4])?;
   if old.map_or(true,|r|r.value==txn.base)||new.value==txn.base{return Err(bad());}
   Actor::Resolution(txn)
  }else{
   if !safe_user(actor){return Err(bad());}
   if let Some(archive)=archive{
    if !super::refs::can_delete_branch(&branch){return Err(bad());}
    Actor::Delete{user:actor.to_vec(),archive}
   }else if fork{
    if branch!="main"{return Err(bad());}
    Actor::Fork{user:actor.to_vec(),source:bytes[crate::browser_fork::SOURCE_FIELD].try_into().map_err(|_|bad())?}
   }else if bytes.starts_with(b"RPF2"){
    if branch!="main"||old.is_none(){return Err(bad());}
    Actor::ForkSync(actor.to_vec())
   }else if review{
    let source=bytes[crate::browser_fork::SOURCE_FIELD].try_into().map_err(|_|bad())?;
    let base:Oid=bytes[88..108].try_into().map_err(|_|bad())?;
    if base==[0;20]||base==new.value||branch!=crate::browser_fork::receiving_branch(&source,&core::hex(&new.value),&core::hex(&base)){
     return Err(bad());
    }
    Actor::ForkReview{user:actor.to_vec(),source,base}
   }else if bytes.starts_with(b"RPE1"){
    if old.is_none()&&branch!="main"{return Err(bad());}
    Actor::WebEdit(actor.to_vec())
   }else if bytes.starts_with(b"RPT1"){
    if old.is_some()||branch!="main"{return Err(bad());}
    Actor::Template(actor.to_vec())
   }else if bytes.starts_with(b"RPB2"){
    if old.is_some()||branch=="main"{return Err(bad());}
    Actor::BrowserBranch(actor.to_vec())
   }else{Actor::Git(actor.to_vec())}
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
  let has_published=names.binary_search(&published).is_ok();
  if names.binary_search(&intent).is_err()||has_published==names.binary_search(&aborted).is_ok(){return Err(bad());}
  let f=files::at(dir,&intent,files::RD)?;
  if files::owned(&f,false,mid)?.mode()&0o7777!=0o400{return Err(bad());}
  let row=Intent::read(&files::content(&f,RECORD,mid)?.0)?;
  if row.n!=n||row.root!=root||row.db!=db||row.packs!=pin{return Err(bad());}
  if dynamic&&!dynamic_row(&row,named_dynamic){return Err(bad());}
  let (terminal,phase)=if has_published{(published,b'p')}else{(aborted,b'a')};
  let t=files::at(dir,&terminal,files::RD)?;
  if files::owned(&t,false,mid)?.mode()&0o7777!=0o400||files::content(&t,RECORD+1,mid)?.0!=row.terminal(phase){return Err(bad());}
 }
 if files::list(dir,2*LIMIT as usize)?!=names{return Err(bad());}
 core::time(until)
}
fn dynamic_row(r:&Intent,named:bool)->bool{
 if !named{return r.branch=="main"&&matches!(&r.actor,Actor::Git(_))&&(r.n==1)==r.old.is_none();}
 if matches!(&r.actor,Actor::Fork{..}|Actor::Template(_))||matches!(&r.actor,Actor::WebEdit(_))&&r.old.is_none(){
  return r.branch=="main"&&r.old.is_none();
 }
 if r.n==1{return r.branch=="main"&&r.old.is_none()&&matches!(&r.actor,Actor::Git(_));}
 if r.branch=="main"&&r.old.is_none(){return false;}
 matches!(&r.actor,Actor::Git(_)|Actor::BrowserBranch(_)|Actor::ForkReview{..})||r.old.is_some()
}
fn filename(n:u32,phase:u8)->String{format!("{n:04}.{}",phase as char)}
pub(crate) fn contains_retired(dir:&File,mid:u64,branch:&str,until:Instant)->io::Result<bool>{
 for name in files::list(dir,2*LIMIT as usize)?.into_iter().filter(|name|name.ends_with(".p")){
  core::time(until)?;
  let (raw,_)=files::get(dir,&name,RECORD+1,mid)?;
  if raw.starts_with(b"pRPD1")&&Intent::read(&raw[1..])?.branch==branch{return Ok(true);}
 }
 Ok(false)
}
fn entry(name:&str)->io::Result<u32>{
 let b=name.as_bytes();
 if b.len()!=6||b[4]!=b'.'||!b[..4].iter().all(u8::is_ascii_digit)||!matches!(b[5],b'i'|b'p'|b'a'){return Err(bad());}
 name[..4].parse::<u32>().ok().filter(|n|(1..=LIMIT).contains(n)).ok_or_else(bad)
}
pub struct Current{pub snap:Snapshot,pub consumed:u32,pub stock_witness:bool,published:Vec<Intent>,last:BTreeMap<String,Intent>,resolutions:BTreeMap<u32,ResolutionReceipt>}
impl Current{
 pub fn tombstoned(&self,branch:&str)->bool{
  self.last.get(branch).is_some_and(|row|row.deleted().is_some())
 }
 pub(crate) fn replay_delete(&self,branch:&str,old:Oid,user:&[u8])->bool{
  self.last.get(branch).is_some_and(|r|matches!(&r.actor,Actor::Delete{user:actor,..} if actor==user)&&r.new.value==old)
 }
 pub(crate) fn resolution(&self,number:u32)->Option<&ResolutionReceipt>{self.resolutions.get(&number)}
 pub(crate) fn revision(&self,row:&crate::pr_sql::Row)->Option<crate::pr_revisions::Revision>{
  revision(row,&self.published)
 }
 pub(crate) fn review_pair(&self,row:&crate::pr_sql::Row)->Option<crate::pr_revisions::Revision>{
  Some(review_history(row,&self.published)?.last().copied().unwrap_or(crate::pr_revisions::Revision{
   number:0,source:row.from,target:row.base,
  }))
 }
 pub(crate) fn versioned_resolution(&self,number:u32,revision:u32)->Option<(SourceAction,Oid,Oid,Oid)>{
  self.published.iter().find_map(|r| match r.actor{
   Actor::Resolution(txn) if txn.number==number&&txn.revision==Some(revision)=>
    Some((txn.action,r.old?.value,txn.base,r.new.value)),
   _=>None,
  })
 }
 pub(crate) fn recorded_merge(&self,number:u32)->Option<(Option<u32>,PrMergeKind,Oid,Oid)>{
  self.published.iter().find_map(|r| match &r.actor{
   Actor::Pr(txn) if txn.number==number=>
    Some((txn.revision,txn.method,r.old?.value,r.new.value)),
   _=>None,
  })
 }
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
fn revision(row:&crate::pr_sql::Row,prior:&[Intent])->Option<crate::pr_revisions::Revision>{
 review_history(row,prior)?.last().copied()
}
fn review_history(row:&crate::pr_sql::Row,prior:&[Intent])->Option<Vec<crate::pr_revisions::Revision>>{
 use crate::pr_revisions::{history,Change};
 let changes:Vec<_>=prior.iter().filter(|r|r.deleted().is_none()).map(|r|Change{branch:&r.branch,before:r.old.map(|v|v.value),after:r.new.value}).collect();
 history(&row.source,&row.target,row.from,row.base,&changes)
}
fn versioned_actor(actor:&Actor)->Option<(u32,u32)>{
 match actor{
  Actor::Pr(txn)=>Some((txn.number,txn.revision?)),
  Actor::Resolution(txn)=>Some((txn.number,txn.revision?)),
  Actor::Git(_)|Actor::BrowserBranch(_)|Actor::Delete{..}|Actor::WebEdit(_)|Actor::Template(_)|Actor::Fork{..}|Actor::ForkSync(_)|Actor::ForkReview{..}=>None,
 }
}
impl Journal<'_>{
 fn check_versioned(&self,r:&Intent,state:Option<u8>,row:&crate::pr_sql::Row,prior:&[Intent])->io::Result<()>{
  let (_,number)=versioned_actor(&r.actor).ok_or_else(bad)?;
  let rev=revision(row,prior).ok_or_else(bad)?;
  if rev.number!=number||rev.source==rev.target||
     !self.policy.good(&row.source,self.until)?||!self.policy.good(&row.target,self.until)?{return Err(bad());}
  let old=r.old.ok_or_else(bad)?.value;
  match &r.actor{
   Actor::Pr(txn)=>{
    let status=match state{
     Some(b'p')=>(row.status=="merged"&&row.merged==Some(r.new.value)&&row.merged_by.is_some())||row.status=="open",
     Some(b'a')=>matches!(row.status.as_str(),"open"|"closed"|"merged"),
     None=>row.status=="open",
     _=>false,
    };
    if !status||r.branch!=row.target||old!=rev.target||r.new.value==old||
       (r.new.value!=rev.source)!=txn.method.generated()||
       self.reviewed_source(txn,old,r.new.value)?!=rev.source{return Err(bad());}
   },
   Actor::Resolution(txn)=>{
    let receipt=self.resolution_receipt(r,*txn)?;
    if r.branch!=row.source||receipt.from!=rev.source||txn.base!=rev.target||
       !matches!(row.status.as_str(),"open"|"closed"|"merged"){return Err(bad());}
   },
   Actor::Git(_)|Actor::BrowserBranch(_)|Actor::Delete{..}|Actor::WebEdit(_)|Actor::Template(_)|Actor::Fork{..}|Actor::ForkSync(_)|Actor::ForkReview{..}=>return Err(bad()),
  }
  Ok(())
 }
 // Verify the exact reviewed pair before any transfer of a pending witness.
 // Every row is compared against the successful journal prefix at its intent.
 pub(crate) fn validate_reviewed(&self,db:&crate::Db,slug:&str)->io::Result<()>{
  let listed=files::list(&self.f.ledger,2*LIMIT as usize)?;
  let high=listed.iter().map(|n|entry(n)).collect::<io::Result<Vec<_>>>()?.into_iter().max().unwrap_or(0);
  let mut prior=Vec::new();
  let mut settled=std::collections::BTreeSet::new();
  for n in 1..=high{
   let (r,state)=self.select_mode(n,false)?;
   if let Some((number,_))=versioned_actor(&r.actor){
    if settled.contains(&number){return Err(bad());}
    let row=crate::pr_sql::row(db,slug,number).flatten().ok_or_else(bad)?;
    if let Actor::Pr(txn)=&r.actor{
     if state==Some(b'p')&&row.status=="open"{
      let pending=crate::pr_sql::pending(db,slug).flatten().ok_or_else(bad)?;
      if n!=high||pending.number!=number||pending.attempt!=txn.attempt||pending.branch!=r.branch||
         pending.result!=Some(r.new.value)||pending.dev.as_deref()!=Some(&r.new.inode.0.to_string())||
         pending.ino.as_deref()!=Some(&r.new.inode.1.to_string()){return Err(bad());}
     }
    }
    self.check_versioned(&r,state,&row,&prior)?;
   }
   if state==Some(b'p'){
    if let Actor::Pr(txn)=&r.actor{settled.insert(txn.number);}
    prior.push(r);
   }
  }
  if files::list(&self.f.ledger,2*LIMIT as usize)?!=listed{return Err(bad());}
  Ok(())
 }
 // Fast-forward points at the source directly. Generated commits bind it
 // through the second parent or the recorded squash provenance header.
 fn reviewed_source(&self,txn:&PrTxn,old:Oid,result:Oid)->io::Result<Oid>{
  match txn.method{
   PrMergeKind::FastForward=>Ok(result),
   method=>Ok(method.result_record(self,old,result)?.source),
  }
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
     record.message!=rv_kernel::merge::commit_message(&txn.action.subject(txn.number),"").as_bytes()||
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
  if !txn.method.generated()&&txn.revision.is_none(){
   for n in 1..row.n{
    let (prior,state)=self.select(n)?;
    if let Actor::Resolution(r)=prior.actor{
     if r.number==txn.number&&r.revision.is_none()&&state==Some(b'p'){
      if r.action!=SourceAction::Resolve||resolved.is_some(){return Err(bad());}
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
 fn deleted_on_disk(&self,snap:&Snapshot,row:&Intent)->io::Result<bool>{
  if snap.archive_dir!=row.deleted()||snap.packed_branches.contains(&row.branch){return Err(bad());}
  match snap.archives.get(&row.n){
   Some(archived) if *archived==row.new&&snap.tip(&row.branch).is_none()=>Ok(true),
   Some(_)=>Err(bad()),
   None=>Ok(false),
  }
 }
 fn sync_deleted(&self,row:&Intent)->io::Result<()>{
  self.sync_parent(row)?;
  let archive=self.f.archive(false)?.ok_or_else(bad)?;
  if Some(files::inode(&archive,true,self.f.mid)?)!=row.deleted(){return Err(bad());}
  archive.sync_all()
 }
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
 pub(crate) fn inspect_copy_born_complete(&self)->io::Result<Snapshot>{
  if !self.f.named_dynamic(){return Err(bad())}
  self.inspect_complete(&Snapshot::default(),None).map(|(snap,_)|snap)
 }
 fn inspect_complete(&self,baseline:&Snapshot,pr:Option<(&crate::Db,&str)>)->io::Result<(Snapshot,crate::stop_pr_history::History)>{
  if self.f.dynamic_new()&&(!self.f.named_dynamic()||pr.is_some()||!baseline.refs.is_empty())||
   self.f.initial_main()||self.f.followup_main()||!baseline.locks.is_empty(){return Err(bad())}
  let snap=self.snapshot()?;if !snap.locks.is_empty(){return Err(bad())}
  let listed=files::list(&self.f.ledger,2*LIMIT as usize)?;
  if listed.len()%2!=0{return Err(bad())}
  let count=(listed.len()/2) as u32;
  let mut expected=baseline.ready();
  let mut history=crate::stop_pr_history::History::default();
  let mut tips=BTreeMap::<String,(Option<Ref>,Id)>::new();
  let mut deleted=std::collections::BTreeSet::new();
  let mut prior=Vec::new();
  for n in 1..=count{
   core::time(self.until)?;
   let (r,state)=self.select_mode(n,false)?;
   if deleted.contains(&r.branch)||expected.get(&r.branch).copied()!=r.old.map(|v|v.value){return Err(bad())}
   if r.deleted().is_some(){
    let landed=self.deleted_on_disk(&snap,&r)?;
    if Some(if landed{b'p'}else{b'a'})!=state{return Err(bad());}
    if landed{deleted.insert(r.branch.clone());}
   }
   if let Actor::Resolution(txn)=r.actor{
    let (db,slug)=pr.ok_or_else(bad)?;
    let row=crate::pr_sql::row(db,slug,txn.number).flatten().ok_or_else(bad)?;
    if !self.policy.good(&row.target,self.until)?{return Err(bad())}
    let receipt=self.resolution_receipt(&r,txn)?;
    if txn.revision.is_some(){
     self.check_versioned(&r,state,&row,&prior)?;
     history.versioned_resolution(&receipt,state,&row,&expected)?;
    }else{
     history.resolution(receipt,state,&row,&expected)?;
    }
   }
   if let Actor::Pr(txn)=&r.actor{
    let (db,slug)=pr.ok_or_else(bad)?;
    let row=crate::pr_sql::row(db,slug,txn.number).flatten().ok_or_else(bad)?;
    if !self.policy.good(&row.source,self.until)?{return Err(bad())}
    let old=r.old.ok_or_else(bad)?.value;
    let source=self.reviewed_source(txn,old,r.new.value)?;
    if txn.revision.is_some(){
     self.check_versioned(&r,state,&row,&prior)?;
     history.versioned_merge(txn,&r.branch,old,source,r.new.value,state,&row,&expected)?;
    }else if state==Some(b'a')&&(txn.method.generated()||history.is_resolved(txn.number)){
     history.cancelled(txn,&r.branch,old,source,&row,&expected)?;
    }else{
     history.published(txn.number,&txn.attempt,&r.branch,Some(old),source,r.new.value,state,&row,&expected)?;
    }
   }
   if tips.get(&r.branch).is_some_and(|(old,parent)|*old!=r.old||*parent!=r.parent){return Err(bad())}
   let result=match state{Some(b'p')=>{prior.push(r.clone());
     if let Some(new)=r.landed_ref(){expected.insert(r.branch.clone(),new.value);}else{expected.remove(&r.branch);}
     r.landed_ref()},
    Some(b'a')=>r.old,_=>return Err(bad())};
   tips.insert(r.branch,(result,r.parent));
  }
  if snap.ready()!=expected||snap.archives.len()!=deleted.len(){return Err(bad())}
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
  self.recover_inner(offline_abort,false)
 }
 pub(crate) fn recover_reviewed(&self,offline_abort:bool,db:&crate::Db,slug:&str)->io::Result<Result<Current,NamedRecovery>>{
  self.validate_reviewed(db,slug)?;
  self.recover_inner(offline_abort,true)
 }
 fn recover_inner(&self,offline_abort:bool,reviewed:bool)->io::Result<Result<Current,NamedRecovery>>{
  enum Plan{Finish(Intent),Abort(Intent,bool),AbortDelete(Intent),Wait}
  let mut snap=self.snapshot()?;
  let listed=files::list(&self.f.ledger,2*LIMIT as usize)?;
  let mut high=0;
  for item in &listed{high=high.max(entry(item)?);}
  if self.f.dynamic_new()&&high==0&&!snap.refs.is_empty(){return Err(bad());}
  if self.f.followup_main(){
   if !(1..=2).contains(&high){return Err(bad());}
  }else if self.f.initial_main()&&(high>1||(high==0&&!snap.refs.is_empty())){return Err(bad());}
  let mut tips=BTreeMap::<String,(Option<Ref>,Id)>::new();
  let mut last=BTreeMap::<String,Intent>::new();
  let mut resolutions=BTreeMap::new();
  let mut published=Vec::new();
  let mut records=0;let mut stock_witness=false;let mut archived=0;
  let mut plan=None;
  for n in 1..=high{
   core::time(self.until)?;
   let (r,state)=self.select(n)?;
   if self.f.followup_main()&&n==1&&state!=Some(b'p'){return Err(bad());}
   if self.f.named_dynamic()&&!tips.contains_key(&r.branch)&&r.old.is_some(){return Err(bad());}
   if last.get(&r.branch).is_some_and(|prior|prior.deleted().is_some())||
    tips.get(&r.branch).is_some_and(|(old,parent)|*old!=r.old||*parent!=r.parent){return Err(bad());}
   if !reviewed&&versioned_actor(&r.actor).is_some()&&
      (state.is_none()||state==Some(b'a')&&n==high&&!snap.locks.is_empty()){
    return Ok(Err(NamedRecovery::PreparedNeedsCleanup));
   }
   if let Actor::Resolution(txn)=r.actor{
    if txn.revision.is_none()&&resolutions.contains_key(&txn.number){return Err(bad());}
    let receipt=self.resolution_receipt(&r,txn)?;
    let landed=state.is_none()&&n==high&&snap.tip(&r.branch)==Some(r.new)&&snap.locks.is_empty()&&!offline_abort;
    if txn.revision.is_none()&&(state==Some(b'p')||landed){resolutions.insert(txn.number,receipt);}
   }
   let known=r.branch.clone();
   tips.insert(known.clone(),(r.old,r.parent));
   records+=1;
   if state.is_some(){records+=1;}
   if r.deleted().is_some(){
    let landed=self.deleted_on_disk(&snap,&r)?;
    match (state,landed){
     (Some(b'p'),true)|(None,true) if state.is_some()||n==high&&!offline_abort&&snap.locks.is_empty()=>{
      archived+=1;
      tips.insert(known.clone(),(None,r.parent));last.insert(known,r.clone());published.push(r.clone());
      if state.is_none(){plan=Some(Plan::Finish(r));}
     },
     (Some(b'a'),false)=>{},
     (None,false) if n==high&&snap.tip(&r.branch)==r.old&&snap.locks.is_empty()=>{
      plan=Some(if offline_abort{Plan::AbortDelete(r)}else{Plan::Wait});
     },
     _=>return Err(bad()),
    }
    continue;
   }
   match state{
    Some(b'p')=>{published.push(r.clone());stock_witness|=matches!(&r.actor,Actor::Git(_));tips.insert(known.clone(),(Some(r.new),r.parent));last.insert(known,r);},
    Some(b'a') if n!=high||snap.locks.is_empty()=>{},
    Some(b'a')|None if n==high=>{
     let locked=snap.locks.get(&r.branch).copied();
     if state.is_none()&&snap.tip(&r.branch)==Some(r.new)&&snap.locks.is_empty()&&!offline_abort{
      tips.insert(known.clone(),(Some(r.new),r.parent));
      stock_witness|=matches!(&r.actor,Actor::Git(_));last.insert(known,r.clone());
      published.push(r.clone());
      plan=Some(Plan::Finish(r));
     }else if snap.tip(&r.branch)==r.old&&locked==Some(r.new)&&snap.locks.len()==1{
      plan=Some(if offline_abort{Plan::Abort(r,state.is_none())}else{Plan::Wait});
     }else{return Err(bad());}
    },
    _=>return Err(bad()),
   }
  }
  if records!=listed.len()||archived!=snap.archives.len()||(!snap.locks.is_empty()&&plan.is_none()){return Err(bad());}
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
    if r.deleted().is_some(){self.sync_deleted(&r)?;}else{self.sync_parent(&r)?;}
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
   Some(Plan::AbortDelete(r))=>{
    self.sync_deleted(&r)?;
    if self.snapshot()?!=snap{return Err(bad());}
    self.terminal(&r,b'a')?;
   },
   None=>{},
  }
  self.f.ledger.sync_all()?;
  if self.snapshot()?!=snap{return Err(bad());}
  Ok(Ok(Current{snap,consumed:high,stock_witness,published,last,resolutions}))
 }
 pub fn prepare(&self,cur:&Current,branch:&str,new:Oid,actor:&[u8])->io::Result<Stage<'_>>{
  if !safe_user(actor){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::Git(actor.to_vec()))
 }
 pub(crate) fn prepare_browser_branch(&self,cur:&Current,branch:&str,new:Oid,actor:&[u8])->io::Result<Stage<'_>>{
  if !safe_user(actor)||branch=="main"||cur.snap.tip(branch).is_some(){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::BrowserBranch(actor.to_vec()))
 }
 pub(crate) fn prepare_delete(&self,cur:&Current,branch:&str,old:Ref,user:&[u8])->io::Result<DeleteStage<'_>>{
  if cur.consumed>=LIMIT||!safe_user(user)||!refs::can_delete_branch(branch)||!self.policy.good(branch,self.until)?||
     cur.snap.loose_without_packed(branch)!=Some(old)||
     !cur.snap.locks.is_empty()||self.snapshot()?!=cur.snap{return Err(bad());}
  let (dir,leaf)=self.f.parent(branch,false)?;
  let parent=files::inode(&dir,true,self.f.mid)?;
  let archive=self.f.archive(true)?.ok_or_else(bad)?;
  let archive_id=files::inode(&archive,true,self.f.mid)?;
  let mut before=cur.snap.clone();
  if before.archive_dir.replace(archive_id).is_some_and(|id|id!=archive_id)||self.snapshot()?!=before{return Err(bad());}
  let n=cur.consumed+1;
  for phase in [b'i',b'p',b'a']{
   if files::optional(&self.f.ledger,&filename(n,phase))?.is_some(){return Err(bad());}
  }
  let file=files::at(&dir,&leaf,files::RD)?;
  if refs::candidate(&file,self.f.mid)?!=old{return Err(bad());}
  file.sync_all()?;
  dir.sync_all()?;
  let r=Intent{n,root:self.f.root_id()?,db:self.f.db,parent,branch:branch.to_owned(),old:Some(old),new:old,
   actor:Actor::Delete{user:user.to_vec(),archive:archive_id},packs:self.packs.pin()};
  files::write_once(&self.f.ledger,&filename(n,b'i'),self.f.state_mid,&r.bytes())?;
  Ok(DeleteStage{j:self,r,dir,leaf,archive,before})
 }
 pub(crate) fn prepare_web_edit(&self,cur:&Current,branch:&str,new:Oid,actor:&[u8])->io::Result<Stage<'_>>{
  let initial=self.f.named_dynamic()&&cur.snap.refs.is_empty()&&branch=="main";
  if !safe_user(actor)||!initial&&cur.snap.tip(branch).is_none(){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::WebEdit(actor.to_vec()))
 }
 pub(crate) fn prepare_fork(&self,cur:&Current,new:Oid,actor:&[u8],source:[u8;32])->io::Result<Stage<'_>>{
  if !safe_user(actor)||!self.f.named_dynamic()||!cur.snap.refs.is_empty(){return Err(bad());}
  self.prepare_actor(cur,"main",new,Actor::Fork{user:actor.to_vec(),source})
 }
 pub(crate) fn prepare_template(&self,cur:&Current,new:Oid,actor:&[u8])->io::Result<Stage<'_>>{
  if !safe_user(actor)||!self.f.named_dynamic()||!cur.snap.refs.is_empty(){return Err(bad());}
  self.prepare_actor(cur,"main",new,Actor::Template(actor.to_vec()))
 }
 pub(crate) fn prepare_fork_sync(&self,cur:&Current,new:Oid,actor:&[u8])->io::Result<Stage<'_>>{
  if !safe_user(actor)||!self.f.named_dynamic()||cur.snap.tip("main").is_none(){return Err(bad());}
  self.prepare_actor(cur,"main",new,Actor::ForkSync(actor.to_vec()))
 }
 pub(crate) fn prepare_fork_review(&self,cur:&Current,branch:&str,new:Oid,actor:&[u8],source:[u8;32],base:Oid)->io::Result<Stage<'_>>{
  if !safe_user(actor)||cur.snap.tip(branch).is_some()||new==base||base==[0;20]
    ||branch!=crate::browser_fork::receiving_branch(&source,&core::hex(&new),&core::hex(&base)){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::ForkReview{user:actor.to_vec(),source,base})
 }
 pub(crate) fn fork_source(&self)->io::Result<Option<[u8;32]>>{
  let names=files::list(&self.f.ledger,2*LIMIT as usize)?;
  for name in &names{entry(name)?;}
  let mut origin=None;
  for name in names.into_iter().filter(|n|n.ends_with(".i")){
   let (intent,phase)=self.select_mode(entry(&name)?,false)?;
   if phase.is_none(){return Err(bad());}
   if let (Actor::Fork{source,..},Some(b'p'))=(intent.actor,phase){
    if origin.replace(source).is_some(){return Err(bad());}
   }
  }
  Ok(origin)
 }
 pub(crate) fn has_review_import(&self,branch:&str,tip:Oid,origin:[u8;32],target:Oid)->io::Result<bool>{
  for name in files::list(&self.f.ledger,2*LIMIT as usize)?{
   let n=entry(&name)?;
   if !name.ends_with(".p"){continue;}
   let (intent,phase)=self.select_mode(n,false)?;
   if phase==Some(b'p')&&intent.branch==branch&&intent.new.value==tip&&
    matches!(intent.actor,Actor::ForkReview{source,base,..} if source==origin&&base==target){return Ok(true);}
  }
  Ok(false)
 }
 pub(crate) fn prepare_pr(&self,cur:&Current,branch:&str,new:Oid,txn:&PrTxn)->io::Result<Stage<'_>>{
  txn.encode()?;
  if cur.snap.tip(branch).is_none(){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::Pr(txn.clone()))
 }
 pub(crate) fn prepare_resolution(&self,cur:&Current,branch:&str,new:Oid,txn:ResolutionTxn)->io::Result<Stage<'_>>{
  txn.encode()?;
  if txn.revision.is_none()&&cur.resolution(txn.number).is_some()||new==txn.base||
     cur.snap.tip(branch).map_or(true,|r|r.value==txn.base||r.value==new){return Err(bad());}
  self.prepare_actor(cur,branch,new,Actor::Resolution(txn))
 }
 fn prepare_actor(&self,cur:&Current,branch:&str,new:Oid,actor:Actor)->io::Result<Stage<'_>>{
  if cur.consumed>=LIMIT||cur.tombstoned(branch)||self.snapshot()?!=cur.snap{return Err(bad());}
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
  if before.dirs!=allowed||before.refs!=cur.snap.refs||before.packed!=cur.snap.packed||
     before.packed_branches!=cur.snap.packed_branches||before.archives!=cur.snap.archives||
     before.archive_dir!=cur.snap.archive_dir||!before.locks.is_empty(){return Err(bad());}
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
pub(crate) struct DeleteStage<'a>{j:&'a Journal<'a>,r:Intent,dir:File,leaf:String,archive:File,before:Snapshot}
impl DeleteStage<'_>{
 fn ready(&self)->io::Result<()>{
  let (row,phase)=self.j.select(self.r.n)?;
  let (parent,_)=self.j.f.parent(&self.r.branch,false)?;
  if phase.is_some()||row.bytes()!=self.r.bytes()||self.j.snapshot()?!=self.before||
     files::inode(&parent,true,self.j.f.mid)?!=self.r.parent||
     files::inode(&self.dir,true,self.j.f.mid)?!=self.r.parent||
     Some(files::inode(&self.archive,true,self.j.f.mid)?)!=self.r.deleted(){return Err(bad());}
  Ok(())
 }
 pub(crate) fn cancel(self)->io::Result<()>{
  self.ready()?;
  self.j.terminal(&self.r,b'a')
 }
 pub(crate) fn publish(self)->io::Result<()>{
  self.ready()?;
  core::time(self.j.until)?;
  files::rename_between(&self.dir,&self.leaf,&self.archive,&format!("{:04}",self.r.n),true)?;
  self.j.sync_deleted(&self.r)?;
  let mut expected=self.before;
  expected.refs.remove(&self.r.branch);
  expected.entries=expected.entries.checked_sub(1).ok_or_else(bad)?;
  if expected.archives.insert(self.r.n,self.r.new).is_some()||self.j.snapshot()?!=expected{return Err(bad());}
  self.j.terminal(&self.r,b'p')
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
   if !names.binary_search(&filename(n,b'p')).is_ok()&&!names.binary_search(&filename(n,b'a')).is_ok(){return Err(bad());}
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

 #[test]
 fn full_receipt_journal_rechecks_its_oldest_terminal(){
  use std::{fs,os::unix::fs::{DirBuilderExt,PermissionsExt},time::Duration};
  struct Scratch(std::path::PathBuf);
  impl Drop for Scratch{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
  let path=std::env::temp_dir().join(format!("rv-full-receipts-{}",std::process::id()));
  fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
  let scratch=Scratch(path);
  let ledger=files::bare_dir(&scratch.0).unwrap();
  let mid=files::mount(&ledger).unwrap();
  let mut row=resolution();
  row.actor=Actor::Git(b"author".to_vec());
  for index in 1..=LIMIT{
   row.n=index;
   for (phase,bytes) in [(b'i',row.bytes()),(b'a',row.terminal(b'a'))]{
    let path=scratch.0.join(filename(index,phase));
    fs::write(&path,bytes).unwrap();
    fs::set_permissions(path,fs::Permissions::from_mode(0o400)).unwrap();
   }
  }
  let began=Instant::now();
  let verify=||complete_receipts(&ledger,mid,row.root,row.db,row.packs,false,false,Instant::now()+Duration::from_secs(30));
  verify().unwrap();
  eprintln!("Verified {LIMIT} complete receipt pairs in {:?}",began.elapsed());
  fs::remove_file(scratch.0.join(filename(1,b'a'))).unwrap();
  assert!(verify().is_err());
 }

 fn resolution()->Intent{
  let reference=|value,inode|Ref{value:[value;20],inode:Id(1,inode),mtime:(8,0),loose:true};
  Intent{n:2,root:Id(1,2),db:Id(3,4),parent:Id(1,5),branch:"topic".into(),
   old:Some(reference(2,6)),new:reference(3,7),
   actor:Actor::Resolution(ResolutionTxn{action:SourceAction::Resolve,number:42,base:[1;20],revision:None}),packs:[9;32]}
 }
 #[test]
 fn deletion_receipt_binds_the_original_ref_inode_and_archive_directory(){
  let mut intent=resolution();
  intent.new=intent.old.unwrap();
  intent.actor=Actor::Delete{user:b"owner".to_vec(),archive:Id(1,8)};
  let wire=intent.bytes();
  assert_eq!(&wire[..4],b"RPD1");
  assert_eq!(wire.len(),RECORD);
  let decoded=Intent::read(&wire).unwrap();
  assert_eq!(decoded.bytes(),wire);
  assert_eq!(decoded.landed_ref(),None);
  assert_eq!(decoded.old,intent.old);
  assert_eq!(decoded.deleted(),Some(Id(1,8)));
  for index in [56,116,125]{
   let mut invalid=wire.clone();invalid[index]^=1;
   assert!(Intent::read(&invalid).is_err());
  }
  intent.branch="main".into();
  assert!(Intent::read(&intent.bytes()).is_err());
 }
 #[test]
 fn fork_provenance_is_bound_to_the_main_publication(){
  let mut fork=resolution();
  fork.actor=Actor::Fork{user:b"owner".to_vec(),source:[9;32]};
  fork.branch="main".into();fork.old=None;
  let raw=fork.bytes();
  let published=fork.terminal(b'p');
  assert_eq!(crate::browser_fork::source_witness(&raw,&published),Some([9;32]));
  assert_eq!(Intent::read(&raw).unwrap().bytes(),raw);
  assert!(dynamic_row(&fork,true));
  assert!(!dynamic_row(&fork,false));
  assert!(crate::browser_fork::source_witness(&raw,&fork.terminal(b'a')).is_none());
  let mut corrupt=raw;corrupt[88]=1;
  assert!(Intent::read(&corrupt).is_err());
  fork.branch="topic".into();
  assert!(Intent::read(&fork.bytes()).is_err());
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
 fn update_receipts_bind_action_revision_and_parents(){
  for (revision,tag,other) in [(None,b"RPU1",b"RPU2"),(Some(7),b"RPU2",b"RPU1")]{
   let mut row=resolution();
   let txn=ResolutionTxn{action:SourceAction::Update,number:42,base:[1;20],revision};
   row.actor=Actor::Resolution(txn);
   let mut raw=row.bytes();
   assert_eq!(raw.len(),RECORD);
   assert_eq!(&raw[..4],tag);
   let restored=Intent::read(&raw).unwrap();
   assert_eq!(restored.bytes(),raw);
   assert!(matches!(restored.actor,Actor::Resolution(actual) if actual==txn));
   raw[..4].copy_from_slice(other);
   assert!(Intent::read(&raw).is_err());
   raw[..4].copy_from_slice(tag);
   raw[167..187].fill(2);
   assert!(Intent::read(&raw).is_err());
  }
 }
 #[test]
 fn versioned_actor_extensions_keep_receipts_fixed_width(){
  const REVISION:u32=17;
  let mut r=resolution();
  let original=r.bytes();
  r.actor=Actor::Resolution(ResolutionTxn{action:SourceAction::Resolve,number:42,base:[1;20],revision:Some(REVISION)});
  let versioned=r.bytes();
  assert_eq!(&versioned[..4],b"RPR2");
  assert_eq!(&versioned[163..187],&original[163..187]);
  assert_eq!(&versioned[187..191],&REVISION.to_be_bytes());
  assert_eq!(versioned[162],28);
  assert_eq!(versioned.len(),RECORD);
  assert_eq!(Intent::read(&versioned).unwrap().bytes(),versioned);
  for (method,legacy,versioned) in [(PrMergeKind::FastForward,b"RPP1",b"RPP3"),(PrMergeKind::ThreeWay,b"RPP2",b"RPP4"),(PrMergeKind::Squash,b"RPP5",b"RPP6")]{
   let mut txn=PrTxn{number:42,attempt:"abcdefghijklmnopqrstuv".into(),method,revision:None};
   r.actor=Actor::Pr(txn.clone());
   let original=r.bytes();
   assert_eq!(&original[..4],legacy);
   assert_eq!(original[162],26);
   assert_eq!(Intent::read(&original).unwrap().bytes(),original);
   txn.revision=Some(REVISION);
   r.actor=Actor::Pr(txn);
   let raw=r.bytes();
   assert_eq!(&raw[..4],versioned);
   assert_eq!(raw[162],30);
   assert_eq!(&raw[163..189],&original[163..189]);
   assert_eq!(&raw[189..193],&REVISION.to_be_bytes());
   assert_eq!(raw.len(),RECORD);
   assert_eq!(Intent::read(&raw).unwrap().bytes(),raw);
   let mut invalid=raw;
   invalid[189..193].fill(0);
   assert!(Intent::read(&invalid).is_err());
   invalid[..4].copy_from_slice(legacy);
   assert!(Intent::read(&invalid).is_err());
  }
 }
 #[test]
 fn reviewed_pair_counts_successful_resolution_and_later_branch_changes(){
  let row=crate::pr_sql::Row{source:"topic".into(),target:"main".into(),from:[2;20],base:[1;20],
    status:"open".into(),merged:None,merged_by:None};
  let reference=|value,inode|Ref{value:[value;20],inode:Id(1,inode),mtime:(8,0),loose:true};
  let mut first=resolution();
  first.actor=Actor::Git(b"alice".to_vec());
  let mut target=first.clone();
  target.branch="main".into();
  target.old=Some(reference(1,8));
  target.new=reference(4,9);
  let mut solved=resolution();
  solved.old=Some(reference(3,7));
  solved.new=reference(5,10);
  solved.actor=Actor::Resolution(ResolutionTxn{action:SourceAction::Resolve,number:42,base:[4;20],revision:Some(2)});
  let prior=vec![first,target,solved];
  assert_eq!(revision(&row,&prior[..2]),Some(crate::pr_revisions::Revision{number:2,source:[3;20],target:[4;20]}));
  assert_eq!(revision(&row,&prior),Some(crate::pr_revisions::Revision{number:3,source:[5;20],target:[4;20]}));
 }
 #[test]
 fn resolution_receipt_is_never_an_acknowledged_stock_push(){
  let r=resolution();
  let mut snap=Snapshot::default();
  snap.refs.insert(r.branch.clone(),r.new);
  let current=Current{snap,last:BTreeMap::from([(r.branch.clone(),r)]),resolutions:BTreeMap::new(),published:Vec::new(),consumed:2,stock_witness:true};
  assert!(!current.replay("topic",Some([2;20]),[3;20],b"alice"));
 }
}
