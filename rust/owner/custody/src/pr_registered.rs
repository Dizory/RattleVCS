// SPDX-License-Identifier: MIT
//! Native Rust graph/branch rules, shared ref publisher + Forge .29 metadata.
use super::{core::{self,Core},files::Id,finish,graph,ledger::{Journal,NamedRecovery,PrLatest,PrPhase,PrMergeKind,PrTxn,ResolutionTxn},
            now,open_guard,packed::PackedObjects,policy::Policy,pr_sql as sql,refs,Admission,Anchor,Oid,PublishGate};
use sql::V::{T,N};
use super::browser_pr::{Approval, Merge, MergeCommit, Outcome, Resolve, SourceAction, UpdateBranch};
use std::time::{Duration,Instant};
const WRITE:i64=256;
const MERGE:i64=512;

pub enum PrCall{
 Open{source:String,target:String,from:Oid,base:Oid,title:String,body:String,draft:bool},
 Merge{number:u32,from:Oid,base:Oid},
 Review(super::AgentReview),
 Ready(u32),
}
#[derive(Debug)]
pub enum PrReply{
 Done{number:u32,body:String,ref_after:Option<(String,Oid)>},
 Existing(u32),Stale,Limit,
 Unauthorized,Denied,Bad,Busy,Queue,Unavailable,Uncertain,
}

pub use sql::{PrAudience,PrPrincipal};
pub fn transport_pr_principal(claim:&Admission,token:&[u8],audience:PrAudience,deadline:Instant)->Option<Option<PrPrincipal>>{
 if Instant::now()>=deadline{return None;}
 claim.verify().ok()?;
 let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
 let db=open_guard(&anchor,false)?;
 db.signed_id()?;
 let p=sql::agent(&db,claim.slug(),token,audience,1023)?;
 finish(&anchor,db)?;
 Some(p)
}
pub fn pending_pr_guard(claim:&Admission)->Option<bool>{
 let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
 let db=open_guard(&anchor,false)?;
 db.signed_id()?;
 let p=sql::pending(&db,claim.slug())?.is_none();
 finish(&anchor,db)?;
 Some(p)
}

fn same_pending(p:&sql::Pending,r:&PrLatest)->bool{
 p.number==r.txn.number&&p.attempt==r.txn.attempt&&p.branch==r.branch&&p.result==Some(r.value)&&
 p.dev.as_deref()==Some(&r.witness.0.to_string())&&p.ino.as_deref()==Some(&r.witness.1.to_string())
}
fn db_tip(row:&sql::Row,r:&PrLatest)->bool{
 row.source!=row.target&&row.target==r.branch&&(r.txn.revision.is_some()||row.base==r.old&&match &r.resolved{
  Some(receipt)=>receipt.txn.action==SourceAction::Resolve&&!r.txn.method.generated()&&receipt.matches(row)&&receipt.value==r.source&&r.source==r.value,
  None=>row.from==r.source,
 })
}
pub fn reconcile_pr_registered(claim:&Admission,gate:&PublishGate<'_>,stop:Instant)->Option<()>{
 gate.verify(claim).ok()?;
 let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
 let f=refs::Fixture::open(claim).ok()?;
 let core=Core::open().ok()?;let branch=Policy::open().ok()?;
 let packs=if claim.named_dynamic(){PackedObjects::open_initial(f.objects(),stop)}else{PackedObjects::open(f.objects(),stop)}.ok()?;
 let j=Journal{f:&f,guest:&core,policy:&branch,packs:&packs,until:stop};
 let db=open_guard(&anchor,true)?;
 db.signed_id()?;
 j.validate_reviewed(&db,claim.slug()).ok()?;
 let latest=j.latest_pr().ok()?;
 let pending=sql::pending(&db,claim.slug())?;
 if let Some((receipt,phase))=j.latest_resolution().ok()?{
  if latest.is_some()||pending.is_some(){return None;}
  let row=sql::row(&db,claim.slug(),receipt.txn.number)??;
  if (receipt.txn.revision.is_none()&&!receipt.matches(&row))||!matches!(row.status.as_str(),"open"|"closed")||
     j.snapshot().ok()?.tip(&row.target)?.value!=receipt.txn.base{return None;}
  let landed=phase==PrPhase::Landed;
  let recovered=j.recover_reviewed(!landed,&db,claim.slug()).ok()?.ok()?;
  if recovered.snap.tip(&row.source)?.value!=if landed{receipt.value}else{receipt.from}{return None;}
 }
 match (latest,pending){
  (None,None)=>{},
  (None,Some(_))=>return None, // Not a publication made by this joint host.
  (Some(r),pending)=>{
   let recorded=sql::row(&db,claim.slug(),r.txn.number)??;
   if !db_tip(&recorded,&r)||j.snapshot().ok()?.tip(&recorded.source)?.value!=r.source{return None;}
   let published=r.phase==PrPhase::Landed;
   if let Some(ref p)=pending{
    if !same_pending(p,&r)||recorded.status!="open"{return None;}
    sql::outbox(&db,claim.slug(),p)?;
   }else if published{
    if recorded.status!="merged"||recorded.merged!=Some(r.value)||recorded.merged_by.is_none(){return None;}
   }else if !matches!(recorded.status.as_str(),"open"|"closed"){return None;}
   // recover(true) only when the latest exact PR entry is a recorded
   // pre-rename attempt. It never advances the actual target ref.
   let recovered=j.recover_reviewed(!published,&db,claim.slug()).ok()?.ok()?;
   let expected=if published{r.value}else{r.old};
   if recovered.snap.tip(&r.branch).map(|x|x.value)!=Some(expected){return None;}
   if let Some(p)=pending{
    let event=sql::outbox(&db,claim.slug(),&p)?;
    sql::release(&db,claim.slug(),&p,&event,published)?;
    if (r.txn.revision.is_some()||r.txn.method.generated()||r.resolved.is_some())&&!published{
     cancel_reviewed(&j,&db,claim.slug(),&p,&recorded)?;
    }else{sql::complete(&db,claim.slug(),&p,&recorded,published)?;}
   }
  }
 }
 gate.verify(claim).ok()?;
 db.signed_id()?;
 finish(&anchor,db)
}

fn cancel_reviewed(j:&Journal<'_>,db:&super::Db,slug:&str,p:&sql::Pending,row:&sql::Row)->Option<()>{
 j.validate_reviewed(db,slug).ok()?;
 let disk=j.latest_pr().ok()??;
 let snap=j.snapshot().ok()?;
 if (disk.txn.revision.is_none()&&!disk.txn.method.generated()&&disk.resolved.is_none())||disk.phase!=PrPhase::Aborted||!same_pending(p,&disk)||!db_tip(row,&disk)||
    !snap.locks.is_empty()||snap.tip(&row.source)?.value!=disk.source||snap.tip(&row.target)?.value!=disk.old{return None;}
 sql::cancel_reviewed(db,slug,p)
}

enum Caller<'a>{
 Agent{token:&'a [u8],audience:PrAudience},
 Browser{request:super::browser_pr::Session<'a>,grant_live:&'a dyn Fn()->bool,merge:bool,resolved_live:Option<&'a dyn Fn()->bool>,approval:Option<Approval<'a>>,method:PrMergeKind,revision:Option<u32>},
}
impl Caller<'_>{
 fn authorized(&self,db:&super::Db,slug:&str,who:&Option<PrPrincipal>,scope:i64)->Option<bool>{
  match (self,who){
   (Caller::Browser{request,grant_live,merge,..},None)=>Some(
     matches!((*merge,scope),(true,MERGE)|(false,WRITE))&&grant_live()&&sql::browser_writer(db,slug,request)?),
   (Caller::Agent{token,audience},Some(expected))=>Some(sql::agent(db,slug,token,*audience,scope)?.as_ref()==Some(expected)),
   _=>Some(false),
  }
 }
 fn merge_authorized(&self,db:&super::Db,slug:&str,who:&Option<PrPrincipal>,resolved:bool)->Option<bool>{
  if resolved&&!matches!(self,Caller::Browser{resolved_live:Some(live),approval:None,..} if live()){
   return Some(false);
  }
  self.authorized(db,slug,who,MERGE)
 }
 fn author<'a>(&'a self,who:&'a Option<PrPrincipal>)->Option<sql::Author<'a>>{
  match (self,who){
   (Caller::Browser{request,..},None)=>Some(sql::Author::Human(request.username)),
   (Caller::Agent{..},Some(agent))=>Some(sql::Author::Agent(&agent.id)),
   _=>None,
  }
 }
}

pub fn call_pr_registered(claim:&Admission,gate:&PublishGate<'_>,token:&[u8],audience:PrAudience,input:PrCall,
                           pack_pin:[u8;32],deadline:Instant)->PrReply{
 registered(claim,gate,Caller::Agent{token,audience},input,pack_pin,deadline)
}

/// The open endpoint cannot accept a merge frame or select another repository.
pub fn open_browser_pr(claim:&Admission,gate:&PublishGate<'_>,bytes:&[u8],pack_pin:[u8;32],
                      grant_live:&dyn Fn()->bool,until:Instant)->super::browser_pr::Outcome{
 use super::browser_pr::{Open,Outcome};
 let Some(request)=Open::decode(bytes) else{return Outcome::Denied};
 let (Some(from),Some(base))=(core::oid(request.expected_source.as_bytes()),core::oid(request.expected_target.as_bytes()))
  else{return Outcome::Denied};
 if !grant_live()||Instant::now()>=until{return Outcome::Denied}
 let input=PrCall::Open{source:request.source.into(),target:request.target.into(),from,base,title:request.title.into(),body:request.body.into(),draft:request.draft};
 match registered(claim,gate,Caller::Browser{request:request.session(),grant_live,merge:false,resolved_live:None,approval:None,method:PrMergeKind::FastForward,revision:None},input,pack_pin,until){
  PrReply::Done{number,ref_after:None,..}=>Outcome::Opened(number),
  PrReply::Existing(number)=>Outcome::Existing(number),
  PrReply::Stale=>Outcome::Stale,
  PrReply::Denied|PrReply::Bad|PrReply::Unauthorized=>Outcome::Denied,
  PrReply::Busy|PrReply::Queue=>Outcome::Busy,
  PrReply::Limit=>Outcome::Limit,
  PrReply::Unavailable=>Outcome::Unavailable,
  PrReply::Done{..}|PrReply::Uncertain=>Outcome::Uncertain,
 }
}

/// Publish exactly the reviewed pair. The owner must update the same cache as
/// stock Git before dropping the original gate or acknowledging the browser.
pub fn merge_browser_pr(claim:&Admission,gate:&PublishGate<'_>,bytes:&[u8],pack_pin:[u8;32],resolved_live:&dyn Fn()->bool,
                       grant_live:&dyn Fn()->bool,until:Instant,
                       landed:impl FnOnce(&str,Oid,Oid)->bool)->super::browser_pr::Outcome{
 let Some(request)=Merge::decode(bytes) else{return Outcome::Denied};
 merge_reviewed(claim,gate,request,PrMergeKind::FastForward,None,Some(resolved_live),pack_pin,grant_live,until,landed)
}
pub fn merge_commit_browser_pr(claim:&Admission,gate:&PublishGate<'_>,bytes:&[u8],pack_pin:[u8;32],
                       grant_live:&dyn Fn()->bool,until:Instant,
                       landed:impl FnOnce(&str,Oid,Oid)->bool)->Outcome{
 let Some(request)=MergeCommit::decode(bytes) else{return Outcome::Denied};
 merge_reviewed(claim,gate,request.pair,PrMergeKind::ThreeWay,Some(request.approval),None,pack_pin,grant_live,until,landed)
}
pub fn squash_browser_pr(claim:&Admission,gate:&PublishGate<'_>,bytes:&[u8],pack_pin:[u8;32],
                        grant_live:&dyn Fn()->bool,until:Instant,
                        landed:impl FnOnce(&str,Oid,Oid)->bool)->Outcome{
 let Some(request)=MergeCommit::decode_squash(bytes) else{return Outcome::Denied};
 merge_reviewed(claim,gate,request.pair,PrMergeKind::Squash,Some(request.approval),None,pack_pin,grant_live,until,landed)
}
fn merge_reviewed(claim:&Admission,gate:&PublishGate<'_>,request:Merge<'_>,method:PrMergeKind,approval:Option<Approval<'_>>,
                  resolved_live:Option<&dyn Fn()->bool>,pack_pin:[u8;32],grant_live:&dyn Fn()->bool,until:Instant,
                  landed:impl FnOnce(&str,Oid,Oid)->bool)->Outcome{
 let (Some(from),Some(base))=(core::oid(request.expected_source.as_bytes()),core::oid(request.expected_target.as_bytes()))
  else{return Outcome::Denied};
 if !grant_live()||Instant::now()>=until{return Outcome::Denied}
 if request.revision.is_some()&&approval.is_none()&&!resolved_live.is_some_and(|live|live()){return Outcome::Denied;}
 let caller=Caller::Browser{request:request.session,grant_live,merge:true,resolved_live,approval,method,revision:request.revision};
 let input=PrCall::Merge{number:request.number,from,base};
 match registered(claim,gate,caller,input,pack_pin,until){
  PrReply::Done{number,ref_after:Some((branch,new)),..} if number==request.number&&new!=base&&(new!=from)==method.generated()=>{
   if !landed(&branch,base,new){return Outcome::Uncertain}
   // A revoked session must not suppress a committed ref in the Git cache.
   let live=browser_live(claim,gate,&request.session,&||grant_live()&&
    (request.revision.is_none()||approval.is_some()||resolved_live.is_some_and(|live|live())));
   match live{Some(true)=>Outcome::Merged(number),Some(false)=>Outcome::Denied,None=>Outcome::Uncertain}
  },
  PrReply::Existing(n) if n==request.number=>Outcome::Existing(n),
  PrReply::Bad|PrReply::Stale=>Outcome::Stale,
  PrReply::Denied|PrReply::Unauthorized=>Outcome::Denied,
  PrReply::Busy|PrReply::Queue=>Outcome::Busy,
  PrReply::Unavailable=>Outcome::Unavailable,
  _=>Outcome::Uncertain,
 }
}

fn browser_live(claim:&Admission,gate:&PublishGate<'_>,session:&super::browser_pr::Session<'_>,
                grant_live:&dyn Fn()->bool)->Option<bool>{
 gate.verify(claim).ok()?;
 let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
 let db=open_guard(&anchor,false)?;
 db.signed_id()?;
 let ok=grant_live()&&sql::browser_writer(&db,claim.slug(),session)?;
 finish(&anchor,db)?;
 Some(ok)
}

struct SourceRequest<'a> {
    pair: Merge<'a>,
    ancestor: &'a str,
    tree: &'a str,
    // None means a clean, automatic update. A resolution frame always
    // provides at least one explicitly submitted replacement.
    replacements: Option<Vec<&'a str>>,
}

impl<'a> SourceRequest<'a> {
    fn decode(action: SourceAction, bytes: &'a [u8]) -> Option<Self> {
        match action {
            SourceAction::Resolve => {
                let Resolve { pair, ancestor, tree, replacements } = Resolve::decode(bytes)?;
                Some(Self { pair, ancestor, tree, replacements: Some(replacements) })
            }
            SourceAction::Update => {
                let UpdateBranch { pair, ancestor, tree } = UpdateBranch::decode(bytes)?;
                Some(Self { pair, ancestor, tree, replacements: None })
            }
        }
    }

    fn action(&self) -> SourceAction {
        if self.replacements.is_some() { SourceAction::Resolve } else { SourceAction::Update }
    }
}

/// The owner recomputes the reviewed tree and publishes only the source
/// branch. The callback advances the same ref in the running Git cache.
pub fn change_browser_pr_source(claim:&Admission,gate:&PublishGate<'_>,action:SourceAction,bytes:&[u8],pack_pin:[u8;32],
                                grant_live:&dyn Fn()->bool,until:Instant,
                                landed:impl FnOnce(&str,Oid,Oid)->bool)->Outcome{
 let Some(request)=SourceRequest::decode(action,bytes) else{return Outcome::Denied};
 let (Some(from),Some(base))=(core::oid(request.pair.expected_source.as_bytes()),core::oid(request.pair.expected_target.as_bytes()))
  else{return Outcome::Denied};
 if !grant_live()||Instant::now()>=until{return Outcome::Denied}
 let until=until.min(Instant::now()+Duration::from_secs(30));
 let number=request.pair.number;
 match change_source(claim,gate,&request,from,base,pack_pin,grant_live,until).unwrap_or(PrReply::Unavailable){
  PrReply::Done{number:n,ref_after:Some((branch,new)),..} if n==number&&new!=from&&new!=base=>{
   if !landed(&branch,from,new){return Outcome::Uncertain}
   match browser_live(claim,gate,&request.pair.session,grant_live){
    Some(true)=>match action{SourceAction::Resolve=>Outcome::Resolved(n),SourceAction::Update=>Outcome::Updated(n)},
    Some(false)=>Outcome::Denied,None=>Outcome::Uncertain,
   }
  },
  PrReply::Existing(n) if n==number=>Outcome::Existing(n),
  PrReply::Bad|PrReply::Stale=>Outcome::Stale,
  PrReply::Denied|PrReply::Unauthorized=>Outcome::Denied,
  PrReply::Busy|PrReply::Queue=>Outcome::Busy,
  PrReply::Limit=>Outcome::Limit,
  PrReply::Unavailable=>Outcome::Unavailable,
  _=>Outcome::Uncertain,
 }
}

fn change_source(claim:&Admission,gate:&PublishGate<'_>,request:&SourceRequest<'_>,from:Oid,base:Oid,
           pack_pin:[u8;32],grant_live:&dyn Fn()->bool,until:Instant)->Option<PrReply>{
 gate.verify(claim).ok()?;
 let slug=claim.slug();
 let number=request.pair.number;
 let action=request.action();
 let revision=request.pair.revision;
 let session=&request.pair.session;
 let actor=session.username;
 let permitted=|db:&super::Db|Some(grant_live()&&sql::browser_writer(db,slug,session)?);
 let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
 let f=refs::Fixture::open(claim).ok()?;
 let core=Core::open().ok()?;
 let policy=Policy::open().ok()?;
 let mut packs=if claim.named_dynamic(){PackedObjects::open_initial(f.objects(),until)}else{PackedObjects::open(f.objects(),until)}.ok()?;
 if packs.pin()!=pack_pin{return None;}
 packs.retain_merge_reads();
 let j=Journal{f:&f,guest:&core,policy:&policy,packs:&packs,until};
 let db=open_guard(&anchor,true)?;
 db.signed_id()?;
 if sql::pending(&db,slug)?.is_some(){return Some(PrReply::Uncertain);}
 j.validate_reviewed(&db,slug).ok()?;
 let current=match j.recover(false).ok()?{
  Ok(st)=>st,Err(NamedRecovery::PreparedNeedsCleanup|NamedRecovery::Ambiguous)=>return Some(PrReply::Uncertain),
  Err(_)=>return None,
 };
 if !current.stock_witness{return Some(PrReply::Busy);}
 if !permitted(&db)?||super::repository_archived(claim)?{return Some(PrReply::Denied);}
 let Some(row)=sql::row(&db,slug,number)? else{return Some(PrReply::Denied);};
 if row.source==row.target||from==base||sql::has_intent(&db,slug,number)?||
    !policy.good(&row.source,until).ok()?||!policy.good(&row.target,until).ok()?{return Some(PrReply::Stale);}
 let live_pair=current.snap.tip(&row.source).zip(current.snap.tip(&row.target)).map(|(src,dst)|(src.value,dst.value));
 let replay=if let Some(rev)=revision{
  let current_rev=current.revision(&row);
  if row.status!="open"{return Some(PrReply::Stale);}
  match current.versioned_resolution(number,rev){
   Some((kind,original,target,result)) if kind==action&&(original,target)==(from,base)&&live_pair==Some((result,base))&&
      current_rev.is_some_and(|p|rev.checked_add(1)==Some(p.number)&&(p.source,p.target)==(result,base))=>Some(result),
   Some(_)=>return Some(PrReply::Stale),
   None if live_pair==Some((from,base))&&current_rev.is_some_and(|p|(p.number,p.source,p.target)==(rev,from,base))=>None,
   None=>return Some(PrReply::Stale),
  }
 }else{
  if row.from!=from||row.base!=base{return Some(PrReply::Stale);}
  if let Some(receipt)=current.resolution(number){
   if receipt.txn.action!=action||!receipt.matches(&row)||!(row.status=="open"||row.status=="merged"&&row.merged==Some(receipt.value)){
    return Some(PrReply::Stale);
   }
   if action==SourceAction::Update && (row.status!="open"||live_pair!=Some((receipt.value,base))||
      !current.revision(&row).is_some_and(|p|p.number==1&&(p.source,p.target)==(receipt.value,base))){
    return Some(PrReply::Stale);
   }
   Some(receipt.value)
  }else if row.status=="open"&&live_pair==Some((from,base))&&
      (action==SourceAction::Resolve||current.revision(&row).is_none()){None}
  else{return Some(PrReply::Stale);}
 };
 let roots:Vec<_>=if replay.is_some(){vec![base,from]}else{current.snap.retained_tips().collect()};
 let plan=if let Some(edits)=&request.replacements{
  let Ok(plan)=graph::prepare_resolution(&j,roots.into_iter(),base,from) else{return Some(PrReply::Stale);};
  if core::hex(&plan.ancestor)!=request.ancestor{return Some(PrReply::Stale);}
  let Ok(plan)=plan.resolve(edits) else{return Some(PrReply::Stale);};
  plan
 }else{
  let Ok(plan)=graph::prepare_merge(&j,roots.into_iter(),base,from) else{return Some(PrReply::Stale);};
  if core::hex(&plan.ancestor)!=request.ancestor{return Some(PrReply::Stale);}
  plan.onto_source()
 };
 if core::hex(&plan.tree)!=request.tree{return Some(PrReply::Stale);}
 let subject=action.subject(number);
 if let Some(result)=replay{
  let record=graph::resolution_record(&j,from,result).ok()?;
  if record.source!=base||record.tree!=plan.tree||record.browser_actor()!=Some(actor)||
     record.message!=rv_kernel::merge::commit_message(&subject,"").as_bytes(){return Some(PrReply::Stale);}
  if !permitted(&db)?{return Some(PrReply::Denied);}
  gate.verify(claim).ok()?;db.signed_id()?;
  finish(&anchor,db)?;
  return Some(PrReply::Existing(number));
 }
 if current.consumed>=super::ledger::LIMIT{return Some(PrReply::Limit);}
 if !super::automation::direct(claim,&row.source)?{return Some(PrReply::Denied);}
 if !permitted(&db)?{return Some(PrReply::Denied);}
 gate.verify(claim).ok()?;
 let objects=plan.commit(actor,now()?,&subject,"")?;
 let result=objects.commit;
 graph::install_merge(&j,&objects).ok()?;
 let proof=graph::check(f.objects(),f.mid,current.snap.retained_tips(),from,result,&core,&packs,until).ok()?;
 if j.snapshot().ok()?!=current.snap{return Some(PrReply::Stale);}
 if !permitted(&db)?{return Some(PrReply::Denied);}
 if Instant::now()>=until{return Some(PrReply::Busy);}
 let outcome=(||{
  let txn=ResolutionTxn{action,number,base,revision};
  let mut stage=j.prepare_resolution(&current,&row.source,result,txn).ok()?;
  let (receipt,phase)=j.latest_resolution().ok()??;
  if phase!=PrPhase::Staged||receipt.txn!=txn||receipt.branch!=row.source||receipt.from!=from||receipt.value!=result{return None;}
  j.validate_reviewed(&db,slug).ok()?;
  gate.verify(claim).ok()?;db.signed_id()?;
  finish(&anchor,db)?;
  barrier("before-rename")?;
  let guard=open_guard(&anchor,true)?;
  guard.signed_id()?;
  let observed=sql::row(&guard,slug,number)??;
  if observed.status!="open"||observed.source!=row.source||observed.target!=row.target||
     observed.from!=row.from||observed.base!=row.base||
     sql::pending(&guard,slug)?.is_some()||sql::has_intent(&guard,slug,number)?{return None;}
  j.validate_reviewed(&guard,slug).ok()?;
  gate.verify(claim).ok()?;
  f.no_merge_overrides().ok()?;
  proof.recheck(f.objects(),f.mid,from,result,&packs,until).ok()?;
  stage.ready().ok()?;
  if !permitted(&guard)?{
   stage.cancel().ok()?;
   finish(&anchor,guard)?;
   return Some(PrReply::Denied);
  }
  stage.rename().ok()?;
  barrier("after-rename")?;
  stage.durable().ok()?;
  gate.verify(claim).ok()?;guard.signed_id()?;
  finish(&anchor,guard)?;
  super::automation::pushed(claim,&row.source,result,actor);
  Some(PrReply::Done{number,body:String::new(),ref_after:Some((row.source,result))})
 })();
 Some(outcome.unwrap_or(PrReply::Uncertain))
}

fn registered(claim:&Admission,gate:&PublishGate<'_>,caller:Caller<'_>,input:PrCall,
              pack_pin:[u8;32],deadline:Instant)->PrReply{
 fn call(claim:&Admission,gate:&PublishGate<'_>,caller:Caller<'_>,input:PrCall,
         pack_pin:[u8;32],until:Instant)->Option<PrReply>{
  gate.verify(claim).ok()?;
  let slug=claim.slug();
  let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
  let f=refs::Fixture::open(claim).ok()?;
  let core=Core::open().ok()?;let policy=Policy::open().ok()?;
  let mut packs=if claim.named_dynamic(){PackedObjects::open_initial(f.objects(),until)}else{PackedObjects::open(f.objects(),until)}.ok()?;
  if packs.pin()!=pack_pin{return None;}
  if matches!(&caller,Caller::Browser{approval:Some(_),..}){packs.retain_merge_reads();}
  let j=Journal{f:&f,guest:&core,policy:&policy,packs:&packs,until};
  // A later tool invocation may not finalize or advance a prior
  // transaction by interpreting an unmatched ref witness. Recover under
  // the admitted owner explicitly before normal requests resume.
  let db=open_guard(&anchor,true)?;
  db.signed_id()?;
  if sql::pending(&db,slug)?.is_some(){return Some(PrReply::Uncertain);}
  j.validate_reviewed(&db,slug).ok()?;
  let current=match j.recover(false).ok()?{
   Ok(st)=>st,Err(NamedRecovery::PreparedNeedsCleanup|NamedRecovery::Ambiguous)=>return Some(PrReply::Uncertain),
   Err(_)=>return None,
  };
  // Until copy enrollment has a separately authenticated database-only
  // checkpoint, do not invalidate the stricter pristine-census rule.
  if !current.stock_witness{return Some(PrReply::Busy);}
  let scope=if matches!(&input,PrCall::Merge{..}){MERGE}else{WRITE};
  let who=match &caller{
   Caller::Agent{token,audience}=>match sql::agent(&db,slug,token,*audience,scope)?{
    Some(id)=>Some(id),
    None=>return Some(if sql::agent(&db,slug,token,*audience,1023)?.is_some(){PrReply::Denied}else{PrReply::Unauthorized}),
   },
   Caller::Browser{..}=>{
    if !caller.authorized(&db,slug,&None,scope)?{return Some(PrReply::Denied)}
    None
   },
  };
  if super::repository_archived(claim)?{return Some(PrReply::Denied);}
  match input{
   PrCall::Ready(number)=>{
    let Some(agent)=&who else{return Some(PrReply::Denied)};
    if !matches!(&caller,Caller::Agent{audience:PrAudience::Api,..})
       || sql::subscribed(&db,slug,&agent.id)?{return Some(PrReply::Denied);}
    let author=caller.author(&who)?.name();
    if sql::n(&db,b"SELECT count(*) FROM main.pull_requests WHERE slug=?1 AND number=?2 AND author=?3",
              &[T(slug),N(number.into()),T(&author)])? != 1 {return Some(PrReply::Denied);}
    let Some(row)=sql::row(&db,slug,number)?else{return Some(PrReply::Denied)};
    if row.status!="open"||sql::has_intent(&db,slug,number)?{return Some(PrReply::Stale);}
    if super::pr_draft::is_draft(claim,number)?{
     super::pr_draft::attach(claim,&db)?;
     sql::act(&db,b"DELETE FROM ws.pull_drafts WHERE slug=?1 AND number=?2",&[T(slug),N(number.into())])?;
    }
    let body=format!(r#"{{"slug":"{slug}","number":{number},"draft":false,"status":"open"}}"#);
    if !caller.authorized(&db,slug,&who,WRITE)?{return Some(PrReply::Unauthorized);}
    if Instant::now()>=until{return Some(PrReply::Busy);}
    gate.verify(claim).ok()?;db.signed_id()?;
    if finish(&anchor,db).is_none(){return Some(PrReply::Uncertain);}
    Some(PrReply::Done{number,body,ref_after:None})
   },
   PrCall::Review(input)=>{
    let Some(agent)=&who else{return Some(PrReply::Denied)};
    if !matches!(&caller,Caller::Agent{audience:PrAudience::Api,..})
       || sql::subscribed(&db,slug,&agent.id)?{return Some(PrReply::Denied);}
    let Some(row)=sql::row(&db,slug,input.number)? else{return Some(PrReply::Denied)};
    let revision=current.review_pair(&row)?;
    if row.status!="open"||[revision.source,revision.target]!=[input.from,input.base]
       ||input.expected_revision.is_some_and(|expected|expected!=revision.number)
       ||current.snap.tip(&row.source).map(|p|p.value)!=Some(input.from)
       ||current.snap.tip(&row.target).map(|p|p.value)!=Some(input.base)
       ||sql::n(&db,b"SELECT count(*) FROM main.pull_request_merges WHERE slug=?1 AND pr_number=?2\0",
                 &[T(slug),N(input.number.into())])?!=0{
     return Some(PrReply::Stale);
    }
    let result=super::pr_agent_review::apply(&db,slug,sql::Author::Agent(&agent.id),revision.number,&input)?;
    if !matches!(result,PrReply::Done{..}){return Some(result);}
    if j.snapshot().ok()?!=current.snap{return Some(PrReply::Stale);}
    if !caller.authorized(&db,slug,&who,WRITE)?{return Some(PrReply::Unauthorized);}
    if Instant::now()>=until{return Some(PrReply::Busy);}
    gate.verify(claim).ok()?;db.signed_id()?;
    if finish(&anchor,db).is_none(){return Some(PrReply::Uncertain);}
    Some(result)
   },
   PrCall::Open{source,target,from,base,title,body,draft}=>{
    let author=caller.author(&who)?;
    let actor=author.name();
    if !policy.good(&source,until).ok()?||!policy.good(&target,until).ok()?||source==target||
      title.trim().is_empty()||title.len()>240||title.chars().count()>120||body.len()>4096||body.chars().count()>1000{
     return Some(PrReply::Bad);
    }
    let (Some(source_at),Some(target_at))=(current.snap.tip(&source),current.snap.tip(&target))
       else{return Some(PrReply::Stale)};
    if source_at.value!=from||target_at.value!=base||from==base{return Some(PrReply::Stale);}
    // Existing bounded native graph/export check with all actual advertised
    // tips. No ancestry constraint for PR creation.
    let proofs=graph::check(f.objects(),f.mid,current.snap.retained_tips(),[0;20],from,&core,&packs,until).ok()?;
    let existing=sql::n(&db,b"SELECT coalesce(max(number),0) FROM main.pull_requests WHERE slug=?1 AND source=?2 AND target=?3 AND status='open'\0",
                          &[T(slug),T(&source),T(&target)])?;
    if existing!=0{
     if matches!(&caller,Caller::Browser{..}|Caller::Agent{audience:PrAudience::Api,..}){
      if !caller.authorized(&db,slug,&who,WRITE)?{return Some(PrReply::Denied)}
      gate.verify(claim).ok()?;db.signed_id()?;
      let id=u32::try_from(existing).ok().filter(|n|(1..=2147483647).contains(n))?;
      finish(&anchor,db)?;
      return Some(PrReply::Existing(id))
     }
     return Some(PrReply::Bad)
    }
    if sql::n(&db,b"SELECT count(*) FROM main.pull_requests WHERE slug=?1\0",&[T(slug)])?>=256||
       sql::n(&db,b"SELECT count(*) FROM main.pull_requests\0",&[])?>=4096{return Some(PrReply::Limit)}
    if let Some(agent)=&who{
     if sql::subscribed(&db,slug,&agent.id)?{return Some(PrReply::Denied)}
    }
    let number=sql::n(&db,b"SELECT coalesce(max(number),0) FROM main.pull_requests WHERE slug=?1\0",&[T(slug)])?.checked_add(1)?;
    if !(1..=2147483647).contains(&number){return Some(PrReply::Bad)}
    if draft {
     super::pr_draft::attach(claim,&db)?;
     sql::act(&db,b"INSERT INTO ws.pull_drafts(slug,number) VALUES(?1,?2)",&[T(slug),N(number)])?;
     super::pr_draft::check_size(&db)?;
    }
    let ts=now()?;
    sql::act(&db,b"INSERT INTO main.pull_requests(slug,number,title,body,author,source,target,source_oid,target_oid,status,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'open',?10,?10)\0",
           &[T(slug),N(number),T(&title),T(&body),T(&actor),T(&source),T(&target),T(&core::hex(&from)),T(&core::hex(&base)),N(ts)])?;
    let Some(event)=sql::plan_event(&db,slug,author,sql::Kind::Opened,number as u32,ts)? else{return Some(PrReply::Queue);};
    event.write(&db)?;
    let response=if draft{sql::draft_response(&db,slug,number as u32,true)?}else{sql::response(&db,slug,number as u32)?};
    if j.snapshot().ok()?!=current.snap{return Some(PrReply::Bad);}
    proofs.recheck(f.objects(),f.mid,[0;20],from,&packs,until).ok()?;
    if !caller.authorized(&db,slug,&who,WRITE)?{return Some(PrReply::Denied)}
    if Instant::now()>=until{return Some(PrReply::Busy)}
    gate.verify(claim).ok()?;db.signed_id()?;
    // COMMIT can succeed even if a subsequent durability witness check
    // fails. Never represent a possibly completed PR open as retryable.
    if finish(&anchor,db).is_none(){return Some(PrReply::Uncertain);}
    Some(PrReply::Done{number:number as u32,body:response,ref_after:None})
   },
   PrCall::Merge{number,from,base}=>{
    let author=caller.author(&who)?;
    let actor=author.name();
    let (approval,method,revision)=match &caller{
     Caller::Browser{approval,method,revision,..}=>(*approval,*method,*revision),
     Caller::Agent{..}=>(None,PrMergeKind::FastForward,None),
    };
    let Some(row)=sql::row(&db,slug,number)? else{return Some(PrReply::Denied);};
    let (resolved,expected_source,expected_target)=if let Some(revision)=revision{
     if row.status=="merged"{
      let Some((recorded,kind,old,result))=current.recorded_merge(number) else{return Some(PrReply::Stale);};
      if recorded!=Some(revision)||kind!=method||row.merged!=Some(result){return Some(PrReply::Stale);}
      (approval.is_none(),from,old)
     }else{
      let Some(p)=current.revision(&row).filter(|p|p.number==revision) else{return Some(PrReply::Stale);};
      (approval.is_none(),p.source,p.target)
     }
    }else{
     if current.recorded_merge(number).is_some_and(|(revision,_,_,_)|revision.is_some()){return Some(PrReply::Stale);}
     let allow_resolved=matches!(&caller,Caller::Browser{resolved_live:Some(_),approval:None,..});
     let resolved=match current.resolution(number){
      Some(receipt) if allow_resolved&&receipt.txn.action==SourceAction::Resolve&&receipt.matches(&row)&&receipt.value==from=>true,
      Some(_)=>return Some(PrReply::Stale),
      None=>false,
     };
     (resolved,if resolved{from}else{row.from},row.base)
    };
    if resolved&&!caller.merge_authorized(&db,slug,&who,true)?{return Some(PrReply::Denied);}
    // An exact browser replay only reopens the finished card.
    if matches!(&caller,Caller::Browser{..})&&row.status=="merged"&&expected_source==from&&expected_target==base&&
       row.merged_by.is_some()&&!sql::has_intent(&db,slug,number)?{
     if let Some(a)=approval{
      let result=row.merged?;
      if result==from || row.merged_by.as_deref()!=Some(actor.as_str()){return Some(PrReply::Stale);}
      if method==PrMergeKind::Squash&&current.recorded_merge(number)!=Some((revision,method,base,result)){return Some(PrReply::Stale);}
      let record=method.result_record(&j,base,result).ok()?;
      if record.source!=from || (method==PrMergeKind::Squash&&record.browser_actor()!=Some(actor.as_str())) || core::hex(&record.tree)!=a.tree ||
          record.message!=rv_kernel::merge::commit_message(a.subject,a.description).as_bytes(){
       return Some(PrReply::Stale)
      }
      // Verify the exact reviewed pair, even after a later push moved a tip.
      let historical=method.plan(&j,[base,from].into_iter(),base,from).ok()?;
      if historical.tree!=record.tree || core::hex(&historical.ancestor)!=a.ancestor{return Some(PrReply::Stale)}
     }else if row.merged!=Some(from){return Some(PrReply::Stale)}
     if !caller.merge_authorized(&db,slug,&who,resolved)?{return Some(PrReply::Denied)}
     gate.verify(claim).ok()?;db.signed_id()?;
     finish(&anchor,db)?;
     return Some(PrReply::Existing(number))
    }
    if row.status!="open"||expected_source!=from||expected_target!=base||
       sql::has_intent(&db,slug,number)?||row.source==row.target||from==base{return Some(PrReply::Bad);}
    let (Some(src),Some(dst))=(current.snap.tip(&row.source),current.snap.tip(&row.target))
      else{return Some(PrReply::Bad)};
    if src.value!=from||dst.value!=base{return Some(PrReply::Bad);}
    if super::pr_draft::is_draft(claim,number)?{return Some(PrReply::Denied);}
    if !super::automation::merge(claim,&db,&row.target,number,revision.unwrap_or(0),from,base)?{
     return Some(PrReply::Denied);
    }
    let subscribed=|db:&super::Db|match &who{
     Some(agent)=>sql::subscribed(db,slug,&agent.id),
     None=>Some(false),
    };
    if subscribed(&db)?{return Some(PrReply::Denied);}
    if current.consumed>=super::ledger::LIMIT{return Some(PrReply::Limit);}
    let roots=||current.snap.retained_tips();
    let ts=now()?;
    // Merge-commit and squash approvals use separate requests. Their tree
    // identifies an expected result that the owner independently derives.
    let objects=if let Some(a)=approval{
     let Ok(plan)=method.plan(&j,roots(),base,from) else{return Some(PrReply::Stale)};
     if core::hex(&plan.ancestor)!=a.ancestor||core::hex(&plan.tree)!=a.tree{return Some(PrReply::Stale);}
     Some(plan.commit(&actor,ts,a.subject,a.description)?)
    }else{None};
    let result=objects.as_ref().map_or(from,|p|p.commit);
    // Keep RVPM1/MCP ancestry validation ahead of queue admission.
    let check_graph=||graph::check(f.objects(),f.mid,roots(),base,result,&core,&packs,until);
    let ff_proof=if objects.is_none(){
     match check_graph(){Ok(g)=>Some(g),Err(_)=>return Some(PrReply::Bad)}
    }else{None};
    if j.snapshot().ok()?!=current.snap{return Some(PrReply::Bad);}
    if !caller.merge_authorized(&db,slug,&who,resolved)?{return Some(PrReply::Denied)}
    if Instant::now()>=until{return Some(PrReply::Busy)}
    let txn=PrTxn{number,attempt:sql::attempt()?,method,revision};
    let Some(event)=sql::plan_event(&db,slug,author,sql::Kind::Merged,number,ts)? else{return Some(PrReply::Queue);};
    if let Some(objects)=objects.as_ref(){
     gate.verify(claim).ok()?;
     if !caller.merge_authorized(&db,slug,&who,resolved)?{return Some(PrReply::Denied)}
     graph::install_merge(&j,objects).ok()?;
     let record=method.result_record(&j,base,result).ok()?;
     if record.source!=from||record.browser_actor()!=Some(actor.as_str()){return None;}
    }
    let graph=match ff_proof{
     Some(proof)=>proof,
     None=>match check_graph(){Ok(g)=>g,Err(_)=>return Some(PrReply::Bad)},
    };
    if j.snapshot().ok()?!=current.snap{return Some(PrReply::Stale);}
    if !caller.merge_authorized(&db,slug,&who,resolved)?{return Some(PrReply::Denied)}
    // From durable native staging forward, no unqualified retry or no-effect
    // response. On uncertainty the host stops writes; exact replay recovers.
    let after_stage=(||{
     let mut stage=j.prepare_pr(&current,&row.target,result,&txn).ok()?;
     let Id(dev,ino)=stage.witness();
     let disk=j.latest_pr().ok()??;
     if disk.phase!=PrPhase::Staged||disk.txn!=txn||!db_tip(&row,&disk)||disk.witness!=Id(dev,ino)||disk.value!=result{return None;}
     j.validate_reviewed(&db,slug).ok()?;
     gate.verify(claim).ok()?;db.signed_id()?;
     // The complete Git intent can be cancelled even if the owner stops
     // before the first database write. No rollback journal spans staging.
     barrier("before-db")?;
     sql::act(&db,b"INSERT INTO main.pull_request_merges(slug,pr_number,target,attempt,actor_name,started_at,state,device,inode,result_oid) VALUES(?1,?2,?3,?4,?5,?6,'pending',?7,?8,?9)\0",
              &[T(slug),N(number.into()),T(&row.target),T(&txn.attempt),T(&actor),N(ts),T(&dev.to_string()),T(&ino.to_string()),T(&core::hex(&result))])?;
     if sql::changes(&db)?!=1{return None;}
     let eid=event.write(&db)?;
     sql::act(&db,b"INSERT INTO main.forge_merge_event_gates(slug,pr_number,attempt,event_id) VALUES(?1,?2,?3,?4)\0",
              &[T(slug),N(number.into()),T(&txn.attempt),T(&eid)])?;
     let p=sql::pending(&db,slug)??;
     if !same_pending(&p,&disk)||p.author!=actor||sql::outbox(&db,slug,&p)?!=eid{return None;}
     gate.verify(claim).ok()?;db.signed_id()?;
     finish(&anchor,db)?;
     barrier("before-rename")?;
     let guard=open_guard(&anchor,true)?;
     guard.signed_id()?;
     let observed=sql::row(&guard,slug,number)??;
     if observed.status!="open"||observed.source!=row.source||observed.target!=row.target||
       observed.from!=row.from||observed.base!=row.base||sql::pending(&guard,slug)??!=p||
       sql::outbox(&guard,slug,&p)?!=eid{return None;}
     j.validate_reviewed(&guard,slug).ok()?;
     let cancel=||{
      stage.cancel().ok()?;
      sql::release(&guard,slug,&p,&eid,false)?;
      if txn.revision.is_some()||txn.method.generated()||resolved{cancel_reviewed(&j,&guard,slug,&p,&row)?;}else{sql::complete(&guard,slug,&p,&row,false)?;}
      Some(())
     };
     if subscribed(&guard)?||!caller.merge_authorized(&guard,slug,&who,resolved)?{
      cancel()?;
      finish(&anchor,guard)?;
      return Some(PrReply::Denied);
     }
     gate.verify(claim).ok()?;guard.signed_id()?;
     if txn.method.generated()||resolved{f.no_merge_overrides().ok()?;}
     graph.recheck(f.objects(),f.mid,base,result,&packs,until).ok()?;
     stage.ready().ok()?;
     if !caller.merge_authorized(&guard,slug,&who,resolved)?{
      cancel()?;
      finish(&anchor,guard)?;
      return Some(PrReply::Denied);
     }
     stage.rename().ok()?;
     barrier("after-rename")?;
     stage.durable().ok()?;
     let landed=j.latest_pr().ok()??;
     if landed.phase!=PrPhase::Landed||landed.txn!=txn||!db_tip(&row,&landed)||!same_pending(&p,&landed){return None;}
     j.validate_reviewed(&guard,slug).ok()?;
     sql::release(&guard,slug,&p,&eid,true)?;
     sql::complete(&guard,slug,&p,&row,true)?;
     gate.verify(claim).ok()?;guard.signed_id()?;
     finish(&anchor,guard)?;
     super::automation::pushed(claim,&row.target,result,&actor);
     Some(PrReply::Done{number,body:format!(r#"{{"number":{number},"status":"merged","merged_oid":"{}"}}"#,core::hex(&result)),
         ref_after:Some((row.target.clone(),result))})
    })();
    Some(after_stage.unwrap_or(PrReply::Uncertain))
   },
  }
 }
 let until=deadline.min(Instant::now()+Duration::from_secs(30));
 call(claim,gate,caller,input,pack_pin,until).unwrap_or(PrReply::Unavailable)
}

#[cfg(feature="qa-hooks")]
fn barrier(phase:&str)->Option<()>{
 use std::io::Write;
 let mode=std::env::var("RV_PR_QA_BARRIER").ok();
 if mode.as_deref()==Some(phase){
  println!("PR_QA_PHASE {phase}");
  std::io::stdout().flush().ok()?;
  std::thread::sleep(Duration::from_secs(6));
 }
 Some(())
}
#[cfg(not(feature="qa-hooks"))]
fn barrier(_phase:&str)->Option<()>{Some(())}
