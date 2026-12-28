// SPDX-License-Identifier: MIT
//! Native Rust graph/branch rules, shared ref publisher + Forge .29 metadata.
use super::{core::{self,Core},files::Id,finish,graph,ledger::{Journal,NamedRecovery,PrLatest,PrPhase,PrTxn},
            now,open_guard,packed::PackedObjects,policy::Policy,pr_sql as sql,refs,Admission,Anchor,Oid,PublishGate};
use sql::V::{T,N};
use std::time::{Duration,Instant};
const WRITE:i64=256;
const MERGE:i64=512;

pub enum PrCall{
 Open{source:String,target:String,from:Oid,base:Oid,title:String,body:String},
 Merge{number:u32,from:Oid,base:Oid},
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
 row.target==r.branch&&row.from==r.value&&row.base==r.old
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
 let latest=j.latest_pr().ok()?;
 let pending=sql::pending(&db,claim.slug())?;
 match (latest,pending){
  (None,None)=>{},
  (None,Some(_))=>return None, // Not a publication made by this joint host.
  (Some(r),pending)=>{
   let recorded=sql::row(&db,claim.slug(),r.txn.number)??;
   if !db_tip(&recorded,&r){return None;}
   let published=r.phase==PrPhase::Landed;
   if let Some(ref p)=pending{
    if !same_pending(p,&r)||recorded.status!="open"{return None;}
    sql::outbox(&db,claim.slug(),p)?;
   }else if published{
    if recorded.status!="merged"||recorded.merged!=Some(r.value)||recorded.merged_by.is_none(){return None;}
   }else if !matches!(recorded.status.as_str(),"open"|"closed"){return None;}
   // recover(true) only when the latest exact RPP1 entry is a recorded
   // pre-rename attempt. It never advances the actual target ref.
   let recovered=j.recover(!published).ok()?.ok()?;
   let expected=if published{r.value}else{r.old};
   if recovered.snap.tip(&r.branch).map(|x|x.value)!=Some(expected){return None;}
   if let Some(p)=pending{
    let event=sql::outbox(&db,claim.slug(),&p)?;
    sql::release(&db,claim.slug(),&p,&event,published)?;
    sql::complete(&db,claim.slug(),&p,&recorded,published)?;
   }
  }
 }
 gate.verify(claim).ok()?;
 db.signed_id()?;
 finish(&anchor,db)
}

enum Caller<'a>{
 Agent{token:&'a [u8],audience:PrAudience},
 Browser{request:super::browser_pr::Session<'a>,grant_live:&'a dyn Fn()->bool,merge:bool},
}
impl Caller<'_>{
 fn authorized(&self,db:&super::Db,slug:&str,who:&Option<PrPrincipal>,scope:i64)->Option<bool>{
  match (self,who){
   (Caller::Browser{request,grant_live,merge},None)=>Some(
     matches!((*merge,scope),(true,MERGE)|(false,WRITE))&&grant_live()&&sql::browser_writer(db,slug,request)?),
   (Caller::Agent{token,audience},Some(expected))=>Some(sql::agent(db,slug,token,*audience,scope)?.as_ref()==Some(expected)),
   _=>Some(false),
  }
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
 let input=PrCall::Open{source:request.source.into(),target:request.target.into(),from,base,title:request.title.into(),body:request.body.into()};
 match registered(claim,gate,Caller::Browser{request:request.session(),grant_live,merge:false},input,pack_pin,until){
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
pub fn merge_browser_pr(claim:&Admission,gate:&PublishGate<'_>,bytes:&[u8],pack_pin:[u8;32],
                       grant_live:&dyn Fn()->bool,until:Instant,
                       landed:impl FnOnce(&str,Oid,Oid)->bool)->super::browser_pr::Outcome{
 use super::browser_pr::{Merge,Outcome};
 let Some(request)=Merge::decode(bytes) else{return Outcome::Denied};
 let (Some(from),Some(base))=(core::oid(request.expected_source.as_bytes()),core::oid(request.expected_target.as_bytes()))
  else{return Outcome::Denied};
 if !grant_live()||Instant::now()>=until{return Outcome::Denied}
 let caller=Caller::Browser{request:request.session,grant_live,merge:true};
 let input=PrCall::Merge{number:request.number,from,base};
 match registered(claim,gate,caller,input,pack_pin,until){
  PrReply::Done{number,ref_after:Some((branch,new)),..} if number==request.number&&new==from=>{
   if !landed(&branch,base,new){return Outcome::Uncertain}
   // A revoked session must not suppress a committed ref in the Git cache.
   let live=(||{
    gate.verify(claim).ok()?;
    let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
    let db=open_guard(&anchor,false)?;
    db.signed_id()?;
    let ok=grant_live()&&sql::browser_writer(&db,claim.slug(),&request.session)?;
    finish(&anchor,db)?;
    Some(ok)
   })();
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

fn registered(claim:&Admission,gate:&PublishGate<'_>,caller:Caller<'_>,input:PrCall,
              pack_pin:[u8;32],deadline:Instant)->PrReply{
 fn call(claim:&Admission,gate:&PublishGate<'_>,caller:Caller<'_>,input:PrCall,
         pack_pin:[u8;32],until:Instant)->Option<PrReply>{
  gate.verify(claim).ok()?;
  let slug=claim.slug();
  let anchor=Anchor::open(claim.auth_path().ok()?.to_owned())?;
  let f=refs::Fixture::open(claim).ok()?;
  let core=Core::open().ok()?;let policy=Policy::open().ok()?;
  let packs=if claim.named_dynamic(){PackedObjects::open_initial(f.objects(),until)}else{PackedObjects::open(f.objects(),until)}.ok()?;
  if packs.pin()!=pack_pin{return None;}
  let j=Journal{f:&f,guest:&core,policy:&policy,packs:&packs,until};
  // A later tool invocation may not finalize or advance a prior
  // transaction by interpreting an unmatched ref witness. Recover under
  // the admitted owner explicitly before normal requests resume.
  if pending_pr_guard(claim)!=Some(true){return Some(PrReply::Uncertain);}
  let current=match j.recover(false).ok()?{
   Ok(st)=>st,Err(NamedRecovery::PreparedNeedsCleanup|NamedRecovery::Ambiguous)=>return Some(PrReply::Uncertain),
   Err(_)=>return None,
  };
  // Until copy enrollment has a separately authenticated database-only
  // checkpoint, do not invalidate the stricter pristine-census rule.
  if !current.stock_witness{return Some(PrReply::Busy);}
  let db=open_guard(&anchor,true)?;
  db.signed_id()?;
  if sql::pending(&db,slug)?.is_some(){return Some(PrReply::Uncertain);}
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
  match input{
   PrCall::Open{source,target,from,base,title,body}=>{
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
    let proofs=graph::check(f.objects(),f.mid,current.snap.refs.values().map(|v|v.value),[0;20],from,&core,&packs,until).ok()?;
    let existing=sql::n(&db,b"SELECT coalesce(max(number),0) FROM main.pull_requests WHERE slug=?1 AND source=?2 AND target=?3 AND status='open'\0",
                          &[T(slug),T(&source),T(&target)])?;
    if existing!=0{
     if matches!(&caller,Caller::Browser{..}){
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
    let ts=now()?;
    sql::act(&db,b"INSERT INTO main.pull_requests(slug,number,title,body,author,source,target,source_oid,target_oid,status,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'open',?10,?10)\0",
           &[T(slug),N(number),T(&title),T(&body),T(&actor),T(&source),T(&target),T(&core::hex(&from)),T(&core::hex(&base)),N(ts)])?;
    if sql::emit(&db,slug,author,sql::Kind::Opened,number as u32,ts)?.is_none(){return Some(PrReply::Queue);}
    let response=sql::response(&db,slug,number as u32)?;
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
    let Some(row)=sql::row(&db,slug,number)? else{return Some(PrReply::Denied);};
    // A repeat of the exact human form can only reopen the finished card.
    // No new ref publication, intent, event or change of merged_by.
    if matches!(&caller,Caller::Browser{..})&&row.status=="merged"&&row.from==from&&row.base==base&&
       row.merged==Some(from)&&row.merged_by.is_some()&&!sql::has_intent(&db,slug,number)?{
     if !caller.authorized(&db,slug,&who,MERGE)?{return Some(PrReply::Denied)}
     gate.verify(claim).ok()?;db.signed_id()?;
     finish(&anchor,db)?;
     return Some(PrReply::Existing(number))
    }
    if row.status!="open"||row.from!=from||row.base!=base||
       sql::has_intent(&db,slug,number)?||row.source==row.target||from==base{return Some(PrReply::Bad);}
    let (Some(src),Some(dst))=(current.snap.tip(&row.source),current.snap.tip(&row.target))
      else{return Some(PrReply::Bad)};
    if src.value!=row.from||dst.value!=row.base{return Some(PrReply::Bad);}
    let subscribed=|db:&super::Db|match &who{
     Some(agent)=>sql::subscribed(db,slug,&agent.id),
     None=>Some(false),
    };
    if subscribed(&db)?{return Some(PrReply::Denied);}
    let graph=match graph::check(f.objects(),f.mid,current.snap.refs.values().map(|v|v.value),base,from,&core,&packs,until){
      Ok(g)=>g,Err(_)=>return Some(PrReply::Bad), // no fallback to a 3-way merge.
    };
    if j.snapshot().ok()?!=current.snap{return Some(PrReply::Bad);}
    if !caller.authorized(&db,slug,&who,MERGE)?{return Some(PrReply::Denied)}
    if Instant::now()>=until{return Some(PrReply::Busy)}
    let txn=PrTxn{number,attempt:sql::attempt()?};
    let ts=now()?;
    sql::act(&db,b"INSERT INTO main.pull_request_merges(slug,pr_number,target,attempt,actor_name,started_at,state) VALUES(?1,?2,?3,?4,?5,?6,'pending')\0",
             &[T(slug),N(number.into()),T(&row.target),T(&txn.attempt),T(&actor),N(ts)])?;
    let Some(eid)=sql::emit(&db,slug,author,sql::Kind::Merged,number,ts)? else{return Some(PrReply::Queue);};
    sql::act(&db,b"INSERT INTO main.forge_merge_event_gates(slug,pr_number,attempt,event_id) VALUES(?1,?2,?3,?4)\0",
             &[T(slug),N(number.into()),T(&txn.attempt),T(&eid)])?;
    // From durable native staging forward, no unqualified retry or no-effect
    // response. On uncertainty the host stops writes; exact replay recovers.
    let after_stage=(||{
     let mut stage=j.prepare_pr(&current,&row.target,from,&txn).ok()?;
     let Id(dev,ino)=stage.witness();
     sql::act(&db,b"UPDATE main.pull_request_merges SET device=?1,inode=?2,result_oid=?3 WHERE slug=?4 AND pr_number=?5 AND attempt=?6 AND state='pending' AND device IS NULL\0",
              &[T(&dev.to_string()),T(&ino.to_string()),T(&core::hex(&from)),T(slug),N(number.into()),T(&txn.attempt)])?;
     if sql::changes(&db)?!=1{return None;}
     let p=sql::pending(&db,slug)??;
     let disk=j.latest_pr().ok()??;
     if disk.phase!=PrPhase::Staged||!same_pending(&p,&disk)||p.author!=actor||sql::outbox(&db,slug,&p)?!=eid{return None;}
     gate.verify(claim).ok()?;db.signed_id()?;
     finish(&anchor,db)?;
     barrier("before-rename")?;
     let guard=open_guard(&anchor,true)?;
     guard.signed_id()?;
     let observed=sql::row(&guard,slug,number)??;
     if observed.status!="open"||observed.source!=row.source||observed.target!=row.target||
       observed.from!=from||observed.base!=base||sql::pending(&guard,slug)??!=p||
       sql::outbox(&guard,slug,&p)?!=eid{return None;}
     if subscribed(&guard)?||!caller.authorized(&guard,slug,&who,MERGE)?{
      stage.cancel().ok()?;
      sql::release(&guard,slug,&p,&eid,false)?;
      sql::complete(&guard,slug,&p,&row,false)?;
      finish(&anchor,guard)?;
      return Some(PrReply::Denied);
     }
     gate.verify(claim).ok()?;guard.signed_id()?;
     graph.recheck(f.objects(),f.mid,base,from,&packs,until).ok()?;
     stage.ready().ok()?;
     if !caller.authorized(&guard,slug,&who,MERGE)?{return None;}
     stage.rename().ok()?;
     barrier("after-rename")?;
     stage.durable().ok()?;
     let landed=j.latest_pr().ok()??;
     if landed.phase!=PrPhase::Landed||!same_pending(&p,&landed){return None;}
     sql::release(&guard,slug,&p,&eid,true)?;
     sql::complete(&guard,slug,&p,&row,true)?;
     gate.verify(claim).ok()?;guard.signed_id()?;
     finish(&anchor,guard)?;
     Some(PrReply::Done{number,body:format!(r#"{{"number":{number},"status":"merged","merged_oid":"{}"}}"#,core::hex(&from)),
         ref_after:Some((row.target.clone(),from))})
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
