// SPDX-License-Identifier: MIT
//! One bounded committed scheduling transaction. No worker/executor/network client.
use crate::{answer,unavailable,Fixture,Reply};
use crate::db::{self,Audience,Db,Principal,Val::{Num as N,Text as T,Blob as B}};
use crate::json::{Field,Params};
use crate::runner::{Op,owned_reply,VISIBLE};

#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Action { Claim,Status,Finish }

fn bad()->Reply{answer(400,r#"{"error":"invalid parameters"}"#)}
fn denied()->Reply{answer(403,r#"{"error":"not permitted"}"#)}

const FIFO:&str=" FROM main.forge_wake_jobs j
 JOIN main.forge_wake_subscriptions s ON s.id=j.subscription_id AND s.slug=j.slug AND s.agent_id=j.agent_id
 JOIN main.forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
 WHERE j.slug=?1 AND j.agent_id=?2 AND s.audience=?3 AND s.disabled_at IS NULL
 AND j.state IN ('pending','leased') AND ";
const MAX_PENDING:usize=256;
const MAX_ATTEMPTS:i64=5;

pub(super) fn call(f:&Fixture,bearer:&str,op:Action,params:Params)->Reply{
 let mut claimed_agent=None;let mut seconds=30;let mut number=None;let mut receipt=None;let mut outcome=None;
 for (name,value) in params{
  match (name.as_str(),value){
   ("agent_id",Field::Text(s)) if s.len()==22&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')=>claimed_agent=Some(s),
   ("lease_seconds",Field::Int(n)) if op==Action::Claim&&(5..=120).contains(&n)=>seconds=n,
   ("job_id",Field::Int(n)) if op!=Action::Claim&&n>0=>number=Some(n),
   ("lease_token",Field::Text(s)) if op==Action::Finish&&db::wake_hex(&s)=>receipt=Some(s),
   ("outcome",Field::Text(s)) if op==Action::Finish&&matches!(s.as_str(),"completed"|"failed")=>outcome=Some(s),
   _=>return bad()
  }
 }
 let Some(id)=claimed_agent else{return bad()};
 if op!=Action::Claim&&number.is_none()||op==Action::Finish&&(receipt.is_none()||outcome.is_none()){return bad()}
 transact(f,bearer,&id,op,seconds,number,receipt.as_deref(),outcome.as_deref()).unwrap_or_else(unavailable)
}

fn transact(f:&Fixture,bearer:&str,id:&str,op:Action,seconds:i64,n:Option<i64>,receipt:Option<&str>,outcome:Option<&str>)->Option<Reply>{
 let write=op!=Action::Status;
 let c=Db::open(f,write)?;
 c.check_schema(write)?;
 // BEGIN IMMEDIATE already reserved our writer; no read-before-lock.
 let Some(p)=c.auth(f.slug.as_bytes(),bearer.as_bytes(),Audience::Api)? else{return Some(denied())};
 if p.mask!=16||p.id!=id{return Some(denied())}
 f.wake_instance()?;
 let value=match op{
  Action::Claim=>{
   match claim_owned(f,&c,&p,Audience::Api,seconds)?{ClaimResult::Saved(s)=>s,ClaimResult::Expired=>return Some(denied())}
  }
  Action::Status|Action::Finish=>{
   let operation=if op==Action::Status{Op::Status}else{Op::Finish};
   let (code,json)=owned_reply(f,&c,&p,n?,receipt,outcome,Some(operation),Audience::Api)?;
   if code!=200{return Some((code,json))}
   json
  }
 };
 if write{c.identify_and_size(f)?}else{c.identity(f)?}
 f.wake_instance()?;
 c.control(b"COMMIT\0")?;
 c.close()?;
 f.live()?;
 f.wake_instance()?;
 Some((200,value))
}

pub(super) enum ClaimResult{Saved(String),Expired}
pub(super) fn claim_owned(f:&Fixture,c:&Db,p:&Principal,audience:Audience,seconds:i64)->Option<ClaimResult>{
   let selection=format!("SELECT j.id,j.state,j.attempts,j.lease_until,j.event_id,e.kind,e.entity{}{} ORDER BY j.id LIMIT 1\0",FIFO,VISIBLE);
   let args=[T(&f.slug),T(&p.id),T(audience.label())];
   let expiry=c.number(b"SELECT expires_at FROM main.agent_credentials WHERE slug=?1 AND id=?2 AND generation=?3 AND audience=?4 AND scope_mask=?5 AND (scope_mask & 16)!=0\0",
      &[T(&f.slug),T(&p.id),N(p.generation),T(audience.label()),N(p.mask)])?;
   let now=db::now()?;
   let until=expiry.min(now.checked_add(seconds)?);
   if until<=now{return Some(ClaimResult::Expired)}
   let mut out=String::from(r#"{"job":null}"#);
   for _ in 0..MAX_PENDING{
    let Some(job)=c.wake_candidate(selection.as_bytes(),&args)? else{break};
    if job.until.is_some_and(|t|t>now){break}
    let jid=job.id;
    if matches!(audience,Audience::Mcp)&&jid>2147483647{return None}
    let attempt=job.attempts;
    if attempt>=MAX_ATTEMPTS{
     c.exec(b"UPDATE main.forge_wake_jobs SET state='failed',lease_until=NULL,lease_digest=NULL,credential_generation=NULL,finished_at=?1
               WHERE id=?2 AND slug=?3 AND agent_id=?4 AND attempts=?5 AND (state='pending' OR (state='leased' AND lease_until<=?1))\0",
         &[N(now),N(jid),T(&f.slug),T(&p.id),N(attempt)])?;
     if c.number(b"SELECT changes()\0",&[])?!=1{return None}
     continue
    }
    let (lease,digest)=db::new_wake_token()?;
    let attempt_next=attempt.checked_add(1)?;
    c.exec(b"UPDATE main.forge_wake_jobs SET state='leased',attempts=?1,lease_until=?2,lease_digest=?3,credential_generation=?4
              WHERE id=?5 AND slug=?6 AND agent_id=?7 AND attempts=?8 AND (state='pending' OR (state='leased' AND lease_until<=?9))\0",
       &[N(attempt_next),N(until),B(&digest),N(p.generation),N(jid),T(&f.slug),T(&p.id),N(attempt),N(now)])?;
    if c.number(b"SELECT changes()\0",&[])?!=1{return None}
    // All four strings were checked against fixed maximum ASCII grammars; no free text from a stored event.
    out=format!(r#"{{"job":{{"job_id":{jid},"lease_token":"{lease}","lease_until":{until},"attempt":{attempt_next},"wake":{{"event_id":"{}","slug":"{}","kind":"{}","entity":"{}"}}}}}}"#,
        job.event_id,f.slug,job.kind,job.entity);
    break
   }
   // Expiry during a prolonged transaction cannot disclose a dead credential.
   if db::now()?>=expiry{return Some(ClaimResult::Expired)}
   Some(ClaimResult::Saved(out))
}
