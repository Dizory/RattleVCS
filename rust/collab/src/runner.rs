// SPDX-License-Identifier: MIT
//! Read one known own job and acknowledge one real .29 lease. Never claim
//! jobs, run anything, issue a lease, take a remote URL, or schedule work.
use crate::{answer,no_auth,unavailable,Fixture,Reply};
use crate::db::{self,Audience,Db,Principal,Val::{Num as N,Text as T}};
use crate::json::{Field,Params};

#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Op{Status,Finish}
pub(super) const VISIBLE:&str="NOT EXISTS (SELECT 1 FROM main.forge_merge_event_gates g JOIN main.forge_events held ON held.slug=g.slug AND held.event_id=g.event_id WHERE g.slug=e.slug AND held.sequence<=e.sequence)";
const OWN:&str=" FROM main.forge_wake_jobs j JOIN main.forge_wake_subscriptions s ON s.id=j.subscription_id AND s.slug=j.slug AND s.agent_id=j.agent_id AND s.audience=?4 JOIN main.forge_events e ON e.slug=j.slug AND e.event_id=j.event_id WHERE j.slug=?1 AND j.agent_id=?2 AND j.id=?3 AND ";
fn inactive()->Reply{answer(409,r#"{"error":"wake state or lease does not permit the action"}"#)}
fn bad()->Reply{answer(400,r#"{"error":"invalid wake parameters"}"#)}
fn denied()->Reply{answer(403,r#"{"error":"not permitted"}"#)}

pub(super) fn call(f:&Fixture,bearer:&str,op:Op,fields:Params)->Reply{
 let mut number=None;let mut receipt=None;let mut requested=None;
 for (k,v) in fields{
  match (k.as_str(),v){
   ("job_id",Field::Int(n)) if n>0=>number=Some(n),
   ("lease_token",Field::Text(s)) if op==Op::Finish&&s.len()==32&&
     s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))=>receipt=Some(s),
   ("outcome",Field::Text(s)) if op==Op::Finish&&matches!(s.as_str(),"completed"|"failed")=>requested=Some(s),
   _=>return bad(),
  }
 }
 let Some(n)=number else{return bad()};
 if op==Op::Finish&&(receipt.is_none()||requested.is_none()){return bad()}
 run(f,bearer,n,receipt.as_deref(),requested.as_deref()).unwrap_or_else(unavailable)
}

fn run(f:&Fixture,bearer:&str,n:i64,receipt:Option<&str>,requested:Option<&str>)->Option<Reply>{
 let write=receipt.is_some();
 let c=Db::open(f,write)?;
 c.check_schema(write)?;
 // Both operations reselect the live credential in the very same local
 // transaction. No actor, audience, repo or generation from raw request.
 let Some(p)=c.auth(f.slug.as_bytes(),bearer.as_bytes(),Audience::Api)? else{return Some(no_auth())};
 if p.mask&16==0{return Some(denied())}
 let (code,value)=owned_reply(f,&c,&p,n,receipt,requested,None,Audience::Api)?;
 if code!=200{return Some((code,value))}
 if write{c.identify_and_size(f)?}else{c.identity(f)?}
 c.control(b"COMMIT\0")?;c.close()?;f.live()?;
 Some((200,value))
}

pub(super) fn owned_reply(f:&Fixture,c:&Db,p:&Principal,n:i64,receipt:Option<&str>,requested:Option<&str>,v2:Option<Op>,audience:Audience)->Option<Reply>{
 let args=[T(&f.slug),T(&p.id),N(n),T(audience.label())];
 let value=if let (Some(r),Some(wanted))=(receipt,requested){
  let sql=format!("SELECT j.state,j.lease_until,j.lease_digest,j.credential_generation{}{} AND s.disabled_at IS NULL\0",OWN,VISIBLE);
  let Some(old)=c.lease_state(sql.as_bytes(),&args,p.generation,r)? else{return Some(inactive())};
  if old!="leased"&&old!=wanted{return Some(inactive())}
  if old=="leased"{
   // Defense-in-depth after exact constant-time proof; transaction keeps
   // the row, credential generation, and subscription immutable until commit.
   let now=db::now()?;
   c.exec(b"UPDATE main.forge_wake_jobs SET state=?1,lease_until=NULL,finished_at=?2 WHERE id=?3 AND slug=?4 AND agent_id=?5 AND state='leased' AND credential_generation=?6 AND lease_until>?2\0",
          &[T(wanted),N(now),N(n),T(&f.slug),T(&p.id),N(p.generation)])?;
   if c.number(b"SELECT changes()\0",&[])?!=1{return Some(inactive())}
  }
  // Keep the exact saved .29 receipt digest and generation for safe replay.
  format!(r#"{{"state":"{}"}}"#,wanted)
 }else{
  let prefix=if v2==Some(Op::Status){"'event_id',j.event_id,"}else{""};
  let sql=format!("SELECT json_object({}'state',j.state,'attempts',j.attempts,'lease_until',j.lease_until,'finished_at',j.finished_at){}{}\0",prefix,OWN,VISIBLE);
  let Some(value)=c.job_status(sql.as_bytes(),&args)? else{return Some(inactive())};
  value
 };
 Some((200,value))
}
