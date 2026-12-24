// SPDX-License-Identifier: MIT
//! Typed root events plus durable subscriber Wake jobs in the enclosing transaction.
//! Derived from issue_write::publish. No provider dispatch, no raw metadata input.
use crate::{causal_issue::{Cause,MAX_HOP}, db::random_event_id, json};
use crate::db::{Db,Val};
pub enum RootEvent {
    IssueReply {issue:i64,reply:i64},
    IssueOpened(i64),IssueClosed(i64),IssueReopened(i64),PrReply{pr:i64,reply:i64},PrClosed(i64),
    Topic {topic:i64,category:i64},
    Reply {topic:i64,reply:i64,parent:Option<i64>},
}
impl RootEvent{
    fn metadata(self)->Option<(&'static str,String,String)> {
       let id=|v:i64|(1..=2147483647).contains(&v);
       match self {
           Self::IssueOpened(n)|Self::IssueClosed(n)|Self::IssueReopened(n) if id(n)=>{
               let kind=match self{Self::IssueOpened(_)=>"issue.opened",Self::IssueClosed(_)=>"issue.closed",_=>"issue.reopened"};
               Some((kind,format!("issue:{}",n),format!(r#"{{"issue":{}}}"#,n)))
           },
           Self::PrReply{pr,reply} if id(pr)&&id(reply)=>Some(("pr.reply.created",format!("pr:{}",pr),format!(r#"{{"pr":{},"reply":{}}}"#,pr,reply))),
           Self::PrClosed(pr) if id(pr)=>Some(("pr.closed",format!("pr:{}",pr),format!(r#"{{"pr":{}}}"#,pr))),
           Self::IssueReply{issue,reply} if id(issue)&&id(reply)=>
               Some(("issue.reply.created",format!("issue:{}",issue),
                     format!(r#"{{"issue":{},"reply":{}}}"#,issue,reply))),
           Self::Topic{topic,category} if id(topic)&&id(category)=>
               Some(("discussion.topic.created",format!("topic:{}",topic),
                     format!(r#"{{"category":{},"topic":{}}}"#,category,topic))),
           Self::Reply{topic,reply,parent} if id(topic)&&id(reply)&&parent.map(|v|id(v)&&v<reply).unwrap_or(true)=>
               Some(("discussion.reply.created",format!("reply:{}:{}",topic,reply),
                     format!(r#"{{"parent":{},"reply":{},"topic":{}}}"#,
                         parent.map(|v|v.to_string()).unwrap_or("null".to_string()),reply,topic))),
           _=>None,
       }
    }
}
pub fn publish(db:&Db,slug:&str,who:&str,now:i64,event:RootEvent)->Option<bool>{
 publish_inner(db,slug,who,now,event,None)
}
pub fn publish_causal(db:&Db,slug:&str,who:&str,now:i64,event:RootEvent,cause:&Cause)->Option<bool>{
 if !matches!(event,RootEvent::IssueReply{..}){return None}
 publish_inner(db,slug,who,now,event,Some(cause))
}
fn publish_inner(db:&Db,slug:&str,who:&str,now:i64,event:RootEvent,cause:Option<&Cause>)->Option<bool>{
 use Val::{Text as T,Num as N,Null};
 let (kind,entity,pay)=event.metadata()?;
 let (entity,pay)=(&*entity,&*pay);
 let actor=format!("agent:{}",who);
 let actor=actor.as_str();
 // A root writer with a live subscription cannot work around a missing lease.
 if cause.is_none()&&db.number(b"SELECT count(*) FROM main.forge_wake_subscriptions WHERE slug=?1 AND agent_id=?2 AND disabled_at IS NULL\0",&[T(slug),T(who)])?!=0{return None}
 if db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1\0",&[T(slug)])?>=8192||db.number(b"SELECT count(*) FROM main.forge_events\0",&[])?>=32768{return Some(false)}
 // Caller owns BEGIN IMMEDIATE throughout: neither subscription nor credential may change before outbox commit.
 let candidates=format!("FROM main.forge_wake_subscriptions s JOIN main.forge_wake_filters f ON f.subscription_id=s.id AND f.kind='{}' ",kind);
 let active="JOIN main.agent_credentials c ON c.id=s.agent_id AND c.slug=s.slug AND c.audience=s.audience JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision ";
 let filt="WHERE s.slug=?1 AND s.disabled_at IS NULL AND (s.entity IS NULL OR s.entity=?2)";
 let extra=" AND c.issued_at<=?3 AND c.expires_at>?3 AND (c.scope_mask & 16)!=0 AND s.agent_id NOT IN (SELECT value FROM json_each(?4))";
 let recv=format!("{}{}{}{}",candidates,active,filt,extra);
 let suppression=cause.map(Cause::suppression_json).unwrap_or_else(||format!("[{}]",json::quote(who)));
 let ctx=[T(slug),T(entity),N(now),T(&suppression)];
 let hop=cause.map(Cause::hop).unwrap_or(0);
 if hop!=MAX_HOP&&db.number(format!("SELECT count(*) {}{}\0",candidates,filt).as_bytes(),&[T(slug),T(entity)])?>32{return Some(false)}
 let eligible=if hop==MAX_HOP{0}else{db.number(format!("SELECT count(*) {}\0",recv).as_bytes(),&ctx)?};
 if eligible>0{
  let full=db.number(format!("SELECT count(*) {} AND (SELECT count(*) FROM main.forge_wake_jobs j WHERE j.slug=s.slug AND j.agent_id=s.agent_id AND j.state IN ('pending','leased'))>=256\0",recv).as_bytes(),&ctx)?;
  if full>0||db.number(b"SELECT count(*) FROM main.forge_wake_jobs WHERE slug=?1\0",&[T(slug)])?+eligible>16384||db.number(b"SELECT count(*) FROM main.forge_wake_jobs\0",&[])?+eligible>65536{return Some(false)}
 }
 let eid=random_event_id()?; // 128-bit OpenSSL CSPRNG, same schema opaque hex ID
 let parent=cause.map(|c|T(c.id())).unwrap_or(Null);
 db.exec(b"INSERT INTO main.forge_events(event_id,slug,kind,actor,entity,payload,origin_agent,causation_id,hop,created_at) VALUES(?1,?2,?8,?3,?4,?5,?6,?9,?10,?7)\0",&[T(&eid),T(slug),T(actor),T(entity),T(pay),T(who),N(now),T(kind),parent,N(hop)])?;
 if eligible>0{
  let q=format!("INSERT INTO main.forge_wake_jobs(slug,agent_id,event_id,subscription_id,state) SELECT s.slug,s.agent_id,?5,s.id,'pending' {} ORDER BY s.id\0",recv);
  db.exec(q.as_bytes(),&[T(slug),T(entity),N(now),T(&suppression),T(&eid)])?;
  if db.number(b"SELECT changes()\0",&[])?!=eligible{return None}
 }
 Some(true)
}
