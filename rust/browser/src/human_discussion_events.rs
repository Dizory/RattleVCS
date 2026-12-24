// SPDX-License-Identifier: MIT
//! Typed root events plus durable subscriber Wake jobs in the enclosing transaction.
//! Derived from issue_write::publish. No provider dispatch, no raw metadata input.
use std::io::Read;
use super::{Db,Val};
pub enum RootEvent {
    Topic {topic:i64,category:i64},
    Reply {topic:i64,reply:i64,parent:Option<i64>},
}
impl RootEvent{
    fn metadata(self)->Option<(&'static str,String,String)> {
       let id=|v:i64|(1..=2147483647).contains(&v);
       match self {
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
pub fn publish(db:&Db,slug:&str,actor:&str,now:i64,event:RootEvent)->Option<bool>{
 use Val::{Text as T,Num as N};
 let (kind,entity,pay)=event.metadata()?;
 let (entity,pay)=(&*entity,&*pay);
 if db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1\0",&[T(slug)])?>=8192||db.number(b"SELECT count(*) FROM main.forge_events\0",&[])?>=32768{return Some(false)}
 // Caller owns BEGIN IMMEDIATE throughout: neither subscription nor credential may change before outbox commit.
 let candidates=format!("FROM main.forge_wake_subscriptions s JOIN main.forge_wake_filters f ON f.subscription_id=s.id AND f.kind='{}' ",kind);
 let active="JOIN main.agent_credentials c ON c.id=s.agent_id AND c.slug=s.slug AND c.audience=s.audience JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision ";
 let filt="WHERE s.slug=?1 AND s.disabled_at IS NULL AND (s.entity IS NULL OR s.entity=?2)";
 let extra=" AND c.issued_at<=?3 AND c.expires_at>?3 AND (c.scope_mask & 16)!=0";
 if db.number(format!("SELECT count(*) {}{}\0",candidates,filt).as_bytes(),&[T(slug),T(entity)])?>32{return Some(false)}
 let recv=format!("{}{}{}{}",candidates,active,filt,extra);
 let ctx=[T(slug),T(entity),N(now)];
 let eligible=db.number(format!("SELECT count(*) {}\0",recv).as_bytes(),&ctx)?;
 if eligible>0{
  let full=db.number(format!("SELECT count(*) {} AND (SELECT count(*) FROM main.forge_wake_jobs j WHERE j.slug=s.slug AND j.agent_id=s.agent_id AND j.state IN ('pending','leased'))>=256\0",recv).as_bytes(),&ctx)?;
  if full>0||db.number(b"SELECT count(*) FROM main.forge_wake_jobs WHERE slug=?1\0",&[T(slug)])?+eligible>16384||db.number(b"SELECT count(*) FROM main.forge_wake_jobs\0",&[])?+eligible>65536{return Some(false)}
 }
 let mut raw=[0u8;16];std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut raw).ok()?;let mut eid=String::new();for b in raw.iter(){eid.push_str(&format!("{:02x}",b))}
 db.exec(b"INSERT INTO main.forge_events(event_id,slug,kind,actor,entity,payload,origin_agent,causation_id,hop,created_at) VALUES(?1,?2,?7,?3,?4,?5,NULL,NULL,0,?6)\0",&[T(&eid),T(slug),T(actor),T(entity),T(pay),N(now),T(kind)])?;
 if eligible>0{
  let q=format!("INSERT INTO main.forge_wake_jobs(slug,agent_id,event_id,subscription_id,state) SELECT s.slug,s.agent_id,?4,s.id,'pending' {} ORDER BY s.id\0",recv);
  db.exec(q.as_bytes(),&[T(slug),T(entity),N(now),T(&eid)])?;
  if db.number(b"SELECT changes()\0",&[])?!=eligible{return None}
 }
 Some(true)
}
