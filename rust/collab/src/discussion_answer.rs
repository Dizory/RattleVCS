// SPDX-License-Identifier: MIT
//! One old machine-author action. Reads live credentials and causal receipt,
//! mutates trusted scalar column + durable outbox in a single BEGIN IMMEDIATE.
use crate::{db::{self,Audience,Db,Principal,Val::{Text as T,Num as N,Null}},
            discussion::Result,json::{self,Field,Params},runner::VISIBLE,volume::OwnedCall,Fixture};
use std::io::Read;
const MAX_HOP:i64=4;
const MAX_CHILD:i64=8;
const KIND:&str="discussion.answer.changed";
const LEASE:&str=" FROM main.forge_wake_jobs j
 JOIN main.forge_wake_subscriptions s ON s.id=j.subscription_id AND s.slug=j.slug AND s.agent_id=j.agent_id
 JOIN main.forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
 WHERE j.slug=?1 AND j.agent_id=?2 AND j.id=?3 AND s.audience='forge-mcp'
 AND s.disabled_at IS NULL AND j.state='leased' AND j.attempts BETWEEN 1 AND 5 AND ";

pub const TOOL:&str=r#"{"name":"discussion_answer","description":"Accept a reply, or clear the answer. Topic owner and Q&A rules apply.","inputSchema":{"type":"object","properties":{"number":{"type":"integer","minimum":1,"maximum":2147483647},"reply_number":{"anyOf":[{"type":"integer","minimum":1,"maximum":2147483647},{"type":"null"}]},"wake_job_id":{"type":"integer","minimum":1,"maximum":2147483647},"wake_lease_token":{"type":"string","maxLength":160}},"required":["number"],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"openWorldHint":false}}"#;

fn id(x:i64)->bool{(1..=2147483647).contains(&x)}
fn value<'a>(params:&'a Params,key:&str)->Option<&'a Field>{params.iter().find_map(|(k,v)|(k==key).then_some(v))}
fn agent_id(s:&str)->bool{s.len()==22&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_')}
fn required_number(p:&Params,key:&str)->Option<i64>{
 match value(p,key)?{Field::Int(n) if id(*n)=>Some(*n),_=>None}
}
fn optional_text(p:&Params,key:&str,valid:fn(&str)->bool)->Option<Option<String>>{
 match value(p,key)?{Field::Null=>Some(None),Field::Text(s) if valid(s)=>Some(Some(s.clone())),_=>None}
}
#[derive(Copy,Clone)]
struct Intent<'a>{topic:i64,answer:Option<i64>,receipt:Option<(i64,&'a str)>}
fn parse(p:&Params)->Option<Intent<'_>>{
 if p.iter().any(|(k,_)|!matches!(k.as_str(),"number"|"reply_number"|"wake_job_id"|"wake_lease_token")){return None}
 let topic=required_number(p,"number")?;
 let answer=match value(p,"reply_number"){None|Some(Field::Null)=>None,Some(Field::Int(n)) if id(*n)=>Some(*n),_=>return None};
 let receipt=match (value(p,"wake_job_id"),value(p,"wake_lease_token")){
  (None,None)=>None,(Some(Field::Int(n)),Some(Field::Text(v))) if id(*n)&&db::wake_hex(v)=>Some((*n,v.as_str())),_=>return None,
 };
 Some(Intent{topic,answer,receipt})
}
fn topic_scope(entity:&str,n:i64)->bool{
 let mut s=entity.split(':');
 let kind=s.next();
 if s.next()!=Some(n.to_string().as_str()){return false}
 match kind{
  Some("topic")=>s.next().is_none(),
  Some("reply")=>s.next().is_some_and(|v|v.parse::<i64>().ok().is_some_and(|x|id(x)&&x.to_string()==v))&&s.next().is_none(),
  _=>false,
 }
}
#[derive(PartialEq,Eq)]
struct Cause{event:String,hop:i64,suppress:Vec<String>}
#[derive(PartialEq,Eq)]
struct Source{event:String,entity:String}
fn owned(db:&Db,slug:&str,p:&Principal,job:i64,token:&str)->Option<Option<Source>>{
 if p.mask&16==0{return Some(None)}
 let args=[T(slug),T(&p.id),N(job)];
 let state=format!("SELECT j.state,j.lease_until,j.lease_digest,j.credential_generation{LEASE}{VISIBLE}\0");
 if db.lease_state(state.as_bytes(),&args,p.generation,token)?.as_deref()!=Some("leased"){return Some(None)}
 let event=format!("SELECT json_object('event_id',j.event_id,'entity',e.entity){LEASE}{VISIBLE}\0");
 let Some(row)=db.job_status(event.as_bytes(),&args)?else{return None};
 let p=json::params(row.as_bytes())?;
 match (value(&p,"event_id")?,value(&p,"entity")?){
  (Field::Text(event),Field::Text(entity)) if db::wake_hex(event)&&entity.len()<=27=>Some(Some(Source{event:event.clone(),entity:entity.clone()})),
  _=>None,
 }
}
fn ancestry(db:&Db,slug:&str,p:&Principal,source:&Source,topic:i64)->Option<core::result::Result<Cause,Result>>{
 if !topic_scope(&source.entity,topic){return Some(Err(Result::Denied))}
 let mut next=Some(source.event.clone());
 let mut seen=Vec::new();let mut suppress=vec![p.id.clone()];let mut hop=None;
 while let Some(current)=next{
  if seen.len()>=MAX_HOP as usize||seen.contains(&current){return Some(Err(Result::Queue))}
  let row=db.job_status(b"SELECT json_object('origin',origin_agent,'parent',causation_id,'hop',hop) FROM main.forge_events WHERE slug=?1 AND event_id=?2\0",
                        &[T(slug),T(&current)])?;
  let Some(row)=row else{return Some(Err(Result::Queue))};
  let f=json::params(row.as_bytes())?;
  let old=match value(&f,"hop")?{Field::Int(v) if (0..=MAX_HOP).contains(v)=>*v,_=>return None};
  let depth=*hop.get_or_insert(old.checked_add(1)?);
  seen.push(current);
  if depth>MAX_HOP||old!=depth-seen.len() as i64{return Some(Err(Result::Queue))}
  if let Some(x)=optional_text(&f,"origin",agent_id)?{if !suppress.contains(&x){suppress.push(x);}}
  next=optional_text(&f,"parent",db::wake_hex)?;
 }
 let hop=hop?;
 if hop!=seen.len() as i64{return Some(Err(Result::Queue))}
 Some(Ok(Cause{event:source.event.clone(),hop,suppress}))
}
const CANDIDATES:&str="FROM main.forge_wake_subscriptions s JOIN main.forge_wake_filters f ON f.subscription_id=s.id AND f.kind='discussion.answer.changed' ";
const FILTER:&str="WHERE s.slug=?1 AND s.disabled_at IS NULL AND (s.entity IS NULL OR s.entity=?2)";
const ACTIVE:&str="JOIN main.agent_credentials c ON c.id=s.agent_id AND c.slug=s.slug AND c.audience=s.audience JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision ";
const SELECTED:&str=" AND c.issued_at<=?3 AND c.expires_at>?3 AND (c.scope_mask & 16)!=0 AND s.agent_id NOT IN (SELECT value FROM json_each(?4))";
fn publish(db:&Db,slug:&str,who:&str,now:i64,intent:Intent,cause:Option<&Cause>)->Option<bool>{
 if db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1\0",&[T(slug)])?>=8192||
    db.number(b"SELECT count(*) FROM main.forge_events\0",&[])?>=32768{return Some(false)}
 if let Some(c)=cause{
  if db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1 AND causation_id=?2 AND origin_agent=?3\0",&[T(slug),T(&c.event),T(who)])?>=MAX_CHILD{return Some(false)}
 }
 let entity=format!("topic:{}",intent.topic);
 let payload=format!(r#"{{"answer":{},"topic":{}}}"#,intent.answer.map(|v|v.to_string()).unwrap_or("null".into()),intent.topic);
 let actor=format!("agent:{who}");let hop=cause.map(|c|c.hop).unwrap_or(0);
 let suppress=if let Some(c)=cause{format!("[{}]",c.suppress.iter().map(|a|json::quote(a)).collect::<Vec<_>>().join(","))}
                else{format!("[{}]",json::quote(who))};
 let filter=[T(slug),T(&entity),N(now),T(&suppress)];
 let recv=format!("{CANDIDATES}{ACTIVE}{FILTER}{SELECTED}");
 let mut eligible=0;
 if hop<MAX_HOP{
  if db.number(format!("SELECT count(*) {CANDIDATES}{FILTER}\0").as_bytes(),&[T(slug),T(&entity)])?>32{return Some(false)}
  eligible=db.number(format!("SELECT count(*) {recv}\0").as_bytes(),&filter)?;
  if eligible>0{
   if db.number(format!("SELECT count(*) {recv} AND (SELECT count(*) FROM main.forge_wake_jobs j WHERE j.slug=s.slug AND j.agent_id=s.agent_id AND j.state IN ('pending','leased'))>=256\0").as_bytes(),&filter)?>0 ||
      db.number(b"SELECT count(*) FROM main.forge_wake_jobs WHERE slug=?1\0",&[T(slug)])?+eligible>16384||
      db.number(b"SELECT count(*) FROM main.forge_wake_jobs\0",&[])?+eligible>65536{return Some(false)}
  }
 }
 let mut random=[0u8;16];std::fs::File::open("/dev/urandom").ok()?.read_exact(&mut random).ok()?;
 let eid=random.iter().map(|b|format!("{b:02x}")).collect::<String>();
 db.exec(b"INSERT INTO main.forge_events(event_id,slug,kind,actor,entity,payload,origin_agent,causation_id,hop,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)\0",
  &[T(&eid),T(slug),T(KIND),T(&actor),T(&entity),T(&payload),T(who),cause.map(|c|T(&c.event)).unwrap_or(Null),N(hop),N(now)])?;
 if eligible>0{
  db.exec(format!("INSERT INTO main.forge_wake_jobs(slug,agent_id,event_id,subscription_id,state) SELECT s.slug,s.agent_id,?5,s.id,'pending' {recv} ORDER BY s.id\0").as_bytes(),
    &[T(slug),T(&entity),N(now),T(&suppress),T(&eid)])?;
  if db.number(b"SELECT changes()\0",&[])?!=eligible{return None}
 }
 Some(true)
}
const TOPIC:&[u8]=b"SELECT json_object('number',t.number,'category_number',t.category_number,'category_name',c.name,'kind',c.kind,'title',t.title,'body',t.body,'author',t.author,'created_at',t.created_at,'updated_at',t.updated_at,'locked',json('false'),'hidden',json('false'),'accepted_reply',t.accepted_reply,'reply_count',(SELECT count(*) FROM main.discussion_replies r WHERE r.slug=t.slug AND r.topic_number=t.number)) FROM main.discussion_topics t JOIN main.discussion_categories c ON c.slug=t.slug AND c.number=t.category_number WHERE t.slug=?1 AND t.number=?2 AND t.hidden=0 AND t.locked=0\0";

fn run(f:&Fixture,guard:&OwnedCall,bearer:&str,audience:Audience,intent:Intent)->Option<Result>{
 guard.still(f)?;
 let db=Db::open(f,true)?;db.check_schema(true)?;
 let slug=&f.slug;
 let Some(p)=db.auth(slug.as_bytes(),bearer.as_bytes(),audience)?else{return Some(Result::NoAuth)};
 if p.mask&4==0{return Some(Result::Denied)}
 if matches!(audience,Audience::Api){
  if !f.roster_permits_for(&p,audience){return Some(Result::Denied);}
  if intent.receipt.is_some(){return Some(Result::Context);}
  if db.number(b"SELECT count(*) FROM main.forge_wake_subscriptions WHERE slug=?1 AND agent_id=?2 AND disabled_at IS NULL\0",
               &[T(slug),T(&p.id)])?!=0{return Some(Result::Denied);}
 }
 let source=if let Some((job,token))=intent.receipt{
  let Some(v)=owned(&db,slug,&p,job,token)?else{return Some(Result::Denied)};Some(v)
 }else{None};
 let args=[T(slug),N(intent.topic)];
 let actor=format!("agent:{}",p.id);
 // The .29 machine author is never implicitly repository owner merely
 // because an owner-issued credential is present.
 if db.number(b"SELECT count(*) FROM main.discussion_topics WHERE slug=?1 AND number=?2 AND author=?3 AND hidden=0\0",&[T(slug),N(intent.topic),T(&actor)])?!=1{return Some(Result::Denied)}
 let ready=db.number(b"SELECT count(*) FROM main.discussion_topics t JOIN main.discussion_categories c ON c.slug=t.slug AND c.number=t.category_number WHERE t.slug=?1 AND t.number=?2 AND t.locked=0 AND t.hidden=0 AND c.kind='qa'\0",&args)?;
 if ready!=1{return Some(Result::Invalid)}
 if let Some(reply)=intent.answer {
  if db.number(b"SELECT count(*) FROM main.discussion_replies WHERE slug=?1 AND topic_number=?2 AND number=?3 AND hidden=0\0",&[T(slug),N(intent.topic),N(reply)])?!=1{return Some(Result::Invalid)}
 }
 let already=db.number(b"SELECT coalesce(accepted_reply,0) FROM main.discussion_topics WHERE slug=?1 AND number=?2\0",&args)?;
 let mut proof=None;
 if intent.answer.unwrap_or(0)!=already{
  if let Some(s)=&source{
   proof=Some(match ancestry(&db,slug,&p,s,intent.topic)?{Ok(c)=>c,Err(e)=>return Some(e)});
  }else if db.number(b"SELECT count(*) FROM main.forge_wake_subscriptions WHERE slug=?1 AND agent_id=?2 AND disabled_at IS NULL\0",&[T(slug),T(&p.id)])?!=0{
   return Some(Result::Denied)
  }
  let now=db::now()?;
  db.exec(b"UPDATE main.discussion_topics SET accepted_reply=?3,updated_at=max(updated_at,?4) WHERE slug=?1 AND number=?2\0",
   &[T(slug),N(intent.topic),intent.answer.map(N).unwrap_or(Null),N(now)])?;
  if db.number(b"SELECT changes()\0",&[])?!=1{return None}
  if !publish(&db,slug,&p.id,now,intent,proof.as_ref())?{return Some(Result::Queue)}
 }
 let row=db.text(TOPIC,&args)?;
 guard.still(f)?;db.identify_and_size(f)?;
 if db.auth(slug.as_bytes(),bearer.as_bytes(),audience)?.as_ref()!=Some(&p){return Some(Result::NoAuth)}
 if let Some((job,token))=intent.receipt{
  if owned(&db,slug,&p,job,token)?.as_ref()!=source.as_ref(){return Some(Result::Denied)}
  if let (Some(original),Some(s))=(&proof,&source){
   if !matches!(ancestry(&db,slug,&p,s,intent.topic)?,Ok(next) if next==*original){return Some(Result::Denied)}
  }
 }
 guard.still(f)?;
 db.control(b"COMMIT\0")?;db.close()?;f.live()?;guard.still(f)?;
 Some(Result::Saved(row))
}

pub fn call(f:&Fixture,guard:&OwnedCall,bearer:&str,args:&Params)->Result{
 let Some(p)=parse(args)else{return Result::Invalid};
 run(f,guard,bearer,Audience::Mcp,p).unwrap_or(Result::Unavailable)
}
pub fn call_api(f:&Fixture,guard:&OwnedCall,bearer:&str,args:&Params)->Result{
 let Some(p)=parse(args)else{return Result::Invalid};
 run(f,guard,bearer,Audience::Api,p).unwrap_or(Result::Unavailable)
}
