// SPDX-License-Identifier: MIT
//! Protected Forge schema6 PR call data, using writer's existing SQLite owner.
//! Only bound parameters and exact typed event kind/columns.
use super::{core,now,ok,sha256,Db,Oid,Statement,CRYPTO_memcmp,DONE,ROW,TEXT};
use std::{ffi::c_void,fs::File,io::Read,ptr};
extern "C"{
 fn sqlite3_bind_int64(s:super::St,i:i32,v:i64)->i32;
 fn sqlite3_file_control(db:super::DB,name:*const u8,op:i32,arg:*mut c_void)->i32;
}
pub enum V<'a>{T(&'a str),N(i64)}
use V::{T,N};
impl Db{
 pub(super) fn pr_stmt<'a>(&'a self,sql:&[u8],values:&[V<'_>],reading:bool)->Option<Statement<'a>>{
  let mut s=Statement{_db:self,p:ptr::null_mut()};
  ok(unsafe{super::sqlite3_prepare_v2(self.0,sql.as_ptr(),sql.len().try_into().ok()?,&mut s.p,ptr::null_mut())})?;
  if s.p.is_null()||reading&&unsafe{super::sqlite3_stmt_readonly(s.p)}!=1{return None;}
  for (i,v) in values.iter().enumerate(){match v {
    T(x)=>s.bind_text(i as i32+1,x.as_bytes())?,
    N(x)=>ok(unsafe{sqlite3_bind_int64(s.p,i as i32+1,*x)})?,
  }}
  Some(s)
 }
 pub fn signed_id(&self)->Option<()>{
  let mut moved=1i32;
  ok(unsafe{sqlite3_file_control(self.0,b"main\0".as_ptr(),20,(&mut moved as *mut i32).cast())})?;
  (moved==0).then_some(())
 }
}
impl Statement<'_>{
 pub(super) fn text_pr(&self,i:i32,max:usize)->Option<String>{String::from_utf8(self.field(i,TEXT,max)?).ok()}
}
pub fn n(db:&Db,sql:&[u8],args:&[V<'_>])->Option<i64>{
 let q=db.pr_stmt(sql,args,true)?;
 if q.step()!=ROW{return None;}
 let v=q.integer(0)?;if q.step()!=DONE{return None;}
 q.finish()?;Some(v)
}
pub fn act(db:&Db,sql:&[u8],args:&[V<'_>])->Option<()>{
 let q=db.pr_stmt(sql,args,false)?;
 if q.step()!=DONE{return None;}
 q.finish()
}
pub(super) fn text(db:&Db,sql:&[u8],args:&[V<'_>],max:usize)->Option<String>{
 let q=db.pr_stmt(sql,args,true)?;if q.step()!=ROW{return None;}
 let v=q.text_pr(0,max)?;if q.step()!=DONE{return None;}
 q.finish()?;Some(v)
}
pub fn changes(db:&Db)->Option<i64>{n(db,b"SELECT changes()\0",&[])}
fn allowed_id(raw:&[u8])->bool{raw.iter().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'_'|b'-'))}
#[derive(Clone,Copy,PartialEq,Eq)]
pub enum PrAudience{Api,Mcp}
impl PrAudience{
 fn prefix(self)->&'static [u8]{match self{Self::Api=>b"rva_api_",Self::Mcp=>b"rva_mcp_"}}
 fn digest_domain(self)->&'static [u8]{match self{
  Self::Api=>b"RattleVCS Forge service bearer credential v1\0forge-api\0",
  Self::Mcp=>b"RattleVCS Forge service bearer credential v1\0forge-mcp\0",
 }}
 fn name(self)->&'static str{match self{Self::Api=>"forge-api",Self::Mcp=>"forge-mcp"}}
}
#[derive(PartialEq,Eq)]
pub struct PrPrincipal{pub id:String,pub mask:i64,pub generation:i64,pub issuer_revision:i64}
pub fn agent(db:&Db,slug:&str,token:&[u8],audience:PrAudience,scope:i64)->Option<Option<PrPrincipal>>{
 if token.len()!=51||!token.starts_with(audience.prefix())||!allowed_id(&token[8..]){return Some(None)}
 let mut signed=super::Secret([0u8;106]);
 let header=audience.digest_domain();
 if header.len()+token.len()!=signed.0.len(){return None;}
 signed.0[..header.len()].copy_from_slice(header);
 signed.0[header.len()..].copy_from_slice(token);
 let digest=sha256(&signed.0)?;
 let q=db.pr_stmt(b"SELECT c.id,c.scope_mask,c.digest,c.generation,c.issuer_revision FROM main.agent_credentials c JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.session_revision=c.issuer_revision AND u.role='owner' WHERE c.slug=?1 AND c.audience=?4 AND c.issued_at<=?2 AND c.expires_at>?2 AND c.digest=?3 LIMIT 2\0",&[T(slug),N(now()?)],true)?;
 q.bind_blob(3,&digest.0)?;q.bind_text(4,audience.name().as_bytes())?;
 match q.step(){DONE=>{q.finish()?;return Some(None)},ROW=>{},_=>return None}
 let id=q.text_pr(0,22)?;let mask=q.integer(1)?;let d=q.field(2,super::BLOB,32)?;
 let generation=q.integer(3)?;let issuer_revision=q.integer(4)?;
 if !(0..=2147483647).contains(&generation)||issuer_revision<0{return None;}
 if id.len()!=22||!allowed_id(id.as_bytes())||d.len()!=32||!(1..=1023).contains(&mask)||
    unsafe{CRYPTO_memcmp(d.as_ptr(),digest.0.as_ptr(),32)}!=0||q.step()!=DONE{return None}
 q.finish()?;Some((mask&scope!=0).then_some(PrPrincipal{id,mask,generation,issuer_revision}))
}
// Same role and repository-grant rules as browser_issue::principal. Re-read
// inside the PR writer's IMMEDIATE transaction, including expiry and revision.
pub fn browser_writer(db:&Db,slug:&str,request:&super::browser_pr::Session<'_>)->Option<bool>{
 let q=db.pr_stmt(b"SELECT s.csrf FROM main.sessions s JOIN main.users u ON s.username=u.username AND s.session_revision=u.session_revision JOIN main.repositories r ON r.slug=?1 LEFT JOIN main.repo_grants g ON g.username=u.username AND g.slug=r.slug WHERE s.digest=?4 AND s.expires_at>?2 AND u.username=?3 AND (u.role='owner' OR (u.role='writer' AND g.level='contributor')) LIMIT 2\0",
   &[T(slug),N(now()?),T(request.username)],true)?;
 q.bind_blob(4,request.digest)?;
 match q.step(){DONE=>{q.finish()?;return Some(false)},ROW=>{},_=>return None}
 let csrf=q.field(0,TEXT,43)?;
 if q.step()!=DONE{return None}
 q.finish()?;
 Some(csrf.len()==43&&request.csrf.len()==43&&unsafe{CRYPTO_memcmp(csrf.as_ptr(),request.csrf.as_ptr(),43)}==0)
}
pub fn browser_reader(db:&Db,slug:&str,request:&super::browser_pr::Session<'_>)->Option<bool>{
 let q=db.pr_stmt(b"SELECT s.csrf FROM main.sessions s JOIN main.users u ON s.username=u.username AND s.session_revision=u.session_revision JOIN main.repositories r ON r.slug=?1 LEFT JOIN main.repo_grants g ON g.username=u.username AND g.slug=r.slug WHERE s.digest=?4 AND s.expires_at>?2 AND u.username=?3 AND (u.role='owner' OR g.level IN ('viewer','contributor')) LIMIT 2\0",
   &[T(slug),N(now()?),T(request.username)],true)?;
 q.bind_blob(4,request.digest)?;
 match q.step(){DONE=>{q.finish()?;return Some(false)},ROW=>{},_=>return None}
 let csrf=q.field(0,TEXT,43)?;
 if q.step()!=DONE{return None}
 q.finish()?;
 Some(csrf.len()==43&&request.csrf.len()==43&&unsafe{CRYPTO_memcmp(csrf.as_ptr(),request.csrf.as_ptr(),43)}==0)
}
pub fn subscribed(db:&Db,slug:&str,id:&str)->Option<bool>{
 Some(n(db,b"SELECT count(*) FROM main.forge_wake_subscriptions WHERE slug=?1 AND agent_id=?2 AND disabled_at IS NULL\0",&[T(slug),T(id)])?!=0)
}
pub struct Row{pub source:String,pub target:String,pub from:Oid,pub base:Oid,pub status:String,pub merged:Option<Oid>,pub merged_by:Option<String>}
pub fn row(db:&Db,slug:&str,number:u32)->Option<Option<Row>>{
 let q=db.pr_stmt(b"SELECT source,target,source_oid,target_oid,status,merged_oid,merged_by FROM main.pull_requests WHERE slug=?1 AND number=?2\0",&[T(slug),N(number.into())],true)?;
 match q.step(){DONE=>{q.finish()?;return Some(None)},ROW=>{},_=>return None}
 let from=core::oid(q.text_pr(2,40)?.as_bytes())?;
 let base=core::oid(q.text_pr(3,40)?.as_bytes())?;
 let merged=if q.kind(5)==super::NULL{None}else{Some(core::oid(q.text_pr(5,40)?.as_bytes())?)};
 let merged_by=if q.kind(6)==super::NULL{None}else{Some(q.text_pr(6,64)?)};
 let r=Row{source:q.text_pr(0,192)?,target:q.text_pr(1,192)?,from,base,status:q.text_pr(4,8)?,merged,merged_by};
 if q.step()!=DONE{return None;}q.finish()?;Some(Some(r))
}
#[derive(Debug,PartialEq,Eq)]
pub struct Pending{pub number:u32,pub branch:String,pub attempt:String,pub author:String,pub dev:Option<String>,pub ino:Option<String>,pub result:Option<Oid>}
pub fn pending(db:&Db,slug:&str)->Option<Option<Pending>>{
 let q=db.pr_stmt(b"SELECT pr_number,target,attempt,actor_name,device,inode,result_oid FROM main.pull_request_merges WHERE slug=?1 AND state='pending' LIMIT 2\0",&[T(slug)],true)?;
 match q.step(){DONE=>{q.finish()?;return Some(None)},ROW=>{},_=>return None}
 let cv=|i|if q.kind(i)==super::NULL{Some(None)}else{Some(Some(q.text_pr(i,40)?))};
 let result=match cv(6)?{Some(s)=>Some(core::oid(s.as_bytes())?),None=>None};
 let p=Pending{number:q.integer(0)?.try_into().ok()?,branch:q.text_pr(1,192)?,attempt:q.text_pr(2,22)?,
               author:q.text_pr(3,64)?,dev:cv(4)?,ino:cv(5)?,result};
 if p.attempt.len()!=22||!allowed_id(p.attempt.as_bytes())||p.dev.is_some()!=p.ino.is_some()||
    p.dev.is_some()!=p.result.is_some()||q.step()!=DONE{return None;}
 q.finish()?;Some(Some(p))
}
pub fn has_intent(db:&Db,slug:&str,number:u32)->Option<bool>{
 Some(n(db,b"SELECT count(*) FROM main.pull_request_merges WHERE slug=?1 AND pr_number=?2\0",&[T(slug),N(number.into())])?!=0)
}
pub fn response(db:&Db,slug:&str,number:u32)->Option<String>{
 text(db,b"SELECT json_object('slug',slug,'number',number,'title',title,'body',body,'author',author,'source',source,'target',target,'source_oid',source_oid,'target_oid',target_oid,'status',status,'created_at',created_at,'updated_at',updated_at,'merged_oid',merged_oid,'merged_by',merged_by,'closed_by',closed_by,'comment_count',0,'merge_state','none') FROM main.pull_requests WHERE slug=?1 AND number=?2\0",
      &[T(slug),N(number.into())],32768)
}
pub(super) fn draft_response(db:&Db,slug:&str,number:u32,draft:bool)->Option<String>{
 let receipt=response(db,slug,number)?;
 let receipt=receipt.strip_suffix('}')?;
 Some(format!(r#"{receipt},"draft":{draft}}}"#))
}
pub fn random16()->Option<[u8;16]>{
 let mut raw=[0u8;16];File::open("/dev/urandom").ok()?.read_exact(&mut raw).ok()?;Some(raw)
}
pub fn attempt()->Option<String>{
 let raw=random16()?;
 let alphabet=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
 let mut out=String::new();let mut acc=0u16;let mut bits=0;
 for b in raw {
  acc=(acc<<8)|b as u16;bits+=8;
  while bits>=6{bits-=6;out.push(alphabet[((acc>>bits)&63) as usize] as char);}
  acc&=(1u16<<bits)-1;
 }
 if bits>0{out.push(alphabet[((acc<<(6-bits))&63) as usize] as char);}
 (out.len()==22).then_some(out)
}
#[derive(Copy,Clone)]
pub enum Kind{Opened,Merged,Reply(u32),IssueClosed}
impl Kind{fn name(self)->&'static str{match self{Self::Opened=>"pr.opened",Self::Merged=>"pr.merged",Self::Reply(_)=>"pr.reply.created",Self::IssueClosed=>"issue.closed"}}}
// return Some(None) only for quota/refusal, not for SQL failures.
#[derive(Clone,Copy)]
pub enum Author<'a>{Agent(&'a str),Human(&'a str)}
impl Author<'_>{
 pub fn name(&self)->String{match self{Self::Agent(id)=>format!("agent:{id}"),Self::Human(name)=>name.to_string()}}
}
// The same BEGIN IMMEDIATE guard must cover planning and publication.
// Hold the quota and subscriber snapshot without starting a SQLite write
// journal while local Git objects and the durable ref witness are prepared.
pub struct Event<'a>{
 slug:&'a str,actor:String,id:&'a str,entity:String,payload:String,kind:&'static str,ts:i64,
 event:String,eligible:i64,recv:String,
}
pub fn plan_event<'a>(db:&Db,slug:&'a str,author:Author<'a>,kind:Kind,number:u32,ts:i64)->Option<Option<Event<'a>>>{
 if number==0||number>2147483647{return None;}
 // Agent ids have 22 characters. Human events exclude no subscriber and
 // store SQL NULL for origin_agent, exactly like browser issue events.
 let actor=author.name();let id=match author{Author::Agent(id)=>id,Author::Human(_)=>""};
 let entity=match kind{Kind::IssueClosed=>format!("issue:{number}"),_=>format!("pr:{number}")};
 let payload=match kind{
  Kind::Reply(reply) if (1..=2147483647).contains(&reply)=>format!(r#"{{"pr":{number},"reply":{reply}}}"#),
  Kind::Reply(_)=>return None,
  Kind::IssueClosed=>format!(r#"{{"issue":{number}}}"#),
  _=>format!(r#"{{"pr":{number}}}"#),
 };
 let kind=kind.name();
 if n(db,b"SELECT count(*) FROM main.forge_events WHERE slug=?1\0",&[T(slug)])?>=8192||
    n(db,b"SELECT count(*) FROM main.forge_events\0",&[])?>=32768{return Some(None)}
 let base="FROM main.forge_wake_subscriptions s JOIN main.forge_wake_filters f ON f.subscription_id=s.id AND f.kind=?3";
 let live="JOIN main.agent_credentials c ON c.id=s.agent_id AND c.slug=s.slug AND c.audience=s.audience JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision";
 let filter="WHERE s.slug=?1 AND s.disabled_at IS NULL AND (s.entity IS NULL OR s.entity=?2)";
 let cond="AND c.issued_at<=?4 AND c.expires_at>?4 AND (c.scope_mask & 16)!=0 AND s.agent_id<>?5";
 let prefix=[T(slug),T(&entity),T(kind)];
 if n(db,format!("SELECT count(*) {base} {filter}\0").as_bytes(),&prefix)?>32{return Some(None)}
 let recv=format!("{base} {live} {filter} {cond}");
 let active=[T(slug),T(&entity),T(kind),N(ts),T(id)];
 let eligible=n(db,format!("SELECT count(*) {recv}\0").as_bytes(),&active)?;
 if eligible>0{
  if n(db,format!("SELECT count(*) {recv} AND (SELECT count(*) FROM main.forge_wake_jobs j WHERE j.slug=s.slug AND j.agent_id=s.agent_id AND j.state IN ('pending','leased'))>=256\0").as_bytes(),&active)?>0||
     n(db,b"SELECT count(*) FROM main.forge_wake_jobs WHERE slug=?1\0",&[T(slug)])?+eligible>16384||
     n(db,b"SELECT count(*) FROM main.forge_wake_jobs\0",&[])?+eligible>65536{return Some(None)}
 }
 let event=core::hex(&random16()?);
 Some(Some(Event{slug,actor,id,entity,payload,kind,ts,event,eligible,recv}))
}
impl Event<'_>{
 pub fn write(self,db:&Db)->Option<String>{
 let Self{slug,actor,id,entity,payload,kind,ts,event,eligible,recv}=self;
 act(db,b"INSERT INTO main.forge_events(event_id,slug,kind,actor,entity,payload,origin_agent,causation_id,hop,created_at) VALUES(?1,?2,?3,?4,?5,?6,NULLIF(?7,''),NULL,0,?8)\0",
     &[T(&event),T(slug),T(kind),T(&actor),T(&entity),T(&payload),T(id),N(ts)])?;
 if eligible>0{
  let q=format!("INSERT INTO main.forge_wake_jobs(slug,agent_id,event_id,subscription_id,state) SELECT s.slug,s.agent_id,?6,s.id,'pending' {recv} ORDER BY s.id\0");
  act(db,q.as_bytes(),&[T(slug),T(&entity),T(kind),N(ts),T(id),T(&event)])?;
  if changes(db)?!=eligible{return None;}
 }
 Some(event)
 }
}
// Recovery authenticates the exact durable event, even after the session
// or agent credential has expired. Human authors never have an agent id.
fn origin(author:&str)->Option<&str>{
 match author.strip_prefix("agent:"){
  Some(id) if id.len()==22&&allowed_id(id.as_bytes())=>Some(id),
  None if super::browser_pr::valid_username(author)=>Some(""),
  _=>None,
 }
}
pub fn outbox(db:&Db,slug:&str,p:&Pending)->Option<String>{
 let detail=text(db,b"SELECT e.event_id FROM main.forge_merge_event_gates g JOIN main.forge_events e ON e.slug=g.slug AND e.event_id=g.event_id WHERE g.slug=?1 AND g.pr_number=?2 AND g.attempt=?3 AND e.kind='pr.merged' AND e.actor=?4 AND e.entity=?5 AND e.payload=?6 AND e.hop=0 AND e.causation_id IS NULL AND e.origin_agent IS NULLIF(?7,'')\0",
     &[T(slug),N(p.number.into()),T(&p.attempt),T(&p.author),T(&format!("pr:{}",p.number)),
       T(&format!(r#"{{"pr":{}}}"#,p.number)),T(origin(&p.author)?)],32)?;
 (detail.len()==32&&detail.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))).then_some(detail)
}
#[cfg(test)]
#[test]
fn merge_event_origin_keeps_browser_users_distinct_from_agents(){
 assert_eq!(origin("alice_1"),Some(""));
 assert_eq!(origin("agent:qwertyuiop1234567890_-"),Some("qwertyuiop1234567890_-"));
 for invalid in ["","agent:","agent:alice","agent:qwertyuiop1234567890!!","Alice","a:b"]{
  assert_eq!(origin(invalid),None);
 }
}
pub fn release(db:&Db,slug:&str,p:&Pending,event:&str,published:bool)->Option<()>{
 act(db,b"DELETE FROM main.forge_merge_event_gates WHERE slug=?1 AND pr_number=?2 AND attempt=?3 AND event_id=?4\0",
     &[T(slug),N(p.number.into()),T(&p.attempt),T(event)])?;
 if changes(db)?!=1{return None;}
 if !published{
  act(db,b"DELETE FROM main.forge_wake_jobs WHERE slug=?1 AND event_id=?2\0",&[T(slug),T(event)])?;
  act(db,b"DELETE FROM main.forge_events WHERE slug=?1 AND event_id=?2\0",&[T(slug),T(event)])?;
  if changes(db)?!=1{return None;}
 }
 Some(())
}
/// Only after a durable reviewed publication abort, removed lock and exact outbox rollback.
/// The immutable PR can then be attempted again with a fresh transaction.
pub fn cancel_reviewed(db:&Db,slug:&str,p:&Pending)->Option<()>{
 let result=core::hex(&p.result?);
 act(db,b"DELETE FROM main.pull_request_merges WHERE slug=?1 AND pr_number=?2 AND attempt=?3 AND state='pending' AND target=?4 AND actor_name=?5 AND device=?6 AND inode=?7 AND result_oid=?8 AND NOT EXISTS (SELECT 1 FROM main.forge_merge_event_gates WHERE slug=?1 AND pr_number=?2)\0",
     &[T(slug),N(p.number.into()),T(&p.attempt),T(&p.branch),T(&p.author),T(p.dev.as_deref()?),T(p.ino.as_deref()?),T(&result)])?;
 (changes(db)?==1).then_some(())
}
pub fn complete(db:&Db,slug:&str,p:&Pending,row:&Row,published:bool)->Option<()>{
 if !published{
  act(db,b"UPDATE main.pull_request_merges SET state='blocked' WHERE slug=?1 AND pr_number=?2 AND attempt=?3 AND state='pending'\0",
      &[T(slug),N(p.number.into()),T(&p.attempt)])?;
  return (changes(db)?==1).then_some(())
 }
 let oid=core::hex(&p.result?);
 let ts=now()?;
 act(db,b"UPDATE main.pull_requests SET status='merged',merged_oid=?1,merged_by=?2,updated_at=max(updated_at,?3) WHERE slug=?4 AND number=?5 AND status='open' AND source=?6 AND target=?7 AND source_oid=?8 AND target_oid=?9\0",
    &[T(&oid),T(&p.author),N(ts),T(slug),N(p.number.into()),T(&row.source),T(&row.target),T(&core::hex(&row.from)),T(&core::hex(&row.base))])?;
 if changes(db)?!=1{return None;}
 if row.target=="main"{
  let author=match origin(&p.author)?{""=>Author::Human(&p.author),id=>Author::Agent(id)};
  super::pr_closes::finalize(db,slug,p.number,&p.author,author,ts)?;
 }
 act(db,b"DELETE FROM main.pull_request_merges WHERE slug=?1 AND pr_number=?2 AND attempt=?3 AND state='pending'\0",
     &[T(slug),N(p.number.into()),T(&p.attempt)])?;
 (changes(db)?==1).then_some(())
}
