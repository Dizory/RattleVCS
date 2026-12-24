// SPDX-License-Identifier: MIT
//! Exact same-audience Issue reply on an owned .29 lease; no caller attribution.
use crate::{
    db::{self, Audience, Db, Val::{Num as N, Text as T}},
    discussion::{self, Result},
    events::{self, RootEvent},
    json::{self, Field, Params},
    runner::{self, VISIBLE},
    wake_v2, Fixture,
};

pub const MAX_HOP:i64=4;
const NEED:i64=64|16; // issue.write and wake.consume, independently explicit
const MAX_NUMBER:i64=2147483647;
const MAX_CHILD:i64=8;
const ISSUE_SCOPE:i64=64;
const WAKE_SCOPE:i64=16;
const LEASE_SOURCE:&str=" FROM main.forge_wake_jobs j
 JOIN main.forge_wake_subscriptions s ON s.id=j.subscription_id AND s.slug=j.slug AND s.agent_id=j.agent_id
 JOIN main.forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
 WHERE j.slug=?1 AND j.agent_id=?2 AND j.id=?3 AND s.audience='forge-mcp'
 AND s.disabled_at IS NULL AND j.state='leased' AND j.attempts BETWEEN 1 AND 5 AND ";

pub const ISSUE:&str=r#"{"name":"issue_comment","description":"Comment on an open Issue using your own active Wake lease for this Issue. One lease is not a retry key: inspect published comments before retrying.","inputSchema":{"type":"object","properties":{"number":{"type":"integer","minimum":1,"maximum":2147483647},"body":{"type":"string","maxLength":4096},"wake_job_id":{"type":"integer","minimum":1,"maximum":2147483647},"wake_lease_token":{"type":"string","maxLength":160}},"required":["number","body","wake_job_id","wake_lease_token"],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"openWorldHint":false}}"#;
pub const CLAIM:&str=r#"{"name":"wake_claim","description":"Claim one authorized pending job for this credential. Never execute repository code.","inputSchema":{"type":"object","properties":{"lease_seconds":{"type":"integer","minimum":5,"maximum":120}},"required":[],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"openWorldHint":false}}"#;
pub const STATUS:&str=r#"{"name":"wake_status","description":"Return state of one of this identity's jobs.","inputSchema":{"type":"object","properties":{"job_id":{"type":"integer","minimum":1,"maximum":2147483647}},"required":["job_id"],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"openWorldHint":false}}"#;
pub const FINISH:&str=r#"{"name":"wake_finish","description":"Complete an owned active job lease.","inputSchema":{"type":"object","properties":{"job_id":{"type":"integer","minimum":1,"maximum":2147483647},"lease_token":{"type":"string","pattern":"^[0-9a-f]{32}$"},"outcome":{"type":"string","enum":["completed","failed"]}},"required":["job_id","lease_token","outcome"],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"openWorldHint":false}}"#;

pub fn definitions(mask:i64)->Vec<&'static str>{
    let mut out=Vec::new();
    if mask&NEED==NEED{out.push(ISSUE);}
    if mask&WAKE_SCOPE!=0{out.extend([CLAIM,STATUS,FINISH]);}
    out
}

#[derive(PartialEq,Eq)]
pub struct Cause{event_id:String,hop:i64,suppressed:Vec<String>}
impl Cause{
    pub fn id(&self)->&str{&self.event_id}
    pub fn hop(&self)->i64{self.hop}
    pub fn suppression_json(&self)->String{
        let v=self.suppressed.iter().map(|a|json::quote(a)).collect::<Vec<_>>();
        format!("[{}]",v.join(","))
    }
}
fn agent_id(s:&str)->bool{s.len()==22&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')}
fn id(n:i64)->bool{(1..=MAX_NUMBER).contains(&n)}
fn exact_int(p:&Params,k:&str)->Option<i64>{p.iter().find_map(|(n,v)|if n==k{match v{Field::Int(i)=>Some(*i),_=>None}}else{None})}
fn value<'a>(p:&'a Params,k:&str)->Option<&'a Field>{p.iter().find(|(n,_)|n==k).map(|(_,v)|v)}
fn optional_id(p:&Params,k:&str,validator:fn(&str)->bool)->Option<Option<String>>{
    match value(p,k)?{
        Field::Null=>Some(None),
        Field::Text(s) if validator(s)=>Some(Some(s.clone())),
        _=>None,
    }
}

fn prove(db:&Db,slug:&str,who:&str,generation:i64,job:i64,token:&str,entity:&str)->Option<core::result::Result<Cause,Result>>{
    // A single transaction pins identity, donor job/event, stored lease digest
    // and subscription. Only client-owned job ID plus bearer/receipt are inputs.
    let args=[T(slug),T(who),N(job)];
    let query=format!("SELECT j.state,j.lease_until,j.lease_digest,j.credential_generation{LEASE_SOURCE}{VISIBLE}\0");
    if db.lease_state(query.as_bytes(),&args,generation,token)?.as_deref()!=Some("leased"){
        return Some(Err(Result::Denied))
    }
    let query=format!("SELECT json_object('event_id',j.event_id,'entity',e.entity){LEASE_SOURCE}{VISIBLE}\0");
    let row=db.job_status(query.as_bytes(),&args)?;
    let row=json::params(row.as_deref()?.as_bytes())?;
    let (event_id,subject)=match (value(&row,"event_id")?,value(&row,"entity")?){
        (Field::Text(e),Field::Text(s)) if db::wake_hex(e)=>(e,s),_=>return None,
    };
    // Issues only; no topic/PR/category exception or caller-supplied event id.
    if subject!=entity{return Some(Err(Result::Denied))}
    let mut next=Some(event_id.clone());
    let mut visited=Vec::<String>::new();
    let mut suppressed=vec![who.to_string()];
    let mut hop=None;
    while let Some(current)=next{
        if visited.len()>=MAX_HOP as usize||visited.contains(&current){return Some(Err(Result::Queue))}
        let row=db.job_status(b"SELECT json_object('origin',origin_agent,'parent',causation_id,'hop',hop) FROM main.forge_events WHERE slug=?1 AND event_id=?2\0",
            &[T(slug),T(&current)])?;
        let Some(row)=row else{return Some(Err(Result::Queue))};
        let row=json::params(row.as_bytes())?;
        let prior=exact_int(&row,"hop")?;
        let depth=*hop.get_or_insert(prior.checked_add(1)?);
        visited.push(current);
        if depth>MAX_HOP||prior!=depth-visited.len() as i64{return Some(Err(Result::Queue))}
        if let Some(origin)=optional_id(&row,"origin",agent_id)?{
            if !suppressed.contains(&origin){suppressed.push(origin);}
        }
        next=optional_id(&row,"parent",db::wake_hex)?;
    }
    let hop=hop?;
    if hop!=visited.len() as i64{return Some(Err(Result::Queue))}
    Some(Ok(Cause{event_id:event_id.clone(),hop,suppressed}))
}

struct Post<'a>{issue:i64,job:i64,receipt:&'a str,body:String}
fn parse_post(args:&Params)->Option<Post<'_>>{
    if args.len()!=4{return None}
    let issue=exact_int(args,"number").filter(|v|id(*v))?;
    let job=exact_int(args,"wake_job_id").filter(|v|id(*v))?;
    let receipt=match value(args,"wake_lease_token")?{Field::Text(s) if db::wake_hex(s)=>s.as_str(),_=>return None};
    let body=match value(args,"body")?{Field::Text(s)=>discussion::field(s,true,2048)?,_=>return None};
    Some(Post{issue,job,receipt,body})
}
fn post(f:&Fixture,bearer:&str,request:Post<'_>,hold:Option<&crate::volume::OwnedCall>)->Option<Result>{
    if let Some(h)=hold{h.still(f)?;}
    let db=Db::open(f,true)?;
    db.check_schema(true)?;
    let slug=f.slug.as_str();
    let Some(p)=db.auth(slug.as_bytes(),bearer.as_bytes(),Audience::Mcp)? else{return Some(Result::NoAuth)};
    if p.mask&NEED!=NEED{return Some(Result::Denied)}
    let entity=format!("issue:{}",request.issue);
    let cause=match prove(&db,slug,&p.id,p.generation,request.job,request.receipt,&entity)?{
        Ok(proof)=>proof,Err(why)=>return Some(why),
    };
    if db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1 AND causation_id=?2 AND origin_agent=?3\0",
                 &[T(slug),T(cause.id()),T(&p.id)])?>=MAX_CHILD{return Some(Result::Queue)}
    let issue=[T(slug),N(request.issue)];
    if db.number(b"SELECT count(*) FROM main.issues WHERE slug=?1 AND number=?2 AND status='open'\0",&issue)?!=1{
        return Some(Result::Invalid)
    }
    if db.number(b"SELECT count(*) FROM main.issue_comments WHERE slug=?1 AND issue_number=?2\0",&issue)?>=128
        ||db.number(b"SELECT count(*) FROM main.issue_comments\0",&[])?>=16384{return Some(Result::Invalid)}
    let reply=db.number(b"SELECT coalesce(max(number),0) FROM main.issue_comments WHERE slug=?1 AND issue_number=?2\0",&issue)?.checked_add(1)?;
    if !id(reply){return Some(Result::Invalid)}
    let now=db::now()?;
    let actor=format!("agent:{}",p.id);
    db.exec(b"INSERT INTO main.issue_comments(slug,issue_number,number,author,body,created_at) VALUES(?1,?2,?3,?4,?5,?6)\0",
            &[T(slug),N(request.issue),N(reply),T(&actor),T(&request.body),N(now)])?;
    db.exec(b"UPDATE main.issues SET updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(request.issue),N(now)])?;
    if !events::publish_causal(&db,slug,&p.id,now,RootEvent::IssueReply{issue:request.issue,reply},&cause)?{
        return Some(Result::Queue)
    }
    db.identify_and_size(f)?;
    // Final live expiry/generation, attested audience, exact lease and chain
    // inside this very writer transaction. No event/comment without Commit.
    if db.auth(slug.as_bytes(),bearer.as_bytes(),Audience::Mcp)?.as_ref()!=Some(&p){return Some(Result::NoAuth)}
    match prove(&db,slug,&p.id,p.generation,request.job,request.receipt,&entity)?{
        Ok(final_proof) if final_proof==cause=>{},
        _=>return Some(Result::Denied),
    }
    if let Some(h)=hold{h.still(f)?;}
    db.control(b"COMMIT\0")?;db.close()?;f.live()?;
    Some(Result::Saved(format!(r#"{{"number":{reply},"author":{},"body":{},"created_at":{now}}}"#,
                               json::quote(&actor),json::quote(&request.body))))
}

fn queue(f:&Fixture,bearer:&str,name:&str,args:&Params,hold:Option<&crate::volume::OwnedCall>)->Option<Result>{
    if let Some(h)=hold{h.still(f)?;}
    let (seconds,number,receipt,outcome)=match name{
        "wake_claim"=>match args.as_slice(){
            []=>(30,None,None,None),
            [(k,Field::Int(n))] if k=="lease_seconds"&&(5..=120).contains(n)=>(*n,None,None,None),
            _=>return Some(Result::Invalid),
        },
        "wake_status" if args.len()==1=>{
            let Some(i)=exact_int(args,"job_id").filter(|v|id(*v)) else{return Some(Result::Invalid)};
            (0,Some(i),None,None)
        },
        "wake_finish" if args.len()==3=>{
            let Some(i)=exact_int(args,"job_id").filter(|v|id(*v)) else{return Some(Result::Invalid)};
            match (value(args,"lease_token"),value(args,"outcome")){
                (Some(Field::Text(r)),Some(Field::Text(o))) if db::wake_hex(r)&&matches!(o.as_str(),"completed"|"failed")=>
                    (0,Some(i),Some(r.as_str()),Some(o.as_str())),
                _=>return Some(Result::Invalid),
            }
        },
        _=>return Some(Result::Invalid),
    };
    let write=name!="wake_status";
    let db=Db::open(f,write)?;
    db.check_schema(write)?;
    let Some(p)=db.auth(f.slug.as_bytes(),bearer.as_bytes(),Audience::Mcp)? else{return Some(Result::NoAuth)};
    if p.mask&WAKE_SCOPE==0||hold.is_some()&&(p.mask!=WAKE_SCOPE||!f.roster_permits(&p)){return Some(Result::Denied)}
    let out=if name=="wake_claim"{
        // Legacy .29 MCP claims are route-owned forge-mcp, not v2 REST/API.
        match wake_v2::claim_owned(f,&db,&p,Audience::Mcp,seconds)?{
            wake_v2::ClaimResult::Saved(s)=>s,
            wake_v2::ClaimResult::Expired=>return Some(Result::NoAuth),
        }
    }else{
        let (code,out)=runner::owned_reply(f,&db,&p,number?,receipt,outcome,None,Audience::Mcp)?;
        if code!=200{return Some(Result::Denied)}
        out
    };
    if write{db.identify_and_size(f)?}else{db.identity(f)?}
    if db.auth(f.slug.as_bytes(),bearer.as_bytes(),Audience::Mcp)?.as_ref()!=Some(&p){return Some(Result::NoAuth)}
    if let Some(h)=hold{h.still(f)?;}
    db.control(b"COMMIT\0")?;db.close()?;f.live()?;
    if let Some(h)=hold{h.still(f)?;}
    Some(Result::Saved(out))
}
pub fn call_owned_wake(f:&Fixture,hold:&crate::volume::OwnedCall,bearer:&str,name:&str,args:&Params)->Result{
    queue(f,bearer,name,args,Some(hold)).unwrap_or(Result::Unavailable)
}
pub fn call_owned_comment(f:&Fixture,hold:&crate::volume::OwnedCall,bearer:&str,mask:i64,args:&Params)->Result{
    if mask&NEED!=NEED{return Result::Denied}
    match parse_post(args){Some(p)=>post(f,bearer,p,Some(hold)).unwrap_or(Result::Unavailable),None=>Result::Invalid}
}
pub fn call(f:&Fixture,bearer:&str,mask:i64,name:&str,args:&Params)->Result{
    if name=="issue_comment"{
        if mask&ISSUE_SCOPE==0||mask&WAKE_SCOPE==0{return Result::Denied}
        return match parse_post(args){Some(p)=>post(f,bearer,p,None).unwrap_or(Result::Unavailable),None=>Result::Invalid}
    }
    if mask&WAKE_SCOPE==0{return Result::Denied}
    queue(f,bearer,name,args,None).unwrap_or(Result::Unavailable)
}
