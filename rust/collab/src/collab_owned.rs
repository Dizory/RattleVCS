// SPDX-License-Identifier: MIT
//! Typed sealed W grammar/SQL; one borrowed actual native publish gate.
use crate::{Fixture,volume::OwnedCall,discussion::Result,json,printable,db::{self,Db,Audience,Val},events::{self,RootEvent}};
const NAMES:[&str;6]=["issue_create","issue_comment","issue_close","issue_reopen","pr_comment","pr_close"];
const DESCRIPTIONS:[&str;6]=["Create an Issue.","Comment on an open Issue.","Close an open Issue.",
    "Reopen a closed Issue.","Comment on an open pull request.","Close an open pull request."];
fn separator(c:char)->bool{matches!(c as u32,0x20|0xa0|0x1680|0x2000..=0x200a|0x2028|0x2029|0x202f|0x205f|0x3000)}
pub(super) fn field(t:&str,multi:bool)->Option<String>{
 if t.len()>if multi{4096}else{240} ||t.chars().count()>if multi{1000}else{120}{return None}
 for c in t.chars(){if !printable::ok(c)&&!separator(c)&&!(multi&&matches!(c,'\t'|'\r'|'\n')){return None}}
 if multi{Some(t.replace("\r\n","\n").replace('\r',"\n"))}else{let v=t.trim_matches(separator);if v.is_empty(){None}else{Some(v.to_string())}}
}
fn operation(name:&str)->Option<u8>{
 Some(match name{"issue_create"=>0,"issue_comment"=>1,"issue_close"=>2,"issue_reopen"=>3,"pr_comment"=>4,"pr_close"=>5,_=>return None})
}
struct Mutation<'a>{title:&'a str,body:&'a str,number:i64}
fn mutation(op:u8,params:&json::Params)->Option<Mutation<'_>>{
 let mut title=None;let mut body=None;let mut number=None;
 for (k,v) in params {match (k.as_str(),v){
  ("title",json::Field::Text(t)) if op==0=>title=Some(t.as_str()),
  ("body",json::Field::Text(t)) if op<2||op==4=>body=Some(t.as_str()),
  ("number",json::Field::Int(i)) if op!=0&&*i>0&&*i<=2147483647=>number=Some(*i),
  _=>return None
 }}
 if op==0&&title.is_none()||(op<2||op==4)&&body.is_none()||op!=0&&number.is_none(){return None}
 Some(Mutation{title:title.unwrap_or(""),body:body.unwrap_or(""),number:number.unwrap_or(0)})
}
fn bit(op:u8)->i64{if op>=4{256}else{64}}
fn definition(i:usize)->String{
    let (props,need)=match i{
        0=>(r#""title":{"type":"string","maxLength":120},"body":{"type":"string","maxLength":1000}"#,
             r#""title","body""#),
        1=>(r#""number":{"type":"integer","minimum":1,"maximum":2147483647},"body":{"type":"string","maxLength":1000},"wake_job_id":{"type":"integer","minimum":1,"maximum":2147483647},"wake_lease_token":{"type":"string","maxLength":160}"#,r#""number","body""#),
        4=>(r#""number":{"type":"integer","minimum":1,"maximum":2147483647},"body":{"type":"string","maxLength":1000}"#,
             r#""number","body""#),
        _=>(r#""number":{"type":"integer","minimum":1,"maximum":2147483647}"#,r#""number""#),
    };
    // Domain enforces byte/content bounds, schema character max is an
    // upper limit, not a promise that every multi-byte string will fit.
    format!(r#"{{"name":"{}","description":"{}","inputSchema":{{"type":"object","properties":{{{}}},"required":[{}],"additionalProperties":false}}}}"#,
            NAMES[i],DESCRIPTIONS[i],props,need)
}
fn apply(fence:&Fixture,hold:&OwnedCall,token:&str,audience:Audience,op:u8, draft:Mutation<'_>)->Option<Result>{
 let Mutation { title, body, number: mut n } = draft;
 hold.still(fence)?;
 use Val::{Text as T,Num as N};
 let slug=fence.slug.as_str();
 let db=Db::open(fence,true)?;db.check_schema(true)?;
 let Some(p)=db.auth(slug.as_bytes(),token.as_bytes(),audience)? else{return Some(Result::NoAuth)};
 if p.mask&bit(op)==0||!fence.roster_permits_for(&p,audience){return Some(Result::Denied)}
 let actor=format!("agent:{}",p.id);
 let who=&actor[6..];if db.number(b"SELECT count(*) FROM main.forge_wake_subscriptions WHERE slug=?1 AND agent_id=?2 AND disabled_at IS NULL\0",&[T(slug),T(who)])?>0{return Some(Result::Denied)}
 let now=db::now()?;let mut reply=0i64;let mut clean=String::new();
 if op==0{
  let t=match field(title,false){Some(v)=>v,None=>return Some(Result::Invalid)};let b=match field(body,true){Some(v)=>v,None=>return Some(Result::Invalid)};
  if db.number(b"SELECT count(*) FROM main.issues WHERE slug=?1\0",&[T(slug)])?>=512||db.number(b"SELECT count(*) FROM main.issues\0",&[])?>=4096{return Some(Result::Invalid)}
  n=db.number(b"SELECT coalesce(max(number),0) FROM main.issues WHERE slug=?1\0",&[T(slug)])?.checked_add(1)?;if n<=0||n>2147483647{return Some(Result::Invalid)}
  db.exec(b"INSERT INTO main.issues(slug,number,title,body,author,status,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,'open',?6,?6)\0",&[T(slug),N(n),T(&t),T(&b),T(&actor),N(now)])?;
 }else if op==4||op==5{
  if n<=0||n>2147483647{return Some(Result::Invalid)}
  if db.number(b"SELECT count(*) FROM main.pull_requests WHERE slug=?1 AND number=?2\0",&[T(slug),N(n)])?!=1{return Some(Result::Denied)}
  let free=db.number(b"SELECT count(*) FROM main.pull_requests p WHERE p.slug=?1 AND p.number=?2 AND p.status='open' AND NOT EXISTS(SELECT 1 FROM main.pull_request_merges m WHERE m.slug=p.slug AND m.pr_number=p.number AND (?3=4 OR m.state='pending'))\0",&[T(slug),N(n),N(op as i64)])?==1;
  if !free{return Some(Result::Conflict)}
  if op==4 {
   if body.len()>2048||body.starts_with("<!-- rv-thread:")||body.chars().all(|c|separator(c)||matches!(c,'\t'|'\r'|'\n')){return Some(Result::Invalid)}
   clean=match field(body,true){Some(v)=>v,None=>return Some(Result::Invalid)};
   if db.number(b"SELECT count(*) FROM main.pull_request_comments WHERE slug=?1 AND pr_number=?2\0",&[T(slug),N(n)])?>=128||db.number(b"SELECT count(*) FROM main.pull_request_comments\0",&[])?>=16384{return Some(Result::Invalid)}
   reply=db.number(b"SELECT coalesce(max(number),0) FROM main.pull_request_comments WHERE slug=?1 AND pr_number=?2\0",&[T(slug),N(n)])?.checked_add(1)?;if reply<=0||reply>2147483647{return None}
   db.exec(b"INSERT INTO main.pull_request_comments(slug,pr_number,number,author,body,created_at) VALUES(?1,?2,?3,?4,?5,?6)\0",&[T(slug),N(n),N(reply),T(&actor),T(&clean),N(now)])?;
   db.exec(b"UPDATE main.pull_requests SET updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),N(now)])?;
  }else{
   db.exec(b"UPDATE main.pull_requests SET status='closed',closed_by=?3,updated_at=max(updated_at,?4) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),T(&actor),N(now)])?;
  }
 }else{
  if n<=0||n>2147483647{return Some(Result::Invalid)}
  if db.number(b"SELECT count(*) FROM main.issues WHERE slug=?1 AND number=?2\0",&[T(slug),N(n)])?!=1{return Some(Result::Denied)}
  let open=db.number(b"SELECT count(*) FROM main.issues WHERE slug=?1 AND number=?2 AND status='open'\0",&[T(slug),N(n)])?==1;
  if (op==1||op==2)&&!open||op==3&&open{return Some(Result::Conflict)}
  if op==1 {
   if body.len()>2048 || body.chars().all(|c|separator(c)||matches!(c,'\t'|'\r'|'\n')){return Some(Result::Invalid)}
   clean=match field(body,true){Some(v)=>v,None=>return Some(Result::Invalid)};
   if db.number(b"SELECT count(*) FROM main.issue_comments WHERE slug=?1 AND issue_number=?2\0",&[T(slug),N(n)])?>=128 || db.number(b"SELECT count(*) FROM main.issue_comments\0",&[])?>=16384{return Some(Result::Invalid)}
   reply=db.number(b"SELECT coalesce(max(number),0) FROM main.issue_comments WHERE slug=?1 AND issue_number=?2\0",&[T(slug),N(n)])?.checked_add(1)?;if reply<=0||reply>2147483647{return None}
   db.exec(b"INSERT INTO main.issue_comments(slug,issue_number,number,author,body,created_at) VALUES(?1,?2,?3,?4,?5,?6)\0",&[T(slug),N(n),N(reply),T(&actor),T(&clean),N(now)])?;
   db.exec(b"UPDATE main.issues SET updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),N(now)])?;
  }else if op==2{
   db.exec(b"UPDATE main.issues SET status='closed',closed_by=?4,closed_at=?3,updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),N(now),T(&actor)])?;
  }else if op==3{
   db.exec(b"UPDATE main.issues SET status='open',closed_by=NULL,closed_at=NULL,updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",&[T(slug),N(n),N(now)])?;
  }else{return None}
 }
 let event=match op{0=>RootEvent::IssueOpened(n),1=>RootEvent::IssueReply{issue:n,reply},2=>RootEvent::IssueClosed(n),
    3=>RootEvent::IssueReopened(n),4=>RootEvent::PrReply{pr:n,reply},5=>RootEvent::PrClosed(n),_=>return None};
 if !events::publish(&db,slug,who,now,event)?{return Some(Result::Queue)}
 let out=if op==1||op==4{
  let context=match (audience,op){
   (Audience::Api,1)=>format!(r#","slug":{},"issue_number":{n}"#,json::quote(slug)),
   (Audience::Api,4)=>format!(r#","slug":{},"pr_number":{n}"#,json::quote(slug)),
   _=>String::new(),
  };
  format!(r#"{{"number":{reply},"author":{},"body":{},"created_at":{now}{context}}}"#,json::quote(&actor),json::quote(&clean))
 }else if op==5{db.text(b"SELECT json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'source',i.source,'target',i.target,'source_oid',i.source_oid,'target_oid',i.target_oid,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'merged_oid',i.merged_oid,'merged_by',i.merged_by,'closed_by',i.closed_by,'comment_count',(SELECT count(*) FROM main.pull_request_comments c WHERE c.slug=i.slug AND c.pr_number=i.number),'merge_state',coalesce(m.state,'none')) FROM main.pull_requests i LEFT JOIN main.pull_request_merges m ON m.slug=i.slug AND m.pr_number=i.number WHERE i.slug=?1 AND i.number=?2\0",&[T(slug),N(n)])?}else{
  db.text(b"SELECT json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'closed_by',i.closed_by,'closed_at',i.closed_at,'comment_count',(select count(*) from main.issue_comments c where c.slug=i.slug and c.issue_number=i.number)) FROM main.issues i WHERE i.slug=?1 and i.number=?2\0",&[T(slug),N(n)])?
 };
 hold.still(fence)?;db.identify_and_size(fence)?;
 if db.auth(slug.as_bytes(),token.as_bytes(),audience)?.as_ref()!=Some(&p){return Some(Result::NoAuth)}
 db.control(b"COMMIT\0")?;db.close()?;hold.still(fence)?;
 Some(Result::Saved(out))
}

pub fn definitions(mask:i64)->Vec<String>{
 NAMES.iter().enumerate().filter(|(i,_)|mask&bit(*i as u8)!=0).map(|(i,_)|definition(i)).collect()
}
pub fn roster_definitions(scoped:bool)->Vec<String>{
 let mut out=vec![definition(0),definition(1).replace(r#","wake_job_id":{"type":"integer","minimum":1,"maximum":2147483647},"wake_lease_token":{"type":"string","maxLength":160}"#,"")];
 if scoped{out.push(definition(2));out.push(definition(3));}
 out
}
pub fn scoped_pr_definition()->String{definition(4)}
pub fn scoped_pr_definitions()->Vec<String>{vec![definition(4),definition(5)]}
pub fn known(name:&str)->bool{operation(name).is_some()}
pub fn call(f:&Fixture,hold:&OwnedCall,bearer:&str,mask:i64,name:&str,args:&json::Params)->Result{
 call_for(f,hold,bearer,Audience::Mcp,mask,name,args)
}
pub fn call_for(f:&Fixture,hold:&OwnedCall,bearer:&str,audience:Audience,mask:i64,name:&str,args:&json::Params)->Result{
 let Some(op)=operation(name)else{return Result::Invalid};
 if mask&bit(op)==0{return Result::Denied}
 if op==1&&args.iter().any(|(k,_)|k=="wake_job_id"||k=="wake_lease_token"){
     if matches!(audience,Audience::Api){return Result::Context;}
     if hold.still(f).is_none(){return Result::Unavailable}
     return crate::causal_issue::call_owned_comment(f,hold,bearer,mask,args)
 }
 let Some(p)=mutation(op,args)else{return Result::Invalid};
 apply(f,hold,bearer,audience,op,p).unwrap_or(Result::Unavailable)
}
