// SPDX-License-Identifier: MIT
//! Native, private PR publisher. One pre-admitted owner; no credentials in
//! argv; no listener, separate authority, implicit retry or provider.
mod json;
use json::{Field,Params};
use rv_owner_custody as owner;
use owner::{Admission,AgentReview,Oid,PrAudience,PrCall,PrPrincipal,PrReply,PublishGate,ReviewKind};
use std::time::{Duration,Instant};

const CAP:usize=8192;
const WRITE:i64=256;
const MERGE:i64=512;
const INVALID:&str="Not permitted, invalid arguments or object unavailable.";
const BUSY:&str="Publication busy or state changed. Refresh and inspect before retrying.";
const UNCERTAIN:&str="Publication status uncertain. Inspect current state before retrying.";
const OPEN:&str=r#"{"name":"pr_open","description":"Open a PR between two current branches; never merge automatically.","inputSchema":{"type":"object","properties":{"title":{"type":"string","maxLength":120},"body":{"type":"string","maxLength":1000},"source":{"type":"string","maxLength":192},"target":{"type":"string","maxLength":192},"expected_source":{"type":"string","pattern":"^[0-9a-f]{40}$"},"expected_target":{"type":"string","pattern":"^[0-9a-f]{40}$"}},"required":["title","body","source","target","expected_source","expected_target"],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}"#;
const FF:&str=r#"{"name":"pr_merge","description":"Manually fast-forward one open, pinned pull request.","inputSchema":{"type":"object","properties":{"number":{"type":"integer","minimum":1,"maximum":2147483647},"expected_source":{"type":"string","pattern":"^[0-9a-f]{40}$"},"expected_target":{"type":"string","pattern":"^[0-9a-f]{40}$"}},"required":["number","expected_source","expected_target"],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}"#;

#[derive(Clone,Copy,Debug,Default)]
pub struct Config {
 /// Deployment selects options only after verifying the protected operator
 /// enrollment under this Admission. Never constructed from a client payload.
 pub open:bool,
 pub ff_merge:bool,
}
pub enum RestAction { Open, Review, Ready }
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Reply{pub status:u16,pub body:Vec<u8>}
impl Reply{
 fn json(status:u16,text:&str)->Self{Self{status,body:text.as_bytes().to_vec()}}
}

/// The trusted Git transport observes ref publication while the existing
/// owner gate is held. A rejected or unknown effect must stop serving the
/// cached repo snapshot until the owner reconciles and reloads it.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Effect<'a>{
 RefLanded{branch:&'a str,expected_before:Oid,new:Oid},
 PublicationUncertain,
}
pub trait EffectSink{
 fn under_gate(&self,effect:Effect<'_>,gate:&PublishGate<'_>)->bool;
}
pub struct Lane<'a>{
 admission:&'a Admission,
 startup_pack_pin:[u8;32],
 config:Config,
 effects:Option<&'a dyn EffectSink>,
}
fn auth()->Reply{Reply::json(401,r#"{"error":"authentication required"}"#)}
fn unavailable()->Reply{Reply::json(503,r#"{"error":"service unavailable"}"#)}
fn invalid_request()->Reply{Reply::json(400,r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}"#)}
fn quoted(v:&str)->String{let mut out=String::new();json::escape(&mut out,v);out}
fn success(id:&str,value:&str)->Reply{Reply::json(200,&format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{value}}}"#))}
fn semantic_error(id:&str,num:i32,msg:&str)->Reply{
 Reply::json(200,&format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{num},"message":{}}}}}"#,quoted(msg)))
}
fn error_tool(id:&str,msg:&str)->Reply{
 success(id,&format!(r#"{{"isError":true,"content":[{{"type":"text","text":{}}}]}}"#,quoted(msg)))
}
fn success_tool(id:&str,data:&str)->Reply{
 // SQL builds JSON from protected bounded typed fields; check the shape
 // and keep the total bounded even when escaped MCP text repeats a field.
 const OMIT:&str=r#"{"operation_completed":true,"result_omitted":"response limit"}"#;
 let data=if data.len()<=8192 && data.starts_with('{') && data.ends_with('}') && json::params(data.as_bytes()).is_some(){data}else{OMIT};
 let mut body=format!(r#"{{"isError":false,"content":[{{"type":"text","text":{}}}],"structuredContent":{data}}}"#,quoted(data));
 if body.len()>24500{
  body=format!(r#"{{"isError":false,"content":[{{"type":"text","text":{}}}],"structuredContent":{OMIT}}}"#,quoted(OMIT));
 }
 success(id,&body)
}
fn field<'a>(p:&'a Params,name:&str)->Option<&'a Field>{p.iter().find(|(k,_)|k==name).map(|(_,v)|v)}
fn text<'a>(p:&'a Params,name:&str)->Option<&'a str>{
 match field(p,name)?{Field::Text(s)=>Some(s),_=>None}
}
fn args<'a>(p:&'a Params,name:&str)->Option<&'a Params>{
 match field(p,name)?{Field::Object(v)=>Some(v),_=>None}
}
fn count(p:&Params,n:usize,keys:&[&str])->bool{p.len()==n&&p.iter().all(|(k,_)|keys.contains(&k.as_str()))}
fn id(p:&Params)->Option<String>{
 match field(p,"id")?{
  Field::Text(x) if x.chars().count()<=128=>Some(quoted(x)),
  Field::Int(n)=>Some(n.to_string()),
  _=>None,
 }
}
fn oid(s:&str)->Option<Oid>{
 if s.len()!=40||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return None}
 let mut out=[0u8;20];
 for (i,p) in out.iter_mut().enumerate(){*p=u8::from_str_radix(&s[i*2..i*2+2],16).ok()?}
 (out!=[0;20]).then_some(out)
}
fn open(p:&Params,allow_draft:bool)->Option<PrCall>{
 let draft=match field(p,"draft"){
  None=>false, Some(Field::Bool(value)) if allow_draft=>*value, _=>return None,
 };
 if !count(p,6+usize::from(field(p,"draft").is_some()),&["source","target","expected_source","expected_target","title","body","draft"]){return None}
 let source=text(p,"source")?;let target=text(p,"target")?;
 let from=oid(text(p,"expected_source")?)?;let base=oid(text(p,"expected_target")?)?;
 let title=text(p,"title")?;let body=text(p,"body")?;
 if source.is_empty()||target.is_empty()||source.len()>192||target.len()>192||source==target||from==base
   ||title.trim().is_empty()||title.len()>240||title.chars().count()>120||body.len()>4096||body.chars().count()>1000
   ||title.chars().any(|c|c.is_control())||body.chars().any(|c|c.is_control()&&!matches!(c,'\n'|'\r'|'\t')){
  return None
 }
 Some(PrCall::Open{source:source.into(),target:target.into(),from,base,title:title.into(),body:body.into(),draft})
}
fn ready(p:&Params)->Option<PrCall>{
 if !count(p,1,&["number"]){return None}
 let Field::Int(n)=field(p,"number")? else{return None};
 (1..=2147483647).contains(n).then_some(PrCall::Ready(*n as u32))
}
fn fast_forward(p:&Params)->Option<PrCall>{
 if !count(p,3,&["number","expected_source","expected_target"]){return None}
 let Field::Int(n)=field(p,"number")? else{return None};
 if !(1..=2147483647).contains(n){return None}
 let from=oid(text(p,"expected_source")?)?;let base=oid(text(p,"expected_target")?)?;
 if from==base{return None}
 Some(PrCall::Merge{number:*n as u32,from,base})
}
fn review(p:&Params)->Option<PrCall>{
 const FIELDS:[&str;7]=["number","seen","expected_source","expected_target","expected_revision","verdict","body"];
 if !(6..=FIELDS.len()).contains(&p.len())||p.iter().any(|(key,_)|!FIELDS.contains(&key.as_str())){
  return None;
 }
 let Field::Int(number)=field(p,"number")?else{return None};
 let Field::Int(seen)=field(p,"seen")?else{return None};
 let from=oid(text(p,"expected_source")?)?;
 let base=oid(text(p,"expected_target")?)?;
 let revision=match field(p,"expected_revision"){
  None=>None,
  Some(Field::Int(n))=>Some(u32::try_from(*n).ok()?),
  _=>return None,
 };
 let verdict=ReviewKind::parse(text(p,"verdict")?)?;
 let review=AgentReview::new(u32::try_from(*number).ok()?,revision,from,base,usize::try_from(*seen).ok()?,verdict,text(p,"body")?)?;
 Some(PrCall::Review(review))
}
fn bearer(token:&str)->bool{
 bearer_for(token,"rva_mcp_")
}
fn bearer_for(token:&str,prefix:&str)->bool{
 token.len()==51&&token.starts_with(prefix)&&token[8..].bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'))
}
fn mcp_result(id:&str,out:PrReply)->Reply{
 match out{
  PrReply::Done{body,..}=>success_tool(id,&body),
  PrReply::Unauthorized=>auth(),
  PrReply::Denied|PrReply::Bad|PrReply::Stale|PrReply::Limit|PrReply::Existing(_)=>error_tool(id,INVALID),
  PrReply::Busy|PrReply::Queue=>error_tool(id,BUSY),
  PrReply::Unavailable=>unavailable(),
  PrReply::Uncertain=>error_tool(id,UNCERTAIN),
 }
}

impl<'a> Lane<'a>{
 pub fn new(admission:&'a Admission,startup_pack_pin:[u8;32],config:Config)->Self{
  Self{admission,startup_pack_pin,config,effects:None}
 }
 pub fn with_effects(mut self,sink:&'a dyn EffectSink)->Self{self.effects=Some(sink);self}
 fn allow_ff(&self)->bool{self.config.ff_merge&&self.effects.is_some()}
 fn uncertain(&self,gate:&PublishGate<'_>)->PrReply{
  if let Some(sink)=self.effects{let _=sink.under_gate(Effect::PublicationUncertain,gate);}
  PrReply::Uncertain
 }
 fn principal(&self,token:&str,audience:PrAudience,until:Instant)->Result<PrPrincipal,PrReply>{
  match owner::transport_pr_principal(self.admission,token.as_bytes(),audience,until){
   Some(Some(p))=>Ok(p),Some(None)=>Err(PrReply::Unauthorized),None=>Err(PrReply::Unavailable),
  }
 }
 fn publish(&self,who:&PrPrincipal,token:&str,audience:PrAudience,input:PrCall,until:Instant)->PrReply{
  if Instant::now()>=until{return PrReply::Unavailable}
  let Ok(gate)=self.admission.enter()else{return PrReply::Busy};
  // A fresh revision/membership check follows the acquired EX gate.
  match self.principal(token,audience,until){Ok(p) if &p==who=>{},Ok(_)=>return PrReply::Unauthorized,Err(r)=>return r}
  let merge=match &input{PrCall::Merge{base,from,..}=>Some((*base,*from)),_=>None};
  let answer=owner::call_pr_registered(self.admission,&gate,token.as_bytes(),audience,input,self.startup_pack_pin,until);
  match answer{
   PrReply::Done{ref ref_after,..}=>{
    match (merge,ref_after) {
     (Some((expected_before,from)),Some((branch,new))) if from==*new=>{
      let landed=Effect::RefLanded{branch,expected_before,new:*new};
      if !self.effects.is_some_and(|sink|sink.under_gate(landed,&gate)){
       return self.uncertain(&gate);
      }
     },
     (None,None)=>{},
     _=>return self.uncertain(&gate),
    }
    // Cache update precedes this response-authorization check: an invalid
    // bearer must not cause an already durable ref to disappear from view.
    // No implicit retry, even if only delivery of success is lost.
    match self.principal(token,audience,until){
     Ok(p) if &p==who=>answer,Ok(_)=>PrReply::Unauthorized,Err(r)=>r,
    }
   },
   PrReply::Uncertain=>self.uncertain(&gate),
   result=>result,
  }
 }

 /// REST requests can open or review an exact pinned pull request.
 /// Publication and credential revalidation use the gated PR path.
 pub fn rest(&self,action:RestAction,token:&str,body:&[u8],until:Instant)->Reply{
  if !bearer_for(token,"rva_api_"){return auth()}
  if !self.config.open{return unavailable()}
  let audience=PrAudience::Api;
  let who=match self.principal(token,audience,until){Ok(p)=>p,Err(PrReply::Unauthorized)=>return auth(),Err(_)=>return unavailable()};
  if who.mask!=WRITE{return Reply::json(403,r#"{"error":"not permitted"}"#)}
  if body.len()>CAP{return Reply::json(413,r#"{"error":"too large"}"#)}
  let Some(input)=json::params(body).and_then(|p|match action{
   RestAction::Open=>open(&p,true),RestAction::Review=>review(&p),RestAction::Ready=>ready(&p),
  })else{return Reply::json(400,r#"{"error":"invalid pull request operation"}"#)};
  match self.publish(&who,token,audience,input,until){
   PrReply::Done{body,..} if json::params(body.as_bytes()).is_some()=>Reply{status:200,body:body.into_bytes()},
   PrReply::Unauthorized=>auth(),
   PrReply::Denied=>Reply::json(403,r#"{"error":"not permitted"}"#),
   PrReply::Bad=>Reply::json(400,r#"{"error":"invalid pull request"}"#),
   PrReply::Stale|PrReply::Existing(_)|PrReply::Limit|PrReply::Busy|PrReply::Queue=>
    Reply::json(409,r#"{"error":"pull request conflicts with current state"}"#),
   PrReply::Uncertain|PrReply::Done{..}=>Reply::json(503,r#"{"error":"publication status uncertain; inspect current state before retrying"}"#),
   PrReply::Unavailable=>unavailable(),
  }
 }

 pub fn call(&self,token:&str,body:&[u8],until:Instant)->Reply{
  if !bearer(token){return auth()}
  let until=until.min(Instant::now()+Duration::from_secs(30));
  if !self.config.open&&!self.allow_ff(){return unavailable()}
  let audience=PrAudience::Mcp;
  let who=match self.principal(token,audience,until){Ok(p)=>p,Err(PrReply::Unauthorized)=>return auth(),Err(_)=>return unavailable()};
  if body.is_empty()||body.len()>CAP{return invalid_request()}
  let Some(p)=json::params(body)else{return invalid_request()};
  if !p.iter().all(|(name,_)|matches!(name.as_str(),"jsonrpc"|"id"|"method"|"params"))||text(&p,"jsonrpc")!=Some("2.0"){
   return invalid_request()
  }
  let Some(id)=id(&p)else{return invalid_request()};
  let empty=Vec::new();
  let options=match field(&p,"params"){
   None=>&empty,Some(Field::Object(args))=>args,_=>return semantic_error(&id,-32602,"Invalid parameters"),
  };
  match text(&p,"method"){
   Some("tools/list") if options.is_empty()=>{
    let mut list=Vec::new();
    if self.config.open&&who.mask&WRITE!=0{list.push(OPEN)}
    if self.allow_ff()&&who.mask&MERGE!=0{list.push(FF)}
    match self.principal(token,audience,until){
     Ok(p) if p==who=>success(&id,&format!(r#"{{"tools":[{}]}}"#,list.join(","))),
     Ok(_)|Err(PrReply::Unauthorized)=>auth(),Err(_)=>unavailable(),
    }
   },
   Some("tools/call") if count(options,2,&["name","arguments"])=>{
    let Some(p)=args(options,"arguments")else{return error_tool(&id,INVALID)};
    let input=match text(options,"name"){
     Some("pr_open") if self.config.open&&who.mask&WRITE!=0=>open(p,false),
     Some("pr_merge") if self.allow_ff()&&who.mask&MERGE!=0=>fast_forward(p),
     _=>None,
    };
    match input{Some(op)=>mcp_result(&id,self.publish(&who,token,audience,op,until)),None=>error_tool(&id,INVALID)}
   },
   Some("tools/list"|"tools/call")=>semantic_error(&id,-32602,"Invalid parameters"),
   _=>semantic_error(&id,-32601,"Unsupported method"),
  }
 }
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn rejects_inexact_oid_and_merge_number(){
  for n in [0_i64,2_147_483_648_i64] {
   let data=format!(r#"{{"number":{n},"expected_source":"{}","expected_target":"{}"}}"#,"1".repeat(40),"2".repeat(40));
   assert!(fast_forward(&json::params(data.as_bytes()).unwrap()).is_none());
  }
  for id in ["0".repeat(40),"A".repeat(40),"f".repeat(39)]{assert!(oid(&id).is_none());}
  assert!(oid(&"f".repeat(40)).is_some());
 }
 #[test]fn default_never_advertises_write(){
  let c=Config::default();
  assert!(!c.open&&!c.ff_merge);
  assert!(!bearer("rva_api_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
 }
}
