// SPDX-License-Identifier: MIT
//! Pure Rattle one-tool policy. I/F only after B's typed Delegate.
//! No credentials, database, file system, path, networking or auth decision.
use super::{answer,u32_at,MAX_BODY};
use super::json::{self,Field,Params};
const INFO:&str=r#"{"name":"repo_info","description":"Get scoped repository identity.","inputSchema":{"type":"object","properties":{},"required":[],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":true,"openWorldHint":false}}"#;
const TOOL_FAIL:&str="Not permitted, invalid arguments or object unavailable.";
const TOOL_DOWN:&str="Repository service unavailable.";
fn arg<'a>(p:&'a Params,key:&str)->Option<&'a Field>{p.iter().find(|(k,_)|k==key).map(|v|&v.1)}
fn text<'a>(p:&'a Params,key:&str)->Option<&'a str>{match arg(p,key){Some(Field::Text(v))=>Some(v),_=>None}}
fn escaped(s:&str)->String{let mut value=String::new();json::escape(&mut value,s);value}
fn result(id:&str,body:&str)->String{format!(r#"{{"jsonrpc":"2.0","id":{},"result":{}}}"#,id,body)}
fn error(id:&str,code:i32,message:&str)->String{
 format!(r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":{},"message":{}}}}}"#,id,code,escaped(message))
}
fn failed_tool(id:&str,why:&str)->String{
 result(id,&format!(r#"{{"isError":true,"content":[{{"type":"text","text":{}}}]}}"#,escaped(why)))
}
fn success(id:&str,body:&str)->String{
 result(id,&format!(r#"{{"isError":false,"content":[{{"type":"text","text":{}}}],"structuredContent":{}}}"#,escaped(body),body))
}
fn mask(v:&[u8])->Option<u16>{
 let m=u16::from_be_bytes([*v.get(0)?,*v.get(1)?]);(m>=1&&m<=1023).then_some(m)
}
fn raw_body(v:&[u8])->Option<&[u8]>{
 let n=u32_at(v.get(..4)?)? as usize;
 if n>MAX_BODY||v.len()!=n+4{return None}
 Some(&v[4..])
}
enum Decision{Reply(String),Info(String)}
// Replicate exact old list cursor and Info empty arguments grammar. Only
// repo_info exists in this selected restricted experimental profile.
fn select(payload:&[u8],scope:u16)->Option<Decision>{
 let fields=json::params(payload)?;
 let method=text(&fields,"method")?;
 if text(&fields,"jsonrpc")!=Some("2.0"){return None}
 let id=match arg(&fields,"id"){
  Some(Field::Text(v)) if v.chars().count()<=128=>escaped(v),
  Some(Field::Int(v))=>v.to_string(),
  _=>return None
 };
 let absent=Vec::new();
 let p=match arg(&fields,"params"){None=>&absent,Some(Field::Object(p))=>p,_=>return None};
 if method=="tools/list"{
  let reply=if arg(p,"cursor").is_some(){error(&id,-32602,"invalid cursor")}
   else{result(&id,&format!(r#"{{"tools":[{}]}}"#,if scope&1==1{INFO}else{""}))};
  return Some(Decision::Reply(reply))
 }
 if method!="tools/call"{return None}
 if text(p,"name")!=Some("repo_info"){return Some(Decision::Reply(error(&id,-32602,"unknown tool")))}
 if scope&1==0{return Some(Decision::Reply(failed_tool(&id,TOOL_FAIL)))}
 let empty=match arg(p,"arguments"){None=>true,Some(Field::Object(p))=>p.is_empty(),_=>false};
 if !empty{return Some(Decision::Reply(failed_tool(&id,TOOL_FAIL)))}
 Some(Decision::Info(id))
}
pub fn plan(v:&[u8])->Option<Vec<u8>>{
 let m=mask(v)?;let raw=raw_body(v.get(2..)?)?;
 match select(raw,m)?{Decision::Reply(r)=>answer(200,&r),Decision::Info(_)=>Some(b"RMR1I".to_vec())}
}
fn slug_ok(s:&[u8])->bool{
 !s.is_empty()&&s.len()<=63&&s.first()!=Some(&b'-')&&s.last()!=Some(&b'-')&&s.iter().all(|x|x.is_ascii_lowercase()||x.is_ascii_digit()||*x==b'-')
}
fn id_ok(s:&[u8])->bool{s.len()==22&&s.iter().all(|x|x.is_ascii_alphanumeric()||*x==b'-'||*x==b'_')}
pub fn fact(v:&[u8])->Option<Vec<u8>>{
 let outcome=*v.get(0)?;if outcome>2{return None}
 let m=mask(v.get(1..)?)?;
 let n=*v.get(3)? as usize;if n>63{return None}
 let slug=v.get(4..4+n)?;
 let j=*v.get(4+n)? as usize;if j>22{return None}
 let actor=v.get(5+n..5+n+j)?;
 // Non-grants must never carry identity values.
 if outcome!=2&&(!slug.is_empty()||!actor.is_empty()){return None}
 if outcome==2&&(!slug_ok(slug)||!id_ok(actor)){return None}
 let raw=raw_body(v.get(5+n+j..)?)?;
 let Decision::Info(rpc_id)=select(raw,m)? else{return None};
 let reply=match outcome{
  0=>failed_tool(&rpc_id,TOOL_FAIL),
  1=>failed_tool(&rpc_id,TOOL_DOWN),
  2=>{
   let slug=std::str::from_utf8(slug).ok()?;let actor=std::str::from_utf8(actor).ok()?;
   let mut body=String::from(r#"{"slug":"#);
   json::escape(&mut body,slug);body.push_str(r#","visibility":"private","actor":"#);
   json::escape(&mut body,&format!("agent:{}",actor));body.push('}');
   success(&rpc_id,&body)
  }
  _=>return None
 };
 answer(200,&reply)
}
