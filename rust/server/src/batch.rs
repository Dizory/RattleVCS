// SPDX-License-Identifier: MIT
//! Bounded Git LFS Basic protocol; no process boundary or guest bytecode.
use crate::{auth,store,lfs_json::{self,Params,Value},Fail,Result};
use std::fmt::Write as _;

const LARGEST:u32=store::LIMIT as u32;

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Operation { Download, Upload }
pub struct Object { pub oid:String, pub size:u32 }
pub struct Batch { pub operation:Operation, pub objects:Vec<Object> }
#[derive(Clone,Copy)]
pub enum ObjectState { Present, Missing, WrongSize }

pub struct Origin(String);
impl Origin {
 pub fn new(host:&str,port:u16)->Result<Self> {
  if !(port!=0 && !host.is_empty() && host.len()<=253
      && host.split('.').all(|label| !label.is_empty() && label.len()<=63
                    && label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                    && label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
                    && label.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-'))) {
   return Err(Fail(503));
  }
  Ok(Self(format!("https://{host}:{port}")))
 }
}
fn word<'a>(row:&'a Params,key:&str)->Option<&'a Value>{
 for (k,v) in row{if k==key{return Some(v);}}
 None
}
fn check_keys(obj:&Params,allowed:&[&str])->bool{
 for (k,_) in obj{if !allowed.iter().any(|x|*x==k){return false;}}
 true
}
pub fn parse(raw:&[u8])->std::result::Result<Batch,u16>{
 let root=lfs_json::params(raw).ok_or(400u16)?;
 if !check_keys(&root,&["operation","objects","transfers","ref","hash_algo"]){return Err(400);}
 let mode=match word(&root,"operation"){
  Some(Value::Str(s)) if s=="download"=>Operation::Download,
  Some(Value::Str(s)) if s=="upload"=>Operation::Upload,
  _=>return Err(422),
 };
 if let Some(algo)=word(&root,"hash_algo"){
  if !matches!(algo,Value::Str(s) if s=="sha256"){return Err(422);}
 }
 if let Some(transfers)=word(&root,"transfers"){
  let list=match transfers{Value::Arr(a)=>a,_=>return Err(422)};
  if list.is_empty()||list.len()>8{return Err(422);}
  let mut basic=false;
  for item in list{
   let x=match item{Value::Str(s)=>s,_=>return Err(422)};
   let b=x.as_bytes();
   if b.is_empty()||b.len()>32||!b[0].is_ascii_alphanumeric()||
     b.iter().any(|c|!c.is_ascii_alphanumeric()&&*c!=b'_'&&*c!=b'-'){return Err(422);}
   if x=="basic"{basic=true;}
  }
  if !basic{return Err(422);}
 }
 if let Some(hint)=word(&root,"ref"){
  match hint{
   Value::Null=>{},
   Value::Obj(r) if r.len()==1=>match word(r,"name"){
    Some(Value::Str(s)) if !s.is_empty()&&s.len()<=256&&s.as_bytes().iter().all(|v|(*v>=33 && *v<=126))=>{},
    _=>return Err(400),
   },
   _=>return Err(400),
  }
 }
 let list=match word(&root,"objects"){Some(Value::Arr(a)) if !a.is_empty()=>a,_=>return Err(400)};
 if list.len()>64{return Err(413);}
 let mut rows:Vec<Object>=Vec::with_capacity(list.len());
 for item in list{
  let row=match item{Value::Obj(r) if r.len()==2=>r,_=>return Err(400)};
  let id=match word(row,"oid"){
   Some(Value::Str(s)) if store::good_oid(s)&&!rows.iter().any(|old|old.oid==*s)=>s,
   _=>return Err(400),
  };
  let size=match word(row,"size"){
   Some(Value::Number(n)) if n=="-0"=>0,
   Some(Value::Number(n))=>match n.parse::<u32>(){Ok(v) if v<=LARGEST=>v,_=>return Err(422)},
   Some(_)=>return Err(422),
   None=>return Err(400),
  };
  rows.push(Object{oid:id.clone(),size});
 }
 Ok(Batch{operation:mode,objects:rows})
}

pub fn render(batch:&Batch,states:&[ObjectState],slug:&str,origin:&Origin)->Result<Vec<u8>> {
 if batch.objects.len()!=states.len() || !auth::safe_slug(slug.as_bytes()) {
  return Err(Fail(503));
 }
 let mut out=String::from("{\"transfer\":\"basic\",\"hash_algo\":\"sha256\",\"objects\":[");
 for (i,(row,state)) in batch.objects.iter().zip(states).enumerate() {
  if !store::good_oid(&row.oid) || row.size>LARGEST {return Err(Fail(503));}
  if i!=0 { out.push(','); }
  write!(&mut out,"{{\"oid\":\"{}\",\"size\":{}",row.oid,row.size).map_err(|_|Fail(503))?;
  let action=match (state,batch.operation) {
   (ObjectState::WrongSize,_)=>{
    out.push_str(",\"error\":{\"code\":422,\"message\":\"Object size differs from the request\"}");
    None
   },
   (ObjectState::Missing,Operation::Download)=>{
    out.push_str(",\"error\":{\"code\":404,\"message\":\"Object unavailable\"}");
    None
   },
   (ObjectState::Missing,Operation::Upload)=>Some("upload"),
   (ObjectState::Present,Operation::Download)=>Some("download"),
   (ObjectState::Present,Operation::Upload)=>None,
  };
  if let Some(action)=action {
   write!(&mut out,",\"authenticated\":false,\"actions\":{{\"{action}\":{{\"href\":\"{}/git/{slug}.git/info/lfs/objects/{}\"}}}}",
          origin.0,row.oid).map_err(|_|Fail(503))?;
  }
  out.push('}');
 }
 out.push_str("]}");
 if out.len()>24*1024{return Err(Fail(503));}
 Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
 use super::*;

 fn fixture() -> String {
  format!(r#"{{"operation":"download","objects":[{{"oid":"{}","size":2}}],"transfers":["basic"],"ref":{{"name":"refs/heads/main"}}}}"#,"0".repeat(64))
 }
 #[test]
 fn canonical_urls_and_state() {
  let batch=parse(fixture().as_bytes()).unwrap();
  let origin=Origin::new("git-test.example.invalid",443).unwrap();
  let good=render(&batch,&[ObjectState::Present],"alpha",&origin).unwrap();
  let text=String::from_utf8(good).unwrap();
  assert!(text.contains(&format!("https://git-test.example.invalid:443/git/alpha.git/info/lfs/objects/{}","0".repeat(64))));
  assert!(text.contains(r#""authenticated":false"#));
  let missing=String::from_utf8(render(&batch,&[ObjectState::Missing],"alpha",&origin).unwrap()).unwrap();
  assert!(missing.contains(r#""code":404"#)&&!missing.contains("href"));
  let wrong=String::from_utf8(render(&batch,&[ObjectState::WrongSize],"alpha",&origin).unwrap()).unwrap();
  assert!(wrong.contains(r#""code":422"#)&&!wrong.contains("href"));
 }
 #[test]
 fn malformed_or_unsupported_requests_are_refused() {
  let good=fixture();
  for text in [good.replace(r#""size":2"#,r#""size":2,"size":2"#),
               good.replace(r#""operation":"download""#,r#""operation":"disconnect""#),
               good.replace(r#""basic""#,r#""custom""#),
               good.replace(r#""size":2"#,r#""size":67108865"#)] {
   assert!(parse(text.as_bytes()).is_err());
  }
  for host in ["http://localhost","a..b","u@localhost","a/b","a:5","a\"","a."] {
   assert!(Origin::new(host,443).is_err());
  }
 }
}
