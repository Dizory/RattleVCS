// SPDX-License-Identifier: MIT
//! Input contract for a future operator-provisioned signed loopback receiver.
//! A signed pulse only schedules bounded draining; it is NOT a Wake lease,
//! API principal, provider instruction, or permission to access stored text.
use std::ffi::c_void;
type P=*const c_void;
#[link(name="crypto")]
unsafe extern "C"{
 fn EVP_sha256()->P;
 fn HMAC(md:P,key:*const u8,klen:i32,data:*const u8,len:usize,out:*mut u8,olen:*mut u32)->*mut u8;
 fn CRYPTO_memcmp(a:*const u8,b:*const u8,n:usize)->i32;
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Kind{Topic,Reply}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Pulse<'a>{pub slug:&'a str,pub event_id:&'a str,pub entity:&'a str,pub kind:Kind}
#[derive(Clone,Copy)]
pub struct Grant<'a>{pub slug:&'a str,pub key:&'a str,pub topics:bool,pub replies:bool}
fn mac(k:&[u8],raw:&[u8])->Option<[u8;32]>{
 let mut value=[0;32];let mut len=0;
 if unsafe{HMAC(EVP_sha256(),k.as_ptr(),k.len().try_into().ok()?,raw.as_ptr(),raw.len(),value.as_mut_ptr(),&mut len)}.is_null()||len!=32{return None}
 Some(value)
}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn slug(s:&str)->bool{!s.is_empty()&&s.len()<=63&&!s.starts_with('-')&&!s.ends_with('-')&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn num(s:&str)->bool{!s.is_empty()&&s.len()<=10&&!s.starts_with('0')&&s.bytes().all(|b|b.is_ascii_digit())&&s.parse::<i32>().is_ok_and(|n|n>0)}
fn entity(s:&str,kind:Kind)->bool{
 let mut v=s.split(':');
 let family=match kind{Kind::Topic=>"topic",Kind::Reply=>"reply"};
 if v.next()!=Some(family)||!v.next().is_some_and(num){return false}
 if kind==Kind::Reply&&!v.next().is_some_and(num){return false}
 v.next().is_none()
}
/// Strict RattleVCS byte format. Endpoint must already have checked trusted
/// local origin and exact single header occurrences. The key is the
/// provisioned per-generation delivery key, not the webhook master seed.
pub fn verify<'a>(g:Grant<'_>,body:&'a[u8],event_header:&str,stamp:&str,signature:&str,now:i64)->Option<Pulse<'a>>{
 if !slug(g.slug)||g.key.len()!=43||!g.key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')||
    body.is_empty()||body.len()>1024||!hex(event_header,32)||stamp.is_empty()||stamp.len()>19||
    !stamp.bytes().all(|b|b.is_ascii_digit()){return None}
 let sent=stamp.parse::<i64>().ok()?;
 if sent.to_string()!=stamp||sent<=0||now<=0||now.abs_diff(sent)>120{return None}
 let sign=signature.strip_prefix("v1=")?;
 if !hex(sign,64){return None}
 let mut expected=[0u8;32];
 for (i,p) in expected.iter_mut().enumerate(){*p=u8::from_str_radix(&sign[2*i..2*i+2],16).ok()?}
 let mut raw=Vec::with_capacity(stamp.len()+1+body.len());raw.extend_from_slice(stamp.as_bytes());raw.push(b'.');raw.extend_from_slice(body);
 let actual=mac(g.key.as_bytes(),&raw)?;
 if unsafe{CRYPTO_memcmp(actual.as_ptr(),expected.as_ptr(),32)}!=0{return None}
 // Canonical source emits these four bounded, unescaped ASCII values only.
 // No unknown fields, arbitrary JSON, text, URL or model instruction.
 let t=std::str::from_utf8(body).ok()?.strip_prefix("{\"entity\":\"")?;
 let (entity_value,t)=t.split_once("\",\"event_id\":\"")?;
 let (eid,t)=t.split_once("\",\"kind\":\"")?;
 let (k,t)=t.split_once("\",\"slug\":\"")?;
 let repo=t.strip_suffix("\"}")?;
 if repo!=g.slug||eid!=event_header||!hex(eid,32){return None}
 let kind=match k{
  "discussion.topic.created" if g.topics=>Kind::Topic,
  "discussion.reply.created" if g.replies=>Kind::Reply,
  _=>return None,
 };
 if !entity(entity_value,kind){return None}
 Some(Pulse{slug:repo,event_id:eid,kind,entity:entity_value})
}
#[cfg(test)]mod tests{
 use super::*;
 fn signature(key:&str,stamp:&str,body:&[u8])->String{
  let b=[stamp.as_bytes(),b".",body].concat();let m=mac(key.as_bytes(),&b).unwrap();
  format!("v1={}",m.iter().map(|b|format!("{b:02x}")).collect::<String>())
 }
 #[test]fn authentic_exact_metadata_only(){
  let eid="a".repeat(32);let key="b".repeat(43);let g=Grant{slug:"alpha",key:&key,topics:false,replies:true};
  let body=format!("{{\"entity\":\"reply:1:2\",\"event_id\":\"{eid}\",\"kind\":\"discussion.reply.created\",\"slug\":\"alpha\"}}");
  let raw=body.as_bytes();let sign=signature(&key,"1700000000",raw);
  assert_eq!(verify(g,raw,&eid,"1700000000",&sign,1700000001).unwrap().entity,"reply:1:2");
  assert!(verify(g,raw,&eid,"1700000000",&sign,1700000121).is_none());
  assert!(verify(Grant{slug:"neighbor",..g},raw,&eid,"1700000000",&sign,1700000001).is_none());
  let secret=body.replace("reply:1:2","reply:1:2; arbitrary");
  assert!(verify(g,secret.as_bytes(),&eid,"1700000000",&signature(&key,"1700000000",secret.as_bytes()),1700000001).is_none());
  assert!(verify(g,raw,&"c".repeat(32),"1700000000",&sign,1700000001).is_none());
  assert!(verify(Grant{replies:false,..g},raw,&eid,"1700000000",&sign,1700000001).is_none());
 }
}
