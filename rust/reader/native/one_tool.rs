// SPDX-License-Identifier: MIT
//! Query current repository identity without passing bearer material into the policy.
//! Exact old Info authority sequence, with outer HTTP final recheck retained.
use super::{check_live,edge,policy,Principal,Reply,slug_ok,alnum};
const BODY_MAX:usize=32768;
const OUTPUT_MAX:usize=4096;
fn frame_body(out:&mut Vec<u8>,body:&[u8])->Option<()>{
 if body.len()>BODY_MAX{return None}
 out.extend_from_slice(&(body.len() as u32).to_be_bytes());out.extend_from_slice(body);Some(())
}
fn mask(p:&Principal)->Option<u16>{if !(1..=1023).contains(&p.mask){return None}Some(p.mask as u16)}
fn result(bytes:Vec<u8>)->Option<Reply>{
 if bytes.get(..5)!=Some(b"RMR1R"){return None}
 let status=u16::from_be_bytes(bytes.get(5..7)?.try_into().ok()?);
 let n=u32::from_be_bytes(bytes.get(7..11)?.try_into().ok()?) as usize;
 if status!=200||n==0||n>OUTPUT_MAX||bytes.len()!=11+n{return None}
 Some((status,String::from_utf8(bytes[11..].to_vec()).ok()?))
}
fn framed_fact(body:&[u8],m:u16,kind:u8,slug:&[u8],id:&[u8])->Option<Vec<u8>>{
 if kind>2||m==0||m>1023||m&1==0{return None}
 if kind==2{if !slug_ok(slug)||id.len()!=22||!id.iter().all(|x|alnum(*x)){return None}}
 else if !slug.is_empty()||!id.is_empty(){return None}
 let mut input=b"RMP1F".to_vec();input.push(kind);input.extend_from_slice(&m.to_be_bytes());
 input.push(slug.len() as u8);input.extend_from_slice(slug);
 input.push(id.len() as u8);input.extend_from_slice(id);frame_body(&mut input,body)?;Some(input)
}
fn fact(policy:&policy::Request<'_>,body:&[u8],m:u16,kind:u8,slug:&[u8],id:&[u8])->Option<Reply>{
 let input=framed_fact(body,m,kind,slug,id)?;
 result(policy.run_frame(&input)?)
}
pub(super) fn info_after_plan(policy:&policy::Request<'_>,body:&[u8],fence:&edge::Fence,token:&str,initial:&Principal)->Option<Reply>{
 let m=mask(initial)?;
 // Independent privileged boundary: guest plan is NOT permission.
 if m&1==0{return None}
 // Same old read_domain::call check_live for Info; no Git read_gate/graph
 // for this metadata-only operation, exactly as before.
 let current=match check_live(fence,token){
  Some(Some(p)) if p==*initial=>p,
  Some(_)=>return fact(policy,body,m,0,b"",b""),
  None=>return fact(policy,body,m,1,b"",b"")
 };
 // Facts come from checked fence/current row, never JSON or arbitrary paths.
 // Pure policy gets slug + credential ID + mask only, never token/digest/SQL.
 let prepared=fact(policy,body,m,2,fence.slug.as_bytes(),current.id.as_bytes())?;
 // Exact old Prepared::still fallback, then second domain check_live.
 // If either fails, discard success entirely and use old tool denial shape.
 if fence.live().is_some()&&matches!(check_live(fence,token),Some(Some(p)) if p==*initial){
  Some(prepared)
 }else{
  fact(policy,body,m,0,b"",b"")
 }
 // Outer dispatcher retains old final live equal-Principal check on EVERY
 // result before headers; this module cannot publish a response on its own.
}
