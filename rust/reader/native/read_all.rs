// SPDX-License-Identifier: MIT
//! Selected read-only dispatch over bounded Rust policy and native storage.
use super::{policy,edge,Principal,Reply,one_tool,read_db,read_git,sha};
fn mask(p:&Principal)->Option<u16>{if !(1..=1023).contains(&p.mask){return None}Some(p.mask as u16)}
fn plan(policy:&policy::Request<'_>,body:&[u8],m:u16)->Option<Vec<u8>>{
 if body.len()>32768||m==0||m>1023{return None}
 let mut frame=b"RMP1I".to_vec();frame.extend_from_slice(&m.to_be_bytes());
 frame.extend_from_slice(&(body.len() as u32).to_be_bytes());frame.extend_from_slice(body);
 policy.run_frame(&frame)
}
pub(super) fn reply(policy:&policy::Request<'_>,body:&[u8],fence:&edge::Fence,token:&str,principal:&Principal)->Option<Reply>{
 let m=mask(principal)?;let p=plan(policy,body,m)?;
 if p==b"RMR1I"{return one_tool::info_after_plan(policy,body,fence,token,principal)}
 if p.starts_with(b"RMR1R"){return policy::decode_discovery_reply(&p)}
 if p.get(..5)!=Some(b"RMR1T"){return None}
 let op=*p.get(5)?;let wire=p.get(6..)?;
 match op{
  1..=3=>read_git::reply(policy,body,fence,token,principal,op,wire),
  4..=10=>read_db::reply(policy,body,fence,token,principal,op,wire),
  _=>None
 }
}
fn exact_sha(raw:&[u8],expected:&str)->bool{
 let Some(h)=sha(raw)else{return false};if expected.len()!=64{return false}
 let mut s=String::new();for b in h{s.push_str(&format!("{b:02x}"))}s==expected
}
pub(super) fn ready(policy:&policy::Policy)->Option<()>{
 const LIST:&[u8]=br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
 // Startup descriptor proof is pure synthetic only, not actual authorization.
 // Hash constants generated from exact old eleven schema strings.
 let req=policy.request();
 let all=plan(&req,LIST,1023)?;let none=plan(&req,LIST,16)?;
 if !exact_sha(&all,LIST_ALL_SHA)||!exact_sha(&none,LIST_NONE_SHA){return None}
 const INFO:&[u8]=br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"repo_info","arguments":{}}}"#;
 const ISSUE:&[u8]=br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"issue_list","arguments":{}}}"#;
 const BRANCH:&[u8]=br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"repo_branches","arguments":{}}}"#;
 if plan(&req,INFO,1)?!=b"RMR1I"{return None}
 let mut issue=b"RMR1T".to_vec();issue.push(4);issue.extend_from_slice(&[0u8;12]);issue.push(20);
 if plan(&req,ISSUE,32)?!=issue{return None}
 if plan(&req,BRANCH,1)?!=b"RMR1T\x01"{return None}
 Some(())
}
const LIST_ALL_SHA:&str="4a1a6ef1d0779f4a0b20e975d3feedf4839663122562fb19f28205e9dc8e32d2";
const LIST_NONE_SHA:&str="eae976d5cb9fb0db68b8a0e5e8edb11713158d26eb41fee2d91a20f09a1487eb";
