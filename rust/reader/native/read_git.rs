// SPDX-License-Identifier: MIT
//! Native repository read with shared gate, identity witness and final principal check.
use crate::{check_live,edge,pure::read_tools::{self,GraphResult},Principal,Reply};
use rv_git::{prepare_read,ReadError,ReadOp};
use std::{sync::Mutex,time::{Duration,Instant}};

static LAST:Mutex<Option<Instant>>=Mutex::new(None);
fn reserve()->Option<()>{
 let now=Instant::now();let mut last=LAST.try_lock().ok()?;
 if last.is_some_and(|x|now.saturating_duration_since(x)<Duration::from_millis(800)){return None}
 *last=Some(now);Some(())
}

pub(super) fn reply(_policy:&super::policy::Request<'_>,body:&[u8],fence:&edge::Fence,token:&str,initial:&Principal,op:u8,typed:&[u8])->Option<Reply>{
 let selection=match op{1=>ReadOp::Branches,2=>ReadOp::Browse,3=>ReadOp::Search,_=>return None};
 if !(1..=1023).contains(&initial.mask)||initial.mask&1==0{return None}
 let mask=initial.mask as u16;
 let render=|result|read_tools::graph_reply(body,mask,op,typed,result).map(|body|(200,body));
 let args=read_tools::graph_arguments(body,mask,op,typed)?;
 match check_live(fence,token){
  Some(Some(p))if p==*initial=>{},
  Some(_)=>return render(GraphResult::Denied),
  None=>return render(GraphResult::Unavailable),
 }
 if op==3&&reserve().is_none(){return render(GraphResult::Unavailable)}
 let stop=Instant::now()+Duration::from_secs(if op==3{5}else{4});
 let guard=match fence.read_gate(){Some(Some(g))=>g,_=>return render(GraphResult::Unavailable)};
 let base_failure=||if op==3{GraphResult::Unavailable}else{GraphResult::Denied};
 let held=match fence.current_repo(){Some(v)=>v,None=>return render(base_failure())};
 if fence.same_gate(Some(&guard)).is_none(){return render(base_failure())}
 let root=held.duplicate_root()?;
 let error=|reason|match reason{
  ReadError::Invalid|ReadError::Denied=>GraphResult::Denied,
  ReadError::Unavailable=>if op==3{GraphResult::Unavailable}else{GraphResult::Denied},
  ReadError::Stale=>GraphResult::Stale,
  ReadError::TooLarge=>GraphResult::TooLarge,
 };
 let prepared=match prepare_read(root,fence.git_registration(),selection,&args,stop){
  Ok(v)=>v,Err(reason)=>return render(error(reason)),
 };
 let fresh=match fence.current_repo(){Some(v)=>v,None=>return render(GraphResult::Denied)};
 if held.same_registered(&fresh).is_none()||fence.same_gate(Some(&guard)).is_none(){return render(GraphResult::Denied)}
 let fresh_root=fresh.duplicate_root()?;
 let result=prepared.finish(fresh_root,fence.git_registration(),stop,||{
  Instant::now()<stop&&matches!(check_live(fence,token),Some(Some(p))if p==*initial)
 });
 // A witness that changed during preparation was a generic denial in
 // the old reader. Do not equate that race with a stale supplied tip.
 match result{Ok(value)=>render(GraphResult::Data(&value)),Err(_)=>render(GraphResult::Denied)}
}
