// SPDX-License-Identifier: MIT
//! Routes authenticated, registered repository calls through one real owner.
mod linux;mod guest;mod roster_write;pub mod pin;
use std::{io,path::Path,sync::Arc,time::Instant};
use rv_mcp_gateway::{Lane,Reply,Lanes,reader_socket::ReaderSocket,rest_read};
use rv_owner_custody::Admission;
mod pr_grant;
pub struct OwnerLanes{effects:Option<Arc<dyn rv_owner_pr::EffectSink+Send+Sync>>,pr:Option<pr_grant::Grant>,claim:Arc<Admission>,reader:ReaderSocket,write:Option<roster_write::Lane>,api_mask:i64}
impl OwnerLanes{
 // Configuration (all paths, masks, SHA and reader edge key) is supplied by the
 // operator during offline registration, never by HTTP arguments or bearer contents.
 pub fn read_only(claim:Arc<Admission>,reader:ReaderSocket)->Self{Self{claim,reader,write:None,pr:None,effects:None,api_mask:0}}
 #[allow(clippy::too_many_arguments)]
 pub fn with_writer(claim:Arc<Admission>,reader:ReaderSocket,cwd:&Path,worker:pin::Program,authority:&str,
 write_mask:i64,api_mask:i64,extended:bool,until:Instant)->io::Result<Self>{
  let write={let g=claim.enter()?;roster_write::Lane::open(&claim,&g,cwd,guest::Guest(worker),authority,write_mask,api_mask,true,extended,until)?};
  Ok(Self{claim,reader,write:Some(write),pr:None,effects:None,api_mask})
 }
 /// Install only boot-time, operator-supplied repo-bound policy. Default is off.
 pub fn enable_pr(mut self,protected_dir:&Path,pin:[u8;32],config:rv_owner_pr::Config)->io::Result<Self>{
   self.pr=Some(pr_grant::Grant::checked(protected_dir,&self.claim,pin,config)?);Ok(self)
 }
 /// Only a live, admitted fast-forward lane can opt into separately controlled browser issuance.
 pub fn browser_merge_witness(&self)->io::Result<Option<std::fs::File>>{
  match self.pr.as_ref(){Some(g) if g.config.ff_merge=>{let _guard=self.claim.enter()?;g.pinned_merge(&self.claim).map(Some)},_=>Ok(None)}
 }
 /// Product Smart HTTP owner supplies its genuine publication/expected-refs observer.
 pub fn with_effects(mut self,sink:Arc<dyn rv_owner_pr::EffectSink+Send+Sync>)->Self{self.effects=Some(sink);self}
 pub fn rest(&self,token:&str,op:u8,body:&[u8],until:Instant)->Option<Reply>{
  let(status,bytes)=self.write.as_ref()?.api(&self.claim,token.as_bytes(),op,body,until).ok()?;
  Some(Reply{status,body:bytes})
 }
 pub fn accepts_rest_reads(&self)->bool{self.api_mask!=0}
 pub fn rest_read(&self,token:&str,op:rest_read::Request,body:&[u8],until:Instant)->Option<Reply>{
  self.accepts_rest_reads().then(||rest_read::invoke(&self.reader,op,token,body,until))
 }
 pub fn rest_pull(&self,action:rv_owner_pr::RestAction,token:&str,body:&[u8],until:Instant)->Option<Reply>{
  const PR_WRITE:i64=256;
  if self.api_mask&PR_WRITE==0{return None}
  let grant=self.pr.as_ref()?;
  grant.current(&self.claim).ok()?;
  let lane=rv_owner_pr::Lane::new(&self.claim,grant.pin,grant.config);
  let lane=match &self.effects{Some(s)=>lane.with_effects(&**s),None=>lane};
  let out=lane.rest(action,token,body,until);
  Some(Reply{status:out.status,body:out.body})
 }
}
impl Lanes for OwnerLanes{
 fn available(&self,lane:Lane)->bool{match lane{
  Lane::Reader=>true,
  Lane::OwnedWrite=>self.write.is_some(),
  Lane::PrPublisher=>self.pr.is_some()&&rv_owner_custody::repository_archived(&self.claim)==Some(false),
 }}
 fn call(&self,lane:Lane,token:&str,body:&[u8],until:Instant)->Option<Reply>{match lane{
  Lane::Reader=>self.reader.invoke(token,body,until),
  Lane::OwnedWrite=>{let(status,bytes)=self.write.as_ref()?.call(&self.claim,token.as_bytes(),body,until).ok()?;Some(Reply{status,body:bytes})},
  Lane::PrPublisher=>{let grant=self.pr.as_ref()?;grant.current(&self.claim).ok()?;
    let lane=rv_owner_pr::Lane::new(&self.claim,grant.pin,grant.config);
    let lane=match &self.effects{Some(s)=>lane.with_effects(&**s),None=>lane};let out=lane.call(token,body,until);
    Some(Reply{status:out.status,body:out.body})
  },
 }}
}
