// SPDX-License-Identifier: MIT
//! Direct Forge API wake wire. Scheduling/leases are the existing Rattle operations.
use crate::{Fixture,Reply,answer,unavailable,no_auth,db::{self,Db,Audience,Principal},
 json::{Field,Params},volume::OwnedCall,wake_v2::{self,ClaimResult},runner};
#[derive(Clone,Copy,PartialEq)]
enum Action{Claim,Status,Finish}
fn bad()->Reply{answer(400,r#"{"error":"invalid parameters"}"#)}
pub fn unauthorized(wire:u8)->Reply{
 if wire>=13{answer(403,r#"{"error":"not permitted"}"#)}else{no_auth()}
}
pub fn call(f:&Fixture,hold:&OwnedCall<'_>,bearer:&str,principal:&Principal,wire:u8,args:Params)->Reply{
 if principal.mask!=16{return answer(403,r#"{"error":"not permitted"}"#);}
 let (op,slash)=match wire{
  10=>(Action::Claim,false),11=>(Action::Status,false),12=>(Action::Finish,false),
  13=>(Action::Claim,true),14=>(Action::Status,true),15=>(Action::Finish,true),
  _=>return bad(),
 };
 let mut selector=None;let mut number=None;let mut receipt=None;let mut outcome=None;let mut seconds=30;
 for (key,value) in args{
  match (key.as_str(),value){
   ("agent_id",Field::Text(s)) if slash=>selector=Some(s),
   ("job_id",Field::Int(n)) if op!=Action::Claim&&n>0&&(slash||n<=2147483647)=>number=Some(n),
   ("lease_token",Field::Text(s)) if op==Action::Finish&&db::wake_hex(&s)=>receipt=Some(s),
   ("outcome",Field::Text(s)) if op==Action::Finish&&matches!(s.as_str(),"completed"|"failed")=>outcome=Some(s),
   ("lease_seconds",Field::Int(s)) if op==Action::Claim&&(5..=120).contains(&s)=>seconds=s,
   _=>return bad(),
  }
 }
 if slash{
  let Some(id)=selector else{return bad()};
  if &id!=&principal.id{return unauthorized(wire);}
 }
 if op!=Action::Claim&&number.is_none()||op==Action::Finish&&(receipt.is_none()||outcome.is_none()){return bad();}
 (||{
  hold.still(f)?;
  let write=op!=Action::Status;
  let db=Db::open(f,write)?;db.check_schema(write)?;
  let aud=Audience::Api;
  let Some(live)=db.auth(f.slug.as_bytes(),bearer.as_bytes(),aud)?else{return Some(unauthorized(wire));};
  if &live!=principal||!f.roster_permits_for(&live,aud){return Some(unauthorized(wire));}
  let body=match op{
   Action::Claim=>match wake_v2::claim_owned(f,&db,&live,aud,seconds)?{
    ClaimResult::Saved(s)=>s,ClaimResult::Expired=>return Some(unauthorized(wire)),
   },
   _=>{
    let (code,json)=runner::owned_reply(f,&db,&live,number?,receipt.as_deref(),outcome.as_deref(),if slash&&op==Action::Status{Some(runner::Op::Status)}else{None},aud)?;
    if code!=200{
     return Some(if slash{answer(409,r#"{"error":"wake state or capacity does not permit the action"}"#)}
                 else{answer(400,r#"{"error":"invalid operation or unavailable object"}"#)});
    }
    json
   },
  };
  if write{db.identify_and_size(f)?}else{db.identity(f)?};
  if db.auth(f.slug.as_bytes(),bearer.as_bytes(),aud)?.as_ref()!=Some(&live){return Some(unauthorized(wire));}
  hold.still(f)?;
  db.control(b"COMMIT\0")?;db.close()?;f.live()?;hold.still(f)?;
  Some((200,body))
 })().unwrap_or_else(unavailable)
}
