// SPDX-License-Identifier: MIT
//! One bounded MCP or direct REST dispatch over inherited stdio; no listener.
use crate::{bad_head,body_error,db::{Audience,Db},discussion::{self,Result},json,mcp,Fixture,Reply};
use std::{io::{Read,Write}};
fn api(f:&Fixture,hold:&crate::volume::OwnedCall<'_>,token:&str,op:u8,raw:&[u8])->Reply{
 let aud=Audience::Api;
 let principal=match discussion::transport(f,&f.slug,token,aud){
  Ok(p) if f.roster_permits_for(&p,aud)=>p,
  Ok(_)|Err(Result::NoAuth)=>return crate::no_auth(),
  _=>return crate::unavailable(),
 };
 let Some(params)=json::params(raw)else{return body_error(false)};
 if params.iter().any(|(n,_)|matches!(n.as_str(),"wake_job_id"|"wake_lease_token"|"mention_agent")){
  return crate::rest_reply(Result::Context);
 }
 if (10..=15).contains(&op){
  let answer=crate::owned_rest_wake::call(f,hold,token,&principal,op,params);
  return match discussion::transport(f,&f.slug,token,aud){
   Ok(p) if p==principal&&f.roster_permits_for(&p,aud)&&hold.still(f).is_some()=>answer,
   Ok(_)|Err(Result::NoAuth)=>crate::owned_rest_wake::unauthorized(op),
   _=>crate::unavailable(),
  }
 }
 let answer=match op{
  1|2 if principal.mask==64=>crate::collab_owned::call_for(f,hold,token,aud,principal.mask,
                           if op==1{"issue_create"}else{"issue_comment"},&params),
  3|4 if principal.mask==4=>{
   let op=if op==3{discussion::Op::Create}else{discussion::Op::Reply};
   match discussion::plan(op,params){
    Ok(plan)=>discussion::apply_owned_for(f,hold,&f.slug,token,aud,plan),Err(e)=>e,
   }
  },
  5|6 if principal.mask==64=>crate::collab_owned::call_for(f,hold,token,aud,principal.mask,
                           if op==5{"issue_close"}else{"issue_reopen"},&params),
  7|8 if principal.mask==256=>crate::collab_owned::call_for(f,hold,token,aud,principal.mask,
                           if op==7{"pr_comment"}else{"pr_close"},&params),
  9 if principal.mask==4=>crate::discussion_answer::call_api(f,hold,token,&params),
  1..=9=>Result::Denied,
  _=>Result::Invalid,
 };
 match discussion::transport(f,&f.slug,token,aud){
  Ok(p) if p==principal&&f.roster_permits_for(&p,aud)&&hold.still(f).is_some()=>crate::rest_reply(answer),
  Ok(_)|Err(Result::NoAuth)=>crate::no_auth(),
  _=>crate::unavailable(),
 }
}

fn invoke(f:&Fixture,hold:&crate::volume::OwnedCall<'_>,token:&str,raw:&[u8])->Reply{
 let principal=match discussion::transport(f,&f.slug,token,Audience::Mcp){
  Ok(p) if f.roster_permits(&p)=>p,Ok(_)|Err(Result::NoAuth)=>return crate::no_auth(),_=>return crate::unavailable(),
 };
 let Some(args)=json::params(raw)else{return body_error(true)};
 if args.iter().any(|(key,_)|!matches!(key.as_str(),"jsonrpc"|"id"|"method"|"params")){return bad_head();}
 // Never invoke alternate profiles or providers in this MCP branch, causal arguments,
 // payloads with an externally supplied actor, or implicit wake jobs.
 let archived=(||{
  let auth=std::str::from_utf8(f.db_name.strip_suffix(&[0])?).ok()?;
  rv_owner_custody::repository_archived_at(std::path::Path::new(auth),&f.slug)
 })();
 let Some(archived)=archived else{return crate::unavailable()};
 let reply=mcp::reply(f,&f.slug,token,&principal,args,mcp::Profile::OwnedRoster{hold,archived});
 match discussion::transport(f,&f.slug,token,Audience::Mcp){
  Ok(p) if p==principal&&f.roster_permits(&p)&&hold.still(f).is_some()=>reply,
  Ok(_)|Err(Result::NoAuth)=>crate::no_auth(),
  _=>crate::unavailable(),
 }
}
pub fn run(args:&[String])->Option<()>{
 // argv: slug; fixed HTTPS authority; COPY nonce; 19 inherited holder
 // arguments; borrowed EX gate; proven member kind. Never a bearer.
 if args.len()!=24{return None}
 let mut f=Fixture::start(&args[0],&args[1])?;
 f.bind_owned(&args[3..22])?;f.bind_nonce(&args[2])?;f.bind_roster(&args[23])?;
 let hold=f.borrow_typed_owned(&args[22])?;
 let mut input=Vec::new();
 std::io::stdin().take(32827).read_to_end(&mut input).ok()?;
 let (code,body)=if input.as_slice()==b"RWC1B"{
  let d=Db::open(&f,false)?;d.check_schema(false)?;d.control(b"COMMIT\0")?;d.close()?;hold.still(&f)?;
  (202,String::new())
 }else if input.len()>56&&input.len()<=8248&&input.starts_with(b"RWC1M"){
  let token=std::str::from_utf8(&input[5..56]).ok()?;
  if !token.starts_with("rva_mcp_")||!token.as_bytes()[8..].iter().all(|b|b.is_ascii_alphanumeric()||*b==b'-'||*b==b'_'){
   crate::no_auth()
  }else{invoke(&f,&hold,token,&input[56..])}
 }else if (58..=32825).contains(&input.len())&&input.starts_with(b"RWC2A"){
  let token=std::str::from_utf8(&input[6..57]).ok()?;
  if !token.starts_with("rva_api_")||!token.as_bytes()[8..].iter().all(|b|b.is_ascii_alphanumeric()||*b==b'-'||*b==b'_'){crate::no_auth()}
  else{api(&f,&hold,token,input[5],&input[57..])}
 }else{bad_head()};
 input.fill(0);
 hold.still(&f)?;
 if !matches!(code,200|202|400|401|403|409|503)||body.len()>24576{return None;}
 let mut out=std::io::stdout();
 out.write_all(b"RWC1").ok()?;out.write_all(&code.to_be_bytes()).ok()?;
 out.write_all(&(body.len() as u16).to_be_bytes()).ok()?;
 out.write_all(body.as_bytes()).ok()?;out.flush().ok()?;
 Some(())
}
