// SPDX-License-Identifier: MIT
//! A one-shot local JSON API, no listener and no background delivery.
mod transport;
mod db;
mod volume;
mod json;
mod hooks;
mod watch;
mod dispatch;
mod signature;
use db::{slug_ok,CRYPTO_memcmp};
use volume::Fence as Fixture;
use std::{io::{Read,Write},process::ExitCode};

fn main()->ExitCode{
 unsafe{volume::umask(0o077);}
 let v=std::env::args().collect::<Vec<_>>();
 // Inactive unless an operator explicitly starts the inherited owner
 // service and supplies the protected live hook registration.
 if v.get(1).is_some_and(|s|s=="--serve-owned-live-webhook-v1"){
  return if dispatch::run(&v[1..]).is_some(){ExitCode::SUCCESS}else{ExitCode::from(3)}
 }
 if v.len()!=22||!matches!(v[1].as_str(),"--live-signed-owned-dispatch-v1"|"--live-signed-owned-control-v1"|"--check-live-signed-owned-v1")||!slug_ok(v[2].as_bytes()){return ExitCode::from(3)}
 let Some(mut f)=Fixture::start(&v[2],"fixture-webhook.invalid") else{return ExitCode::from(3)};
 if f.bind_owned(&v[3..]).is_none(){return ExitCode::from(3)}
 let Some(control)=volume::HookControl::start(&f) else{return ExitCode::from(3)};
 if v[1]=="--check-live-signed-owned-v1"{
  return if hooks::preflight(&f,&control).is_some()&&std::io::stdout().write_all(b"RVS1\n").is_ok(){
   ExitCode::SUCCESS
  }else{ExitCode::from(3)}
 }
 let mut raw=Vec::new();
 if std::io::stdin().take(4097).read_to_end(&mut raw).is_err(){return ExitCode::from(3)}
 let out=match json::params(&raw).filter(|_|raw.len()<=4096).and_then(hooks::request){
  Some(call) if hooks::is_dispatch(&call)==(v[1]=="--live-signed-owned-dispatch-v1")=>hooks::run(&f,&control,&call).unwrap_or((503,String::from(r#"{"error":"webhook unavailable"}"#))),
  _=>(400,String::from(r#"{"error":"invalid request"}"#)),
 };
 let line=format!("{{\"status\":{},\"result\":{}}}\n",out.0,out.1);
 if line.len()>32768||std::io::stdout().write_all(line.as_bytes()).is_err(){return ExitCode::from(3)}
 ExitCode::SUCCESS
}
