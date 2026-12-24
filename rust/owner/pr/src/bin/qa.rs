// SPDX-License-Identifier: MIT
//! Disposable QA CLI for one existing admitted publisher. No network.
//! This executable is only built by qa-hooks and not shipped.
use std::{io::{self,Read},path::Path,time::{Duration,Instant}};
use rv_owner_custody as owner;
use rv_owner_pr::{Config,Effect,EffectSink,Lane};
use std::cell::{Cell,RefCell};
struct RefEffects{
 current:RefCell<Option<owner::Oid>>,
 halted:Cell<bool>,
}
impl EffectSink for RefEffects{
 fn under_gate(&self,effect:Effect<'_>,_gate:&owner::PublishGate<'_>)->bool{
  match effect {
   Effect::PublicationUncertain=>{self.halted.set(true);true},
   Effect::RefLanded{branch:"main",expected_before,new} if !self.halted.get() => {
    let mut current=self.current.borrow_mut();
    if *current!=Some(expected_before){return false}
    *current=Some(new);true
   },
   _=>false,
  }
 }
}
fn oid(s:&str)->Option<owner::Oid>{
 if s.len()!=40||!s.bytes().all(|b|b.is_ascii_hexdigit()){return None}
 let mut out=[0;20];
 for (i,p) in out.iter_mut().enumerate(){*p=u8::from_str_radix(&s[i*2..i*2+2],16).ok()?}
 Some(out)
}
fn safe(p:&str)->bool{
 !p.is_empty()&&p.len()<=192&&p.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'/'|b'-'|b'_'))
}
fn run()->Option<()>{
 let a=std::env::args().collect::<Vec<_>>();
 if a.len()<6{return None}
 let until=Instant::now()+Duration::from_secs(30);
 let holder=owner::Admission::open(Path::new(&a[1]),Path::new(&a[2]),Path::new(&a[3]),&a[4],until).ok()?;
 if a[5]=="reconcile"&&a.len()==6 {
  let gate=holder.enter().ok()?;
  if !matches!(owner::reconcile_registered(&holder,&gate,until),owner::NamedRecovery::Ready(_)){return None}
  println!("RECONCILED");return Some(())
 }
 let (name,args)=match a[5].as_str(){
  "open" if a.len()==10&&a[6..10].iter().all(|s|safe(s))=>("pr_open",format!(
   r#"{{"source":"{}","target":"{}","expected_source":"{}","expected_target":"{}","title":"Rust witnessed review","body":"Ordinary fixture"}}"#,
   &a[6],&a[7],&a[8],&a[9])),
  "merge" if a.len()==9&&a[7..9].iter().all(|s|safe(s))=>("pr_merge",format!(
   r#"{{"number":{},"expected_source":"{}","expected_target":"{}"}}"#,
   a[6].parse::<i32>().ok()?,&a[7],&a[8])),
  _=>return None,
 };
 let mut token=Vec::new();io::stdin().take(52).read_to_end(&mut token).ok()?;
 if token.len()!=51{return None}
 let objects=std::fs::File::open(holder.repo_path().join("objects")).ok()?;
 let packs=owner::PackedObjects::open(&objects,until).ok()?;
 let merge=name=="pr_merge";
 let effects=RefEffects{current:RefCell::new(if merge{Some(oid(&a[8])?)}else{None}),halted:Cell::new(false)};
 let lane=Lane::new(&holder,packs.pin(),Config{open:true,ff_merge:true}).with_effects(&effects);
 let request=format!(r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#);
 let answer=lane.call(std::str::from_utf8(&token).ok()?,request.as_bytes(),until);
 token.fill(0);
 let body=std::str::from_utf8(&answer.body).ok()?;
 if merge&&body.contains(r#""isError":false"#)&&
    (effects.halted.get()||*effects.current.borrow()!=Some(oid(&a[7])?)){return None}
 println!("{} {}",answer.status,body);
 Some(())
}
fn main()->std::process::ExitCode{
 if run().is_some(){std::process::ExitCode::SUCCESS}else{std::process::ExitCode::from(2)}
}
