// SPDX-License-Identifier: MIT
//! The old foreground durable dispatch semantics, now purely Rust.
use crate::{Fixture,db::slug_ok,hooks,json,volume,watch::{Watch,Signal}};
#[derive(Clone,Copy)]pub enum Delay{Seen,At(i64),Busy,Idle}
pub fn run(args:&[String])->Option<()>{
 if args.len()!=21||!slug_ok(args[1].as_bytes()){return None}
 let mut f=Fixture::start(&args[1],"fixture-webhook.invalid")?;
 f.bind_owned(&args[2..])?;
 let control=volume::HookControl::start(&f)?;
 let enrolled=volume::LiveHook::start(&f)?;
 let stage=hooks::request(json::params(&enrolled.raw)?)?;
 hooks::assert_stage(&stage)?;
 // Arm before first committed scan to cover events between scan and wait.
 let mut watch=Watch::open(f.watch_directory())?;
 f.owned_notify_ready()?;
 let mut attempt=0;
 loop{
  if !f.owner_alive(){return Some(())}
  f.live()?;control.live(&f)?;enrolled.live(&f)?;
  let out=hooks::foreground(&f,&control,&stage)?;
  let next=match out{
   Delay::Seen|Delay::Busy=>{
    attempt+=1;if attempt>96{return None}
    if matches!(out,Delay::Seen){0}else{40}
   }
   Delay::At(t)=>{
    attempt=0;let delta=t.checked_sub(crate::db::now()?)?.max(0);
    i32::try_from(delta.checked_mul(1000)?).ok()?.clamp(25,300_000)
   }
   Delay::Idle=>{attempt=0;-1}
  };
  loop{
   match watch.wait(f.owner_signal()?,next)?{
    Signal::Closed=>return Some(()),
    Signal::Due|Signal::Hint=>break,
    Signal::Ignore=>if next>=0{break},
   }
  }
 }
}
