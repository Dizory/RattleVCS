#![cfg(target_os="linux")]
mod linux;
mod auth;
mod guest;
mod gitread;
mod http;
mod wire;
mod wire_rules;
mod push;
mod refs;
mod packed;

use std::{io,path::{Path,PathBuf},sync::{Mutex,atomic::AtomicBool}};
use rv_native_reusable_packed_branches::{self as fence,NamedRecovery};

fn bad()->io::Error {io::Error::new(io::ErrorKind::InvalidInput,"invalid registered Git cutover configuration")}
fn valid_slug(s:&str)->bool {
    let s=s.as_bytes(); let good=|b:u8|b.is_ascii_lowercase()||b.is_ascii_digit();
    (1..=63).contains(&s.len()) && good(s[0]) && good(s[s.len()-1])
        && s.iter().all(|&b|good(b)||b==b'-')
}
fn required(path:&Option<PathBuf>)->io::Result<&Path>{path.as_deref().ok_or_else(bad)}
fn run()->io::Result<()>{
 let(mut old_root,mut copy_root,mut enrollment,mut slug,mut port,mut count)=(None,None,None,None,None,None);
 let mut args=std::env::args_os().skip(1);
 while let Some(k)=args.next(){
  let v=args.next().ok_or_else(bad)?;
  match k.to_str(){
   Some("--source-forge") if old_root.is_none()=>old_root=Some(PathBuf::from(v)),
   Some("--forge-copy") if copy_root.is_none()=>copy_root=Some(PathBuf::from(v)),
   Some("--enrollment") if enrollment.is_none()=>enrollment=Some(PathBuf::from(v)),
   Some("--slug") if slug.is_none()=>slug=Some(v.into_string().map_err(|_|bad())?),
   Some("--port") if port.is_none()=>port=Some(v.to_str().ok_or_else(bad)?.parse::<u16>().map_err(|_|bad())?),
   Some("--requests") if count.is_none()=>count=Some(v.to_str().ok_or_else(bad)?.parse::<usize>().map_err(|_|bad())?),
   _=>return Err(bad()),
  }
 }
 let slug=slug.ok_or_else(bad)?;let count=count.unwrap_or(120);
 if !valid_slug(&slug)||!(1..=192).contains(&count){return Err(bad())}
 let stop=std::time::Instant::now()+std::time::Duration::from_secs(28);
 let claim=fence::Admission::open(required(&old_root)?,required(&copy_root)?,required(&enrollment)?,&slug,stop)?;
 let repo=gitread::Source::new(claim.repo_path().to_owned(),&slug,claim.registration())?;
 let rv=guest::Guest;let wire=wire::NamedWire::new(guest::Guest);
 let incoming=push::Incoming{index:guest::Guest,reader:guest::Guest};
 let packed_guest=guest::Guest;
    let stop=std::time::Instant::now()+std::time::Duration::from_secs(28);
    let anchored=repo.storage(stop)?;
    let (object_root,_)=repo.objects()?;
    let writer_base=fence::PackedObjects::open(&object_root,stop)?;
    let writer_pack_pin=writer_base.pin();
    writer_base.verify_live(&object_root,stop)?;
    if repo.storage(stop)?.baseline!=anchored.baseline{return Err(bad());}
    let boot=claim.enter()?;
    let known=match fence::reconcile_registered(&claim,&boot,stop){
        NamedRecovery::Ready(map)=>map,_=>return Err(bad()),
    };
    let snap=repo.capture(&rv,stop).map_err(|_|bad())?;
    if snap.effective!=known{return Err(bad());}
    wire.advertise(&snap,false,stop)?;
    let all=snap.tips.iter().copied().collect::<Vec<_>>();
    let cat=packed::Catalogue::load(&packed_guest,&anchored,stop)?;
    repo.pack(&all,&rv,&cat,stop).map_err(|_|bad())?;
    if repo.storage(stop)?.baseline!=anchored.baseline{return Err(bad());}
    drop(boot);
    http::Smart{slug,repo,expected:Mutex::new(known),rv,wire,incoming,claim,
                packed_guest,packed_baseline:anchored.baseline,writer_pack_pin,
                write_halted:AtomicBool::new(false)}.run(port.unwrap_or(0),count)
}
fn main() {
    if run().is_err() {
        eprintln!("Registered Git cutover refused or became unavailable.");
        std::process::exit(1);
    }
}
