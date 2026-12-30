// SPDX-License-Identifier: MIT
#![cfg(all(target_os="linux",any(target_arch="x86_64",target_arch="aarch64")))]
mod linux;mod pin;mod edge;
#[path = "../../../docker_enrollment.rs"]
mod docker_enrollment;
mod launch_contract;mod operator_launch;mod compose;
#[path = "../../../owner_watchdog.rs"]
mod owner_watchdog;
#[allow(dead_code)]
#[path="../../../authority_policy.rs"] mod authority_policy;
use std::{collections::BTreeSet,fs::File,io::{self,Read,Write},net::{Ipv4Addr,Shutdown,TcpListener},os::{fd::AsRawFd,unix::{net::UnixStream,process::CommandExt}},path::PathBuf,process::{Child,Stdio},time::{Duration,Instant}};
use linux::invalid;
use owner_watchdog::{EPOCH_TIMEOUT, READY_TIMEOUT};
const _: () = assert!(owner_watchdog::WORKER_TIMEOUT.as_secs() == EPOCH_TIMEOUT.as_secs() + READY_TIMEOUT.as_secs());
const DONE_TIMEOUT:Duration=Duration::from_secs(10);
// No extension of the ordinary epoch deadline. Operator stop grace must
// cover this bounded request-drain window and termination cleanup.
const VERIFIED_STOP_TIMEOUT:Duration=Duration::from_secs(210);
const STOP_SEND_TIMEOUT:Duration=Duration::from_secs(2);
const RETIRE_DELAY:Duration=Duration::from_secs(1);
const POLL:Duration=Duration::from_millis(10);
const TERM_TIMEOUT:Duration=Duration::from_secs(5);
const KILL_TIMEOUT:Duration=Duration::from_secs(2);
struct Config{service:PathBuf,digest:[u8;32],port:u16,epochs:Option<u32>,options:Vec<String>,edge:Option<edge::Config>,verified_stop:bool}
fn hex(v:&str)->io::Result<[u8;32]>{let b=v.as_bytes();if b.len()!=64{return Err(invalid())}let mut x=[0;32];fn d(c:u8)->io::Result<u8>{match c{b'0'..=b'9'=>Ok(c-b'0'),b'a'..=b'f'=>Ok(c-b'a'+10),_=>Err(invalid())}}for(i,r)in b.chunks_exact(2).enumerate(){x[i]=d(r[0])?*16+d(r[1])?;}Ok(x)}
const PATHS:&[&str]=&["--source-forge","--forge-copy","--enrollment","--registry","--reader-trust","--reader-program","--writer-trust","--writer-program","--pr-trust","--lfs-original","--lfs-copy","--lfs-enrollment","--browser-trust","--browser-program","--local-hook-program","--local-hook-trust","--local-hook-roster","--member-trust"];
const DIGESTS:&[&str]=&["--reader-sha","--writer-sha","--browser-sha","--local-hook-sha"];
const AUTHORITY:&[&str]=&["--worker-authority","--mcp-authority","--browser-authority","--lfs-public-host"];
const BOOLEANS:&[&str]=&["--pr-open","--pr-merge","--browser-merge-commit","--lfs-uploads","--local-hook-register","--multi-repo","--live-repositories","--classic-large-read"];
const NUMBERS:&[&str]=&["--requests","--writer-mask","--api-mask","--lfs-public-port","--ssh-port"];
fn validate(k:&str,v:&str)->io::Result<()>{
 if v.is_empty()||v.len()>1024||v.chars().any(|c|c.is_control()){return Err(invalid())}
 if PATHS.contains(&k){if std::path::Path::new(v).is_absolute(){return Ok(())}}
 else if DIGESTS.contains(&k){hex(v)?;return Ok(())}
 else if AUTHORITY.contains(&k){if if k=="--lfs-public-host"{authority_policy::dns_name(v)}else{authority_policy::canonical(v)}{return Ok(())}}
 else if BOOLEANS.contains(&k){if (k=="--local-hook-register"&&v=="0")||(k!="--local-hook-register"&&matches!(v,"0"|"1")){return Ok(())}}
 else if NUMBERS.contains(&k){if let Ok(n)=v.parse::<u16>(){if k=="--requests"{if (1..=192).contains(&n){return Ok(())}}else if !matches!(k,"--lfs-public-port"|"--ssh-port")||n>0{return Ok(())}}}
 else if matches!(k,"--slug"|"--classic-large-write")&&v.len()<=128&&v.bytes().all(|c|c.is_ascii_alphanumeric()||b"-_.".contains(&c)){return Ok(())}
 Err(invalid())
}
fn parse(raw:impl IntoIterator<Item=String>)->io::Result<Config>{let mut a=raw.into_iter();let mut path=None;let mut digest=None;let mut port=None;let mut epochs=None;let mut verified_stop=false;let mut edge_args=std::collections::BTreeMap::new();
 loop{match a.next().as_deref(){Some("--")=>break,Some("--verified-stop") if !verified_stop=>verified_stop=true,Some(k) if edge::NAMES.contains(&k)=>{if edge_args.insert(k.to_owned(),a.next().ok_or_else(invalid)?).is_some(){return Err(invalid())}},Some("--service") if path.is_none()=>path=Some(PathBuf::from(a.next().ok_or_else(invalid)?)),Some("--service-sha") if digest.is_none()=>digest=Some(hex(&a.next().ok_or_else(invalid)?)?),Some("--port") if port.is_none()=>port=Some(a.next().ok_or_else(invalid)?.parse::<u16>().map_err(|_|invalid())?),Some("--max-epochs") if epochs.is_none()=>{let n=a.next().ok_or_else(invalid)?.parse::<u32>().map_err(|_|invalid())?;if !(1..=1_000_000).contains(&n){return Err(invalid())}epochs=Some(n)},_=>return Err(invalid())}}
 let mut opts=Vec::new();let mut seen=BTreeSet::new();while let Some(k)=a.next(){let v=a.next().ok_or_else(invalid)?;validate(&k,&v)?;if !seen.insert(k.clone()){return Err(invalid())}opts.extend([k,v]);}
 let val=|k:&str|opts.chunks_exact(2).find(|kv|kv[0]==k).map(|kv|kv[1].as_str());
 let lfs=match (val("--lfs-public-host"),val("--lfs-public-port")){
  (None,None)=>None,(Some(h),Some(p))=>Some((h,p)),_=>return Err(invalid())
 };
 if !val("--mcp-authority").is_some_and(|h|authority_policy::tuple(h,val("--browser-authority"),lfs))
    ||!val("--worker-authority").is_some_and(authority_policy::canonical)
    ||val("--writer-trust").is_some()&&!val("--worker-authority").is_some_and(authority_policy::worker){return Err(invalid())}
 if opts.is_empty(){return Err(invalid())}let edge=edge::Config::parse(edge_args,&opts)?;Ok(Config{service:path.ok_or_else(invalid)?,digest:digest.ok_or_else(invalid)?,port:port.ok_or_else(invalid)?,epochs,options:opts,edge,verified_stop})
}
#[derive(Copy,Clone,PartialEq,Eq)]enum Phase{Starting,Ready,Finishing,Done}
struct Frames{nonce:[u8;32],verified:bool,used:usize,phase:Phase,eof:bool}
impl Frames{
 fn new(nonce:[u8;32],verified:bool)->Self{Self{nonce,verified,used:0,phase:Phase::Starting,eof:false}}
 fn feed(&mut self,bytes:&[u8])->io::Result<()>{
  if self.eof{return Err(invalid())}
  for &b in bytes{
   let (magic,next)=match self.phase{
    Phase::Starting=>(b"RVR1",Phase::Ready),
    Phase::Ready if self.verified=>(b"RVF1",Phase::Finishing),
    Phase::Ready|Phase::Finishing=>(b"RVD1",Phase::Done),
    Phase::Done=>return Err(invalid()),
   };
   let expected=if self.used<4{magic[self.used]}else{self.nonce[self.used-4]};
   if b!=expected{return Err(invalid())}
   self.used+=1;
   if self.used==36{self.used=0;self.phase=next;}
  }
  Ok(())
 }
 fn eof(&mut self)->io::Result<()>{if self.used!=0||self.phase!=Phase::Done{return Err(invalid())}self.eof=true;Ok(())}
}
fn log(line:&str)->io::Result<()>{let mut o=io::stdout().lock();writeln!(o,"{line}")?;o.flush()}
struct Running(Option<Child>);
impl Running{
 fn id(&self)->u32{self.0.as_ref().expect("running child").id()}
 fn wait_clean(&mut self)->io::Result<bool>{let s=self.0.as_mut().ok_or_else(invalid)?.wait()?;self.0=None;Ok(s.success())}
 fn terminate(&mut self)->io::Result<()>{if self.0.is_none(){return Ok(())}let id=self.id();linux::group_signal(id,linux::SIGTERM);
  let end=Instant::now()+TERM_TIMEOUT;while Instant::now()<end{if linux::exited(id)?{linux::group_signal(id,linux::SIGKILL);let _=self.wait_clean()?;return Ok(())}std::thread::sleep(POLL)}
  linux::group_signal(id,linux::SIGKILL);let end=Instant::now()+KILL_TIMEOUT;while Instant::now()<end{if linux::exited(id)?{let _=self.wait_clean()?;return Ok(())}std::thread::sleep(POLL)}
  // The uninterruptible child was signalled. No new epoch is ever attempted.
  self.0=None;Err(invalid())
 }
}
impl Drop for Running{fn drop(&mut self){let _=self.terminate();}}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]enum StopAction{Refuse,Request,ReceiptOnly}
fn stop_action(ready:bool,stop_sent:bool)->StopAction{
 if !ready{StopAction::Refuse}else if stop_sent{StopAction::ReceiptOnly}else{StopAction::Request}
}
fn send_stop(parent:&mut UnixStream,nonce:&[u8;32],deadline:Instant)->io::Result<()>{
 let mut frame=[0u8;36];frame[..4].copy_from_slice(b"RVS1");frame[4..].copy_from_slice(nonce);
 let end=deadline.min(Instant::now()+STOP_SEND_TIMEOUT);let mut k=0;
 while k<frame.len(){
  if Instant::now()>=end{return Err(invalid())}
  match parent.write(&frame[k..]){
   Ok(0)=>return Err(invalid()),Ok(n)=>k+=n,
   Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
   Err(e) if e.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(POLL),
   Err(e)=>return Err(e)
  }
 }
 frame.fill(0);
 // Owner must see exact authenticated frame AND this EOF, not a prefix.
 parent.shutdown(Shutdown::Write)
}
fn stop_ingress(edge:&mut Option<Running>)->io::Result<()>{
 if let Some(mut p)=edge.take(){
  if linux::exited(p.id())?{return Err(invalid())}
  p.terminate()?;
 }Ok(())
}
#[derive(PartialEq,Eq)]enum Epoch{Completed,Stopped,Verified}
fn epoch(config:&Config,pinned:&pin::Pinned,listener:&TcpListener,port:u16,n:u32,edge:&mut Option<Running>,
         readiness:Option<&compose::Readiness>)->io::Result<Epoch>{
 if linux::stopped(){if config.verified_stop{stop_ingress(edge)?;}return Ok(Epoch::Stopped)}
 if listener.local_addr()?!=std::net::SocketAddr::from((Ipv4Addr::LOCALHOST,port)){return Err(invalid())}
 let (mut parent,child)=UnixStream::pair()?;linux::peer_is_self(parent.as_raw_fd())?;linux::peer_is_self(child.as_raw_fd())?;
 let mut nonce=[0u8;32];File::open("/dev/urandom")?.read_exact(&mut nonce)?;
 let mut hello=[0u8;36];hello[..4].copy_from_slice(b"RVE1");hello[4..].copy_from_slice(&nonce);
 parent.set_write_timeout(Some(Duration::from_secs(1)))?;parent.write_all(&hello)?;parent.set_nonblocking(true)?;
 let l=linux::high_fd(listener.as_raw_fd())?;let s=linux::high_fd(child.as_raw_fd())?;let parent_pid=linux::pid();let lf=l.as_raw_fd();let sf=s.as_raw_fd();
 let mut cmd=pinned.command()?;cmd.env_clear().args(&config.options).args(["--supervised-epoch","1","--port",&port.to_string()]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
 if config.verified_stop{cmd.args(["--verified-stop","1"]);}
 unsafe{cmd.pre_exec(move||linux::child_setup(parent_pid,lf,sf));}
 if linux::stopped(){if config.verified_stop{stop_ingress(edge)?;}return Ok(Epoch::Stopped)}
 let mut proc=Running(Some(cmd.spawn()?));drop((l,s,child));let child_pid=proc.id();
 let mut f=Frames::new(nonce,config.verified_stop);let mut timeout=Instant::now()+READY_TIMEOUT;let mut seen_ready=false;let mut seen_done=false;let mut stopping=false;
 let mut stop_sent=false;
 loop {
  if linux::stopped()&&!stopping{
   if !config.verified_stop{proc.terminate()?;return Ok(Epoch::Stopped)}
   // If a child was started and READY has not been verified, no clean
   // handback is possible. Drop terminates it, but report failure.
   let action=stop_action(seen_ready,stop_sent);
   if action==StopAction::Refuse{return Err(invalid())}
   stopping=true;timeout=timeout.min(Instant::now()+VERIFIED_STOP_TIMEOUT);
   stop_ingress(edge)?;
   if Instant::now()>=timeout{return Err(invalid())}
   if action==StopAction::Request{send_stop(&mut parent,&nonce,timeout)?;stop_sent=true;}
  }
  if Instant::now()>=timeout||edge.as_ref().is_some_and(|p|linux::exited(p.id()).unwrap_or(true)){return Err(invalid())}
  // Observe exit without reaping *before* draining status; a child which
  // exits just after a WouldBlock must not spuriously fail a valid receipt.
  let ended=linux::exited(child_pid)?;
  if !f.eof{let mut b=[0u8;128];loop{match parent.read(&mut b){Ok(0)=>{f.eof()?;break},Ok(k)=>f.feed(&b[..k])?,Err(e) if e.kind()==io::ErrorKind::WouldBlock=>break,Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,Err(e)=>return Err(e)}}}
  if !seen_ready&&f.phase!=Phase::Starting{seen_ready=true;timeout=Instant::now()+EPOCH_TIMEOUT;log(&format!("EPOCH READY {n} {child_pid}"))?;}
  // RVF1 announces completed owner checks, never a successful handback.
  // Natural retirement and an operator stop both send exactly one RVS1.
  // Only an operator stop withdraws ingress and prevents the next epoch.
  if f.phase==Phase::Finishing&&!stop_sent{
   timeout=timeout.min(Instant::now()+DONE_TIMEOUT);
   send_stop(&mut parent,&nonce,timeout)?;
   stop_sent=true;
  }
  if config.verified_stop&&f.phase==Phase::Done&&!stop_sent{return Err(invalid())}
  if !seen_done&&f.phase==Phase::Done{seen_done=true;let done=Instant::now()+DONE_TIMEOUT;timeout=if stopping{timeout.min(done)}else{done};}
  if !ended && !stopping && !linux::stopped() && f.phase == Phase::Ready {
   if let Some(health) = readiness { health.respond(); }
  }
  if ended{
   if !seen_ready||!seen_done||!f.eof{return Err(invalid())}
   if !config.verified_stop&&linux::stopped(){proc.terminate()?;return Ok(Epoch::Stopped)}
   if !proc.wait_clean()?{return Err(invalid())}
   if config.verified_stop&&(stopping||linux::stopped()){
    // Signal could race a normal, already witnessed clean epoch.
    if !stopping{stop_ingress(edge)?;}
    log(&format!("EPOCH VERIFIED STOP {n}"))?;return Ok(Epoch::Verified)
   }
   if !config.verified_stop&&linux::stopped(){return Ok(Epoch::Stopped)}
   log(&format!("EPOCH DONE {n}"))?;return Ok(Epoch::Completed)
  }
  std::thread::sleep(POLL);
 }
}
fn stopped_between_epochs(completed: u32, verified: bool) -> io::Result<Option<u32>> {
    // At this point no child was spawned after the previous authenticated
    // DONE / EOF / clean exit. Ingress has also been withdrawn. Never infer
    // a receipt before any epoch completed or while a child is starting.
    if verified && completed > 0 {
        log(&format!("EPOCH VERIFIED STOP {completed}"))?;
        return Ok(Some(completed));
    }
    Ok(None)
}
fn run(config: Config, readiness: Option<&compose::Readiness>) -> io::Result<Option<u32>> {
    linux::initialize()?;
    let pinned = pin::Pinned::new(&config.service, config.digest)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, config.port))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    if port == 0 { return Err(invalid()); }
    log(&format!("LISTEN 127.0.0.1:{port}"))?;
    let mut proxy = config.edge.as_ref().map(|edge| edge.start(port)).transpose()?;
    let mut n = 1u32;
    loop {
        match epoch(&config, &pinned, &listener, port, n, &mut proxy, readiness)? {
            Epoch::Verified => return Ok(Some(n)),
            Epoch::Stopped => return stopped_between_epochs(n - 1, config.verified_stop),
            Epoch::Completed => {}
        }
        if config.epochs == Some(n) {
            if config.verified_stop { stop_ingress(&mut proxy)?; }
            return Ok(None);
        }
        let until = Instant::now() + RETIRE_DELAY;
        while Instant::now() < until {
            if linux::stopped() {
                if config.verified_stop { stop_ingress(&mut proxy)?; }
                return stopped_between_epochs(n, config.verified_stop);
            }
            if proxy.as_ref().is_some_and(|p| linux::exited(p.id()).unwrap_or(true)) {
                return Err(invalid());
            }
            std::thread::sleep(POLL)
        }
        n = n.checked_add(1).ok_or_else(invalid)?;
    }
}
fn managed() -> io::Result<()> {
    compose::begin()?;
    let config = parse(operator_launch::wait_full_v2()?)?;
    if !config.verified_stop || config.epochs.is_some() || config.edge.is_none() {
        return Err(invalid());
    }
    let health = compose::Readiness::bind()?;
    if run(config, Some(&health))?.is_none() { return Err(invalid()); }
    drop(health);
    compose::seal()
}
fn main(){let a=std::env::args().skip(1).collect::<Vec<_>>();
 if a.as_slice()==["--help"]{println!("rv-owner-supervisor --service ABSOLUTE_ELF --service-sha SHA256 --port PORT [--max-epochs N] [--verified-stop] -- OWNER_OPTIONS\nrv-owner-supervisor --operator-launch-v1\nrv-owner-supervisor --operator-launch-full-v1\nrv-owner-supervisor --operator-launch-full-v2\nrv-owner-supervisor --operator-compose-v2\nrv-owner-supervisor --docker-application [--browser-merge-commit] [--ssh-port PORT]\nrv-owner-supervisor --compose-health\nExplicit opt-in. Operator launch is minimal PID1 profile and requires a fresh protected namespace-bound permit and verified stop. No automatic enrollment or retry after uncertainty.");return}
 if a.as_slice()==["--compose-health"]{if compose::probe().is_err(){std::process::exit(1)}return}
 if a.first().is_some_and(|s|s=="--docker-application"){
  if docker_options(&a[1..]).and_then(|(merge,ssh)|operator_launch::docker::run(merge,ssh)).is_err(){eprintln!("Docker launch or clean handoff refused. Check the last verified stop and mounted stores.");std::process::exit(1)}
  return
 }
 if a.as_slice()==[compose::FLAG]{
  if managed().is_err(){eprintln!("Managed launch or verified stop failed; inspect operator and owner status.");std::process::exit(1)}
  return
 }
 let selected=if a.as_slice()==["--operator-launch-v1"]{
  operator_launch::wait().and_then(|opts|parse(opts))
 }else if a.as_slice()==["--operator-launch-full-v1"]{
  operator_launch::wait_full().and_then(|opts|parse(opts))
 }else if a.as_slice()==["--operator-launch-full-v2"]{
  operator_launch::wait_full_v2().and_then(|opts|parse(opts))
 }else{parse(a)};
 if selected.and_then(|config| run(config, None)).is_err(){eprintln!("Owner supervisor refused or stopped after an unverified epoch; manual inspection required.");std::process::exit(1)}
}
fn docker_options(options:&[String])->io::Result<(bool,Option<u16>)>{
 let mut options=options.iter().map(String::as_str);
 let mut merge=false;let mut ssh=None;
 while let Some(flag)=options.next(){match flag{
  "--browser-merge-commit" if !merge=>merge=true,
  "--ssh-port" if ssh.is_none()=>ssh=Some(options.next().and_then(|p|p.parse::<u16>().ok()).filter(|p|*p>0).ok_or_else(invalid)?),
  _=>return Err(invalid()),
 }}
 Ok((merge,ssh))
}
#[cfg(test)]mod tests{use super::*;
 #[test]
 fn ssh_port_is_a_separate_docker_opt_in(){
  let flags=|v:&[&str]|v.iter().map(|s|s.to_string()).collect::<Vec<_>>();
  assert_eq!(docker_options(&[]).unwrap(),(false,None));
  assert_eq!(docker_options(&flags(&["--browser-merge-commit"])).unwrap(),(true,None));
  assert_eq!(docker_options(&flags(&["--browser-merge-commit","--ssh-port","2222"])).unwrap(),(true,Some(2222)));
  for bad in [&["--ssh-port"][..],&["--ssh-port","0"],&["--ssh-port","65536"],&["--ssh-port","22","--ssh-port","2222"]]{
   assert!(docker_options(&flags(bad)).is_err());
  }
 }
 #[test]fn stop_in_a_gap_requires_a_completed_verified_epoch(){
  assert_eq!(stopped_between_epochs(0,true).unwrap(),None);
  assert_eq!(stopped_between_epochs(5,false).unwrap(),None);
  assert_eq!(stopped_between_epochs(5,true).unwrap(),Some(5));
 }
 #[test]fn stop_action_and_exact_control(){
  assert_eq!(stop_action(false,false),StopAction::Refuse);
  assert_eq!(stop_action(true,false),StopAction::Request);
  assert_eq!(stop_action(true,true),StopAction::ReceiptOnly);
  let(mut parent,mut child)=UnixStream::pair().unwrap();parent.set_nonblocking(true).unwrap();
  let nonce=[7;32];send_stop(&mut parent,&nonce,Instant::now()+Duration::from_secs(1)).unwrap();
  let mut f=Vec::new();child.read_to_end(&mut f).unwrap();assert_eq!(&f[..4],b"RVS1");
  assert_eq!(&f[4..],&nonce);assert_eq!(f.len(),36);
 }
 #[test]fn stop_not_sent_past_deadline(){
  let(mut parent,_child)=UnixStream::pair().unwrap();parent.set_nonblocking(true).unwrap();
  assert!(send_stop(&mut parent,&[6;32],Instant::now()).is_err());
 }
 #[test]
 fn verified_completion_requires_a_distinct_finish_frame(){
  let nonce=[8;32];
  let frame=|tag:&[u8;4]|[tag.as_slice(),nonce.as_slice()].concat();
  let ready=frame(b"RVR1");
  let finishing=frame(b"RVF1");
  let done=frame(b"RVD1");
  for size in [1,11,36,72,108]{
   let mut f=Frames::new(nonce,true);
   for part in [&ready[..],&finishing,&done].concat().chunks(size){f.feed(part).unwrap();}
   f.eof().unwrap();
   assert!(f.phase==Phase::Done);
  }
  let mut f=Frames::new(nonce,true);
  f.feed(&ready).unwrap();
  assert!(f.feed(&done).is_err());
  let mut f=Frames::new(nonce,true);
  f.feed(&ready).unwrap();
  f.feed(&finishing).unwrap();
  assert!(f.phase==Phase::Finishing);
  assert!(f.eof().is_err());
  assert!(f.feed(&finishing).is_err());
  let mut f=Frames::new(nonce,false);
  f.feed(&ready).unwrap();
  assert!(f.feed(&finishing).is_err());
 }
 #[test]fn frame_order(){let n=[5;32];let mut f=Frames::new(n,false);let mut b=[0;36];b[..4].copy_from_slice(b"RVR1");b[4..].copy_from_slice(&n);for q in b.chunks(3){f.feed(q).unwrap()}assert!(f.phase==Phase::Ready);b[..4].copy_from_slice(b"RVD1");f.feed(&b).unwrap();f.eof().unwrap();assert!(f.eof);assert!(f.feed(&[0]).is_err());}
 #[test]fn frame_denials(){for b in [b"RVD1",b"RVR2",b"RVE1"]{let mut f=Frames::new([0;32],false);assert!(f.feed(b).is_err())}let mut f=Frames::new([0;32],false);f.feed(b"RVR1").unwrap();assert!(f.feed(&[1]).is_err());let mut f=Frames::new([0;32],false);assert!(f.eof().is_err());}
 #[test]fn options_fail_closed(){assert!(validate("--port","1").is_err());assert!(validate("--supervised-epoch","1").is_err());assert!(validate("--verified-stop","1").is_err());assert!(validate("--requests","193").is_err());assert!(validate("--worker-authority","https://key@host").is_err());assert!(validate("--token","x").is_err());assert!(validate("--slug","fixture").is_ok())}
}
