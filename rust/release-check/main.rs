// SPDX-License-Identifier: MIT
//! Metadata only, separately supervised sidecar. No Git/Forge volume access.
mod status;mod json;
use std::{ffi::{c_void,c_char,c_int,c_long},fs::{self,OpenOptions},io::{Read,Write},os::unix::fs::{MetadataExt,OpenOptionsExt},process::{Child,Command,Stdio},sync::atomic::{AtomicBool,Ordering},time::{Instant,Duration}};
use json::Field;
const URL:&[u8]=b"https://api.github.com/repos/Dizory/RattleVCS/releases/latest\0";
const MAX:usize=131072;const LIMIT:Duration=Duration::from_secs(15);const DAY:Duration=Duration::from_secs(86400);
static STOP:AtomicBool=AtomicBool::new(false);
extern "C" fn stop(_:c_int){STOP.store(true,Ordering::Relaxed);}
#[link(name="libcurl.so.4",kind="dylib",modifiers="+verbatim")]
extern "C"{
 fn curl_global_init(flags:c_long)->c_int;
 fn curl_global_cleanup();
 fn curl_easy_init()->*mut c_void;
 fn curl_easy_cleanup(p:*mut c_void);
 fn curl_easy_setopt(p:*mut c_void,o:c_int,...)->c_int;
 fn curl_easy_perform(p:*mut c_void)->c_int;
 fn curl_easy_getinfo(p:*mut c_void,o:c_int,...)->c_int;
 fn signal(sig:c_int,handler:usize)->usize;
 fn geteuid()->u32;
}
struct Global;impl Drop for Global{fn drop(&mut self){unsafe{curl_global_cleanup()}}}
struct Easy(*mut c_void);impl Drop for Easy{fn drop(&mut self){unsafe{curl_easy_cleanup(self.0)}}}
unsafe extern "C" fn write(p:*mut c_char,size:usize,n:usize,buf:*mut c_void)->usize {
 let Some(len)=size.checked_mul(n)else{return 0};if len==0||p.is_null()||buf.is_null(){return 0}
 let b=&mut *buf.cast::<Vec<u8>>();if len>MAX-b.len(){return 0}b.extend_from_slice(std::slice::from_raw_parts(p.cast::<u8>(),len));len
}
fn query()->Option<String>{unsafe{
 if curl_global_init(3)!=0{return None}let _global=Global;let p=curl_easy_init();if p.is_null(){return None}let _guard=Easy(p);
 let mut bytes=Vec::with_capacity(MAX);
 // Numeric constants from curl/curl.h. Every option is checked; no redirects,
 // no proxy, HTTPS only, TLS >=1.2, system CA bundle, hostname verification.
 macro_rules! opt {($o:expr,$v:expr)=>{if curl_easy_setopt(p,$o,$v)!=0{return None}};}
 opt!(10002,URL.as_ptr().cast::<c_char>());
 opt!(10018,b"RattleVCS-release-check/1\0".as_ptr().cast::<c_char>());
 opt!(10004,b"\0".as_ptr().cast::<c_char>());opt!(10177,b"*\0".as_ptr().cast::<c_char>());
 opt!(10318,b"https\0".as_ptr().cast::<c_char>());
 opt!(10065,b"/etc/ssl/certs/ca-certificates.crt\0".as_ptr().cast::<c_char>());
 opt!(64,1 as c_long);opt!(81,2 as c_long);opt!(32,6 as c_long);
 opt!(52,0 as c_long);opt!(99,1 as c_long);opt!(155,10000 as c_long);opt!(156,4000 as c_long);
 opt!(20011,write as unsafe extern "C" fn(*mut c_char,usize,usize,*mut c_void)->usize);
 opt!(10001,(&mut bytes as *mut Vec<u8>).cast::<c_void>());
 if curl_easy_perform(p)!=0{return None}
 let mut code: c_long=0;if curl_easy_getinfo(p,0x200002,&mut code as *mut c_long)!=0||code!=200{return None}
 parse_release(&bytes)
}}
fn parse_release(b:&[u8])->Option<String>{
 let f=json::params(b)?;let find=|k:&str|f.iter().find(|(name,_)|name==k).map(|p|&p.1);
 if !matches!(find("draft"),Some(Field::Flag(false)))||!matches!(find("prerelease"),Some(Field::Flag(false))){return None}
 let Field::Text(tag)=find("tag_name")? else{return None};status::version(tag)?;
 let Field::Text(url)=find("html_url")? else{return None};
 if status::release_url(tag)?.as_str()!=url{return None}Some(tag.clone())
}
fn fetch_bounded()->Option<String>{
 if STOP.load(Ordering::Relaxed){return None}
 let child=Command::new(std::env::current_exe().ok()?).arg("--query").env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
 query_child(child,LIMIT,&STOP)
}
fn query_child(mut child:Child,limit:Duration,stop:&AtomicBool)->Option<String>{
 let deadline=Instant::now()+limit;
 loop{
  if stop.load(Ordering::Relaxed)||Instant::now()>=deadline{let _=child.kill();let _=child.wait();return None}
  match child.try_wait(){Ok(Some(s))=>{if !s.success(){return None}let mut b=Vec::new();child.stdout.take()?.take(128).read_to_end(&mut b).ok()?;let tag=String::from_utf8(b).ok()?;status::version(&tag)?;return Some(tag)},Ok(None)=>std::thread::sleep(Duration::from_millis(100)),Err(_)=>{let _=child.kill();let _=child.wait();return None}}
 }
}
fn store(s:&status::Status)->std::io::Result<()>{
 let path=std::path::Path::new(status::DIR);let m=fs::symlink_metadata(path)?;
 if path.canonicalize()?!=path||!m.is_dir()||m.uid()!=unsafe{geteuid()}||m.mode()&0o022!=0{return Err(std::io::ErrorKind::PermissionDenied.into())}
 let tmp=path.join(format!(".next-{}",std::process::id()));
 let mut f=OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
 let res=(||{f.write_all(s.encode().as_bytes())?;f.sync_all()?;fs::rename(&tmp,status::FILE)?;fs::File::open(path)?.sync_all()})();
 if res.is_err(){let _=fs::remove_file(tmp);}res
}
fn due(last:Instant,at:Instant)->bool{at.saturating_duration_since(last)>=DAY}
fn main(){
 let args:Vec<_>=std::env::args().skip(1).collect();
 if args==["--query"]{if let Some(tag)=query(){print!("{tag}");return}std::process::exit(1)}
 let installed=match (option_env!("RV_RELEASE_VERSION"),args.as_slice()){
  (Some(v),[]) if status::version(v).is_some()=>v,
  _=>{eprintln!("Release checker disabled: build requires a stable RV_RELEASE_VERSION");return}
 };
 if unsafe{geteuid()}==0{eprintln!("Release checker must be non-root");return}
 for sig in [2,15]{if unsafe{signal(sig,stop as usize)}==usize::MAX{return}}
 while !STOP.load(Ordering::Relaxed){
  let started=Instant::now();let latest=fetch_bounded();if STOP.load(Ordering::Relaxed){break}
  if let Some(checked)=status::now(){let _=store(&status::Status{installed:installed.into(),checked,latest});}
  while !STOP.load(Ordering::Relaxed)&&!due(started,Instant::now()){std::thread::sleep(Duration::from_secs(1))}
 }
}
#[cfg(test)]mod tests{
 use super::*;
 fn fixture(tag:&str,pre:bool,draft:bool,url:&str)->Vec<u8>{format!("{{\"tag_name\":\"{tag}\",\"draft\":{draft},\"prerelease\":{pre},\"html_url\":\"{url}\"}}").into_bytes()}
 #[test]fn metadata(){
  let url="https://github.com/Dizory/RattleVCS/releases/tag/v1.1.0";
  assert_eq!(parse_release(&fixture("v1.1.0",false,false,url)).as_deref(),Some("v1.1.0"));
  for (tag,pre,draft,u) in [("v1.1.0",true,false,url),("v1.1.0",false,true,url),("v1.1.0-rc.1",false,false,url),("v1.1.0",false,false,"http://bad.invalid")]{assert!(parse_release(&fixture(tag,pre,draft,u)).is_none());}
  for bad in [b"{}".as_slice(),b"{\"message\":\"rate limit\"}",b"{\"tag_name\":\"x\",\"tag_name\":\"y\"}"]{assert!(parse_release(bad).is_none());}
  assert!(parse_release(&vec![b' ';MAX+1]).is_none());
 }
 #[test]fn no_retry_and_shutdown(){
  let t=Instant::now();assert!(!due(t,t+DAY-Duration::from_secs(1)));assert!(due(t,t+DAY));
  STOP.store(true,Ordering::Relaxed);assert!(fetch_bounded().is_none());STOP.store(false,Ordering::Relaxed);
  fn spawn(p:&str,args:&[&str])->Child{Command::new(p).args(args).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap()}
  let cancel=AtomicBool::new(false);
  assert_eq!(query_child(spawn("/usr/bin/printf",&["v1.2.3"]),Duration::from_secs(2),&cancel).as_deref(),Some("v1.2.3"));
  assert!(query_child(spawn("/bin/false",&[]),Duration::from_secs(2),&cancel).is_none());
  let start=Instant::now();assert!(query_child(spawn("/bin/sleep",&["30"]),Duration::from_millis(150),&cancel).is_none());assert!(start.elapsed()<Duration::from_secs(4));
  cancel.store(true,Ordering::Relaxed);
  let start=Instant::now();assert!(query_child(spawn("/bin/sleep",&["30"]),Duration::from_secs(30),&cancel).is_none());assert!(start.elapsed()<Duration::from_secs(4));
 }
 #[test]fn bounded_callback(){
  let mut b=vec![0u8;MAX-2];let mut bytes=[1u8,2,3];
  let p=bytes.as_mut_ptr().cast::<c_char>();let out=(&mut b as *mut Vec<u8>).cast::<c_void>();
  assert_eq!(unsafe{write(p,1,3,out)},0);assert_eq!(b.len(),MAX-2);
  assert_eq!(unsafe{write(p,1,2,out)},2);assert_eq!(b.len(),MAX);
  assert_eq!(unsafe{write(p,usize::MAX,2,out)},0);
 }
}
