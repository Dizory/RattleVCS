// SPDX-License-Identifier: MIT
//! Offline deterministic harness over anonymous local pipes: no sockets, model, shell, free text or credentials.
use std::fs::{self,File,OpenOptions};use std::io::{Read,Write};use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt,OpenOptionsExt};use std::path::{Path,PathBuf};use std::process::ExitCode;
unsafe extern "C"{fn geteuid()->u32;fn flock(fd:i32,op:i32)->i32;fn renameat2(oldfd:i32,old:*const std::ffi::c_char,newfd:i32,new:*const std::ffi::c_char,flags:u32)->i32;}
#[cfg(target_arch="x86_64")] const O_NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")] const O_NOFOLLOW:i32=0o100000;
fn hex(s:&str)->bool{s.len()==32&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn slug(s:&str)->bool{!s.is_empty()&&s.len()<=63&&!s.starts_with('-')&&!s.ends_with('-')&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn agent(s:&str)->bool{s.len()==22&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')}
fn category(s:&str)->Option<&'static str>{match s{"issue.opened"|"issue.reply.created"=>Some("issue"),"pr.opened"|"pr.reply.created"|"pr.merged"=>Some("pr"),"discussion.topic.created"=>Some("topic"),"discussion.reply.created"=>Some("reply"),_=>None}}
fn owner(m:&fs::Metadata)->bool{let uid=unsafe{geteuid()};uid!=0&&m.uid()==uid}
fn file(path:&Path)->Option<File>{
 let f=OpenOptions::new().read(true).custom_flags(O_NOFOLLOW|0o4000).open(path).ok()?;
 let m=f.metadata().ok()?;(m.is_file()&&owner(&m)&&m.nlink()==1&&m.mode()&0o777==0o600).then_some(f)
}
fn bounded(f:impl Read,n:usize)->Option<String>{let mut x=Vec::new();f.take((n+1) as u64).read_to_end(&mut x).ok()?;if x.len()>n||x.iter().any(|v|!v.is_ascii()||(*v<32&&*v!=10)||*v==127){return None}String::from_utf8(x).ok()}
fn dir(path:&Path)->Option<File>{if !path.is_absolute()||path.canonicalize().ok()?!=path{return None}let fd=File::open(path).ok()?;let m=fd.metadata().ok()?;(m.is_dir()&&owner(&m)&&m.mode()&0o777==0o700).then_some(fd)}
fn vals<'a>(text:&'a str,prefix:&str)->Option<Vec<&'a str>>{let mut v:Vec<_>=text.strip_suffix('\n')?.split('\n').collect();if v.len()!=7||v.remove(0)!=prefix{return None}Some(v)}
fn publish(dir:&File,id:&str)->Option<()>{let name=std::ffi::CString::new(id).ok()?;let fd=dir.as_raw_fd();let r=unsafe{renameat2(fd,b".pending\0".as_ptr().cast::<std::ffi::c_char>(),fd,name.as_ptr(),1)};if r!=0{return None}dir.sync_all().ok()?;Some(())}
fn process(path:PathBuf,msg:String)->Option<&'static str>{
 let held=dir(&path)?;if unsafe{flock(held.as_raw_fd(),6)}!=0{return None}
 let grant=bounded(file(&path.join("grant"))?,384)?;let g=vals(&grant,"RV_GRANT1")?;
 if !hex(g[0])||!slug(g[1])||!agent(g[2])||g[3]!="local-synthetic"||category(g[4]).is_none()||g[5]!="metadata-receipt"{return None}
 let m=vals(&msg,"RV_WAKE1")?;
 if m[0]!=g[0]||m[1]!=g[1]||m[2]!=g[2]||!hex(m[3])||m[4]!=g[4]{return None}
 let (kind,num)=m[5].split_once(':')?;let parts:Vec<_>=num.split(':').collect();if kind!=category(m[4])?||parts.len()!=(if kind=="reply"{2}else{1})||parts.iter().any(|x|x.is_empty()||x.len()>10||x.starts_with('0')||!x.bytes().all(|v|v.is_ascii_digit())||x.parse::<i32>().is_err()){return None}
 let outdir=path.join("receipts");let ofd=dir(&outdir)?;
 // Immutable, exact normalized metadata. No URL, prompt, code, lease token or foreign account data.
 let text=format!("RV_RECEIPT1\n{}\n{}\n{}\nlocal-synthetic\n{}\n{}\n{}\nmetadata-receipt\n",m[0],m[1],m[2],m[3],m[4],m[5]);
 let target=outdir.join(m[3]);let pending=outdir.join(".pending");let mut count=0;
 for e in fs::read_dir(&outdir).ok()?{let entry=e.ok()?;let n=entry.file_name().into_string().ok()?;if n==".pending"{continue}if !hex(&n){return None}let meta=fs::symlink_metadata(entry.path()).ok()?;if !owner(&meta)||!meta.is_file()||meta.mode()&0o777!=0o600||meta.nlink()!=1{return None}count+=1;if count>512{return None}}
 // Interrupted PREPARE is recovered only for this identical event; never silently adopt or delete unknown bytes.
 if fs::symlink_metadata(&pending).is_ok(){if count>=512{return None}if bounded(file(&pending)?,384)?!=text{return None}let p=file(&pending)?;p.sync_all().ok()?;if target.exists(){return None}publish(&ofd,m[3])?;return Some("recovered")}
 if fs::symlink_metadata(&target).is_ok(){let old=file(&target)?;if bounded(&old,384)?!=text{return None}old.sync_all().ok()?;ofd.sync_all().ok()?;return Some("replayed")}
 if count>=512{return None}
 let mut w=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&pending).ok()?;w.write_all(text.as_bytes()).ok()?;w.sync_all().ok()?;drop(w);ofd.sync_all().ok()?;
 publish(&ofd,m[3])?;Some("created")
}

fn response(out:&str)->Option<&'static [u8]>{match out{"created"=>Some(b"RV_HARNESS_RECEIPT created\n"),"recovered"=>Some(b"RV_HARNESS_RECEIPT recovered\n"),"replayed"=>Some(b"RV_HARNESS_RECEIPT replayed\n"),_=>None}}
// Trusted supervisor creates anonymous pipes. No listeners, shell or provider credentials.
fn stdio(path:PathBuf,n:u16)->Option<()>{
 let _h=dir(&path)?;if !(1..=256).contains(&n){return None}
 println!("RV_HARNESS_STDIO_READY");std::io::stdout().flush().ok()?;
 let mut input=std::io::stdin().lock();let mut out=std::io::stdout().lock();
 for _ in 0..n {
  let mut size=[0u8;2];input.read_exact(&mut size).ok()?;let len=u16::from_be_bytes(size) as usize;
  if !(1..=384).contains(&len){return None}
  let mut buf=vec![0u8;len];input.read_exact(&mut buf).ok()?;
  let ans=bounded(&buf[..],384).and_then(|v|process(path.clone(),v)).and_then(response).unwrap_or(b"RV_HARNESS_REFUSED\n");
  out.write_all(ans).ok()?;out.flush().ok()?;
 }
 Some(())
}
fn revoke(path:PathBuf)->Option<()>{
 let h=dir(&path)?;if unsafe{flock(h.as_raw_fd(),6)}!=0{return None}
 let f=file(&path.join("grant"))?;let raw=bounded(&f,384)?;vals(&raw,"RV_GRANT1")?;
 let d=h.as_raw_fd();if unsafe{renameat2(d,b"grant\0".as_ptr().cast(),d,b"grant.revoked\0".as_ptr().cast(),1)}!=0{return None}
 h.sync_all().ok()?;Some(())
}
fn main()->ExitCode{
 let a:Vec<String>=std::env::args().collect();let result=(||{
  if a.len()==3&&a[1]=="--revoke"{revoke(PathBuf::from(&a[2]))?;println!("RV_HARNESS_GRANT_REVOKED");return Some(())}
  if a.len()==4&&a[1]=="--stdio"{let n=a[3].parse::<u16>().ok()?;stdio(PathBuf::from(&a[2]),n)?;return Some(())}
  let m=bounded(std::io::stdin(),384)?;
  let state=if a.len()==2{process(PathBuf::from(&a[1]),m)?}else{return None};
  std::io::stdout().write_all(response(state)?).ok()?;Some(())
 })();
 if result.is_some(){ExitCode::SUCCESS}else{eprintln!("RV_HARNESS_REFUSED");ExitCode::from(1)}
}
