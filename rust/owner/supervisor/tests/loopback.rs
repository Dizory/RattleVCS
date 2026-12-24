// SPDX-License-Identifier: MIT
//! Standalone QA harness: supervisor and pinned fixture paths + exact fixture SHA.
use std::{io::{BufRead,BufReader,Read,Write},net::{SocketAddr,TcpStream},path::{Path,PathBuf},process::{Child,Command,Stdio},sync::mpsc::{self,Receiver},time::{Duration,Instant}};
extern "C"{fn kill(pid:i32,sig:i32)->i32;}
struct Job{child:Child,lines:Receiver<String>}
impl Drop for Job{fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();}}
fn spawn(sup:&Path,fixture:&Path,digest:&str,mode:&str,epochs:u32)->Job{let mut p=Command::new(sup).args(["--service",fixture.to_str().unwrap(),"--service-sha",digest,"--port","0","--max-epochs",&epochs.to_string(),"--","--slug",mode,"--requests","1"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();let o=p.stdout.take().unwrap();let(tx,rx)=mpsc::channel();std::thread::spawn(move||{for l in BufReader::new(o).lines(){if tx.send(l.unwrap()).is_err(){break}}});Job{child:p,lines:rx}}
impl Job{fn line(&self)->String{self.lines.recv_timeout(Duration::from_secs(10)).unwrap()}fn end(&mut self)->(bool,Vec<String>){let t=Instant::now()+Duration::from_secs(14);loop{if let Some(s)=self.child.try_wait().unwrap(){let out=self.lines.iter().collect();return(s.success(),out)}assert!(Instant::now()<t);std::thread::sleep(Duration::from_millis(10));}}}
fn address(l:String)->SocketAddr{let s=l.strip_prefix("LISTEN ").unwrap().parse::<SocketAddr>().unwrap();assert!(s.ip().is_loopback());assert!(s.port()>0);s}
fn ping(address:SocketAddr)->String{let mut c=TcpStream::connect_timeout(&address,Duration::from_secs(2)).unwrap();c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();c.write_all(b"ping").unwrap();let mut result=String::new();c.read_to_string(&mut result).unwrap();result.trim().to_owned()}
fn main(){let a:Vec<_>=std::env::args().skip(1).collect();let(sup,fixture,digest)=(PathBuf::from(&a[0]),PathBuf::from(&a[1]),a[2].as_str());
 let mut j=spawn(&sup,&fixture,digest,"clean",2);let address=address(j.line());let first=j.line();assert!(first.starts_with("EPOCH READY 1 "));let a=ping(address);assert_eq!(j.line(),"EPOCH DONE 1");
 // The second epoch must execute the pinned sealed bytes, not reopen the pathname.
 let moved=fixture.with_extension("moved");assert!(!moved.exists());std::fs::rename(&fixture,&moved).unwrap();
 let second=j.line();assert!(second.starts_with("EPOCH READY 2 "));let b=ping(address);std::fs::rename(&moved,&fixture).unwrap();assert_eq!(j.line(),"EPOCH DONE 2");assert_eq!(j.end(),(true,vec![]));
 let (pid1,ino1)=a.split_once(' ').unwrap();let(pid2,ino2)=b.split_once(' ').unwrap();assert_ne!(pid1,pid2);assert_eq!(ino1,ino2);assert!(ino1.starts_with("socket:["));assert_eq!(pid1,first.split_whitespace().last().unwrap());assert_eq!(pid2,second.split_whitespace().last().unwrap());
 for mode in ["wrong","missing","extra","nonzero","startupfail"]{let mut x=spawn(&sup,&fixture,digest,mode,3);let _=address.clone();let (ok,logs)=x.end();assert!(!ok,"{mode}");assert!(logs.iter().filter(|x|x.starts_with("EPOCH READY")).count()<=1);assert!(!logs.iter().any(|x|x.contains("DONE")||x.starts_with("EPOCH READY 2")));}
 let mut x=spawn(&sup,&fixture,digest,"killed",3);let addr=super_address(&x);assert!(x.line().starts_with("EPOCH READY 1"));let mut socket=TcpStream::connect_timeout(&addr,Duration::from_secs(2)).unwrap();socket.write_all(b"ping").unwrap();let (ok,lines)=x.end();assert!(!ok);assert!(lines.is_empty());
 let mut x=spawn(&sup,&fixture,digest,"hold",3);let _=x.line();assert!(x.line().starts_with("EPOCH READY 1"));unsafe{assert_eq!(kill(x.child.id() as i32,15),0)}let (ok,lines)=x.end();assert!(ok);assert!(lines.is_empty());
 let mut x=spawn(&sup,&fixture,&"0".repeat(64),"clean",1);assert_eq!(x.end(),(false,vec![]));
 // Exact SHA remains mandatory even for a root-owned immutable file.
 let link=fixture.with_extension("link");std::os::unix::fs::symlink(&fixture,&link).unwrap();let mut x=spawn(&sup,&link,digest,"clean",1);assert_eq!(x.end(),(false,vec![]));std::fs::remove_file(link).unwrap();
 let hard=fixture.with_extension("hard");std::fs::hard_link(&fixture,&hard).unwrap();let mut x=spawn(&sup,&hard,digest,"clean",1);assert_eq!(x.end(),(false,vec![]));std::fs::remove_file(hard).unwrap();
 use std::os::unix::fs::PermissionsExt;let perms=std::fs::metadata(&fixture).unwrap().permissions();std::fs::set_permissions(&fixture,std::fs::Permissions::from_mode(0o775)).unwrap();let mut x=spawn(&sup,&fixture,digest,"clean",1);assert_eq!(x.end(),(false,vec![]));std::fs::set_permissions(&fixture,perms).unwrap();
 println!("{{\"clean_epochs\":2,\"stable_socket_inode\":true,\"different_child_pids\":true,\"path_replaced_between_epochs\":true,\"no_retry_bad_frames\":3,\"no_retry_nonzero_or_cold_refusal\":2,\"no_retry_sigkill_after_request\":true,\"operator_stop\":true,\"reject_bad_pin_symlink_hardlink_writable\":true,\"fixture_only\":true}}");
}
fn super_address(x:&Job)->SocketAddr{address(x.line())}
