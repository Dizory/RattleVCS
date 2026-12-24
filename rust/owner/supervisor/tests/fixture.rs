// SPDX-License-Identifier: MIT
//! Standalone QA-only child. Never used as the production owner service.
use std::{io::{self,Read,Write},net::{Ipv4Addr,TcpListener},os::{fd::FromRawFd,unix::net::UnixStream},time::Duration};
#[repr(C)]struct UCred{pid:i32,uid:u32,gid:u32}
extern "C"{fn fcntl(fd:i32,cmd:i32,...)->i32;fn getppid()->i32;fn geteuid()->u32;fn getegid()->u32;fn getsockopt(fd:i32,level:i32,name:i32,out:*mut std::ffi::c_void,len:*mut u32)->i32;fn kill(pid:i32,sig:i32)->i32;}
fn main()->io::Result<()>{let opts:Vec<_>=std::env::args().skip(1).collect();let find=|s:&str|opts.chunks_exact(2).find(|c|c[0]==s).map(|p|p[1].as_str()).unwrap_or("");assert_eq!(find("--supervised-epoch"),"1");
 let mode=find("--slug");let port=find("--port").parse::<u16>().unwrap();assert!(port>0);assert!(std::env::vars().next().is_none());
 let mut cred=UCred{pid:0,uid:0,gid:0};let mut n=12;
 unsafe{assert_eq!(fcntl(198,2,1),0);assert_eq!(fcntl(199,2,1),0);assert_eq!(getsockopt(199,1,17,(&mut cred as *mut UCred).cast(),&mut n),0);assert_eq!(cred.pid,getppid());assert_eq!(cred.uid,geteuid());assert_eq!(cred.gid,getegid());}
 let listener=unsafe{TcpListener::from_raw_fd(198)};assert_eq!(listener.local_addr()?,std::net::SocketAddr::from((Ipv4Addr::LOCALHOST,port)));listener.set_nonblocking(false)?;
 let mut channel=unsafe{UnixStream::from_raw_fd(199)};channel.set_read_timeout(Some(Duration::from_secs(2)))?;let mut nonce=[0u8;36];channel.read_exact(&mut nonce)?;assert_eq!(&nonce[..4],b"RVE1");
 if mode=="startupfail"{std::process::exit(7)}
 nonce[..4].copy_from_slice(b"RVR1");channel.write_all(&nonce)?;
 if mode=="wrong"{nonce[4]^=1;nonce[..4].copy_from_slice(b"RVD1");channel.write_all(&nonce)?;return Ok(())}
 if mode=="missing"{return Ok(())}
 if mode=="extra"{nonce[..4].copy_from_slice(b"RVD1");channel.write_all(&nonce)?;channel.write_all(b"X")?;return Ok(())}
 if mode=="nonzero"{nonce[..4].copy_from_slice(b"RVD1");channel.write_all(&nonce)?;std::process::exit(7)}
 if mode=="hold"{std::thread::sleep(Duration::from_secs(90));return Ok(())}
 let (mut client,_)=listener.accept()?;client.set_read_timeout(Some(Duration::from_secs(2)))?;let mut ping=[0u8;4];client.read_exact(&mut ping)?;assert_eq!(&ping,b"ping");
 if mode=="killed"{unsafe{kill(std::process::id() as i32,9)};unreachable!()}
 let inode=std::fs::read_link("/proc/self/fd/198")?;writeln!(client,"{} {}",std::process::id(),inode.display())?;client.flush()?;drop((client,listener));
 nonce[..4].copy_from_slice(b"RVD1");channel.write_all(&nonce)?;drop(channel);Ok(())
}
