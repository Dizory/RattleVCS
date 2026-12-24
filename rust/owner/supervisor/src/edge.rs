// SPDX-License-Identifier: MIT
//! Optional pinned private edge; no public bind or credential parameter.
//! It lives only as long as this supervisor. No automatic replay.
use crate::{invalid,hex,linux,pin,Running,log};
use std::{collections::BTreeMap,io::{self,Read},net::{Ipv4Addr,SocketAddrV4},os::{fd::AsRawFd,unix::process::CommandExt},path::PathBuf,process::Stdio,time::{Duration,Instant}};
pub const NAMES:&[&str]=&["--edge","--edge-sha","--edge-bind","--edge-peer","--edge-spool"];
pub struct Config{program:PathBuf,digest:[u8;32],bind:SocketAddrV4,peer:Ipv4Addr,spool:PathBuf,mcp:PathBuf,browser:PathBuf,host:String}
impl Config{
 pub fn parse(args:BTreeMap<String,String>,opts:&[String])->io::Result<Option<Self>>{
  if args.is_empty(){return Ok(None)}
  if args.len()!=NAMES.len(){return Err(invalid())}
  let get=|k:&str|args.get(k).cloned().ok_or_else(invalid);
  let val=|k:&str|opts.chunks_exact(2).find(|kv|kv[0]==k).map(|kv|kv[1].as_str()).ok_or_else(invalid);
  let host=val("--mcp-authority")?.to_owned();
  let browser=match val("--browser-authority"){Ok(v) if v==host=>PathBuf::from(val("--browser-trust")?),Ok(_)=>return Err(invalid()),Err(_)=>PathBuf::from(val("--reader-trust")?)};
  let c=Self{program:get("--edge")?.into(),digest:hex(&get("--edge-sha")?)?,bind:get("--edge-bind")?.parse().map_err(|_|invalid())?,
   peer:get("--edge-peer")?.parse().map_err(|_|invalid())?,spool:get("--edge-spool")?.into(),mcp:PathBuf::from(val("--reader-trust")?).join(".rv-edge-key"),
   browser:browser.join(".rv-edge-key"),host};
  if !c.program.is_absolute()||!c.spool.is_absolute()||(!c.bind.ip().is_loopback()&&!c.bind.ip().is_private())||(!c.peer.is_loopback()&&!c.peer.is_private()){return Err(invalid())}
  if let Ok(lfs_host)=val("--lfs-public-host"){
   let port=val("--lfs-public-port")?;let authority=if port=="443"{lfs_host.into()}else{format!("{lfs_host}:{port}")};if authority!=c.host{return Err(invalid())}
  }
  Ok(Some(c))
 }
 pub fn start(&self,port:u16)->io::Result<Running>{
  let p=pin::Pinned::new(&self.program,self.digest)?;
  let mut cmd=p.command()?;let parent=linux::pid();
  cmd.env_clear().arg("--bind").arg(self.bind.to_string()).arg("--trusted-peer").arg(self.peer.to_string())
    .arg("--owner").arg(format!("127.0.0.1:{port}")).arg("--host").arg(&self.host)
    .arg("--mcp-key").arg(&self.mcp).arg("--browser-key").arg(&self.browser).arg("--spool").arg(&self.spool)
    .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
  unsafe{cmd.pre_exec(move||linux::child_group(parent));}
  let mut child=Running(Some(cmd.spawn()?));let mut stdout=child.0.as_mut().ok_or_else(invalid)?.stdout.take().ok_or_else(invalid)?;
  linux::nonblocking(stdout.as_raw_fd())?;
  let deadline=Instant::now()+Duration::from_secs(8);let mut data=Vec::new();
  while Instant::now()<deadline{
   if linux::stopped()||linux::exited(child.id())?{return Err(invalid())}
   let mut b=[0u8;128];match stdout.read(&mut b){
    Ok(0)=>return Err(invalid()),Ok(n)=>{data.extend_from_slice(&b[..n]);if data.len()>128{return Err(invalid())}
     if data.ends_with(b"\n"){let line=std::str::from_utf8(&data).map_err(|_|invalid())?;
      let got=line.strip_prefix("LISTEN ").and_then(|v|v.strip_suffix('\n')).and_then(|v|v.parse::<SocketAddrV4>().ok()).ok_or_else(invalid)?;
      if got.ip()!=self.bind.ip()||got.port()==0||(self.bind.port()!=0&&got.port()!=self.bind.port()){return Err(invalid())}
      log(&format!("EDGE {got}"))?;return Ok(child)
     }},Err(e) if e.kind()==io::ErrorKind::WouldBlock||e.kind()==io::ErrorKind::Interrupted=>{},Err(e)=>return Err(e)
   }std::thread::sleep(Duration::from_millis(10))
  }Err(invalid())
 }
}
