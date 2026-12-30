// SPDX-License-Identifier: MIT
//! Native Rust-only process custody. The native child authenticates each RPC afresh.
#[allow(dead_code)]
#[path="../../../authority_policy.rs"] mod authority_policy;
use crate::{guest::{self,Guest},linux};
use rv_owner_custody::{Admission,PublishGate,RosterMember,RosterSelector};
use std::{fs::File,io,os::{fd::AsRawFd,unix::{fs::{MetadataExt},net::UnixStream,process::CommandExt}},path::{Path,PathBuf},time::Instant};

unsafe extern "C"{fn fcntl(fd:i32,cmd:i32,...)->i32;}
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"registered roster collaboration refused")}
type Rows=[(&'static str,usize);3];
const INPUTS:Rows=[(".rv-roster-write-v1",240),(".rv-collab-rw-enrollment",8192),(".rv-edge-key",65)];
fn snapshot(path:&Path)->io::Result<(File,Vec<(Vec<u8>,linux::Witness)>)>{
 let d=linux::repo_root(path)?;
 let mount=linux::mount(&d)?;
 linux::private_directory(&d,mount)?;
 let dev=linux::device(&d)?;
 let mut out=Vec::new();
 for (name,cap) in INPUTS{
  let f=linux::observed_leaf(&d,name,dev)?;
  let m=f.metadata()?;
  if linux::mount(&f)?!=mount||!m.is_file()||m.mode()&0o7777!=0o600||m.nlink()!=1||m.uid()!=d.metadata()?.uid()||m.gid()!=d.metadata()?.gid(){return Err(bad());}
  out.push(linux::read_observed(&f,cap)?);
 }
 Ok((d,out))
}
pub struct Lane{guest:Guest,authority:String,cwd:PathBuf,dir:File,files:Vec<(Vec<u8>,linux::Witness)>,selected:RosterSelector}
impl Lane{
 pub fn open(claim:&Admission,g:&PublishGate<'_>,cwd:&Path,exe:Guest,authority:&str,write_mask:i64,api_mask:i64,rest_profile:bool,extended:bool,stop:Instant)->io::Result<Self>{
  if !authority_policy::worker(authority)||
    cwd.canonicalize()?!=cwd{return Err(bad());}
  let (dir,files)=snapshot(cwd)?;
  let selected=claim.roster_boot_selector(g)?;
  let kind=match selected.member{RosterMember::PairedAnchor=>"paired-anchor",RosterMember::CopyBorn=>"copy-born"};
  let reg=std::str::from_utf8(claim.registration()).map_err(|_|bad())?;
  let expected=if extended && !rest_profile{return Err(bad())}else if extended{format!("RATTLE-RUST-COLLAB-WRITER-V1\n{kind}\n{reg}\n{write_mask}\n{api_mask}\n")}else if rest_profile{format!("RATTLE-OWNER-REST-WRITER-V3\n{kind}\n{reg}\n{write_mask}\n{api_mask}\n")}
               else{format!("RATTLE-OWNER-SCOPED-WRITER-V2\n{kind}\n{reg}\n{write_mask}\n")};
  if write_mask|api_mask==0||write_mask&!rv_owner_custody::OWNER_WRITE!=0||
     api_mask&!rv_owner_custody::API_WRITE!=0||files[0].0!=expected.as_bytes(){return Err(bad());}
  let lane=Self{guest:exe,authority:authority.to_owned(),cwd:cwd.to_owned(),dir,files,selected};
  let (code,body)=lane.exchange(claim,g,b"RWC1B",stop)?;
  if code!=202||!body.is_empty(){return Err(bad());}
  Ok(lane)
 }
 fn still(&self,claim:&Admission,g:&PublishGate<'_>)->io::Result<()>{
  let (d,files)=snapshot(&self.cwd)?;
  if linux::mount(&self.dir)?!=linux::mount(&d)?||self.dir.metadata()?.ino()!=d.metadata()?.ino()||
    linux::device(&self.dir)?!=linux::device(&d)?||files!=self.files||
    claim.roster_boot_selector(g)?!=self.selected{return Err(bad());}
  Ok(())
 }
 pub fn call(&self,claim:&Admission,token:&[u8],raw:&[u8],stop:Instant)->io::Result<(u16,Vec<u8>)>{
  if token.len()!=51||!token.starts_with(b"rva_mcp_")||!token[8..].iter().all(|c|c.is_ascii_alphanumeric()||b"_-".contains(c))||
       raw.is_empty()||raw.len()>8192{return Err(bad());}
  let g=claim.enter()?;
  let mut input=Vec::with_capacity(56+raw.len());
  input.extend_from_slice(b"RWC1M");input.extend_from_slice(token);input.extend_from_slice(raw);
  let out=self.exchange(claim,&g,&input,stop);
  input.fill(0);
  out
 }
 pub fn api(&self,claim:&Admission,token:&[u8],op:u8,raw:&[u8],stop:Instant)->io::Result<(u16,Vec<u8>)>{
  if token.len()!=51||!token.starts_with(b"rva_api_")||!token[8..].iter().all(|c|c.is_ascii_alphanumeric()||b"_-".contains(c))||
       !(1..=15).contains(&op)||raw.is_empty()||raw.len()>32768{return Err(bad());}
  let g=claim.enter()?;
  match rv_owner_custody::repository_archived(claim){
   Some(true) if !matches!(op,11|14)=>{
    use rv_owner_custody::{transport_pr_principal,PrAudience};
    let response=match transport_pr_principal(claim,token,PrAudience::Api,stop){
     Some(Some(_))=>(403,br#"{"error":"repository archived"}"#.to_vec()),
     Some(None)=>(401,br#"{"error":"authentication required"}"#.to_vec()),
     None=>return Err(bad()),
    };
    return Ok(response);
   }
   Some(_)=>{},
   None=>return Err(bad()),
  }
  let mut input=Vec::with_capacity(57+raw.len());
  input.extend_from_slice(b"RWC2A");input.push(op);input.extend_from_slice(token);input.extend_from_slice(raw);
  let out=self.exchange(claim,&g,&input,stop);
  input.fill(0);out
 }
 fn exchange(&self,claim:&Admission,g:&PublishGate<'_>,input:&[u8],stop:Instant)->io::Result<(u16,Vec<u8>)>{
  self.still(claim,g)?;
  let (old,copy,lock,path,values,nonce)=claim.roster_write_bundle(g)?;
  let (owner,peer)=UnixStream::pair()?;
  let keep=[old.as_raw_fd(),copy.as_raw_fd(),peer.as_raw_fd(),lock.as_raw_fd()];
  let mut cmd=self.guest.command()?;
  cmd.env_clear().arg("--owned-roster-collab-v1").arg(claim.slug()).arg(&self.authority).arg(nonce)
    .arg(keep[0].to_string()).arg(keep[1].to_string()).arg(keep[2].to_string()).arg(path)
    .args(values.map(|n|n.to_string())).arg(keep[3].to_string()).arg(match self.selected.member{
     RosterMember::PairedAnchor=>"paired-anchor",RosterMember::CopyBorn=>"copy-born",
    });
  unsafe{cmd.pre_exec(move||{for fd in keep{if fcntl(fd,2,0i32)<0{return Err(io::Error::last_os_error());}}Ok(())});}
  // Parent retains the exact same flock description and lifetime socket
  // until child has exited. Do not retry if child's result is uncertain.
  let mut reply=guest::run_exact_in(cmd,input,24584,stop,&self.cwd)?;
  drop((owner,peer,lock,old,copy));
  self.still(claim,g)?;
  if reply.len()<8||!reply.starts_with(b"RWC1"){return Err(bad());}
  let code=u16::from_be_bytes([reply[4],reply[5]]);
  let size=u16::from_be_bytes([reply[6],reply[7]]) as usize;
  if reply.len()!=8+size||!matches!(code,200|202|400|401|403|409|503)||(code==202)!=(size==0){return Err(bad());}
  let body=reply.split_off(8);
  if size>0&&(!body.starts_with(b"{")||!body.ends_with(b"}")||std::str::from_utf8(&body).is_err()){return Err(bad());}
  Ok((code,body))
 }
}
