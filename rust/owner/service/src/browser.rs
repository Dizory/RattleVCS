// SPDX-License-Identifier: MIT
//! Pinned browser as a borrowed lane under the already-admitted owner.
//! Accepted TCP fds cross a private UnixDatagram pair; the browser retains
//! its original parser, Host/Origin/cookie/CSRF checks and response bytes.
#[path="../../../browser/src/owned_fd.rs"]mod fd;
#[path="../../../browser/src/merge_issue_grant.rs"]mod grant;
#[path="../../../browser/src/external_trust.rs"]mod external_trust;
use rv_owner_bridge::pin::Program;
use rv_owner_custody::{browser_pr,Admission};
use rv_owner_pr::{Effect,EffectSink};
use crate::service::RefCache;
use std::{fs::File,io::{self},net::TcpStream,os::{fd::AsRawFd,unix::fs::MetadataExt,unix::{net::{UnixStream,UnixDatagram},process::CommandExt}},path::Path,process::{Child,Stdio},sync::Arc,time::{Instant,Duration}};
unsafe extern "C"{fn fcntl(fd:i32,cmd:i32,...)->i32;}
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"owner browser unavailable; inspect before retrying writes")}
pub fn route(path:&str,post:bool)->bool{fd::lane(path,if post{"POST"}else{"GET"}).is_some()}
pub fn repository_creation(path:&str,post:bool)->bool{fd::repository_creation(path,post)}
pub struct MergePolicy<'a>{pub trust:&'a Path,pub pack_pin:[u8;32],pub open:bool,pub merge_commit:bool,pub expected:&'a File,pub cache:Arc<RefCache>}
struct RegisteredPr{proof:grant::Evidence,merge_commit:bool,pin:[u8;32],cache:Arc<RefCache>}
enum Operation{Open,Merge,MergeCommit,Squash,Source(browser_pr::SourceAction)}
pub struct BrowserLife{child:Child,life:UnixStream,channel:UnixDatagram,_old:File,_copy:File,claim:Arc<Admission>,pr:Option<RegisteredPr>,live_repositories:bool}
impl BrowserLife{
 pub fn start_with_merge(claim:&Arc<Admission>,members:&[Arc<Admission>],trust:&Path,program:Program,host:&str,mcp_mask:u16,api_mask:u16,merge:Option<MergePolicy<'_>>,live_repositories:bool,ssh_port:Option<u16>,until:Instant)->io::Result<Self>{
  let api_mask=if api_mask!=0{api_mask|rv_mcp_gateway::rest_read::SCOPES}else{0};
  // The service's ordinary roster is already frozen. Derive peer witnesses
  // from real admissions, never from HTTP paths or user-supplied grants.
  if members.len()>=rv_owner_custody::repository_limits::repository_capacity(live_repositories){return Err(bad())}
  let mut peers=Vec::new();
  for peer in members{
   let gate=peer.enter()?;
   if peer.slug()==claim.slug()||peer.source_forge_path()!=claim.source_forge_path()||peer.copy_forge_path()!=claim.copy_forge_path()||
      peer.roster_boot_selector(&gate)?.member!=rv_owner_custody::RosterMember::CopyBorn{return Err(bad())}
   let m=std::fs::symlink_metadata(peer.repo_path())?;
   if !m.is_dir(){return Err(bad())}
   let reg=std::str::from_utf8(peer.registration()).map_err(|_|bad())?;
   peers.push(format!("read:{reg}:{}:{}",m.dev(),m.ino()));
   peer.roster_boot_selector(&gate)?;
  }
  if !trust.is_absolute()||trust.canonicalize()?!=trust||!grant::masks(mcp_mask,api_mask,merge.is_some()){return Err(bad())}
  let separated=trust==Path::new(external_trust::TRUST);
  if separated&&!live_repositories&&!members.is_empty(){return Err(bad())}
  let(old,copy,side,values,merge_proof,external)={let g=claim.enter()?;let(old,copy,side,values)=claim.catalogue_browser_bundle(&g)?;
   let external=if separated{
    let (control,values)=claim.catalogue_browser_control_witness(&g)?;
    if control!=Path::new(external_trust::CONTROL){return Err(bad())}
    Some(external_trust::External::observe(external_trust::Witness{dev:values[0],ino:values[1],mid:values[2]}).ok_or_else(bad)?)
   }else{None};
   let proof=merge.as_ref().and_then(|m|{
    let pack=m.pack_pin.iter().map(|n|format!("{n:02x}")).collect::<String>();
    let p=grant::Evidence::open(trust,m.trust,claim.slug(),claim.registration(),&pack,m.open).ok()?;
    if !p.matches_pr(m.expected){return None}let fingerprint=p.fingerprint().ok()?;
    Some((m.trust.to_owned(),pack,m.open,fingerprint,p))
   });(old,copy,side,values,proof,external)};
  // Old grant stays unchanged if either extra protected marker or the live
  // exact PR grant does not match the operator's earlier admitted witness.
  let mcp_mask=if merge_proof.is_some(){mcp_mask}else{mcp_mask&grant::OLD_MASK};
  if !grant::masks(mcp_mask,api_mask,merge_proof.is_some()){return Err(bad())}
  let(life,peer)=UnixStream::pair()?;let(channel,child_channel)=UnixDatagram::pair()?;
  let keep=[child_channel.as_raw_fd(),old.as_raw_fd(),copy.as_raw_fd(),peer.as_raw_fd()];
  let mut cmd=program.command()?;
  let merge_commit=merge.as_ref().is_some_and(|m|m.open&&m.merge_commit);
  let mode=match(external.is_some(),merge_proof.is_some()){
   (true,true) if merge_commit=>"--borrow-owner-service-catalogue-fd-external-pr-merge-v2",
   (false,true) if merge_commit=>"--borrow-owner-service-catalogue-fd-pr-merge-v2",
   (true,true)=>"--borrow-owner-service-catalogue-fd-external-pr-merge-v1",
   (true,false)=>"--borrow-owner-service-catalogue-fd-external-v1",
   (false,true)=>"--borrow-owner-service-catalogue-fd-pr-merge-v1",
   (false,false)=>"--borrow-owner-service-catalogue-fd-v1"};
  cmd.env_clear().current_dir(trust).arg(mode).arg(claim.slug()).arg(host).arg(keep[0].to_string());
  if let Some(port)=ssh_port{cmd.env("RV_BROWSER_SSH_PORT",port.to_string());}
  if let Some(e)=external{e.live().ok_or_else(bad)?;cmd.args(e.args());}
  if let Some((pr,pack,open,fingerprint,proof))=&merge_proof{
   if !proof.live(){return Err(bad())}
   cmd.arg(pr).arg(pack).arg(if *open{"1"}else{"0"}).arg(fingerprint);
  }
  cmd.args(keep[1..].iter().map(|n|n.to_string())).arg(side).args(values.map(|n|n.to_string()));
  if live_repositories{cmd.arg("catalogue:live");}
  cmd.arg(format!("{}:{mcp_mask}:{api_mask}",claim.slug())).args(peers)
   .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
  unsafe{cmd.pre_exec(move||{for f in keep{if fcntl(f,2,0i32)<0{return Err(io::Error::last_os_error())}}Ok(())});}
  let pr=merge_proof.zip(merge).map(|((_,_,_,_,proof),m)|RegisteredPr{proof,merge_commit,pin:m.pack_pin,cache:m.cache});
  let child=cmd.spawn()?;drop((peer,child_channel));let mut this=Self{child,life,channel,_old:old,_copy:copy,claim:claim.clone(),pr,live_repositories};
  let remaining=until.checked_duration_since(Instant::now()).ok_or_else(bad)?.min(Duration::from_secs(8));
  this.channel.set_read_timeout(Some(remaining))?;this.channel.set_write_timeout(Some(Duration::from_secs(2)))?;
  let mut ack=[0;5];let n=this.channel.recv(&mut ack)?;
  if n!=4||&ack[..4]!=b"RVB1"||!this.alive(){return Err(bad())}
  Ok(this)
 }
 pub fn alive(&mut self)->bool{matches!(self.child.try_wait(),Ok(None))&&self.claim.verify().is_ok()}
 pub fn creates_repositories(&self)->bool{self.live_repositories}
 fn transaction(&self,op:Operation,bytes:&[u8])->browser_pr::Outcome{
  use browser_pr::Outcome;
  let Some(RegisteredPr{proof,merge_commit,pin,cache})=&self.pr else{return Outcome::Denied};
  let live=||match op{Operation::Open=>proof.permits_open(),Operation::Merge=>proof.permits_merge(),
   Operation::MergeCommit|Operation::Squash|Operation::Source(_)=>*merge_commit&&proof.permits_open()&&proof.permits_merge()};
  if !live(){return Outcome::Denied}
  let Ok(gate)=self.claim.enter() else{return Outcome::Busy};
  let until=Instant::now()+Duration::from_secs(8);
  let result=match op{
   Operation::Open=>rv_owner_custody::open_browser_pr(&self.claim,&gate,bytes,*pin,&live,until),
   Operation::MergeCommit=>rv_owner_custody::merge_commit_browser_pr(&self.claim,&gate,bytes,*pin,&live,until,
     |branch,expected_before,new|cache.under_gate(Effect::RefLanded{branch,expected_before,new},&gate)),
   Operation::Squash=>rv_owner_custody::squash_browser_pr(&self.claim,&gate,bytes,*pin,&live,until,
       |branch,expected_before,new|cache.under_gate(Effect::RefLanded{branch,expected_before,new},&gate)),
   Operation::Source(action)=>rv_owner_custody::change_browser_pr_source(&self.claim,&gate,action,bytes,*pin,&live,until,
     |branch,expected_before,new|cache.under_gate(Effect::RefLanded{branch,expected_before,new},&gate)),
   Operation::Merge=>rv_owner_custody::merge_browser_pr(&self.claim,&gate,bytes,*pin,&||*merge_commit&&proof.permits_open(),&live,until,
     |branch,expected_before,new|cache.under_gate(Effect::RefLanded{branch,expected_before,new},&gate)),
  };
  if result==Outcome::Uncertain{cache.under_gate(Effect::PublicationUncertain,&gate);}
  result
 }
 pub fn serve(&mut self,stream:TcpStream,path:&str,post:bool,git:&crate::http::Smart,roster:&crate::multi::Roster)->io::Result<Option<String>>{
  if !self.alive(){return Err(bad())}
  // No fallback HTTP reply after handing over the fd: the browser might
  // already have committed a POST or sent a partial one-time credential.
  self.channel.set_read_timeout(Some(Duration::from_secs(20)))?;
  fd::send_stream(&self.channel,&stream)?;drop(stream);
  let mut ack=[0;{let edit=rv_owner_custody::browser_edit::LIMIT;
   if edit>browser_pr::RESOLVE_LIMIT{edit+1}else{browser_pr::RESOLVE_LIMIT+1}}];
  let n=self.channel.recv(&mut ack)?;
  if self.live_repositories&&repository_creation(path,post){
   if let Some(slug)=ack[..n].strip_prefix(b"C").and_then(|b|std::str::from_utf8(b).ok()).filter(|s|fd::slug(s)&&*s!=self.claim.slug()){
    // The pinned browser has durably published the member. The old claim's
    // exact roster no longer matches. Stop before any further admission.
    return Ok(Some(slug.to_owned()))
   }
   if &ack[..n]!=b"D"{return Err(bad())}
  }
  if post && path=="/branches" && self.live_repositories && &ack[..n]!=b"D"{
   use rv_owner_custody::browser_branch::{Create,Outcome};
   if !self.alive()||n>rv_owner_custody::browser_branch::LIMIT{return Err(bad())}
   let out=Create::decode(&ack[..n]).and_then(|request|{
    let member=roster.select_named(git,request.slug)?;
    Some(member.create_browser_branch(&request))
   }).unwrap_or(Outcome::Denied);
   return self.finish_graph_request(out,&mut ack)
  }
  if let Some(name)=fd::branch_delete(path).filter(|_|post&&&ack[..n]!=b"D"){
   use rv_owner_custody::browser_branch::{Delete,DeleteOutcome};
   if !self.alive()||n>rv_owner_custody::browser_branch::LIMIT{return Err(bad())}
   let out=Delete::decode(&ack[..n]).filter(|r|r.slug==name).and_then(|request|{
    if name!=self.claim.slug()&&!self.live_repositories{return None}
    let member=roster.select_named(git,name)?;
    Some(member.delete_browser_branch(&request))
   }).unwrap_or(DeleteOutcome::Denied);
   ack.fill(0);
   let reply=out.encode();
   if self.channel.send(&reply)?!=reply.len()||self.channel.recv(&mut ack)?!=1||ack[0]!=b'D'
    ||out==DeleteOutcome::Uncertain||!self.alive(){return Err(bad())}
   return Ok(None)
  }
  if post && self.live_repositories && &ack[..n]!=b"D"{
   if let Some(name)=fd::editor_source(path){
    use rv_owner_custody::{browser_branch::Outcome,browser_edit::Edit};
    if !self.alive()||n>rv_owner_custody::browser_edit::LIMIT{return Err(bad())}
    let out=Edit::decode(&ack[..n]).filter(|request|request.slug==name).and_then(|request|{
     let member=roster.select_named(git,name)?;
     Some(member.edit_browser_file(&request))
    }).unwrap_or(Outcome::Denied);
    return self.finish_graph_request(out,&mut ack)
   }
   if let Some((name,template))=fd::repository_copy(path){
    use rv_owner_custody::{browser_branch::Outcome,browser_fork::{Copy,CopyKind}};
    if !self.alive()||n>rv_owner_custody::browser_fork::LIMIT{return Err(bad())}
    let kind=if template{CopyKind::Template}else{CopyKind::Fork};
    let out=Copy::decode(kind,&ack[..n]).filter(|request|request.source==name).and_then(|request|{
     let source=roster.select_named(git,name)?;
     let target=roster.select_named(git,request.target)?;
     Some(target.initialize_browser_repository(source,&request))
    }).unwrap_or(Outcome::Denied);
    return self.finish_graph_request(out,&mut ack)
   }
   if let Some((name,review))=fd::fork_transfer(path){
    use rv_owner_custody::{browser_branch::Outcome,browser_fork::{Action,Transfer}};
    if !self.alive()||n>rv_owner_custody::browser_fork::TRANSFER_LIMIT{return Err(bad())}
    let action=if review{Action::Review}else{Action::Sync};
    let out=Transfer::decode(&ack[..n]).filter(|r|r.fork==name&&r.action==action).and_then(|request|{
     if review&&!(request.parent==self.claim.slug()&&self.pr.as_ref().is_some_and(|p|p.proof.permits_open())){return None}
     let parent=roster.select_named(git,request.parent)?;
     let fork=roster.select_named(git,name)?;
     Some(crate::http::Smart::browser_fork_transfer(parent,fork,&request))
    }).unwrap_or(Outcome::Denied);
    return self.finish_graph_request(out,&mut ack)
   }
  }
  if &ack[..n]!=b"D"{
   // Only the exact primary-repo POST may ask for one PR transaction.
   // A parser/CSRF rejection returns the ordinary completion ACK directly.
   if !post||n>browser_pr::RESOLVE_LIMIT||!self.alive(){return Err(bad())}
   let op=match path.strip_prefix(&format!("/r/{}/pulls/",self.claim.slug())){
    Some("create")=>Operation::Open,
    Some("merge")=>Operation::Merge,
    Some("merge-commit")=>Operation::MergeCommit,
    Some("squash")=>Operation::Squash,
    Some("resolve")=>Operation::Source(browser_pr::SourceAction::Resolve),
    Some("update-branch")=>Operation::Source(browser_pr::SourceAction::Update),
    _=>return Err(bad()),
   };
   if n>browser_pr::LIMIT&&!matches!(op,Operation::Source(browser_pr::SourceAction::Resolve)){return Err(bad())}
   let out=self.transaction(op,&ack[..n]);
   ack.fill(0);
   let reply=out.encode();
   if self.channel.send(&reply)?!=reply.len()||self.channel.recv(&mut ack)?!=1||ack[0]!=b'D'{return Err(bad())}
   // Stop admitting new work after uncertain durability. Never retry.
   if out==browser_pr::Outcome::Uncertain{return Err(bad())}
  }
  if !self.alive(){return Err(bad())}Ok(None)
 }
 fn finish_graph_request(&mut self,out:rv_owner_custody::browser_branch::Outcome,ack:&mut [u8])->io::Result<Option<String>>{
  ack.fill(0);
  let reply=out.encode();
  if self.channel.send(&reply)?!=reply.len()||self.channel.recv(ack)?!=1||ack[0]!=b'D'
    ||out==rv_owner_custody::browser_branch::Outcome::Uncertain||!self.alive(){
   return Err(bad())
  }
  Ok(None)
 }
}
impl Drop for BrowserLife{fn drop(&mut self){let _=self.life.shutdown(std::net::Shutdown::Both);let stop=Instant::now()+Duration::from_secs(3);while matches!(self.child.try_wait(),Ok(None))&&Instant::now()<stop{std::thread::sleep(Duration::from_millis(5));}if matches!(self.child.try_wait(),Ok(None)){let _=self.child.kill();let _=self.child.wait();}}}
