// SPDX-License-Identifier: MIT
#![cfg(target_os="linux")]
mod epoch;mod linux;mod auth;mod guest;mod gitread;mod http;mod wire;mod wire_rules;mod push;mod refs;mod packed;mod kernel_core;mod service;mod browser;mod live_hook;mod multi;mod classic_shared;
mod ssh_broker;
#[allow(dead_code)]
#[path="../../../ssh_broker_wire.rs"] mod ssh_broker_wire;
#[allow(dead_code)]
#[path="../../../ssh_keys.rs"] mod ssh_keys;
#[allow(dead_code)]
#[path="../../../authority_policy.rs"] mod authority_policy;
use std::{collections::BTreeMap,io,path::{Path,PathBuf},sync::Arc,time::{Instant,Duration}};
use rv_owner_custody::{self as fence,NamedRecovery};
use rv_owner_bridge::{OwnerLanes,pin::Program};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidInput,"invalid owner service configuration")}
fn hex(value:&str)->io::Result<[u8;32]>{
 if value.len()!=64{return Err(bad())}
 let mut out=[0;32];for (i,p) in value.as_bytes().chunks_exact(2).enumerate(){
  let digit=|b|match b{b'0'..=b'9'=>Some(b-b'0'),b'a'..=b'f'=>Some(b-b'a'+10),_=>None};
  out[i]=digit(p[0]).ok_or_else(bad)?*16+digit(p[1]).ok_or_else(bad)?;
 }Ok(out)
}
fn config()->io::Result<BTreeMap<String,String>>{
 const NAMES:&[&str]=&["--source-forge","--forge-copy","--enrollment","--registry","--slug","--reader-trust","--reader-program","--reader-sha","--worker-authority","--mcp-authority","--port","--requests","--supervised-epoch","--verified-stop","--multi-repo","--live-repositories","--classic-large-read","--classic-large-write","--member-trust","--writer-trust","--writer-program","--writer-sha","--writer-mask","--api-mask","--pr-trust","--pr-open","--pr-merge","--browser-merge-commit","--lfs-original","--lfs-copy","--lfs-enrollment","--lfs-public-host","--lfs-public-port","--lfs-uploads","--browser-trust","--browser-program","--browser-sha","--browser-authority","--local-hook-trust","--local-hook-program","--local-hook-sha","--local-hook-register","--local-hook-roster","--local-hook-member"];
 let mut raw=std::env::args().skip(1);let mut out=BTreeMap::new();
 while let Some(k)=raw.next(){let v=raw.next().ok_or_else(bad)?;if !(NAMES.contains(&k.as_str())||k=="--ssh-port")||out.insert(k,v).is_some(){return Err(bad())}}
 Ok(out)
}
fn run()->io::Result<()>{
 let options=config()?;let get=|key:&str|options.get(key).map(|s|s.as_str()).ok_or_else(bad);
 let path=|key:&str|Ok::<PathBuf,io::Error>(Path::new(get(key)?).to_owned());
 // The public authority is operator-pinned independently of the local
 // worker's reserved .invalid pseudo-origin; all advertised public lanes
 // must agree before leases or child processes are opened.
 let public=get("--mcp-authority")?;
 let worker=get("--worker-authority")?;
 let lfs=match (options.get("--lfs-public-host"),options.get("--lfs-public-port")){
  (None,None)=>None,(Some(h),Some(p))=>Some((h.as_str(),p.as_str())),_=>return Err(bad())
 };
 if !authority_policy::tuple(public,options.get("--browser-authority").map(String::as_str),lfs)
    ||!authority_policy::canonical(worker)
    ||options.contains_key("--writer-trust")&&!authority_policy::worker(worker){return Err(bad())}
 let slug=get("--slug")?.to_owned();
 let count=options.get("--requests").map(|v|v.parse::<usize>().map_err(|_|bad())).transpose()?.unwrap_or(192);
 let port=options.get("--port").map(|v|v.parse::<u16>().map_err(|_|bad())).transpose()?.unwrap_or(0);
 if !(1..=192).contains(&count){return Err(bad())}
 let verified_stop=match options.get("--verified-stop").map(String::as_str){
  None=>false,Some("1") if options.get("--supervised-epoch").map(String::as_str)==Some("1")=>true,
  _=>return Err(bad())};
 let mut epoch=match options.get("--supervised-epoch").map(String::as_str){None=>None,Some("1")=>Some(epoch::Epoch::open(port,verified_stop)?),Some(_)=>return Err(bad())};
 let until=Instant::now()+Duration::from_secs(35);
 // The single owner obtains both exact cooperating leases once. All
 // subsequent lanes borrow the same Admission, never reopen a second owner.
 let live_repositories=match options.get("--live-repositories").map(String::as_str){
  None|Some("0")=>false,
  Some("1") if verified_stop&&options.contains_key("--browser-trust")&&!["--member-trust","--local-hook-trust","--local-hook-roster","--classic-large-read","--classic-large-write"].iter().any(|key|options.contains_key(*key))=>true,
  _=>return Err(bad()),
 };
 let multi_mode=live_repositories||match options.get("--multi-repo").map(String::as_str){None|Some("0")=>false,Some("1")=>true,Some(_)=>return Err(bad())};
 let classic_mode=match options.get("--classic-large-read").map(String::as_str){None|Some("0")=>false,Some("1") if multi_mode=>true,Some(_)=>return Err(bad())};
 let select=if live_repositories{fence::Admission::cold_registry_named_existing}else if multi_mode{fence::Admission::cold_registry_named}else{fence::Admission::cold_registry};
 let mut claims=select(&path("--source-forge")?,&path("--forge-copy")?,&path("--enrollment")?,&path("--registry")?,&slug,until)?;
 if claims.is_empty()||claims.len()>fence::repository_limits::repository_capacity(live_repositories)||(!multi_mode&&claims.len()!=1){return Err(bad())}
 let index=claims.iter().position(|c|c.slug()==slug&&!c.dynamic_new()).ok_or_else(bad)?;
 let claim=Arc::new(claims.remove(index));
 let mut memberships=BTreeMap::new();
 if live_repositories{
  for member in std::iter::once(claim.as_ref()).chain(&claims){
   let gate=member.enter_read()?;
   memberships.insert(member.slug().to_owned(),member.roster_read_selector(&gate)?.digest);
  }
 }
 let hook_single=options.contains_key("--local-hook-trust");
 let hook_roster=options.contains_key("--local-hook-roster");
 if hook_single&&hook_roster||hook_roster&&!multi_mode{return Err(bad())}
 let hook_config=if hook_single||hook_roster{
  // Preserve the private single-UID, loopback-only synthetic transport
  // gate. A public listener or caller-controlled target is not accepted.
  let uid=std::fs::read_to_string("/proc/self/uid_map")?;
  let rows=uid.lines().collect::<Vec<_>>();
  let net=std::fs::read_to_string("/proc/net/dev")?;
  let names=net.lines().filter_map(|line|line.split_once(':').map(|(n,_)|n.trim())).collect::<Vec<_>>();
  if rows.len()!=1||rows[0].split_whitespace().last()!=Some("1")||names!=["lo"]{return Err(bad())}
  let program=Program::from_operator(&path("--local-hook-program")?,hex(get("--local-hook-sha")?)?)?;
  let trusts=if hook_roster{
    live_hook::roster_trusts(&path("--local-hook-roster")?,&claim,&claims)?
  }else{
    vec![live_hook::BoundTrust::new(path("--local-hook-trust")?,slug.clone())?]
  };
  match get("--local-hook-register")?{
   "1"=>{
    if epoch.is_some(){return Err(bad())}
    let member=if hook_roster{get("--local-hook-member")?}else{
     if options.contains_key("--local-hook-member"){return Err(bad())}
     &slug
    };
    let trust=trusts.iter().find(|t|t.slug==member).ok_or_else(bad)?;
    let active=if member==claim.slug(){claim.as_ref()}else{
     claims.iter().find(|c|c.slug()==member).ok_or_else(bad)?
    };
    trust.verify()?;
    let id=live_hook::register::register(active,&program,&trust.path)?;
    trust.verify()?;
    println!("HOOK_REGISTERED {id}");return Ok(())
   },
   "0"=>{
    if options.contains_key("--local-hook-member"){return Err(bad())}
    Some((program,trusts))
   },
   _=>return Err(bad()),
  }
 }else{
  if ["--local-hook-program","--local-hook-sha","--local-hook-register","--local-hook-member"].iter().any(|k|options.contains_key(*k)){return Err(bad())}
  None
 };
 let repo=gitread::Source::new(claim.repo_path().to_owned(),&slug,claim.registration())?;
 let rv=guest::Guest;let wire=wire::NamedWire::new(guest::Guest);let incoming=push::Incoming;
 let anchored=repo.storage(until)?;let (object_root,_)=repo.objects()?;
 let packs=fence::PackedObjects::open(&object_root,until)?;let pin=packs.pin();
 packs.verify_live(&object_root,until)?;
 let gate=claim.enter()?;

 let known=match fence::reconcile_registered(&claim,&gate,until){NamedRecovery::Ready(map)=>map,_=>return Err(bad())};
 if multi_mode{claim.receipts_complete_publish(&gate,pin,until)?;}
 let snap=repo.capture(&rv,until).map_err(|_|bad())?;
 if snap.effective!=known{return Err(bad())}
 wire.advertise(&snap,false,until)?;
 let all=snap.tips.iter().copied().collect::<Vec<_>>();
 let cat=packed::Catalogue::load(&anchored,until)?;
 repo.pack(&all,&rv,&cat,until).map_err(|_|bad())?;
 if repo.storage(until)?.baseline!=anchored.baseline{return Err(bad())}
 drop((gate,cat,packs));
 let cache=Arc::new(service::RefCache::new(known));
 let mut roster=multi::Roster::open(multi_mode,classic_mode,options.get("--classic-large-write").map(String::as_str),claims,&claim,cache.halted.clone(),until)?;
 let trust=path("--reader-trust")?;
 let key=service::Key::from_trust(&trust)?;
 let reader_program=Program::from_operator(&path("--reader-program")?,hex(get("--reader-sha")?)?)?;
 let (reader,socket)=service::ReaderLife::start(&claim,&trust,reader_program,get("--worker-authority")?,&key,until)?;
 let boolean=|n:&str|match get(n)?{"0"=>Ok(false),"1"=>Ok(true),_=>Err(bad())};
 let mut mcp_mask:u16=1|2|32|128;
 let mut api_mask:u16=0;
 let mut lanes=if options.contains_key("--writer-trust"){
  let wm:u16=get("--writer-mask")?.parse().map_err(|_|bad())?;
  api_mask=get("--api-mask")?.parse().map_err(|_|bad())?;mcp_mask|=wm;
  let writer=Program::from_operator(&path("--writer-program")?,hex(get("--writer-sha")?)?)?;
  OwnerLanes::with_writer(claim.clone(),socket,&path("--writer-trust")?,writer,get("--worker-authority")?,
      i64::from(wm),i64::from(api_mask),true,until)?
 }else{
  if ["--writer-program","--writer-sha","--writer-mask","--api-mask"].iter().any(|k|options.contains_key(*k)){return Err(bad())}
  OwnerLanes::read_only(claim.clone(),socket)
 };
 if options.contains_key("--pr-trust"){
  if boolean("--pr-open")?{mcp_mask|=256}
  lanes=lanes.enable_pr(&path("--pr-trust")?,pin,rv_owner_pr::Config{open:boolean("--pr-open")?,ff_merge:boolean("--pr-merge")?})?.with_effects(cache.clone());
 }else if options.contains_key("--pr-open")||options.contains_key("--pr-merge"){return Err(bad())}
 let member_trust=options.get("--member-trust").map(Path::new);
 let member_writer=if options.contains_key("--writer-trust"){Some(multi::WriterConfig{
  program:path("--writer-program")?,sha:hex(get("--writer-sha")?)?,mask:get("--writer-mask")?.parse().map_err(|_|bad())?,api_mask:i64::from(api_mask),
 })}else{None};
 let member_pr=if options.contains_key("--pr-trust"){Some(rv_owner_pr::Config{open:boolean("--pr-open")?,ff_merge:boolean("--pr-merge")?})}else{None};
 if !live_repositories{
  roster.attach_mcp(member_trust,&key,&path("--reader-program")?,hex(get("--reader-sha")?)?,get("--worker-authority")?,get("--mcp-authority")?,member_writer.as_ref(),member_pr,until)?;
 }
 let lfs=if options.contains_key("--lfs-original"){
  Some(rv_owner_lfs::Lane::open_roster(claim.clone(),roster.claims(),rv_owner_lfs::Config{
   original_lfs:&path("--lfs-original")?,copy_lfs:&path("--lfs-copy")?,enrollment:&path("--lfs-enrollment")?,
   public_host:get("--lfs-public-host")?,public_port:get("--lfs-public-port")?.parse().map_err(|_|bad())?,uploads:boolean("--lfs-uploads")?
  },cache.halted.clone())?)
 }else{
  if ["--lfs-copy","--lfs-enrollment","--lfs-public-host","--lfs-public-port","--lfs-uploads"].iter().any(|k|options.contains_key(*k)){return Err(bad())}
  None
 };
 let merge_commit=options.contains_key("--browser-merge-commit")&&boolean("--browser-merge-commit")?;
 if merge_commit&&(!options.contains_key("--browser-trust")||!boolean("--pr-open")?||!boolean("--pr-merge")?){return Err(bad());}
 let ssh_port=options.get("--ssh-port").map(|v|v.parse::<u16>().ok().filter(|p|*p>0&&live_repositories).ok_or_else(bad)).transpose()?;
 let ssh=ssh_port.map(|_|ssh_broker::Broker::bind()).transpose()?;
 let browser=if options.contains_key("--browser-trust"){
  let program=Program::from_operator(&path("--browser-program")?,hex(get("--browser-sha")?)?)?;
  // Only scopes actually backed by an ingress and supported by browser catalogue.
  let browser_trust=path("--browser-trust")?;
  let browser_host=get("--browser-authority")?;
  let merge_witness=lanes.browser_merge_witness()?;
  Some(if let Some(expected)=merge_witness.as_ref(){
   let pr_trust=path("--pr-trust")?;
   let policy=browser::MergePolicy{trust:&pr_trust,pack_pin:pin,open:boolean("--pr-open")?,merge_commit,expected,cache:cache.clone()};
   browser::BrowserLife::start_with_merge(&claim,&roster.claims(),&browser_trust,program,browser_host,(mcp_mask&503)|512,api_mask&503,Some(policy),live_repositories,ssh_port,until)?
  }else{
   browser::BrowserLife::start_with_merge(&claim,&roster.claims(),&browser_trust,program,browser_host,mcp_mask&503,api_mask&503,None,live_repositories,ssh_port,until)?
  })
 }else{
  if ["--browser-program","--browser-sha","--browser-authority"].iter().any(|k|options.contains_key(*k)){return Err(bad())}
  None
 };
 let mut hooks=Vec::new();
 if let Some((program,trusts))=hook_config{
  let members=roster.claims();
  for trust in trusts{
   let active=if trust.slug==claim.slug(){&claim}else{members.iter().find(|m|m.slug()==trust.slug).ok_or_else(bad)?};
   trust.verify()?;
   let hook=live_hook::LiveHook::start(active,&program,&trust.path)?;
   trust.verify()?;
   hooks.push(hook);
  }
 }
 let mcp=service::Mcp::new(claim.clone(),reader,lanes,get("--mcp-authority")?.into(),key)?;
 let git=http::Smart{slug:slug.clone(),repo,expected:cache.expected.clone(),rv,wire,incoming,claim,packed_baseline:anchored.baseline,writer_pack_pin:pin,write_halted:cache.halted.clone(),multi_mode};
 if let Some(created)=service::run(mcp,git,roster,lfs,browser,hooks,ssh,port,count,epoch.as_mut())?{
  if !live_repositories||memberships.contains_key(&created){return Err(bad())}
  let until=Instant::now()+Duration::from_secs(8);
  let fresh=select(&path("--source-forge")?,&path("--forge-copy")?,&path("--enrollment")?,&path("--registry")?,&slug,until)?;
  if fresh.len()!=memberships.len()+1{return Err(bad())}
  for member in &fresh{
   let gate=member.enter_read()?;
   if member.slug()==created{member.verify_created_member(&gate)?;}
   else if memberships.remove(member.slug())!=Some(member.roster_read_selector(&gate)?.digest){return Err(bad())}
  }
  if !memberships.is_empty()||!fresh.iter().any(|member|member.slug()==created){return Err(bad())}
 }
 // All lane lifetimes (including children, leases, and the publication gate)
 // have dropped before the clean rollover receipt. No receipt on any error.
 if let Some(epoch)=epoch{epoch.done()?}Ok(())
}
fn main(){if run().is_err(){eprintln!("Registered owner service refused or became unavailable.");std::process::exit(1)}}
