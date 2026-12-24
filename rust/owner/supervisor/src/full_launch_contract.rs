// SPDX-License-Identifier: MIT
//! Explicit extension of the unchanged minimal launch proof.
//! All paths and executable names are compiled literals. An operator must
//! have enrolled each lane in this exact namespace before this check.
use super::*;
use std::{net::Ipv4Addr,path::Path};
pub const PLAN:&str="/etc/rattlevcs/full-launch-plan.v1";
pub const PERMIT:&str="/etc/rattlevcs/full-launch-permit.v1";
pub const EXTRA_NAMES:[&str;7]=["active-auth-rw","writer-trust","lfs-original","lfs-copy","lfs-enrollment","pr-trust","edge-spool"];
pub const EXTRA:[&str;7]=["/srv/rattlevcs/active-auth-rw","/srv/rattlevcs/writer-trust","/srv/rattlevcs/lfs-original","/srv/rattlevcs/lfs-copy","/srv/rattlevcs/lfs-enrollment","/srv/rattlevcs/pr-trust","/srv/rattlevcs/edge-spool"];
const EXTRA_RO:[bool;7]=[false,true,true,false,false,true,false];
// Control remains mutable by existing native admission; the browser's
// grant/key/plan are checked here, and again by that admission. LFS enrollment
// is writable for the authenticated READY record, not a generic trust bypass.
pub const RECORDS:[(usize,&str,usize);10]=[
 (5,".rv-edge-key",65),
 (7,".rv-collab-rw-enrollment",8192),(7,".rv-edge-key",65),(7,".rv-roster-write-v1",512),
 (3,".rv-collab-rw-enrollment",8192),(3,".rv-edge-key",65),(3,".rv-native-catalogue-plan",4096),
 (10,"binding",512),(11,".rv-rust-pr-lane-v1",512),
 (5,".rv-cutover-enrollment",4096),
];
const PROGRAMS:[&str;3]=["/usr/local/bin/rv-rust-collab","/usr/local/bin/rv-browser","/usr/local/bin/rv-edge"];
fn mask(v:&str)->Option<u16>{let n:u16=canonical_u64(v)?.try_into().ok()?;(n&!340==0).then_some(n)}
fn ip(v:&str)->Option<Ipv4Addr>{let n=v.parse::<Ipv4Addr>().ok()?;(n.to_string()==v&&(n.is_private()||n.is_loopback())&&!n.is_unspecified()).then_some(n)}
fn port(v:&str)->Option<u16>{let n:u16=positive(v)?.try_into().ok()?;(n>=1024).then_some(n)}
#[derive(Clone,PartialEq,Eq)]
struct FullPlan{base:Hash,extra:[Identity;7],programs:[Hash;3],mcp:u16,api:u16,merge:bool,uploads:bool,bind:Ipv4Addr,peer:Ipv4Addr,port:u16}
impl FullPlan{
 fn parse(raw:&[u8])->Option<Self>{
  let mut l=lines(raw)?;if l.next()? !="RATTLEVCS-RUST-FULL-LAUNCH-PLAN-V1"||field(&mut l,"profile")?!="anchor-full-native"{return None}
  let base=hash(field(&mut l,"base-plan-sha256")?)?;
  let mut extra=[Identity{dev:0,ino:0};7];for(i,n)in EXTRA_NAMES.iter().enumerate(){extra[i]=identity(field(&mut l,n)?,' ')?;}
  let mut programs=[[0;32];3];for(i,n)in ["writer-sha256","browser-sha256","edge-sha256"].iter().enumerate(){programs[i]=hash(field(&mut l,n)?)?;}
  let mcp=mask(field(&mut l,"mcp-write-mask")?)?;let api=mask(field(&mut l,"api-write-mask")?)?;if mcp|api==0{return None}
  let merge=match field(&mut l,"pr-mode")?{"open"=>false,"open-and-ff-merge"=>true,_=>return None};
  let uploads=match field(&mut l,"lfs-uploads")?{"0"=>false,"1"=>true,_=>return None};
  let bind=ip(field(&mut l,"edge-bind-ip")?)?;let peer=ip(field(&mut l,"edge-peer-ip")?)?;let port=port(field(&mut l,"edge-port")?)?;
  if bind.is_loopback()!=peer.is_loopback()||l.next().is_some(){return None}
  Some(Self{base,extra,programs,mcp,api,merge,uploads,bind,peer,port})
 }
}
#[derive(Clone,PartialEq,Eq)]
struct FullPermit{base:Hash,plan:Hash,network:Identity,mids:[u64;7],records:[Hash;10]}
impl FullPermit{fn parse(raw:&[u8])->Option<Self>{
 let mut l=lines(raw)?;if l.next()? !="RATTLEVCS-RUST-FULL-LAUNCH-PERMIT-V1"{return None}
 let base=hash(field(&mut l,"base-permit-sha256")?)?;let plan=hash(field(&mut l,"full-plan-sha256")?)?;
 let network=identity(field(&mut l,"network-namespace")?,' ')?;
 let mut mids=[0;7];for(i,n)in EXTRA_NAMES.iter().enumerate(){mids[i]=positive(field(&mut l,&format!("mount-{n}"))?)?;}
 let mut records=[[0;32];10];for(i,h)in records.iter_mut().enumerate(){*h=hash(field(&mut l,&format!("record-{i}-sha256"))?)?;}
 if l.next().is_some(){return None}Some(Self{base,plan,network,mids,records})
}}
fn parse_full_mounts(raw:&[u8],base:&[Mount;6],expected:[u64;7])->Option<Vec<Mount>>{
 if raw.len()>MAX_MOUNTINFO{return None}
 let text=std::str::from_utf8(raw).ok()?;let mut found:[Option<Mount>;7]=std::array::from_fn(|_|None);
 for row in text.lines(){let f:Vec<_>=row.split_ascii_whitespace().collect();if f.len()<10{return None}
  for(i,p)in EXTRA.iter().enumerate(){if f[4]==*p{
   let mid=positive(f[0])?;let(a,b)=f[2].split_once(':')?;canonical_u64(a)?;canonical_u64(b)?;
   let ro=f[5].split(',').any(|v|v=="ro");let rw=f[5].split(',').any(|v|v=="rw");
   if mid!=expected[i]||found[i].is_some()||ro==rw||ro!=EXTRA_RO[i]||!valid_backing(f[3]){return None}
   found[i]=Some(Mount{mid,fsdev:f[2].into(),backing:f[3].into(),readonly:ro});
  }else if nested(f[4],p){return None}}
 }
 let mut all=base.to_vec();all.extend(found.into_iter().collect::<Option<Vec<_>>>()?);
 if all.iter().map(|m|m.mid).collect::<BTreeSet<_>>().len()!=all.len(){return None}
 // Active RO/RW auth must be exactly the auth subtree of active.
 if all[6].fsdev!=all[1].fsdev||Path::new(&all[6].backing)!=Path::new(&all[1].backing).join("auth"){return None}
 for(i,x)in all.iter().enumerate(){for(j,y)in all.iter().enumerate(){
  let same_active=matches!(i,1|4|6)&&matches!(j,1|4|6);
  if i!=j&&!same_active&&x.fsdev==y.fsdev&&(nested(&x.backing,&y.backing)||nested(&y.backing,&x.backing)){return None}
 }}
 // Every RO independent trust or original volume must lack writable
 // aliases, including an ancestor exposing the protected bytes.
 for row in text.lines(){let f:Vec<_>=row.split_ascii_whitespace().collect();
  if f[5].split(',').any(|v|v=="rw"){for i in [0,5,7,8,11]{
   if f[2]==all[i].fsdev&&(!valid_backing(f[3])||nested(f[3],&all[i].backing)||nested(&all[i].backing,f[3])){return None}
  }}
 }
 Some(all)
}
fn key(b:&[u8])->bool{b.len()==65&&b[64]==b'\n'&&b[..64].iter().all(|v|lower_hex(*v).is_some())}
fn grants(raw:&[Vec<u8>],base:&Matched,mounts:&[Mount],p:&FullPlan,base_enrollment:&[u8])->Option<()>{
 if raw.len()!=RECORDS.len()||raw.iter().zip(RECORDS).any(|(b,(_,_,cap))|b.len()>cap){return None}
 if !key(&raw[0])||!key(&raw[2])||!key(&raw[5])||raw[1]!=raw[4]||raw[9]!=base_enrollment{return None}
 let reg=std::str::from_utf8(base_enrollment).ok()?.lines().last()?;
 let slug=&base.plan.slug;
 let mut rw=std::str::from_utf8(&raw[1]).ok()?.strip_suffix('\n')?.split('\n');
 if rw.next()? !="RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1"||rw.next()?!=slug||rw.next()?!=PATHS[4]||rw.next()?!=EXTRA[0]||
    positive(rw.next()?)?!=mounts[4].mid||positive(rw.next()?)?!=mounts[6].mid{return None}
 for _ in 0..6{identity(rw.next()?,':')?;}if rw.next()?!=reg||rw.next().is_some(){return None}
 let expected=format!("RATTLE-RUST-COLLAB-WRITER-V1\npaired-anchor\n{reg}\n{}\n{}\n",p.mcp,p.api);
 if raw[3]!=expected.as_bytes(){return None}
 let mut pr=std::str::from_utf8(&raw[8]).ok()?.strip_suffix('\n')?.split('\n');
 if pr.next()? !="RV-RUST-REGISTERED-PR-V1"||pr.next()?!=slug||pr.next()?!=reg{return None}hash(pr.next()?)?;
 if pr.next()? !="1"||pr.next()?!=(if p.merge{"1"}else{"0"})||pr.next().is_some(){return None}
 if !raw[6].starts_with(format!("RATTLE-LOCAL-CATALOGUE-PLAN-V1\n{}\n{}\n{}\nowner-catalogue-v2\n",PATHS[0],PATHS[1],slug).as_bytes())||
    !raw[7].starts_with(format!("RattleVCS Registered LFS isolated copy v1\n{slug}\n").as_bytes()){return None}
 Some(())
}
fn argv(base:&Matched,p:&FullPlan)->Option<Vec<String>>{
 // Production HTTPS uses the canonical DNS hostname at default 443.
 let authority=&base.plan.authority;
 if authority.contains(':')||!crate::authority_policy::canonical(authority)||p.port==base.plan.port{return None}
 let mut a=base.candidate_supervisor_argv();
 let split=a.iter().position(|v|v=="--")?;
 let i=a.iter().position(|v|v=="--worker-authority")?;a[i+1]="worker.rattlevcs.invalid:8443".into();
 let edge=[ "--edge".into(),PROGRAMS[2].into(),"--edge-sha".into(),hex(&p.programs[2]),
 "--edge-bind".into(),format!("{}:{}",p.bind,p.port),"--edge-peer".into(),p.peer.to_string(),"--edge-spool".into(),EXTRA[6].into()];
 a.splice(split..split,edge);
 a.extend(["--multi-repo".into(),"1".into(),"--writer-trust".into(),EXTRA[1].into(),"--writer-program".into(),PROGRAMS[0].into(),"--writer-sha".into(),hex(&p.programs[0]),
  "--writer-mask".into(),p.mcp.to_string(),"--api-mask".into(),p.api.to_string(),
  "--browser-trust".into(),PATHS[3].into(),"--browser-program".into(),PROGRAMS[1].into(),"--browser-sha".into(),hex(&p.programs[1]),"--browser-authority".into(),authority.clone(),
  "--pr-trust".into(),EXTRA[5].into(),"--pr-open".into(),"1".into(),"--pr-merge".into(),u8::from(p.merge).to_string(),
  "--lfs-original".into(),EXTRA[2].into(),"--lfs-copy".into(),EXTRA[3].into(),"--lfs-enrollment".into(),EXTRA[4].into(),"--lfs-public-host".into(),authority.clone(),"--lfs-public-port".into(),"443".into(),"--lfs-uploads".into(),u8::from(p.uploads).to_string()]);
 Some(a)
}
/// The exact minimal proof is an input, not a substitute for the ordinary
/// supervisor parser and existing native lane admission after returning argv.
pub fn verify(base:&Matched,base_plan:&[u8],base_permit:&[u8],base_enrollment:&[u8],plan:&[u8],permit:&[u8],
 mountinfo:&[u8],network:Identity,stats:&[ObservedStat;7],mids:[u64;7],auth_identity:Identity,
 programs:[[u8;32];3],records:&[Vec<u8>],config_files:[ObservedConfig;4])->Option<Vec<String>>{
 let p=FullPlan::parse(plan)?;let w=FullPermit::parse(permit)?;
 if p.base!=sha(base_plan)?||w.base!=sha(base_permit)?||w.plan!=sha(plan)?||w.network!=network||p.programs!=programs||w.mids!=mids{return None}
 if config_files.iter().map(|f|f.id).collect::<BTreeSet<_>>().len()!=4{return None}
 config_file_ok(plan,config_files[2],PLAN,mountinfo)?;config_file_ok(permit,config_files[3],PERMIT,mountinfo)?;
 let all=parse_full_mounts(mountinfo,&parse_mountinfo(mountinfo)?,w.mids)?;
 let mut seen: BTreeSet<_>=base.plan.volumes.iter().copied().collect();
 for(i,s)in stats.iter().enumerate(){
  if !s.is_dir||s.uid!=65532||s.gid!=65532||s.mode&0o7777!=0o700||s.id!=p.extra[i]||!seen.insert(s.id){return None}
 }
 if stats[0].id!=auth_identity{return None}
 if records.len()!=RECORDS.len()||records.iter().zip(w.records).any(|(r,h)|sha(r)!=Some(h)){return None}
 grants(records,base,&all,&p,base_enrollment)?;
 argv(base,&p)
}
pub fn programs()->[&'static str;3]{PROGRAMS}

#[cfg(test)]mod tests{
 use super::*;
 fn sample()->FullPlan{FullPlan{base:[1;32],extra:std::array::from_fn(|i|Identity{dev:50,ino:100+i as u64}),programs:[[2;32],[3;32],[4;32]],mcp:4,api:16,merge:false,uploads:false,bind:Ipv4Addr::LOCALHOST,peer:Ipv4Addr::LOCALHOST,port:18443}}
 fn base()->Matched{Matched{plan:Plan{slug:"anchor".into(),volumes:std::array::from_fn(|i|Identity{dev:42,ino:12+i as u64}),owner_sha:[1;32],reader_sha:[2;32],binding_sha:[3;32],authority:"git.example.org".into(),port:18080}}}
 #[test]fn full_fixed_arguments(){let b=base();let p=sample();let a=argv(&b,&p).unwrap();let pos=|n:&str|a.iter().position(|x|x==n).unwrap();assert!(pos("--edge")<pos("--"));assert_eq!(a[pos("--worker-authority")+1],"worker.rattlevcs.invalid:8443");assert_eq!(a[pos("--lfs-public-port")+1],"443");assert_eq!(a[pos("--pr-merge")+1],"0");assert!(!a.iter().any(|x|x.starts_with("--local-hook")||x=="--member-trust"));assert!(!b.candidate_supervisor_argv().contains(&"--writer-trust".into()));}
 #[test]fn authority_and_scope_fail_closed(){let mut b=base();let p=sample();b.plan.authority="git.example.org:8443".into();assert!(argv(&b,&p).is_none());for m in ["341","512","04","+4","-4","4 "] {assert!(mask(m).is_none());}assert_eq!(mask("340"),Some(340));for a in ["0.0.0.0","8.8.8.8","169.254.169.254","127.00.0.1"]{assert!(ip(a).is_none());}}
 #[test]fn full_mount_alias_rules(){let old:Vec<_>=(0..6).map(|i|Mount{mid:100+i,fsdev:"0:42".into(),backing:if matches!(i,1|4){"/volume/active".into()}else{format!("/volume/old{i}")},readonly:RO[i as usize]}).collect();let base:[Mount;6]=old.try_into().unwrap();
 let mut text=String::new();for(i,m)in base.iter().enumerate(){text.push_str(&format!("{} 1 {} {} {} {} - ext4 /dev/fixture rw\n",m.mid,m.fsdev,m.backing,PATHS[i],if m.readonly{"ro"}else{"rw"}));}
 let ids=std::array::from_fn(|i|200+i as u64);
 for(i,n)in EXTRA.iter().enumerate(){text.push_str(&format!("{} 1 0:42 {} {} {} - ext4 /dev/fixture rw\n",ids[i],if i==0{"/volume/active/auth".into()}else{format!("/volume/extra{i}")},n,if EXTRA_RO[i]{"ro"}else{"rw"}));}
 assert!(parse_full_mounts(text.as_bytes(),&base,ids).is_some());
 assert!(parse_full_mounts(text.replace("/volume/active/auth","/volume/wrong-auth").as_bytes(),&base,ids).is_none());
 assert!(parse_full_mounts(format!("{text}999 1 0:42 /volume/extra1 /unsafe rw - ext4 /dev/fixture rw\n").as_bytes(),&base,ids).is_none());
 assert!(parse_full_mounts(format!("{text}999 1 0:55 /foo {}/sub rw - ext4 /dev/fixture rw\n",EXTRA[1]).as_bytes(),&base,ids).is_none());
 }
}

#[path="full_launch_external_v2.rs"] pub mod v2;
