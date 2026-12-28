// SPDX-License-Identifier: MIT
//! V2 only: independent, sealed per-namespace browser grant. V1 and minimal
//! plan formats are unchanged. Reuses their pure custody/mount checks.
use super::*;
pub const PLAN:&str="/etc/rattlevcs/full-launch-plan.v2";
pub const PERMIT:&str="/etc/rattlevcs/full-launch-permit.v2";
pub const BROWSER:&str="/srv/rattlevcs/browser-trust";
pub const MARK:&str=".rv-browser-pr-merge-issue-v1";
pub const EXTRA:[&str;8]=[super::EXTRA[0],super::EXTRA[1],super::EXTRA[2],super::EXTRA[3],super::EXTRA[4],super::EXTRA[5],super::EXTRA[6],BROWSER];
// Browser key and manifest are now fresh external trust. Catalogue plan
// remains the durable control record. No mutable-control replacement.
pub const RECORDS:[(usize,&str,usize);10]=[
 super::RECORDS[0],super::RECORDS[1],super::RECORDS[2],super::RECORDS[3],
 (13,".rv-collab-rw-enrollment",8192),(13,".rv-edge-key",65),
 super::RECORDS[6],super::RECORDS[7],super::RECORDS[8],super::RECORDS[9],
];
struct FullV2Plan{core:FullPlan,browser:Identity,issue_merge:bool}
impl FullV2Plan{fn parse(raw:&[u8])->Option<Self>{
 let mut l=lines(raw)?;
 if l.next()? !="RATTLEVCS-RUST-FULL-LAUNCH-PLAN-V2"||field(&mut l,"profile")?!="anchor-full-native"{return None}
 let base=hash(field(&mut l,"base-plan-sha256")?)?;
 let mut extra=[Identity{dev:0,ino:0};7];
 for (i,n) in EXTRA_NAMES.iter().enumerate(){extra[i]=identity(field(&mut l,n)?,' ')?;}
 let browser=identity(field(&mut l,"browser-trust")?,' ')?;
 let mut programs=[[0;32];3];for(i,n)in ["writer-sha256","browser-sha256","edge-sha256"].iter().enumerate(){programs[i]=hash(field(&mut l,n)?)?;}
 let mcp=mask(field(&mut l,"mcp-write-mask")?)?;let api=mask(field(&mut l,"api-write-mask")?)?;
 if mcp|api==0{return None}
 let merge=match field(&mut l,"pr-mode")?{"open"=>false,"open-and-ff-merge"=>true,_=>return None};
 let issue_merge=match field(&mut l,"browser-pr-merge-issue")?{"0"=>false,"1" if merge=>true,_=>return None};
 let uploads=match field(&mut l,"lfs-uploads")?{"0"=>false,"1"=>true,_=>return None};
 let bind=ip(field(&mut l,"edge-bind-ip")?)?;let peer=ip(field(&mut l,"edge-peer-ip")?)?;let port=port(field(&mut l,"edge-port")?)?;
 if bind.is_loopback()!=peer.is_loopback()||l.next().is_some(){return None}
 Some(Self{core:FullPlan{base,extra,programs,mcp,api,merge,uploads,bind,peer,port},browser,issue_merge})
}}
struct FullV2Permit{base:Hash,plan:Hash,network:Identity,mids:[u64;8],records:[Hash;10],marker:Option<Hash>}
impl FullV2Permit{fn parse(raw:&[u8])->Option<Self>{
 let mut l=lines(raw)?;if l.next()? !="RATTLEVCS-RUST-FULL-LAUNCH-PERMIT-V2"{return None}
 let base=hash(field(&mut l,"base-permit-sha256")?)?;let plan=hash(field(&mut l,"full-plan-sha256")?)?;
 let network=identity(field(&mut l,"network-namespace")?,' ')?;
 let mut mids=[0;8];for(i,n)in EXTRA_NAMES.iter().enumerate(){mids[i]=positive(field(&mut l,&format!("mount-{n}"))?)?;}
 mids[7]=positive(field(&mut l,"mount-browser-trust")?)?;
 let mut records=[[0;32];10];for(i,h)in records.iter_mut().enumerate(){*h=hash(field(&mut l,&format!("record-{i}-sha256"))?)?;}
 let marker=match field(&mut l,"record-10-sha256")?{"-"=>None,s=>Some(hash(s)?)};
 if l.next().is_some(){return None}Some(Self{base,plan,network,mids,records,marker})
}}
fn browser_mount(raw:&[u8],all:&[Mount],mid:u64)->Option<()>{
 if raw.len()>MAX_MOUNTINFO||mid==0||all.iter().any(|m|m.mid==mid){return None}
 let text=std::str::from_utf8(raw).ok()?;let mut found=None;
 for r in text.lines(){let f:Vec<_>=r.split_ascii_whitespace().collect();if f.len()<10{return None}
  if f[4]==BROWSER{
   let(a,b)=f[2].split_once(':')?;canonical_u64(a)?;canonical_u64(b)?;
   if positive(f[0])?!=mid||!valid_backing(f[3])||!f[5].split(',').any(|v|v=="ro")||f[5].split(',').any(|v|v=="rw"){return None}
   if found.replace((f[2],f[3])).is_some(){return None}
  }else if nested(f[4],BROWSER){return None}
 }
 let (dev,back)=found?;
 // Separate from every already protected mount, including other RO trust.
 if all.iter().any(|m|m.fsdev==dev&&(nested(&m.backing,back)||nested(back,&m.backing))){return None}
 for r in text.lines(){let f:Vec<_>=r.split_ascii_whitespace().collect();
  if f[2]==dev&&f[5].split(',').any(|v|v=="rw")&&(!valid_backing(f[3])||nested(f[3],back)||nested(back,f[3])){return None}
 }
 Some(())
}
fn marker_ok(p:&FullV2Plan,expected:Option<Hash>,raw:Option<&[u8]>,slug:&str,base_enrollment:&[u8])->Option<()>{
 match (p.issue_merge,expected,raw){
  (false,None,None)=>Some(()),
  (true,Some(h),Some(b)) if p.core.merge=>{
   let reg=std::str::from_utf8(base_enrollment).ok()?.lines().last()?;
   let want=format!("RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\n{slug}\n{reg}\n");
   (b==want.as_bytes()&&sha(b)?==h).then_some(())
  },_=>None
 }
}
fn v2_argv(base:&Matched,p:&FullV2Plan)->Option<Vec<String>>{
 // V2 is a production DNS origin, not a local fixture pseudo-host.
 let origin=&base.plan.authority;
 if [".invalid",".localhost",".local",".test",".example"].iter().any(|s|origin.ends_with(s)){return None}
 let mut args=argv(base,&p.core)?;
 let i=args.iter().position(|v|v=="--browser-trust")?;
 if args.get(i+1)?!=PATHS[3]{return None}
 args[i+1]=BROWSER.into();Some(args)
}
pub fn verify(base:&Matched,base_plan:&[u8],base_permit:&[u8],base_enrollment:&[u8],plan:&[u8],permit:&[u8],
 mountinfo:&[u8],network:Identity,stats:&[ObservedStat;8],mids:[u64;8],auth_identity:Identity,
 programs:[[u8;32];3],records:&[Vec<u8>],marker:Option<&[u8]>,config_files:[ObservedConfig;4])->Option<Vec<String>>{
 let p=FullV2Plan::parse(plan)?;let w=FullV2Permit::parse(permit)?;
 if p.core.base!=sha(base_plan)?||w.base!=sha(base_permit)?||w.plan!=sha(plan)?||w.network!=network||p.core.programs!=programs||w.mids!=mids{return None}
 if config_files.iter().map(|f|f.id).collect::<BTreeSet<_>>().len()!=4{return None}
 config_file_ok(plan,config_files[2],PLAN,mountinfo)?;config_file_ok(permit,config_files[3],PERMIT,mountinfo)?;
 let all=parse_full_mounts(mountinfo,&parse_mountinfo(mountinfo)?,w.mids[..7].try_into().ok()?)?;
 browser_mount(mountinfo,&all,w.mids[7])?;
 let mut seen:BTreeSet<_>=base.plan.volumes.iter().copied().collect();
 for(i,s)in stats.iter().enumerate(){
  let expect=if i<7{p.core.extra[i]}else{p.browser};
  if !s.is_dir||s.uid!=65532||s.gid!=65532||s.mode&0o7777!=0o700||s.id!=expect||!seen.insert(s.id){return None}
 }
 if stats[0].id!=auth_identity{return None}
 if records.len()!=RECORDS.len()||records.iter().zip(w.records).any(|(b,h)|sha(b)!=Some(h)){return None}
 grants(records,base,&all,&p.core,base_enrollment)?;
 marker_ok(&p,w.marker,marker,&base.plan.slug,base_enrollment)?;
 v2_argv(base,&p)
}
#[cfg(test)]mod tests{
 use super::*;
 fn plan(flag:&str,mode:&str)->String{
  let mut t=format!("RATTLEVCS-RUST-FULL-LAUNCH-PLAN-V2\nprofile anchor-full-native\nbase-plan-sha256 {}\n","a".repeat(64));
  for(i,n)in EXTRA_NAMES.iter().enumerate(){t.push_str(&format!("{n} 42 {}\n",i+100));}
  t.push_str("browser-trust 42 150\n");
  for n in ["writer-sha256","browser-sha256","edge-sha256"]{t.push_str(&format!("{n} {}\n","b".repeat(64)));}
  t.push_str(&format!("mcp-write-mask 4\napi-write-mask 16\npr-mode {mode}\nbrowser-pr-merge-issue {flag}\nlfs-uploads 1\nedge-bind-ip 127.0.0.1\nedge-peer-ip 127.0.0.1\nedge-port 18443\n"));t
 }
 fn permit(marker:&str)->String{
  let mut t=format!("RATTLEVCS-RUST-FULL-LAUNCH-PERMIT-V2\nbase-permit-sha256 {}\nfull-plan-sha256 {}\nnetwork-namespace 5 7\n","a".repeat(64),"b".repeat(64));
  for(i,n)in EXTRA_NAMES.iter().enumerate(){t.push_str(&format!("mount-{n} {}\n",i+200));}
  t.push_str("mount-browser-trust 207\n");
  for i in 0..10{t.push_str(&format!("record-{i}-sha256 {}\n","c".repeat(64)));}
  t.push_str(&format!("record-10-sha256 {marker}\n"));t
 }
 fn base()->Matched{Matched{plan:Plan{slug:"anchor".into(),volumes:std::array::from_fn(|i|Identity{dev:42,ino:12+i as u64}),owner_sha:[1;32],reader_sha:[2;32],binding_sha:[3;32],authority:"git.example.org".into(),port:18080}}}
 #[test]fn versioned_grammar_and_scope_marker(){
  let p=FullV2Plan::parse(plan("0","open").as_bytes()).unwrap();
  assert!(FullV2Plan::parse(plan("1","open").as_bytes()).is_none());
  assert!(FullV2Plan::parse(plan("1","open-and-ff-merge").replace("V2","V1").as_bytes()).is_none());
  assert!(FullPlan::parse(plan("0","open").as_bytes()).is_none());
  assert!(FullV2Permit::parse(permit("-").as_bytes()).unwrap().marker.is_none());
  assert!(FullV2Permit::parse(permit("bad").as_bytes()).is_none());
  let raw=format!("RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\nanchor\nanchor:{}\n","a".repeat(64));
  let enroll=format!("fake-fixture\nanchor:{}\n","a".repeat(64));let h=sha(raw.as_bytes()).unwrap();
  assert!(marker_ok(&p,None,None,"anchor",enroll.as_bytes()).is_some());
  assert!(marker_ok(&p,None,Some(raw.as_bytes()),"anchor",enroll.as_bytes()).is_none());
  assert!(marker_ok(&p,Some(h),None,"anchor",enroll.as_bytes()).is_none());
  let p=FullV2Plan::parse(plan("1","open-and-ff-merge").as_bytes()).unwrap();
  assert!(marker_ok(&p,Some(h),Some(raw.as_bytes()),"anchor",enroll.as_bytes()).is_some());
  assert!(marker_ok(&p,Some([9;32]),Some(raw.as_bytes()),"anchor",enroll.as_bytes()).is_none());
  assert!(marker_ok(&p,None,None,"anchor",enroll.as_bytes()).is_none());
  assert!(marker_ok(&p,Some(h),Some(raw.as_bytes()),"other",enroll.as_bytes()).is_none());
 }
 #[test]fn fixed_distinct_ro_and_v2_args(){
  let all=vec![Mount{mid:100,fsdev:"0:42".into(),backing:"/vol/control".into(),readonly:false},Mount{mid:101,fsdev:"0:42".into(),backing:"/vol/reader".into(),readonly:true}];
  let text=format!("207 1 0:42 /vol/browser {BROWSER} ro - ext4 /dev/f rw\n");
  assert!(browser_mount(text.as_bytes(),&all,207).is_some());
  for bad in [text.replace("/vol/browser","/vol/reader"),text.replace(" ro -"," rw -"),format!("{text}999 1 0:42 /vol /unsafe rw - ext4 /dev/f rw\n"),format!("{text}999 1 0:44 /nested {BROWSER}/x ro - ext4 /dev/f ro\n")]{assert!(browser_mount(bad.as_bytes(),&all,207).is_none())}
  let p=FullV2Plan::parse(plan("0","open").as_bytes()).unwrap();let b=base();let a=v2_argv(&b,&p).unwrap();
  let i=a.iter().position(|x|x=="--browser-trust").unwrap();assert_eq!(a[i+1],BROWSER);
  assert_eq!(argv(&b,&p.core).unwrap()[i+1],PATHS[3]);
  let mut b=base();b.plan.authority="fixture.invalid".into();assert!(v2_argv(&b,&p).is_none());
  assert_eq!(RECORDS[4].0,13);assert_eq!(RECORDS[5].0,13);assert_eq!(RECORDS[6].0,3);
 }
}
#[path="docker_contract.rs"] pub mod docker;
