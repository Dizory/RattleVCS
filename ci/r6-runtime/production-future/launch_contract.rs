// SPDX-License-Identifier: MIT
//! Future launch contract: PURE parser, witness matcher and argument builder.
//! NOT an entrypoint. No mount, filesystem writes, enrollment, listener, or exec.
//! Live callers must securely observe root-owned RO config + permit, exact
//! mount namespace and descriptors, clean custody, and recheck all before exec.
//! A successful match is not a durable clean-shutdown/rebind authorization.

use std::{collections::BTreeSet,fs::{self,File},io::Read,os::unix::fs::MetadataExt,time::Duration};
type Hash=[u8;32];
#[derive(Clone,Copy,Debug,Eq,PartialEq,Ord,PartialOrd)]
pub struct Identity { pub dev:u64, pub ino:u64 }
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct ProcessWitness { boot:String, namespace:Identity, start_ticks:u64 }
pub const NAMES:[&str;6]=["legacy","active","journal","control","active-ro","reader-trust"];
pub const PATHS:[&str;6]=["/srv/rattlevcs/legacy","/srv/rattlevcs/active",
 "/srv/rattlevcs/journal","/srv/rattlevcs/control","/srv/rattlevcs/active-ro",
 "/srv/rattlevcs/reader-trust"];
pub const PLAN_PATH:&str="/etc/rattlevcs/launcher-plan.v1";
pub const PERMIT_PATH:&str="/etc/rattlevcs/launcher-permit.v1";
const RO:[bool;6]=[true,false,false,false,true,true];
const MAX_TEXT:usize=4096;
pub const MAX_LAUNCH_WAIT:Duration=Duration::from_secs(300);
const MAX_MOUNTINFO:usize=1<<20;
#[derive(Clone,Debug,Eq,PartialEq)]
struct Plan { slug:String, volumes:[Identity;6],owner_sha:Hash,reader_sha:Hash,
 binding_sha:Hash, authority:String, port:u16 }
#[derive(Clone,Debug,Eq,PartialEq)]
struct Permit { plan_sha:Hash, process:ProcessWitness, mount_ids:[u64;6], reader_enrollment_sha:Hash }
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct ObservedStat { pub is_dir:bool,pub uid:u32,pub gid:u32,pub mode:u32,pub id:Identity }
/// Independent exact fd witness; secure nofollow/stat collection is a future
/// live-caller responsibility. The pure matcher still refuses wrong metadata.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct ObservedConfig { pub regular:bool,pub uid:u32,pub gid:u32,pub mode:u32,
 pub nlink:u64,pub len:u64,pub id:Identity,pub mount_id:u64 }
#[derive(Clone,Debug,Eq,PartialEq)]
struct Mount { mid:u64,fsdev:String,backing:String,readonly:bool }
/// Proof only of this pure contract. Not an admission/clean shutdown receipt.
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Matched { plan:Plan }

fn canonical_u64(s:&str)->Option<u64>{
 if s.is_empty()||s.len()>20||!s.bytes().all(|b|b.is_ascii_digit())||s.len()>1&&s.starts_with('0'){return None}
 s.parse().ok()
}
fn positive(s:&str)->Option<u64>{canonical_u64(s).filter(|n|*n>0)}
fn identity(s:&str,separator:char)->Option<Identity>{
 let (a,b)=s.split_once(separator)?;
 Some(Identity{dev:canonical_u64(a)?,ino:positive(b)?})
}
fn lower_hex(b:u8)->Option<u8>{match b {b'0'..=b'9'=>Some(b-b'0'),b'a'..=b'f'=>Some(b-b'a'+10),_=>None}}
fn hash(s:&str)->Option<Hash>{
 if s.len()!=64{return None}
 let mut out=[0;32];for (n,x) in s.as_bytes().chunks_exact(2).enumerate(){out[n]=lower_hex(x[0])?*16+lower_hex(x[1])?;}Some(out)
}
fn hex(h:&Hash)->String{h.iter().map(|b|format!("{b:02x}")).collect()}
#[link(name="crypto")]
unsafe extern "C" { fn SHA256(input:*const u8,len:usize,out:*mut u8)->*mut u8; }
fn sha(raw:&[u8])->Option<Hash>{let mut h=[0;32];let ptr=unsafe{SHA256(raw.as_ptr(),raw.len(),h.as_mut_ptr())};if ptr.is_null(){None}else{Some(h)}}
fn lines(raw:&[u8])->Option<std::str::Split<'_,char>>{
 if raw.len()>MAX_TEXT||raw.iter().any(|b|*b!=b'\n'&&!(32..=126).contains(b)){return None}
 Some(std::str::from_utf8(raw).ok()?.strip_suffix('\n')?.split('\n'))
}
fn field<'a>(lines:&mut impl Iterator<Item=&'a str>,name:&str)->Option<&'a str>{
 let (a,b)=lines.next()?.split_once(' ')?;
 if a!=name||b.is_empty(){return None}Some(b)
}
fn slug(s:&str)->bool{
 !s.is_empty()&&s.len()<=63&&!s.starts_with('-')&&!s.ends_with('-')&&
 s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')
}
fn authority(s:&str)->bool{
 let (h,p)=s.split_once(':').map_or((s,None),|(a,b)|(a,Some(b)));
 h.len()<=253&&h.contains('.')&&h.parse::<std::net::Ipv4Addr>().is_err()&&
 h.split('.').all(|x|!x.is_empty()&&x.len()<=63&&!x.starts_with('-')&&!x.ends_with('-')&&
 x.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'))&&
 p.is_none_or(|x|positive(x).is_some_and(|n|n<=65535&&n!=443))
}
fn boot_id(s:&str)->Option<String>{
 if s.len()!=36||!s.bytes().enumerate().all(|(i,b)|if [8,13,18,23].contains(&i){b==b'-'}else{lower_hex(b).is_some()})||
 s.bytes().all(|b|matches!(b,b'0'|b'-')) {None}else{Some(s.to_owned())}
}
/// Correctly handles spaces/parentheses in /proc/PID/stat comm. PID 1 required.
pub fn process_witness(stat:&[u8],boot:&[u8],namespace:Identity)->Option<ProcessWitness>{
 if stat.len()>4096||namespace.ino==0{return None}
 let raw=std::str::from_utf8(stat).ok()?.strip_suffix('\n')?;
 let rest=raw.strip_prefix("1 (")?.rsplit_once(") ")?.1;
 let fields:Vec<_>=rest.split_ascii_whitespace().collect();
 // fields[0] = state (kernel field 3), fields[19] = starttime (field 22).
 if fields.len()<20||fields[0].len()!=1||!matches!(fields[0],"R"|"S"|"D"|"Z"|"T"|"t"|"X"|"I"|"P"){return None}
 let boot=boot_id(std::str::from_utf8(boot).ok()?.strip_suffix('\n')?)?;
 Some(ProcessWitness{boot,namespace,start_ticks:positive(fields[19])?})
}
fn limited(path:&str,cap:usize)->Option<Vec<u8>>{
 let mut v=Vec::new();File::open(path).ok()?.take((cap+1) as u64).read_to_end(&mut v).ok()?;
 (v.len()<=cap).then_some(v)
}
/// Read actual PID1 witness only. No path/environment arguments are accepted.
/// Actual config/permit I/O, mount/fd statistics and final recheck are separate.
pub fn observe_pid1()->Option<ProcessWitness>{
 if std::process::id()!=1{return None}
 let ns=fs::metadata("/proc/self/ns/mnt").ok()?;
 process_witness(&limited("/proc/self/stat",4096)?,&limited("/proc/sys/kernel/random/boot_id",64)?,
 Identity{dev:ns.dev(),ino:ns.ino()})
}
impl Plan {
 fn parse(raw:&[u8])->Option<Self>{
  let mut l=lines(raw)?;
  if l.next()? !="RATTLEVCS-RUST-LAUNCH-PLAN-V1"||field(&mut l,"profile")?!="anchor-minimal-native"{return None}
  let slug=field(&mut l,"slug")?.to_owned();if !self::slug(&slug){return None}
  let mut volumes=[Identity{dev:0,ino:0};6];
  for (i,key) in NAMES.iter().enumerate(){volumes[i]=identity(field(&mut l,key)?,' ')?;}
  // RO alias is the very same active root, all other protected volumes distinct.
  if volumes[4]!=volumes[1]||[0,1,2,3,5].iter().map(|i|volumes[*i]).collect::<BTreeSet<_>>().len()!=5{return None}
  let owner_sha=hash(field(&mut l,"owner-sha256")?)?;
  let reader_sha=hash(field(&mut l,"reader-sha256")?)?;
  let binding_sha=hash(field(&mut l,"binding-sha256")?)?;
  let authority=field(&mut l,"authority")?.to_owned();if !self::authority(&authority){return None}
  let port:u16=positive(field(&mut l,"listen-port")?)?.try_into().ok()?;
  if port<1024||l.next().is_some(){return None}
  Some(Self{slug,volumes,owner_sha,reader_sha,binding_sha,authority,port})
 }
}
impl Permit {
 fn parse(raw:&[u8])->Option<Self>{
  let mut l=lines(raw)?;
  if l.next()?!="RATTLEVCS-RUST-LAUNCH-PERMIT-V1"{return None}
  let plan_sha=hash(field(&mut l,"plan-sha256")?)?;
  let boot=boot_id(field(&mut l,"boot-id")?)?;
  let namespace=identity(field(&mut l,"mount-namespace")?,' ')?;
  let start_ticks=positive(field(&mut l,"pid1-start-ticks")?)?;
  let mut mount_ids=[0;6];
  for (i,n) in NAMES.iter().enumerate(){mount_ids[i]=positive(field(&mut l,&format!("mount-{n}"))?)?;}
  if mount_ids.into_iter().collect::<BTreeSet<_>>().len()!=6{return None}
  let reader_enrollment_sha=hash(field(&mut l,"reader-enrollment-sha256")?)?;
  if l.next().is_some(){return None}
  Some(Self{plan_sha,process:ProcessWitness{boot,namespace,start_ticks},mount_ids,reader_enrollment_sha})
 }
}
fn valid_backing(s:&str)->bool {
 s=="/"||s.len()<=3072&&s.starts_with('/')&&s[1..].split('/').all(|p|
 !p.is_empty()&&p!="."&&p!=".."&&p.bytes().all(|x|x.is_ascii_alphanumeric()||b"._+-".contains(&x)))
}
fn nested(a:&str,b:&str)->bool{
 a==b || b=="/" || a.strip_prefix(b).is_some_and(|rest|rest.starts_with('/'))
}
fn parse_mountinfo(raw:&[u8])->Option<[Mount;6]>{
 if raw.len()>MAX_MOUNTINFO{return None}
 let s=std::str::from_utf8(raw).ok()?;
 let mut found:[Option<Mount>;6]=std::array::from_fn(|_|None);let mut ids=BTreeSet::new();
 for row in s.lines() {
  let f:Vec<_>=row.split_ascii_whitespace().collect();if f.len()<10{return None}
  let mid=positive(f[0])?;if !ids.insert(mid){return None}
  for (i,path) in PATHS.iter().enumerate(){
   if f[4]==*path {
    let (a,b)=f[2].split_once(':')?;canonical_u64(a)?;canonical_u64(b)?;
    if !valid_backing(f[3])||found[i].is_some(){return None}
    let ro=f[5].split(',').any(|x|x=="ro");let rw=f[5].split(',').any(|x|x=="rw");
    if ro==rw||ro!=RO[i]{return None}
    found[i]=Some(Mount{mid,fsdev:f[2].into(),backing:f[3].into(),readonly:ro});
   }else if nested(f[4],path){return None}
  }
 }
 let m:Vec<_>=found.into_iter().collect::<Option<_>>()?;
 // The service must not retain a writable alias (or writable ancestor
 // mount) exposing original data or the reader trust. In particular the
 // operator's temporary RW trust-setup alias must have been sealed/removed.
 for row in s.lines() {
  let f:Vec<_>=row.split_ascii_whitespace().collect();
  if f[5].split(',').any(|x|x=="rw"){
   for i in [0,5]{
    if f[2]==m[i].fsdev && (!valid_backing(f[3])||
       nested(f[3],&m[i].backing)||nested(&m[i].backing,f[3])){return None}
   }
  }
 }
 let a:&Mount=&m[1];let b=&m[4];
 if a.fsdev!=b.fsdev||a.backing!=b.backing{return None}
 // Distinct backing subtrees for all physical volumes, not merely different mount IDs.
 for (i,x) in m.iter().enumerate(){for (j,y) in m.iter().enumerate(){
  if i!=j&&!matches!((i,j),(1,4)|(4,1))&&x.fsdev==y.fsdev&&(nested(&x.backing,&y.backing)||nested(&y.backing,&x.backing)){return None}
 }}
 m.try_into().ok()
}
fn config_file_ok(raw:&[u8],o:ObservedConfig,path:&str,mountinfo:&[u8])->Option<()>{
 if !o.regular||o.uid!=0||o.gid!=0||o.mode&0o7777!=0o444||o.nlink!=1||
 o.len!=raw.len() as u64||o.id.ino==0||o.mount_id==0{return None}
 let mut selected=None;
 for row in std::str::from_utf8(mountinfo).ok()?.lines(){
  let f:Vec<_>=row.split_ascii_whitespace().collect();if f.len()<10{return None}
  if nested(path,f[4]){
   let id=positive(f[0])?;
   if id==o.mount_id{
    if selected.is_some()||!valid_backing(f[4])||!f[5].split(',').any(|x|x=="ro")||
      f[5].split(',').any(|x|x=="rw"){return None}
    selected=Some(f[4]);
   }
  }
 }
 let point=selected?;
 // No hidden deeper/stacked path mount may cover the fixed file.
 for row in std::str::from_utf8(mountinfo).ok()?.lines(){
  let f:Vec<_>=row.split_ascii_whitespace().collect();
  if nested(path,f[4])&&nested(f[4],point)&&positive(f[0])?!=o.mount_id{return None}
 }
 Some(())
}
fn reader_manifest(raw:&[u8],plan:&Plan,mid:u64)->Option<()> {
 let mut l=lines(raw)?;
 if l.next()?!="RATTLE-FORGE029-RO-ENROLLMENT-V1"||l.next()?!=plan.slug||
 l.next()?!=PATHS[4]||positive(l.next()?)?!=mid{return None}
 let mut ids=Vec::new();for _ in 0..5{ids.push(identity(l.next()? ,':')?);}
 if ids[0]!=plan.volumes[4]||ids.iter().copied().collect::<BTreeSet<_>>().len()!=5{return None}
 let r=l.next()?.strip_prefix(&format!("{}:",plan.slug))?;
 hash(r)?;if l.next().is_some(){return None}
 Some(())
}
/// PURE check of observations, not trusted file access. Observations must be
/// collected by the future trusted caller using exact nofollow descriptors,
/// root-owned RO plan/permit, validated owner/reader bytes, fresh mountinfo and
/// current PID1 witness. Clean custody/ledger and final TOCTOU-safe recheck are
/// mandatory additional gates. Never call exec solely based on this return.
pub fn match_contract(plan_raw:&[u8],permit_raw:&[u8],current:&ProcessWitness,
 mountinfo:&[u8],stats:&[ObservedStat;6],journal_binding:&[u8],registry_binding:&[u8],
 enrollment:&[u8],owner_digest:Hash,reader_digest:Hash,
 plan_file:ObservedConfig,permit_file:ObservedConfig,elapsed:Duration)->Option<Matched>{
 if elapsed>=MAX_LAUNCH_WAIT||enrollment.len()>MAX_TEXT||mountinfo.len()>MAX_MOUNTINFO||
 plan_file.id==permit_file.id{return None}
 let plan=Plan::parse(plan_raw)?;let permit=Permit::parse(permit_raw)?;
 if sha(plan_raw)?!=permit.plan_sha||*current!=permit.process||
 owner_digest!=plan.owner_sha||reader_digest!=plan.reader_sha||
 journal_binding.len()>512||journal_binding!=registry_binding||sha(journal_binding)?!=plan.binding_sha||
 !journal_binding.starts_with(format!("RattleVCS Registered isolated cutover v1\n{}\n",plan.slug).as_bytes())||
 sha(enrollment)?!=permit.reader_enrollment_sha{return None}
 let mounts=parse_mountinfo(mountinfo)?;
 config_file_ok(plan_raw,plan_file,PLAN_PATH,mountinfo)?;
 config_file_ok(permit_raw,permit_file,PERMIT_PATH,mountinfo)?;
 for i in 0..6{
  let st=stats[i];if !st.is_dir||st.uid!=65532||st.gid!=65532||st.mode&0o7777!=0o700||
  st.id!=plan.volumes[i]||mounts[i].mid!=permit.mount_ids[i]{return None}
 }
 reader_manifest(enrollment,&plan,mounts[4].mid)?;
 Some(Matched{plan})
}
impl Matched {
 /// Exact minimal profile, no arbitrary argv. This is diagnostic only;
 /// the existing supervisor parser and full admission must still run.
 /// Git write authorization remains the owner's existing PAT policy.
 pub fn candidate_supervisor_argv(&self)->Vec<String>{
  let p=&self.plan;
  ["/usr/local/bin/rv-owner-supervisor","--service","/usr/local/bin/rv-owner-service",
   "--service-sha",&hex(&p.owner_sha),"--port",&p.port.to_string(),"--",
   "--source-forge",PATHS[0],"--forge-copy",PATHS[1],"--enrollment",PATHS[2],"--registry",PATHS[3],
   "--slug",&p.slug,"--reader-trust",PATHS[5],"--reader-program","/usr/local/bin/rv-mcp-reader",
   "--reader-sha",&hex(&p.reader_sha),"--worker-authority",&p.authority,"--mcp-authority",&p.authority,
   "--requests","192"].iter().map(|x|x.to_string()).collect()
 }
}

#[cfg(test)]mod tests{
 use super::*;
 const BOOT:&str="01234567-89ab-cdef-0123-456789abcdef";
 const BINDING:&[u8]=b"RattleVCS Registered isolated cutover v1\nfixture\nsynthetic binding\n";
 fn fixture()->(String,String,ProcessWitness,String,[ObservedStat;6],String){
  let vol=[11,12,13,14,12,15];
  let mut plan="RATTLEVCS-RUST-LAUNCH-PLAN-V1\nprofile anchor-minimal-native\nslug fixture\n".to_owned();
  for (n,i) in NAMES.iter().zip(vol){plan.push_str(&format!("{n} 42 {i}\n"));}
  plan.push_str(&format!("owner-sha256 {}\nreader-sha256 {}\nbinding-sha256 {}\nauthority fixture.invalid\nlisten-port 18080\n",hex(&[1;32]),hex(&[2;32]),hex(&sha(BINDING).unwrap())));
  let current=ProcessWitness{boot:BOOT.into(),namespace:Identity{dev:4,ino:822},start_ticks:923};
  let enrollment=format!("RATTLE-FORGE029-RO-ENROLLMENT-V1\nfixture\n{}\n104\n42:12\n42:20\n42:21\n42:22\n42:23\nfixture:{}\n",PATHS[4],hex(&[5;32]));
  let mut permit=format!("RATTLEVCS-RUST-LAUNCH-PERMIT-V1\nplan-sha256 {}\nboot-id {BOOT}\nmount-namespace 4 822\npid1-start-ticks 923\n",hex(&sha(plan.as_bytes()).unwrap()));
  let mut mounts="10 1 0:99 / / ro,nosuid - overlay overlay rw\n".to_owned();
  for i in 0..6{let m=100+i;let mode=if RO[i]{"ro"}else{"rw"};permit.push_str(&format!("mount-{} {m}\n",NAMES[i]));
   mounts.push_str(&format!("{m} 1 0:42 /volume/{} {} {mode},nosuid - ext4 /dev/fixture rw\n",vol[i],PATHS[i]));}
  permit.push_str(&format!("reader-enrollment-sha256 {}\n",hex(&sha(enrollment.as_bytes()).unwrap())));
  let st=std::array::from_fn(|i|ObservedStat{is_dir:true,uid:65532,gid:65532,mode:0o40700,id:Identity{dev:42,ino:vol[i]}});
  (plan,permit,current,mounts,st,enrollment)
 }
 fn config(raw:&str,ino:u64)->ObservedConfig{ObservedConfig{regular:true,uid:0,gid:0,
  mode:0o100444,nlink:1,len:raw.len() as u64,id:Identity{dev:99,ino},mount_id:10}}
 fn run(p:&str,g:&str,w:&ProcessWitness,m:&str,s:&[ObservedStat;6],e:&str)->Option<Matched>{
  match_contract(p.as_bytes(),g.as_bytes(),w,m.as_bytes(),s,BINDING,BINDING,e.as_bytes(),[1;32],[2;32],
    config(p,1),config(g,2),Duration::from_secs(1))
 }
 #[test]fn exact_match_and_arguments(){
  let (p,g,w,m,s,e)=fixture();let r=run(&p,&g,&w,&m,&s,&e).unwrap();
  let argv=r.candidate_supervisor_argv();
  assert_eq!(argv[0],"/usr/local/bin/rv-owner-supervisor");assert!(argv.contains(&PATHS[0].to_owned()));
  assert!(!argv.iter().any(|a|a.starts_with("--edge")||a.starts_with("--writer")));
 }
 #[test]fn replay_wrong_namespace_process_or_boot(){
  let (p,g,w,m,s,e)=fixture();
  let mut bad=w.clone();bad.namespace.ino+=1;assert!(run(&p,&g,&bad,&m,&s,&e).is_none());
  let mut bad=w.clone();bad.start_ticks+=1;assert!(run(&p,&g,&bad,&m,&s,&e).is_none());
  let mut bad=w.clone();bad.boot="11234567-89ab-cdef-0123-456789abcdef".into();assert!(run(&p,&g,&bad,&m,&s,&e).is_none());
 }
 #[test]fn strict_grammar_and_plan_hash(){
  let (p,g,w,m,s,e)=fixture();
  for x in [p.replace("slug fixture","slug ../x"),p.replace("authority fixture.invalid","authority https://secret@host"),
    p.replace("listen-port 18080","listen-port 018080"),p.replace("active-ro 42 12","active-ro 42 11"),
    p.clone()+"extra argument\n",p.replace("fixture\n","other\n")]{
      assert!(run(&x,&g,&w,&m,&s,&e).is_none());}
  assert!(Plan::parse(&p.replace("slug fixture","slug ../x").into_bytes()).is_none());
  assert!(run(&p,&(g.clone()+"\n"),&w,&m,&s,&e).is_none());
  assert!(run(&p,&g.replace("mount-active 101","mount-active 100"),&w,&m,&s,&e).is_none());
 }
 #[test]fn stale_mount_ids_wrong_backing_and_submount_refused(){
  let (p,g,w,m,s,e)=fixture();
  for x in [m.replace("104 1","204 1"),m.replace("active-ro ro,","active-ro rw,"),
    m.replace("/volume/12 /srv/rattlevcs/active-ro","/volume/77 /srv/rattlevcs/active-ro"),
    m.clone()+"200 1 0:42 /volume/13 /srv/rattlevcs/active/repo rw - ext4 /dev/f rw\n",
    m.clone()+"200 1 0:42 /volume/12 /srv/rattlevcs/active rw - ext4 /dev/f rw\n"]{
       assert!(run(&p,&g,&w,&x,&s,&e).is_none());}
 }
 #[test]fn wrong_identity_mode_and_digest_refused(){
  let (p,g,w,m,s,e)=fixture();
  let mut a=s;a[0].id.ino+=1;assert!(run(&p,&g,&w,&m,&a,&e).is_none());
  let mut a=s;a[0].uid=0;assert!(run(&p,&g,&w,&m,&a,&e).is_none());
  let mut a=s;a[5].mode=0o40775;assert!(run(&p,&g,&w,&m,&a,&e).is_none());
  assert!(match_contract(p.as_bytes(),g.as_bytes(),&w,m.as_bytes(),&s,BINDING,b"other",e.as_bytes(),[1;32],[2;32],config(&p,1),config(&g,2),Duration::ZERO).is_none());
  assert!(match_contract(p.as_bytes(),g.as_bytes(),&w,m.as_bytes(),&s,BINDING,BINDING,e.as_bytes(),[9;32],[2;32],config(&p,1),config(&g,2),Duration::ZERO).is_none());
 }
 #[test]fn enrollment_is_namespace_bound_and_hashed(){
  let (p,g,w,m,s,e)=fixture();
  assert!(run(&p,&g,&w,&m,&s,&e.replace("104\n","204\n")).is_none());
  let altered=e.replace("104\n","204\n");let g2=g.replace(&hex(&sha(e.as_bytes()).unwrap()),&hex(&sha(altered.as_bytes()).unwrap()));
  assert!(run(&p,&g2,&w,&m,&s,&altered).is_none());
 }
 #[test]fn config_readonly_and_launch_deadline(){
  let (p,g,w,m,s,e)=fixture();
  let check=|x:ObservedConfig,y:ObservedConfig,elapsed:Duration|match_contract(p.as_bytes(),g.as_bytes(),&w,m.as_bytes(),&s,
    BINDING,BINDING,e.as_bytes(),[1;32],[2;32],x,y,elapsed);
  let a=config(&p,1);let b=config(&g,2);
  assert!(check(a,b,Duration::from_secs(299)).is_some());
  assert!(check(a,b,MAX_LAUNCH_WAIT).is_none());
  let mut bad=a;bad.uid=65532;assert!(check(bad,b,Duration::ZERO).is_none());
  let mut bad=a;bad.mode=0o100644;assert!(check(bad,b,Duration::ZERO).is_none());
  let mut bad=a;bad.nlink=2;assert!(check(bad,b,Duration::ZERO).is_none());
  let mut bad=b;bad.id=a.id;assert!(check(a,bad,Duration::ZERO).is_none());
  assert!(run(&p,&g,&w,&m.replace("/ / ro,nosuid","/ / rw,nosuid"),&s,&e).is_none());
  assert!(run(&p,&g,&w,&(m.clone()+"210 10 0:33 /file /etc/rattlevcs/launcher-plan.v1 rw - ext4 /dev/f rw\n"),&s,&e).is_none());
 }
 #[test]fn leftover_rw_trust_and_original_aliases_refused(){
  let (p,g,w,m,s,e)=fixture();
  for v in [11,15]{
   let raw=format!("{m}230 1 0:42 /volume/{v} /srv/rattlevcs/unsafe-alias rw - ext4 /dev/f rw\n");
   assert!(run(&p,&g,&w,&raw,&s,&e).is_none());
  }
 }
 #[test]fn proc_stat_command_parentheses_and_field_index(){
  let ns=Identity{dev:4,ino:99};let boot=format!("{BOOT}\n");
  // Starttime index 19 among fields starting at state.
  let line=format!("1 (a ) b ( c)) S {} 12345 7 8\n",(1..19).map(|_|"0").collect::<Vec<_>>().join(" "));
  let w=process_witness(line.as_bytes(),boot.as_bytes(),ns).unwrap();
  assert_eq!(w.start_ticks,12345);
  assert!(process_witness(line.replacen("1 (","2 (",1).as_bytes(),boot.as_bytes(),ns).is_none());
  assert!(process_witness(line.as_bytes(),b"invalid\n",ns).is_none());
 }
}
