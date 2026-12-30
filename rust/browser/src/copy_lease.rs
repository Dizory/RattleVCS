// SPDX-License-Identifier: MIT
//! Exclusive OFFLINE maintenance owner; no active native holder is reused.
#[path="../../owner/host_layout.rs"]
mod host_layout;
mod reviews;
use super::*;
use std::fs::{File,Metadata,OpenOptions};
use std::io::{Read,Write};
use std::os::fd::{AsRawFd,FromRawFd};
use std::os::unix::{fs::{MetadataExt,OpenOptionsExt},net::UnixStream};
use std::path::{Path,PathBuf};

const STABLE:&str=".rv-native-catalogue-plan";
const LOCK:&str=".rv-forge.lock";
const RECEIPT:&str=".rv-native-registered-binding";
#[cfg(target_arch="x86_64")] const O_DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")] const O_DIRECTORY:i32=0o040000;
#[cfg(target_arch="x86_64")] const O_NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")] const O_NOFOLLOW:i32=0o100000;
const O_NONBLOCK:i32=0o4000;
const O_CLOEXEC:i32=0o2000000;
const FLAG_EXCLUSIVE:i32=0o200;
const FLAG_CREATE:i32=0o100;
const FLAG_WRITE:i32=1;
const AT_REMOVEDIR:i32=0x200;
const KIND_DIR:u32=0o040000;
const KIND_FILE:u32=0o100000;
unsafe extern "C"{
 fn openat(fd:i32,name:*const u8,flags:i32,mode:u32)->i32;
 fn mkdirat(fd:i32,name:*const u8,mode:u32)->i32;
 fn unlinkat(fd:i32,name:*const u8,flags:i32)->i32;
 fn renameat2(old:i32,old_nm:*const u8,new:i32,new_nm:*const u8,flags:u32)->i32;
 fn flock(fd:i32,operation:i32)->i32;
 fn fcntl(fd:i32,command:i32,...)->i32;
 fn recv(fd:i32,buf:*mut u8,len:usize,flags:i32)->isize;
 fn __errno_location()->*const i32;
 fn geteuid()->u32;
 fn getegid()->u32;
}
pub fn id(m:&Metadata)->(u64,u64){(m.dev(),m.ino())}
pub fn fid(f:&File)->Option<(u64,u64)>{Some(id(&f.metadata().ok()?))}
pub fn slug(s:&str)->bool{slug_ok(s.as_bytes())}
pub fn code(b:&[u8])->bool{b.len()==64&&b.iter().all(|x|x.is_ascii_digit()||matches!(x,b'a'..=b'f'))}
pub fn decimal(x:&str)->Option<u64>{
 if x.is_empty()||x.len()>20||!x.bytes().all(|b|b.is_ascii_digit())||(x.starts_with('0')&&x.len()!=1){return None}
 x.parse().ok()
}
pub fn parse_id(raw:&str)->Option<(u64,u64)>{
 let (a,b)=raw.split_once(' ')?;
 Some((decimal(a)?,decimal(b)?))
}
pub fn leaf(s:&str)->Option<Vec<u8>>{
 if s.is_empty()||s.len()>128||matches!(s,"."|"..")||!s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'_'|b'-')){return None}
 let mut v=s.as_bytes().to_vec();v.push(0);Some(v)
}
pub fn meta(m:&Metadata,kind:u32,mode:u32)->Option<()> {
 (m.uid()==unsafe{geteuid()}&&m.gid()==unsafe{getegid()}&&m.mode()&0o177777==kind|mode&&
  (kind==KIND_DIR||m.nlink()==1)).then_some(())
}
pub fn mount(f:&File)->Option<u64>{
 let mut s=String::new();File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd())).ok()?.take(4096).read_to_string(&mut s).ok()?;
 decimal(s.lines().find_map(|x|x.strip_prefix("mnt_id:"))?.trim())
}
pub fn dir_check(f:&File,want:u64)->Option<()>{
 meta(&f.metadata().ok()?,KIND_DIR,0o700)?;
 (mount(f)?==want).then_some(())
}
fn path_dir(p:&Path)->Option<File>{
 if !p.is_absolute()||p.canonicalize().ok()?!=p{return None}
 OpenOptions::new().read(true).custom_flags(O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK|O_CLOEXEC).open(p).ok()
}
pub fn entry(d:&File,name:&str)->Option<Option<Metadata>>{
 leaf(name)?;
 match std::fs::symlink_metadata(format!("/proc/self/fd/{}/{}",d.as_raw_fd(),name)){
  Ok(v)=>Some(Some(v)),
  Err(v) if v.kind()==io::ErrorKind::NotFound=>Some(None),
  _=>None,
 }
}
pub fn absent(d:&File,name:&str)->Option<()>{
 entry(d,name)?.is_none().then_some(())
}
pub fn open(d:&File,name:&str,flags:i32)->Option<File>{
 let key=leaf(name)?;
 let fd=unsafe{openat(d.as_raw_fd(),key.as_ptr(),O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK|flags,0o600)};
 if fd<0{return None}
 let f=unsafe{File::from_raw_fd(fd)};
 if mount(&f)?!=mount(d)?{return None}
 Some(f)
}
pub fn dir(d:&File,name:&str)->Option<File>{
 let f=open(d,name,O_DIRECTORY)?;
 dir_check(&f,mount(d)?)?;Some(f)
}
pub fn read(d:&File,name:&str,cap:usize)->Option<Vec<u8>>{
 read_mode(d,name,cap,0o600)
}
fn read_mode(d:&File,name:&str,cap:usize,mode:u32)->Option<Vec<u8>>{
 let f=open(d,name,0)?;
 let m=f.metadata().ok()?;meta(&m,KIND_FILE,mode)?;
 if m.len()>cap as u64{return None}
 let mut out=Vec::new();(&f).take((cap+1) as u64).read_to_end(&mut out).ok()?;
 let fresh=f.metadata().ok()?;
 if id(&fresh)!=id(&m)||fresh.len()!=m.len()||out.len() as u64!=m.len()||fresh.ctime()!=m.ctime()||fresh.ctime_nsec()!=m.ctime_nsec(){return None}
 Some(out)
}
pub fn write(d:&File,name:&str,bytes:&[u8])->Option<()>{
 let mut f=open(d,name,FLAG_WRITE|FLAG_CREATE|FLAG_EXCLUSIVE)?;
 meta(&f.metadata().ok()?,KIND_FILE,0o600)?;
 f.write_all(bytes).ok()?;f.sync_all().ok()?;Some(())
}
pub fn mkdir(d:&File,name:&str)->Option<File>{
 let n=leaf(name)?;
 if unsafe{mkdirat(d.as_raw_fd(),n.as_ptr(),0o700)}!=0{return None}
 dir(d,name)
}
pub fn remove(d:&File,n:&str,subdir:bool)->Option<()>{
 let k=leaf(n)?;
 (unsafe{unlinkat(d.as_raw_fd(),k.as_ptr(),if subdir{AT_REMOVEDIR}else{0})}==0).then_some(())
}
pub fn move_new(a:&File,n:&str,b:&File,to:&str)->Option<()>{
 if mount(a)?!=mount(b)?{return None}
 let x=leaf(n)?;let y=leaf(to)?;
 (unsafe{renameat2(a.as_raw_fd(),x.as_ptr(),b.as_raw_fd(),y.as_ptr(),1)}==0).then_some(())
}
pub fn names(d:&File,limit:usize)->Option<Vec<String>>{
 let mut r=Vec::new();
 for at in std::fs::read_dir(format!("/proc/self/fd/{}",d.as_raw_fd())).ok()?{
  if r.len()>=limit{return None}
  let n=at.ok()?.file_name().into_string().ok()?;leaf(&n)?;r.push(n);
 }
 r.sort();Some(r)
}
pub fn synced(f:&File)->Option<()>{f.sync_all().ok()}

fn mounted(p:&Path,want:u64,ro:bool)->Option<()>{
 // Private mount evidence from inside the dedicated offline namespace.
 let mut text=String::new();File::open("/proc/self/mountinfo").ok()?.take(131_073).read_to_string(&mut text).ok()?;
 if text.len()>131_072{return None}
 let mut count=0u8;
 for line in text.lines(){
  let mut fields=line.split(' ');let index=fields.next()?;fields.next()?;fields.next()?;fields.next()?;
  let point=fields.next()?;let opts=fields.next()?;
  if point==p.to_str()?{
   if decimal(index)?!=want||opts.split(',').any(|o|o==if ro{"rw"}else{"ro"})||!opts.split(',').any(|o|o==if ro{"ro"}else{"rw"}){return None}
   count=count.checked_add(1)?;
  }else if Path::new(point).starts_with(p){return None}
 }
 (count==1).then_some(())
}
fn lease(root:&File,should:(u64,u64))->Option<File>{
 let f=open(root,LOCK,0)?;
 let m=f.metadata().ok()?;meta(&m,KIND_FILE,0o600)?;
 if id(&m)!=should||m.len()!=0||unsafe{flock(f.as_raw_fd(),2|4)}!=0{return None}
 Some(f)
}
fn exact_root(root:&File,permissive:bool,forge_id:&[u8])->Option<()>{
 let mut names=names(root,12)?;
 if permissive{names.retain(|n|!matches!(n.as_str(),".rv-native-repo-maint-v1"|".rv-native-repo-maint-done-v1"));}
 if names!=[".rv-forge-schema6",".rv-forge-v1",".rv-forge.lock",".rv-v011-source",".rv-v027-copy-receipt","auth","repos"]{return None}
 if read(root,".rv-forge-v1",128)?!=forge_id||
   read(root,".rv-forge-schema6",128)?!=b"RattleVCS Forge: witnessed PR merge outbox v6\n"||
   read(root,".rv-v011-source",128)?!=b"fresh-v027\n"||
   read(root,".rv-v027-copy-receipt",128)?!=b"RattleVCS Forge 0.27 fresh; no rollback source\n"{return None}
 Some(())
}

struct Hot{
 life:UnixStream,side:File,side_path:PathBuf,side_mid:u64,side_id:(u64,u64),gate_id:(u64,u64),allowed:Vec<(String,u16,u16)>, peers:Vec<(String,String,(u64,u64))>,
 live_repositories:bool,
}
fn has_lease(f:&File,expect:(u64,u64))->Option<()>{
 let m=f.metadata().ok()?;meta(&m,KIND_FILE,0o600)?;
 if id(&m)!=expect||m.len()!=0||unsafe{fcntl(f.as_raw_fd(),3,0)}&3!=0{return None;}
 let mut text=String::new();
 File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd())).ok()?.take(4097).read_to_string(&mut text).ok()?;
 if text.len()>4096{return None;}
 let mut locks=text.lines().filter(|s|s.starts_with("lock:"));
 let w=locks.next()?.split_ascii_whitespace().collect::<Vec<_>>();
 let mut p=w.get(6)?.split(':');
 let major=u64::from_str_radix(p.next()?,16).ok()?;let minor=u64::from_str_radix(p.next()?,16).ok()?;
 let inode=decimal(p.next()?)?;
 let dev=(major&0xfff)<<8|(major&!0xfff)<<32|(minor&0xff)|(minor&!0xff)<<12;
 (w.len()==9&&w[2..5]==["FLOCK","ADVISORY","WRITE"]&&w[7..]==["0","EOF"]&&
    p.next().is_none()&&(dev,inode)==expect&&locks.next().is_none()).then_some(())
}
fn take_fd(s:&str)->Option<i32>{
 let fd=i32::try_from(decimal(s)?).ok()?;
 (fd>=3&&unsafe{fcntl(fd,1,0)}>=0).then_some(fd)
}
impl Hot{
 fn open(args:&[String],source:(u64,u64),dest:(u64,u64),root:&Path,old:&Path,merge:bool)->Option<(Self,File,File)>{
  let live_repositories=args.get(9)?=="catalogue:live";
  let first_member=9+usize::from(live_repositories);
  if !(first_member+1..=first_member+super::repository_limits::repository_capacity(live_repositories)).contains(&args.len()){return None;}
  let a=take_fd(&args[0])?;let b=take_fd(&args[1])?;let c=take_fd(&args[2])?;
  if [a,b,c].iter().any(|k|[a,b,c].iter().filter(|x|*x==k).count()!=1){return None;}
  for fd in [a,b,c]{if unsafe{fcntl(fd,2,1)}<0{return None;}}
  let (first,second,life)=unsafe{(File::from_raw_fd(a),File::from_raw_fd(b),UnixStream::from_raw_fd(c))};
  if life.peer_addr().ok()?.as_pathname().is_some()||life.local_addr().ok()?.as_pathname().is_some(){return None;}
  has_lease(&first,source)?;has_lease(&second,dest)?;
  let side_path=PathBuf::from(&args[3]);
  if !super::volume::private_path(&side_path)||side_path.starts_with(root)||root.starts_with(&side_path)||
      side_path.starts_with(old)||old.starts_with(&side_path){return None;}
  let side=path_dir(&side_path)?;let side_mid=decimal(&args[4])?;
  let side_id=(decimal(&args[5])?,decimal(&args[6])?);
  let gate_id=(decimal(&args[7])?,decimal(&args[8])?);
  let mut allowed=Vec::new();
  let mut peers=Vec::new();
  for value in &args[first_member..]{
   if let Some(raw)=value.strip_prefix("read:"){
    let mut fields=raw.split(':');
    let (n,nonce)=(fields.next()?,fields.next()?);
    let (dev,ino)=(decimal(fields.next()?)?,decimal(fields.next()?)?);
    if !slug(n)||!code(nonce.as_bytes())||ino==0||fields.next().is_some()||
       peers.iter().any(|(s,_,_)|s==n){return None}
    peers.push((n.to_owned(),format!("{n}:{nonce}"),(dev,ino)));
    continue;
   }
   let (n,m)=value.split_once(':')?;
   let (m,a)=m.split_once(':').unwrap_or((m,"0"));
   let mcp=m.parse::<u16>().ok()?;let api=a.parse::<u16>().ok()?;
   if !slug(n)||!merge_issue_grant::masks(mcp,api,merge)||mcp.to_string()!=m||api.to_string()!=a||
      allowed.iter().any(|(s,_,_)|s==n){return None;}
   allowed.push((n.to_string(),mcp,api));
  }
  if allowed.is_empty()||live_repositories&&allowed.len()!=1||peers.iter().any(|(n,_,_)|allowed.iter().any(|(s,_,_)|s==n)){return None}
  let out=Self{life,side,side_path,side_mid,side_id,gate_id,allowed,peers,live_repositories};
  out.live()?;Some((out,first,second))
 }
 fn live(&self)->Option<()>{
  let mut byte=0u8;
  if unsafe{recv(self.life.as_raw_fd(),&mut byte,1,0x40|2)}>=0||unsafe{*__errno_location()}!=11{return None;}
  self.gate().map(|_|())
 }
 fn gate(&self)->Option<File>{
  let d=path_dir(&self.side_path)?;
  for f in [&self.side,&d]{dir_check(f,self.side_mid)?;if fid(f)?!=self.side_id{return None;}}
  let f=open(&self.side,".rv-native-publish.lock",0)?;
  let m=f.metadata().ok()?;meta(&m,KIND_FILE,0o600)?;
  (id(&m)==self.gate_id&&m.len()==0).then_some(f)
 }
}
pub(super) struct MergeConfig<'a>{pub trust:&'a Path,pub pack:&'a str,pub open:bool,pub merge_commit:bool,pub fingerprint:&'a str}
pub struct Handoff{
 src:PathBuf, dst:PathBuf, pub root:File,pub repos:File,
 source:File,_source_lock:File,_dest_lock:File,
 source_mid:u64,copy_mid:u64,source_id:(u64,u64),dest_id:(u64,u64),
 source_lock:(u64,u64),dest_lock:(u64,u64),
 binding:File,record:Vec<u8>,receipt:Vec<u8>,cwd:File,control_path:PathBuf,external:Option<super::external_trust::External>,
 pub registry:File,pub anchor:String,forge_id:Vec<u8>,hot:Option<Hot>,merge:Option<merge_issue_grant::Evidence>,merge_commit:bool,
}
impl Handoff{
 pub fn start(f:&volume::Fence,args:Option<&[String]>,merge:Option<MergeConfig<'_>>,external:Option<super::external_trust::External>)->Option<Self>{
  let (dst_id,repo_id,db_id,reg,dest_lock)=f.copy_binding()?;
  // Read a privately pre-approved, path-bound, explicitly selected operation.
  let trust_path=std::fs::canonicalize(".").ok()?;
  let control_path=if let Some(e)=external{
   if trust_path!=Path::new(super::external_trust::TRUST){return None}
   e.live()?;PathBuf::from(super::external_trust::CONTROL)
  }else{trust_path.clone()};
  let cwd=path_dir(&control_path)?;
  if let Some(e)=external{e.matches_control(&cwd)?;}
  let plan=read(&cwd,STABLE,4096)?;
  let binding=open(&cwd,STABLE,0)?;
  let p=str::from_utf8(&plan).ok()?;
  if !p.ends_with('\n'){return None}
  let items:Vec<_>=p.lines().collect();
  if items.len()!=10||items[0]!="RATTLE-LOCAL-CATALOGUE-PLAN-V1"{return None}
  let src=PathBuf::from(items[1]);let dst=PathBuf::from(items[2]);
  let anchor=items[3];let src_id=parse_id(items[5])?;
  if !slug(anchor)||items[4]!="owner-catalogue-v2"||anchor!=f.slug||
    parse_id(items[6])?!=dst_id||parse_id(items[7])?!=db_id||parse_id(items[9])?!=dest_lock{return None}
  let receipt=read(&cwd,RECEIPT,512)?;
  let lines:Vec<_>=str::from_utf8(&receipt).ok()?.strip_suffix('\n')?.split('\n').collect();
  if lines.len()!=9||lines[0]!="RattleVCS Registered isolated cutover v1"||lines[1]!=anchor||
    parse_id(lines[2])?!=src_id||parse_id(lines[3])?!=dst_id||parse_id(lines[4])?!=repo_id||
    parse_id(lines[5])?!=db_id||lines[6].as_bytes()!=reg||!code(lines[7].as_bytes())||!code(lines[8].as_bytes()){return None}
  // This is deliberately a disposable-only lab, not an admin program that
  // can be pointed at a user's mounted data or a normal private instance.
  if host_layout::selected(&src,&dst){
   if !host_layout::permitted(&src,&dst,Path::new(host_layout::STATE),&control_path){return None}
  }else{
  let fixture=dst.parent()?;let test=fixture.parent()?;
  if test.parent()!=Some(Path::new("/tmp"))||!test.file_name()?.to_str()?.starts_with("rv-newrepo-")||
     fixture.file_name()?.to_str()? !="fixture"||src!=fixture.join("original")||dst!=fixture.join("copy")||
     external.is_some()||control_path!=test.join("control"){return None}
  }
  let source=path_dir(&src)?;let root=path_dir(&dst)?;
  let source_mid=mount(&source)?;let copy_mid=mount(&root)?;
  dir_check(&source,source_mid)?;dir_check(&root,copy_mid)?;
  if fid(&source)?!=src_id||fid(&root)?!=dst_id||src_id==dst_id||source_mid==copy_mid{return None}
  mounted(&src,source_mid,true)?;mounted(&dst,copy_mid,false)?;
  let source_lock=parse_id(items[8])?;
  let (hot,first,second)=match args{
   None=>(None,lease(&source,source_lock)?,lease(&root,dest_lock)?),
   Some(x)=>{let (h,a,b)=Hot::open(x,source_lock,dest_lock,&dst,&src,merge.is_some())?;(Some(h),a,b)},
  };
  if let Some(h)=hot.as_ref().filter(|h|external.is_some()||h.live_repositories){
   if h.allowed.len()!=1||(!h.live_repositories&&!h.peers.is_empty())||h.allowed[0].0!=anchor{return None}
  }
  let forge_id=read(&source,".rv-forge-v1",128)?;
  let suffix=forge_id.strip_prefix(b"RattleVCS Forge v1\n")?.strip_suffix(b"\n")?;
  if !code(suffix){return None}
  exact_root(&source,false,&forge_id)?;exact_root(&root,true,&forge_id)?;
  let pair_nonce=format!("{}\n",lines[7]);
  if read(&dir(&source,"auth")?,".rv-lfs-instance-v1",65)?!=pair_nonce.as_bytes()||
     read(&dir(&root,"auth")?,".rv-lfs-instance-v1",65)?!=pair_nonce.as_bytes(){return None}
  let repos=dir(&root,"repos")?;
  let original=dir(&source,"repos")?;
  if names(&original,1)?!=[format!("{anchor}.git")]{return None}
  if read(&dir(&original,&format!("{anchor}.git"))?,".rv-forge-registration",128)?!=reg||
     read(&dir(&repos,&format!("{anchor}.git"))?,".rv-forge-registration",128)?!=reg{return None}
  let registry=dir(&cwd,"native-enrolled-v2")?;
  let merge_commit=merge.as_ref().is_some_and(|c|c.open&&c.merge_commit);
  let merge=match merge{
   None=>None,
   Some(config)=>{
    let h=hot.as_ref()?;if h.allowed.len()!=1||h.allowed[0].0!=anchor{return None}
    // The operator merge-issue marker is part of the fresh browser trust.
    let proof=merge_issue_grant::Evidence::open(&trust_path,config.trust,anchor,reg,config.pack,config.open).ok()?;
    if proof.fingerprint().ok()?.as_str()!=config.fingerprint{return None}Some(proof)
   }
  };
  let out=Self{src,dst,root,repos,source,_source_lock:first,_dest_lock:second,source_mid,copy_mid,source_id:src_id,dest_id:dst_id,
      source_lock,dest_lock,binding,record:plan.clone(),receipt:receipt.clone(),cwd,control_path,external,registry,anchor:anchor.to_string(),forge_id,hot,merge,merge_commit};
  out.live(dest_lock)?;Some(out)
 }
 /// A display/read witness, never an agent token or a mutation grant.
 pub fn browser_peer(&self,name:&str)->bool{
  let Some((_,marker,identity))=self.hot.as_ref().and_then(|h|h.peers.iter().find(|(slug,_,_)|slug==name))else{return false};
  (||{
   let member=dir(&self.repos,&format!("{name}.git"))?;
   if fid(&member)?!=*identity||read(&member,".rv-forge-registration",128)?!=marker.as_bytes(){return None}
   let expected=format!("RATTLE-COLD-NATIVE-MEMBER-V2\n{marker}\n{} {}\n",identity.0,identity.1);
   (read(&self.registry,name,220)?==expected.as_bytes()).then_some(())
  })().is_some()
 }
 pub fn live_repositories(&self)->bool{self.hot.as_ref().is_some_and(|h|h.live_repositories)}
 pub fn active_member(&self,name:&str)->bool{self.live_repositories()&&(name==self.anchor||self.browser_peer(name))}
 pub(super) fn member_witness(&self,name:&str)->Option<[u8;32]>{
  if !self.active_member(name){return None}
  sha(&read(&dir(&self.repos,&format!("{name}.git"))?,".rv-forge-registration",128)?)
 }
 pub(super) fn fork_destination(&self,name:&str)->bool{
  if !self.live_repositories()||!self.browser_peer(name){return false}
  (||{
   let repo=dir(&self.repos,&format!("{name}.git"))?;
   absent(&repo,"packed-refs")?;
   names(&dir(&dir(&repo,"refs")?,"heads")?,0)?;
   Some(())
  })().is_some()
 }
 /// Resolve the protected publication witness only against repositories
 /// visible to this actor. A digest or an unapproved slug is never displayed.
 pub(super) fn fork_parent<'a>(&self,target:&str,visible:&'a [String])->Option<&'a str>{
  if !self.live_repositories()||!self.browser_peer(target){return None}
  let ledger=dir(&dir(&self.journal_root()?,target)?,"receipts")?;
  for file in names(&ledger,1024)?{
   let Some(ordinal)=file.strip_suffix(".p") else{continue};
   let published=read_mode(&ledger,&file,super::browser_fork::RECEIPT_BYTES+1,0o400)?;
   if !published.starts_with(b"pRPF1"){continue}
   let intent=read_mode(&ledger,&format!("{ordinal}.i"),super::browser_fork::RECEIPT_BYTES,0o400)?;
   let source=super::browser_fork::source_witness(&intent,&published)?;
   if let Some(candidate)=visible.iter().find(|name|name.as_str()!=target&&self.member_witness(name)==Some(source)){
    return Some(candidate)
   }
  }
  None
 }
 pub(super) fn incoming_fork<'a>(&self,repository:&str,branch:&str,visible:&'a [String])->Option<&'a str>{
  if !self.live_repositories()||repository!=self.anchor||!branch.starts_with("fork-incoming/"){return None}
  let ledger=dir(&self.hot.as_ref()?.side,"receipts")?;
  for file in names(&ledger,1024)?{
   let Some(ordinal)=file.strip_suffix(".p") else{continue};
   let published=read_mode(&ledger,&file,super::browser_fork::RECEIPT_BYTES+1,0o400)?;
   if !published.starts_with(b"pRPF3"){continue}
   let intent=read_mode(&ledger,&format!("{ordinal}.i"),super::browser_fork::RECEIPT_BYTES,0o400)?;
   let Some(witness)=super::browser_fork::review_witness(&intent,&published,branch)else{continue};
   return visible.iter().find(|name|name.as_str()!=repository&&self.member_witness(name)==Some(witness)).map(String::as_str)
  }
  None
 }
 pub(super) fn journal_root(&self)->Option<File>{dir(&self.cwd,"native-journals-v2")}
 pub(super) fn member_binding(&self,slug:&str,marker:&str,identity:(u64,u64))->Option<String>{
  let digest=sha(&self.receipt)?.iter().map(|b|format!("{b:02x}")).collect::<String>();
  Some(format!("RATTLE-DYNAMIC-WRITER-V2\n{slug}\n{marker}\n{digest}\n{} {}\n",identity.0,identity.1))
 }
 pub fn agent_grants(&self,slug:&str)->Option<(u16,u16)>{
  match &self.hot{None=>Some((1,0)),Some(h)=>h.allowed.iter().find(|(n,_,_)|n==slug).map(|(_,m,a)|{
   let enabled=slug==self.anchor&&*m&merge_issue_grant::MERGE!=0&&self.merge.as_ref().is_some_and(|p|p.live());
   (*m&merge_issue_grant::OLD_MASK|if enabled{merge_issue_grant::MERGE}else{0},*a)
  })}
 }
 pub fn pr_open(&self)->bool{self.is_hot()&&self.merge.as_ref().is_some_and(|p|p.permits_open())}
 pub fn pr_merge(&self)->bool{self.is_hot()&&self.merge.as_ref().is_some_and(|p|p.permits_merge())}
 pub fn pr_merge_commit(&self)->bool{self.merge_commit&&self.pr_merge()&&self.pr_open()}
 pub fn hot_gate(&self)->Option<Option<File>>{
  let Some(h)=&self.hot else{return Some(None);};
  self.live(self.dest_lock)?;
  let f=h.gate()?;
  if unsafe{flock(f.as_raw_fd(),2|4)}!=0{return None;}
  has_lease(&f,h.gate_id)?;self.live(self.dest_lock)?;
  Some(Some(f))
 }
 pub fn owner_alive(&self)->bool{self.hot.as_ref().is_none_or(|h|h.live().is_some())}
 pub fn is_hot(&self)->bool{self.hot.is_some()}
 pub fn live(&self,from_ro_lock:(u64,u64))->Option<()>{
  let control=path_dir(&self.control_path)?;
  if fid(&control)?!=fid(&self.cwd)?||mount(&control)?!=mount(&self.cwd)?{return None}
  if let Some(e)=self.external{e.matches_control(&control)?;}
  if host_layout::selected(&self.src,&self.dst)&&!host_layout::permitted(&self.src,&self.dst,Path::new(host_layout::STATE),&self.control_path){return None}
  if let Some(h)=&self.hot{h.live()?;has_lease(&self._source_lock,self.source_lock)?;has_lease(&self._dest_lock,self.dest_lock)?;}
  if from_ro_lock!=self.dest_lock{return None}
  let s=path_dir(&self.src)?;let d=path_dir(&self.dst)?;
  if fid(&s)?!=self.source_id||fid(&d)?!=self.dest_id||fid(&self.source)?!=self.source_id||fid(&self.root)?!=self.dest_id||
    id(&entry(&s,LOCK)??)!=self.source_lock||id(&entry(&d,LOCK)??)!=self.dest_lock{return None}
  mounted(&self.src,self.source_mid,true)?;mounted(&self.dst,self.copy_mid,false)?;
  if fid(&dir(&d,"repos")?)?!=fid(&self.repos)?||fid(&self.binding)?!=id(&entry(&self.cwd,STABLE)??)||
    read(&self.cwd,STABLE,4096)?!=self.record||read(&self.cwd,RECEIPT,512)?!=self.receipt||
    fid(&dir(&self.cwd,"native-enrolled-v2")?)?!=fid(&self.registry)?{return None}
  // The new catalogue guard is allowed only by this maintenance holder.
  // All other changes to the exact root layout are refused here.
  exact_root(&s,false,&self.forge_id)?;exact_root(&d,true,&self.forge_id)
 }
}
