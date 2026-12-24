// SPDX-License-Identifier: MIT
//! Explicit cold trust bootstrap on platforms without mount_setattr.
//! The proof runs in the actual future serving mount namespace; the
//! independent installer writes to the exact approved RW backing only.
//! The runtime must independently check the final read-only manifest.
use super::*;
use std::ffi::c_void;
use std::os::unix::fs::PermissionsExt;
const RO:&str="/srv/rattlevcs/active-ro";
const RW:&str="/srv/rattlevcs/active-auth-rw";
const PERMIT:&str="/etc/rattlevcs/install-emitted.v1";
const RO_HEAD:&str="RATTLE-FORGE029-RO-ENROLLMENT-V1";
const RW_HEAD:&str="RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1";
#[link(name="crypto")]
unsafe extern "C"{fn EVP_Q_digest(ctx:*mut c_void,name:*const u8,prop:*const u8,input:*const u8,len:usize,out:*mut u8,n:*mut usize)->i32;}
fn slug(name:&str)->bool{
 !name.is_empty()&&name.len()<=63&&!name.starts_with('-')&&!name.ends_with('-')&&name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')
}
fn role(path:&Path)->Option<(&'static str,bool,&'static str)>{
 match path.to_str()? {
 "/srv/rattlevcs/reader-trust"=>Some(("reader",false,".rv-cutover-enrollment")),
 "/srv/rattlevcs/writer-trust"=>Some(("writer",true,".rv-collab-rw-enrollment")),
 "/srv/rattlevcs/browser-trust"=>Some(("browser",true,".rv-collab-rw-enrollment")),
 _=>None,
 }
}
fn admin_dirs()->io::Result<()>{
 for p in ["/","/srv","/srv/rattlevcs","/etc","/etc/rattlevcs"]{
  let m=std::fs::symlink_metadata(p)?;
  ok(m.is_dir()&&m.uid()==0&&m.mode()&0o022==0)?;
 }Ok(())
}
fn empty(f:&File)->io::Result<()>{
 ok(std::fs::read_dir(format!("/proc/self/fd/{}",f.as_raw_fd()))?.next().is_none())
}
fn decimal(s:&str)->bool{
 s.parse::<u64>().is_ok_and(|v|v>0&&v.to_string()==s)
}
fn identity(s:&str)->bool{s.split_once(':').is_some_and(|(dev,ino)|dev.parse::<u64>().is_ok_and(|v|v.to_string()==dev)&&decimal(ino))}
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn valid_record(raw:&[u8],name:&str,rw:bool)->bool{
 if !slug(name)||raw.len()>4096{return false}
 let Ok(s)=std::str::from_utf8(raw)else{return false};
 let Some(body)=s.strip_suffix('\n')else{return false};
 let parts=body.split('\n').collect::<Vec<_>>();
 // Projection order deliberately matches the existing canonical format.
 let (count,first,ids,reg)=if rw{(13,6,6,12)}else{(10,4,5,9)};
 if parts.len()!=count||parts[0]!=if rw{RW_HEAD}else{RO_HEAD}||
 parts[1]!=name||parts[2]!=RO{return false}
 if rw{
  if parts[3]!=RW||!decimal(parts[4])||!decimal(parts[5])||parts[4]==parts[5]{return false}
 }else if !decimal(parts[3]){return false}
 let keys=&parts[first..first+ids];
 if !keys.iter().all(|s|identity(s))||keys.iter().enumerate().any(|(i,k)|keys[..i].contains(k)){return false}
 parts[reg].strip_prefix(&format!("{name}:")).is_some_and(hex64)
}
pub(super) fn check_emit(rw:bool,ro:&Path,rwp:Option<&Path>,tp:&Path,t:&File,map:&BTreeMap<u64,Row>)->io::Result<()>{
 admin_dirs()?;
 let (_,want,_)=role(tp).ok_or_else(bad)?;
 ok(want==rw&&ro==Path::new(RO)&&rwp==(if rw{Some(Path::new(RW))}else{None}))?;
 let mt=mid(t)?;exact_mount(map,mt,tp,true)?;
 empty(t)
}
pub(super) fn emit(rw:bool,ro:&Path,rwp:Option<&Path>,tp:&Path,t:&File,map:&BTreeMap<u64,Row>,name:&str,raw:&[u8])->io::Result<()>{
 check_emit(rw,ro,rwp,tp,t,map)?;
 ok(valid_record(raw,name,rw)&&rows()?==*map&&id(&exact_dir(tp)?)?==id(t)?)?;
 // stdout is exactly the canonical non-bearer record. No key or manifest
 // file is created while the proof's original Forge lease is held.
 let mut out=io::stdout().lock();out.write_all(raw)?;out.flush()
}
fn digest(raw:&[u8])->io::Result<String>{
 let mut h=[0u8;32];let mut len=0usize;
 ok(unsafe{EVP_Q_digest(std::ptr::null_mut(),b"SHA256\0".as_ptr(),std::ptr::null(),raw.as_ptr(),raw.len(),h.as_mut_ptr(),&mut len)}==1&&len==32)?;
 Ok(h.iter().map(|b|format!("{b:02x}")).collect())
}
fn permit(uid:u32,gid:u32,role:&str,p:&Path,d:&str,name:&str,hash:&str)->String{
 format!("RATTLEVCS-RUST-INSTALL-EMITTED-V1\nuid {uid}\ngid {gid}\nrole {role}\npath {}\nidentity {d}\nslug {name}\nrecord-sha256 {hash}\nedge-key create\n",p.display())
}
fn approved(want:&[u8])->io::Result<()>{
 admin_dirs()?;
 let f=OpenOptions::new().read(true).custom_flags(FLAGS).open(PERMIT)?;
 let m=f.metadata()?;
 ok(m.uid()==0&&m.is_file()&&m.nlink()==1&&m.len()<=1024&&matches!(m.mode()&0o7777,0o444|0o440|0o400))?;
 let mut raw=Vec::new();(&f).take(1025).read_to_end(&mut raw)?;
 let now=f.metadata()?;
 ok(raw==want&&now.dev()==m.dev()&&now.ino()==m.ino()&&now.len()==m.len()&&
 now.mtime()==m.mtime()&&now.mtime_nsec()==m.mtime_nsec()&&now.ctime()==m.ctime()&&now.ctime_nsec()==m.ctime_nsec()&&
 now.uid()==0&&now.mode()==m.mode()&&now.nlink()==1)
}
fn store(t:&File,leafname:&str,tm:u64,bytes:&[u8])->io::Result<()>{
 let mut f=leaf(t,leafname,1|0o100|0o200)?;
 f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
 check(&f,false,4096)?;ok(mid(&f)?==tm)?;
 f.write_all(bytes)?;f.sync_all()?;t.sync_all()?;
 let mut actual=vec![];readfile(t,leafname,tm,4096)?.take(4097).read_to_end(&mut actual)?;
 let result=ok(actual==bytes);actual.fill(0);result
}
pub(super) fn install(tp:&Path,name:&str)->io::Result<()>{
 ok(unsafe{geteuid()}!=0&&slug(name))?;
 admin_dirs()?;let (role,rw,filename)=role(tp).ok_or_else(bad)?;
 let t=exact_dir(tp)?;let tm=mid(&t)?;let tab=rows()?;
 exact_mount(&tab,tm,tp,false)?;ok(unsafe{flock(t.as_raw_fd(),2|4)}==0)?;empty(&t)?;
 let d=id(&t)?;
 let mut raw=Vec::new();io::stdin().lock().take(4097).read_to_end(&mut raw)?;
 ok(valid_record(&raw,name,rw))?;
 let rec=permit(unsafe{geteuid()},unsafe{getegid()},role,tp,&d,name,&digest(&raw)?);
 let verify=||->io::Result<()>{
  approved(rec.as_bytes())?;let live=exact_dir(tp)?;
  ok(id(&live)?==d&&mid(&live)?==tm&&rows()?==tab)?;
  exact_mount(&tab,tm,tp,false)?;Ok(())
 };
 verify()?;empty(&t)?;
 // Root approval explicitly covers key generation. Generate before first
 // write; both leaf writes are create-exclusive and any partial result
 // is left intact for inspection. No retry, replacing or cleanup.
 let mut key=[0u8;32];File::open("/dev/urandom")?.read_exact(&mut key)?;
 let mut wire=[0u8;65];for(i,n)in key.iter().enumerate(){
  wire[2*i]=b"0123456789abcdef"[(n>>4)as usize];wire[i*2+1]=b"0123456789abcdef"[(n&15)as usize];
 }wire[64]=b'\n';
 let result=(||->io::Result<()>{
  verify()?;empty(&t)?;store(&t,filename,tm,&raw)?;
  verify()?;store(&t,".rv-edge-key",tm,&wire)?;verify()?;Ok(())
 })();
 key.fill(0);wire.fill(0);result
}
// A later non-bearer grant is a distinct, explicit operator act. Never
// generate, reveal, modify or replace the already installed edge credential.
fn grant_role(kind:&str,tp:&Path)->Option<(&'static str,&'static str,bool)>{
 match (kind,tp.to_str()?){
 ("roster-writer","/srv/rattlevcs/writer-trust")=>Some(("writer",".rv-roster-write-v1",true)),
 ("pr","/srv/rattlevcs/pr-trust")=>Some(("pr",".rv-rust-pr-lane-v1",false)),
 ("browser-pr-merge-issue","/srv/rattlevcs/browser-trust")=>Some(("browser",".rv-browser-pr-merge-issue-v1",true)),
 _=>None,
 }
}
fn valid_grant<'a>(raw:&'a [u8],name:&str,kind:&str)->Option<&'a str>{
 if !slug(name)||raw.len()>512{return None}
 let text=std::str::from_utf8(raw).ok()?.strip_suffix('\n')?;
 let p=text.split('\n').collect::<Vec<_>>();
 let reg=match kind{
  "roster-writer" if p.len()==5&&p[0]=="RATTLE-RUST-COLLAB-WRITER-V1"&&p[1]=="paired-anchor"=>{
   // Match the owner ABI exactly; no scope expansion in the installer.
   let m=p[3].parse::<i64>().ok()?;let a=p[4].parse::<i64>().ok()?;
   if m<0||a<0||m|a==0||m&!rv_owner_custody::OWNER_WRITE!=0||a&!rv_owner_custody::API_WRITE!=0||
      m.to_string()!=p[3]||a.to_string()!=p[4]{return None}
   p[2]
  },
  "pr" if p.len()==6&&p[0]=="RV-RUST-REGISTERED-PR-V1"&&p[1]==name&&hex64(p[3])&&p[4]=="1"&&matches!(p[5],"0"|"1")=>p[2],
  "browser-pr-merge-issue" if p.len()==3&&p[0]=="RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1"&&p[1]==name=>p[2],
  _=>return None,
 };
 reg.strip_prefix(&format!("{name}:")).filter(|x|hex64(x)).map(|_|reg)
}
fn grant_permit(uid:u32,gid:u32,role:&str,kind:&str,p:&Path,d:&str,name:&str,hash:&str,prior:&str,key:bool)->String{
 format!("RATTLEVCS-RUST-INSTALL-GRANT-V1\nuid {uid}\ngid {gid}\nrole {role}\nkind {kind}\npath {}\nidentity {d}\nslug {name}\nrecord-sha256 {hash}\nprior-record-sha256 {prior}\nedge-key {}\n",p.display(),if key{"preserve"}else{"absent"})
}
fn entries(t:&File,expected:&[&str])->io::Result<()>{
 let mut names=vec![];
 for e in std::fs::read_dir(format!("/proc/self/fd/{}",t.as_raw_fd()))?{
  ok(names.len()<expected.len())?;names.push(e?.file_name().into_string().map_err(|_|bad())?);
 }
 names.sort();let mut want=expected.to_vec();want.sort_unstable();ok(names==want)
}
fn bytes(t:&File,n:&str,tm:u64,max:usize)->io::Result<Vec<u8>>{
 let f=readfile(t,n,tm,max as u64)?;let mut v=vec![];
 (&f).take(max as u64+1).read_to_end(&mut v)?;ok(v.len()<=max)?;Ok(v)
}
fn stamp(f:&File)->io::Result<(u64,u64,u64,i64,i64,i64,i64)>{
 let m=f.metadata()?;Ok((m.dev(),m.ino(),m.len(),m.ctime(),m.ctime_nsec(),m.mtime(),m.mtime_nsec()))
}
struct Prior{record:Vec<u8>,record_stamp:(u64,u64,u64,i64,i64,i64,i64),key_stamp:(u64,u64,u64,i64,i64,i64,i64)}
fn prior(t:&File,tm:u64,name:&str,reg:&str)->io::Result<Prior>{
 let mf=readfile(t,".rv-collab-rw-enrollment",tm,4096)?;
 let key=readfile(t,".rv-edge-key",tm,65)?;
 let a=stamp(&mf)?;let b=stamp(&key)?;
 let record=bytes(t,".rv-collab-rw-enrollment",tm,4096)?;
 ok(valid_record(&record,name,true)&&std::str::from_utf8(&record).ok().and_then(|v|v.lines().last())==Some(reg))?;
 let mut k=bytes(t,".rv-edge-key",tm,65)?;
 let good=k.len()==65&&k[64]==b'\n'&&std::str::from_utf8(&k[..64]).ok().is_some_and(hex64);
 k.fill(0);ok(good)?;
 ok(stamp(&readfile(t,".rv-collab-rw-enrollment",tm,4096)?)?==a&&stamp(&readfile(t,".rv-edge-key",tm,65)?)?==b)?;
 Ok(Prior{record,record_stamp:a,key_stamp:b})
}
pub(super) fn install_grant(kind:&str,tp:&Path,name:&str)->io::Result<()>{
 ok(unsafe{geteuid()}!=0&&slug(name))?;admin_dirs()?;
 let (role,filename,keep)=grant_role(kind,tp).ok_or_else(bad)?;
 let t=exact_dir(tp)?;let tm=mid(&t)?;let tab=rows()?;
 exact_mount(&tab,tm,tp,false)?;ok(unsafe{flock(t.as_raw_fd(),2|4)}==0)?;
 let d=id(&t)?;let mut raw=Vec::new();
 io::stdin().lock().take(513).read_to_end(&mut raw)?;
 let reg=valid_grant(&raw,name,kind).ok_or_else(bad)?;
 let initial=if keep{vec![".rv-collab-rw-enrollment",".rv-edge-key"]}else{vec![]};
 entries(&t,&initial)?;
 let pin=if keep{Some(prior(&t,tm,name,reg)?)}else{None};
 let hash=if let Some(p)=&pin{digest(&p.record)?}else{"none".to_owned()};
 let perm=grant_permit(unsafe{geteuid()},unsafe{getegid()},role,kind,tp,&d,name,&digest(&raw)?,&hash,keep);
 let verify=||->io::Result<()>{
  approved(perm.as_bytes())?;let live=exact_dir(tp)?;
  ok(id(&live)?==d&&mid(&live)?==tm&&rows()?==tab)?;
  exact_mount(&tab,tm,tp,false)?;
  if let Some(p)=&pin{let q=prior(&t,tm,name,reg)?;
   ok(p.record==q.record&&p.record_stamp==q.record_stamp&&p.key_stamp==q.key_stamp)?;
  }Ok(())
 };
 verify()?;entries(&t,&initial)?;
 store(&t,filename,tm,&raw)?;
 verify()?;let mut final_entries=initial;final_entries.push(filename);
 entries(&t,&final_entries)
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn canonical_and_no_bearer(){
  let reg=format!("fixture:{}","a".repeat(64));
  let ro=format!("{RO_HEAD}\nfixture\n{RO}\n50\n1:2\n1:3\n1:4\n1:5\n1:6\n{reg}\n");
  let rw=format!("{RW_HEAD}\nfixture\n{RO}\n{RW}\n50\n51\n1:2\n1:3\n1:4\n1:5\n1:6\n1:7\n{reg}\n");
  assert!(valid_record(ro.as_bytes(),"fixture",false));
  assert!(valid_record(rw.as_bytes(),"fixture",true));
  for x in [ro.replace("50\n","050\n"),ro.replace("1:3","1:2"),ro.replace(RO,"/other"),ro.replace("fixture","other"),format!("{ro}secret\n")] {
   assert!(!valid_record(x.as_bytes(),"fixture",false));
  }
  assert!(!valid_record(rw.replace("51\n","50\n").as_bytes(),"fixture",true));
  assert!(role(Path::new("/srv/rattlevcs/reader-trust")).is_some());
  assert!(role(Path::new("/srv/rattlevcs/control")).is_none());
  assert_eq!(digest(b"abc").unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
 }
 #[test]fn later_grants_exact_and_no_scope_expansion(){
  let r=format!("fixture:{}","a".repeat(64));
  let writer=format!("RATTLE-RUST-COLLAB-WRITER-V1\npaired-anchor\n{r}\n340\n340\n");
  assert_eq!(valid_grant(writer.as_bytes(),"fixture","roster-writer"),Some(r.as_str()));
  for n in ["341","512","-1","0340"]{assert!(valid_grant(writer.replace("340",n).as_bytes(),"fixture","roster-writer").is_none());}
  let pr=format!("RV-RUST-REGISTERED-PR-V1\nfixture\n{r}\n{}\n1\n1\n","b".repeat(64));
  assert_eq!(valid_grant(pr.as_bytes(),"fixture","pr"),Some(r.as_str()));
  assert!(valid_grant(pr.replace("\n1\n1\n","\n0\n1\n").as_bytes(),"fixture","pr").is_none());
  let browser=format!("RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\nfixture\n{r}\n");
  assert_eq!(valid_grant(browser.as_bytes(),"fixture","browser-pr-merge-issue"),Some(r.as_str()));
  assert!(valid_grant(browser.as_bytes(),"fixture","pr").is_none());
  assert!(grant_role("roster-writer",Path::new("/srv/rattlevcs/browser-trust")).is_none());
  assert_eq!(grant_role("pr",Path::new("/srv/rattlevcs/pr-trust")),Some(("pr",".rv-rust-pr-lane-v1",false)));
 }

}
