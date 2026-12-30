// SPDX-License-Identifier: MIT
//! Explicit offline operator operations. They do not authenticate anyone and
//! do not create an agent, PAT, ACL row or permissions for another repository.
use super::*;
fn slug(s:&str)->bool{!s.is_empty()&&s.len()<=63&&!s.starts_with('-')&&!s.ends_with('-')&&s.bytes().all(|v|v.is_ascii_lowercase()||v.is_ascii_digit()||v==b'-')}
fn store(dir:&File,name:&str,bytes:&[u8])->io::Result<()>{let mut f=leaf(dir,name,1|0o100|0o200)?;f.write_all(bytes)?;f.sync_all()?;dir.sync_all()}
fn privdir(p:&Path)->io::Result<File>{ok(unsafe{geteuid()}!=0)?;exact_dir(p)}
fn backing(table:&BTreeMap<u64,Row>,p:&Path,f:&File)->io::Result<(String,PathBuf)>{
 let r=table.get(&mid(f)?).ok_or_else(bad)?;for x in [&r.point,&r.backing]{ok(x.is_absolute()&&x.to_str().is_some_and(|s|!s.contains('\\')))?}
 Ok((r.fsdev.clone(),r.backing.join(p.strip_prefix(&r.point).map_err(|_|bad())?)))}
pub fn edge(trust:&Path,name:&str)->io::Result<()>{
 ok(slug(name))?;let d=privdir(trust)?;let mount=mid(&d)?;
 let mut b=String::new();readfile(&d,".rv-cutover-enrollment",mount,4096)?.take(4097).read_to_string(&mut b)?;
 let mut lines=b.lines();ok(lines.next()==Some("RATTLE-FORGE029-RO-ENROLLMENT-V1")&&lines.next()==Some(name))?;
 let mut bytes=[0;32];File::open("/dev/urandom")?.read_exact(&mut bytes)?;
 let mut wire=[0u8;65];for(i,n)in bytes.iter().enumerate(){wire[2*i]=b"0123456789abcdef"[(n>>4)as usize];wire[2*i+1]=b"0123456789abcdef"[(n&15)as usize]};wire[64]=b'\n';
 ok(id(&exact_dir(trust)?)?==id(&d)?)?;let result=store(&d,".rv-edge-key",&wire);wire.fill(0);bytes.fill(0);result
}
pub fn pr(source:&Path,working:&Path,journal:&Path,ctl:&Path,trust:&Path,name:&str,mode:&str)->io::Result<()>{
 pr_checked(source,working,journal,ctl,trust,name,mode,false,|td,raw|store(td,".rv-rust-pr-lane-v1",raw))
}
fn pr_checked(source:&Path,working:&Path,journal:&Path,ctl:&Path,trust:&Path,name:&str,mode:&str,existing_only:bool,
 deliver:impl FnOnce(&File,&[u8])->io::Result<()>)->io::Result<()> {
 use rv_owner_custody::{Admission,PackedObjects};use std::time::{Duration,Instant};
 ok(slug(name))?;let (op,ff)=match mode{"open"=>(1,0),"open-and-ff-merge"=>(1,1),_=>return Err(bad())};
 let td=privdir(trust)?;let table=rows()?;let t=backing(&table,trust,&td)?;
 for where_ in [source,working,journal,ctl]{ok(distinct(trust,where_))?;let f=exact_dir(where_)?;let x=backing(&table,where_,&f)?;ok(t.0!=x.0||distinct(&t.1,&x.1))?}
 let end=Instant::now()+Duration::from_secs(30);let owners=if existing_only{Admission::cold_registry_named_existing(source,working,journal,ctl,name,end)?}else{Admission::cold_registry(source,working,journal,ctl,name,end)?};
 ok(owners.len()==1&&owners[0].slug()==name)?;let claim=&owners[0];let g=claim.enter_read()?;
 let repo=exact_dir(claim.repo_path())?;let m=mid(&repo)?;let objects=sub(&repo,"objects",m)?;let packs=PackedObjects::open(&objects,end)?;
 let pin=packs.pin().iter().map(|b|format!("{b:02x}")).collect::<String>();let ident=std::str::from_utf8(claim.registration()).map_err(|_|bad())?;
 let text=pr_record(name,ident,&pin,op,ff)?;
 packs.verify_live(&objects,end)?;g.verify()?;ok(id(&exact_dir(trust)?)?==id(&td)?&&table==rows()?)?;
 deliver(&td,text.as_bytes())
}
fn pr_record(name:&str,ident:&str,pin:&str,op:u8,ff:u8)->io::Result<String>{
 let reg=ident.strip_prefix(&format!("{name}:")).ok_or_else(bad)?;
 ok(slug(name)&&hex64(reg)&&hex64(pin)&&op==1&&ff<=1)?;
 Ok(format!("RV-RUST-REGISTERED-PR-V1\n{name}\n{ident}\n{pin}\n{op}\n{ff}\n"))
}
fn hex64(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}

/// Offline-only: the cold registry must already exist and prove every member.
/// Separate filesystem backing (not only different lexical paths), no
/// mounting or copying, no creation of authorizations.
pub fn lfs(source:&Path,working:&Path,journal:&Path,ctl:&Path,original_lfs:&Path,copy_lfs:&Path,trust:&Path,name:&str)->io::Result<()>{
 use rv_owner_custody::Admission;use std::time::{Duration,Instant};
 ok(slug(name))?;let table=rows()?;
 let paths=[source,working,journal,ctl,original_lfs,copy_lfs,trust];
 let mut pinned:Vec<(PathBuf,(String,PathBuf),String)>=Vec::new();
 for p in paths{
  let f=privdir(p)?;let back=backing(&table,p,&f)?;
  for (prior,prior_back,prior_id) in &pinned {
   ok(distinct(p,prior)&&id(&f)?!=*prior_id&&(back.0!=prior_back.0||distinct(&back.1,&prior_back.1)))?;
  }
  pinned.push((p.to_owned(),back,id(&f)?));
 }
 let until=Instant::now()+Duration::from_secs(30);
 let mut owners=Admission::cold_registry_named(source,working,journal,ctl,name,until)?;
 ok(!owners.is_empty()&&owners.len()<=rv_owner_custody::repository_limits::MAX_REPOSITORIES)?;
 let index=owners.iter().position(|o|o.slug()==name&&!o.dynamic_new()).ok_or_else(bad)?;
 let anchor=owners.remove(index);
 // No mount identity change between validating directory backing and
 // publishing the manifest. The same cold Forge leases remain held.
 ok(rows()?==table)?;
 for (p,back,want) in &pinned{let f=exact_dir(p)?;ok(id(&f)?==*want&&backing(&table,p,&f)?==*back)?;}
 rv_owner_lfs::enroll_binding(&anchor,&owners,original_lfs,copy_lfs,trust)
}

// Neither operation may cause cold registry discovery to create missing
// journal state. Those are separate operator steps; here all known slots
// must already have their custody journal (including an empty roster root).
fn existing_journals(control:&Path)->io::Result<()>{
 let c=privdir(control)?;let m=mid(&c)?;
 let reg=sub(&c,"native-enrolled-v2",m)?;let jobs=sub(&c,"native-journals-v2",m)?;
 fn names(f:&File)->io::Result<Vec<String>>{
  let mut out=Vec::new();
  for e in std::fs::read_dir(format!("/proc/self/fd/{}",f.as_raw_fd()))?{
   let n=e?.file_name().into_string().map_err(|_|bad())?;
   ok(out.len()<rv_owner_custody::repository_limits::MAX_REPOSITORIES-1&&slug(&n))?;out.push(n);
  }
  out.sort();Ok(out)
 }
 ok(names(&reg)?==names(&jobs)?)
}
fn bounded(f:&File,cap:usize)->io::Result<Vec<u8>>{
 let mut b=Vec::new();f.take(cap as u64+1).read_to_end(&mut b)?;
 ok(b.len()<=cap)?;Ok(b)
}
fn existing_edge(dir:&File)->io::Result<Vec<u8>>{
 let f=readfile(dir,".rv-edge-key",mid(dir)?,65)?;
 let b=bounded(&f,65)?;
 ok(b.len()==65&&b[64]==b'\n'&&b[..64].iter().all(|v|v.is_ascii_digit()||(b'a'..=b'f').contains(v)))?;
 Ok(b)
}
struct RwProof{dir:File,identity:String,manifest:Vec<u8>}
fn rw_proof(claim:&rv_owner_custody::Admission,journal:&Path,control:&Path,ro:&Path,rw:&Path,trust:&Path,allow_control:bool)->io::Result<RwProof>{
 // Use the genuine held cold pair, never a caller-created registration.
 claim.verify()?;let source=claim.source_forge_path();let work=claim.copy_forge_path();
 let table=rows()?;let td=privdir(trust)?;let tm=mid(&td)?;let t=backing(&table,trust,&td)?;
 let mut seen:Vec<(PathBuf,(String,PathBuf),String)>=Vec::new();
 for p in [source,work,journal,control]{
  let f=exact_dir(p)?;let x=backing(&table,p,&f)?;
  for (prior,prior_back,prior_id) in &seen{
   ok(distinct(p,prior)&&id(&f)?!=*prior_id&&(x.0!=prior_back.0||distinct(&x.1,&prior_back.1)))?;
  }
  if !(allow_control&&p==control&&trust==control){
   ok(distinct(trust,p)&&id(&td)?!=id(&f)?&&(t.0!=x.0||distinct(&t.1,&x.1)))?;
  }
  seen.push((p.to_owned(),x,id(&f)?));
 }
 ok(distinct(ro,rw)&&distinct(ro,trust)&&distinct(rw,trust))?;
 let r=exact_dir(ro)?;let w=exact_dir(rw)?;let rm=mid(&r)?;let wm=mid(&w)?;
 let left=exact_mount(&table,rm,ro,true)?;let right=exact_mount(&table,wm,rw,false)?;
 ok(rm!=wm&&rm!=tm&&wm!=tm&&left.fsdev==right.fsdev&&right.backing==left.backing.join("auth"))?;
 non_alias(left,table.get(&tm).ok_or_else(bad)?,trust)?;
 let real=exact_dir(work)?;
 ok(id(&r)?==id(&real)?&&mid(&real)?!=rm)?;
 let rauth=sub(&r,"auth",rm)?;ok(id(&w)?==id(&rauth)?)?;
 let repos=sub(&r,"repos",rm)?;
 let repo=sub(&repos,&format!("{}.git",claim.slug()),rm)?;
 ok(id(&repo)?==id(&exact_dir(claim.repo_path())?)?)?;
 let old_lock=readfile(&r,".rv-forge.lock",rm,0)?;
 let real_lock=readfile(&real,".rv-forge.lock",mid(&real)?,0)?;
 ok(id(&old_lock)?==id(&real_lock)?)?;
 // Do not flock the alias again. Admission already owns the exact copy
 // lifetime lease; a second open-description flock would conflict.
 clean(&rauth)?;clean(&w)?;
 let db=readfile(&rauth,"auth.sqlite3",rm,64<<20)?;
 let dbw=readfile(&w,"auth.sqlite3",wm,64<<20)?;
 let authorized=File::open(claim.auth_path()?)?;
 ok(id(&db)?==id(&dbw)?&&id(&db)?==id(&authorized)?)?;
 let mut header=[0;20];
 ok(db.metadata()?.len()>=100&&db.read_at(&mut header,0)?==20&&&header[..16]==b"SQLite format 3\0"&&header[18..]==[1,1])?;
 let reg=readfile(&repo,".rv-forge-registration",rm,128)?;
 let value=bounded(&reg,128)?;ok(value==claim.registration())?;
 let value=std::str::from_utf8(&value).map_err(|_|bad())?;
 let expected=format!("RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1\n{}\n{}\n{}\n{rm}\n{wm}\n{}\n{}\n{}\n{}\n{}\n{}\n{value}\n",
  claim.slug(),ro.display(),rw.display(),id(&r)?,id(&rauth)?,id(&repos)?,id(&repo)?,id(&db)?,id(&reg)?).into_bytes();
 let mf=readfile(&td,".rv-collab-rw-enrollment",tm,8192)?;
 ok(bounded(&mf,8192)?==expected&&table==rows()?&&id(&exact_dir(trust)?)?==id(&td)?)?;
 claim.verify()?;
 Ok(RwProof{identity:id(&td)?,dir:td,manifest:expected})
}
fn with_paired_rw<T>(source:&Path,working:&Path,journal:&Path,ctl:&Path,ro:&Path,rw:&Path,trust:&Path,name:&str,allow_control:bool,existing_only:bool,
 op:impl FnOnce(&rv_owner_custody::Admission,&RwProof,&dyn Fn()->io::Result<()>)->io::Result<T>)->io::Result<T>{
 use rv_owner_custody::{Admission,RosterMember};use std::time::{Duration,Instant};
 ok(slug(name)&&unsafe{geteuid()}!=0)?;
 existing_journals(ctl)?;
 let end=Instant::now()+Duration::from_secs(30);
 let owners=if existing_only{Admission::cold_registry_named_existing(source,working,journal,ctl,name,end)?}
            else{Admission::cold_registry_named(source,working,journal,ctl,name,end)?};
 let claim=owners.iter().find(|c|c.slug()==name&&!c.dynamic_new()).ok_or_else(bad)?;
 let g=claim.enter()?;let selected=claim.roster_boot_selector(&g)?;
 ok(selected.member==RosterMember::PairedAnchor)?;
 let first=rw_proof(claim,journal,ctl,ro,rw,trust,allow_control)?;
 let recheck=||{
  existing_journals(ctl)?;let second=rw_proof(claim,journal,ctl,ro,rw,trust,allow_control)?;
  ok(first.identity==second.identity&&first.manifest==second.manifest&&claim.roster_boot_selector(&g)?==selected)
 };
 op(claim,&first,&recheck)
}
fn mask(raw:&str,allowed:i64)->io::Result<i64>{
 let n=raw.parse::<i64>().map_err(|_|bad())?;
 ok(n>=0&&n&!allowed==0&&n.to_string()==raw)?;
 Ok(n)
}
fn masks(mcp:&str,api:&str)->io::Result<(i64,i64)>{
 let m=mask(mcp,rv_owner_custody::OWNER_WRITE)?;let a=mask(api,rv_owner_custody::API_WRITE)?;
 ok(m|a!=0)?;Ok((m,a))
}
fn roster_record(reg:&[u8],mcp:i64,api:i64)->io::Result<Vec<u8>>{
 // Registration is custody-derived. Keep syntax checking explicit even
 // here; there is no path that accepts arbitrary mark/role text.
 let reg=std::str::from_utf8(reg).map_err(|_|bad())?;
 let (name,nonce)=reg.split_once(':').ok_or_else(bad)?;
 ok(slug(name)&&nonce.len()==64&&nonce.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))?;
 Ok(format!("RATTLE-RUST-COLLAB-WRITER-V1\npaired-anchor\n{reg}\n{mcp}\n{api}\n").into_bytes())
}
pub fn roster_writer(source:&Path,working:&Path,journal:&Path,ctl:&Path,ro:&Path,rw:&Path,trust:&Path,name:&str,mcp:&str,api:&str)->io::Result<()>{
 let (m,a)=masks(mcp,api)?;
 with_paired_rw(source,working,journal,ctl,ro,rw,trust,name,false,false,|claim,p,recheck|{
  let mut key=existing_edge(&p.dir)?;
  let raw=roster_record(claim.registration(),m,a)?;
  recheck()?;
  let mut key2=existing_edge(&p.dir)?;
  let same=key==key2;key.fill(0);key2.fill(0);ok(same)?;
  store(&p.dir,".rv-roster-write-v1",&raw)
 })
}
pub fn edge_rw(source:&Path,working:&Path,journal:&Path,ctl:&Path,ro:&Path,rw:&Path,trust:&Path,name:&str)->io::Result<()>{
 // RW browser control is an explicit exception to external writer trust:
 // the browser already uses the control directory, not the Forge volume.
 with_paired_rw(source,working,journal,ctl,ro,rw,trust,name,true,false,|_,p,recheck|{
  let mut entropy=[0u8;32];File::open("/dev/urandom")?.read_exact(&mut entropy)?;
  let mut wire=[0u8;65];for (i,n) in entropy.iter().enumerate(){wire[2*i]=b"0123456789abcdef"[(n>>4) as usize];wire[2*i+1]=b"0123456789abcdef"[(n&15) as usize];}wire[64]=b'\n';
  let result=recheck().and_then(|_|store(&p.dir,".rv-edge-key",&wire));
  entropy.fill(0);wire.fill(0);result
 })
}
#[cfg(test)]mod grant_tests{
 use super::*;
 #[test]fn mask_exact_scope(){
  assert_eq!(masks("340","340").unwrap(),(340,340));assert_eq!(masks("4","0").unwrap(),(4,0));
  for (m,a) in [("0","0"),("1","4"),("512","0"),("4","1"),("-4","4"),("+4","4"),("04","4"),("4","0x4"),("4 ","4"),("9223372036854775808","4")]{assert!(masks(m,a).is_err());}
 }
 #[test]fn record_paired_anchor_exact(){
  let reg=format!("anchor:{}","a".repeat(64));
  let got=roster_record(reg.as_bytes(),340,340).unwrap();
  assert_eq!(got,format!("RATTLE-RUST-COLLAB-WRITER-V1\npaired-anchor\n{reg}\n340\n340\n").into_bytes());
  for invalid in [b"bad/slug:abcd".as_slice(),b"anchor:ff\ncopy-born",b"anchor:abc"]{assert!(roster_record(invalid,4,0).is_err());}
 }
}

/// Explicit first LFS store copy, after the native Forge pair has enrolled.
/// All operator-selected paths are pinned and disjoint, including their
/// backing paths; the original and new LFS roots are dedicated RO/RW mounts.
pub fn copy_fresh_lfs(source:&Path,working:&Path,journal:&Path,ctl:&Path,origin:&Path,target:&Path,name:&str)->io::Result<()>{
 use rv_owner_custody::Admission;use std::time::{Duration,Instant};
 ok(slug(name))?;let table=rows()?;
 let paths=[source,working,journal,ctl,origin,target];
 let mut pinned:Vec<(PathBuf,(String,PathBuf),String)>=Vec::new();
 for p in paths{
  let f=privdir(p)?;let back=backing(&table,p,&f)?;
  for (prior,prior_back,prior_id) in &pinned {
   ok(distinct(p,prior)&&id(&f)?!=*prior_id&&(back.0!=prior_back.0||distinct(&back.1,&prior_back.1)))?;
  }
  pinned.push((p.to_owned(),back,id(&f)?));
 }
 let o=exact_dir(origin)?;let t=exact_dir(target)?;
 exact_mount(&table,mid(&o)?,origin,true)?;
 exact_mount(&table,mid(&t)?,target,false)?;
 let end=Instant::now()+Duration::from_secs(30);
 let owners=Admission::cold_registry_named(source,working,journal,ctl,name,end)?;
 ok(owners.len()==1&&owners[0].slug()==name&&!owners[0].dynamic_new())?;
 let verify=||->io::Result<()>{
  ok(rows()?==table)?;
  for (p,back,want) in &pinned{let f=exact_dir(p)?;ok(id(&f)?==*want&&backing(&table,p,&f)?==*back)?;}
  owners[0].verify()
 };
 verify()?;
 rv_owner_lfs::copy_fresh_store(&owners[0],origin,target)?;
 verify()
}

// Detached, old-kernel-compatible grant emission. A protected operator may
// capture these NONSECRET records and install them outside the container.
// Runtime still checks every grant, lease, registration, and mount witness.
const FIXED_PAIR:[&str;4]=["/srv/rattlevcs/legacy","/srv/rattlevcs/active","/srv/rattlevcs/journal","/srv/rattlevcs/control"];
const FIXED_RO:&str="/srv/rattlevcs/active-ro";
const FIXED_RW:&str="/srv/rattlevcs/active-auth-rw";
const FIXED_WRITER:&str="/srv/rattlevcs/writer-trust";
const FIXED_PR:&str="/srv/rattlevcs/pr-trust";
fn production_pair(source:&Path,working:&Path,journal:&Path,ctl:&Path)->io::Result<()>{
 ok([source,working,journal,ctl]==FIXED_PAIR.map(Path::new))
}
fn clean_backing(p:&Path)->bool{
 if p==Path::new("/"){return true}
 p.to_str().is_some_and(|s|s.starts_with('/')&&s.len()<=3072&&s[1..].split('/').all(|c|
  !c.is_empty()&&c!="."&&c!=".."&&c.bytes().all(|b|b.is_ascii_alphanumeric()||b"._+-".contains(&b))))
}
fn no_write_alias(table:&BTreeMap<u64,Row>,anchor:&Row)->bool{
 clean_backing(&anchor.backing)&&table.values().all(|r|
  r.fsdev!=anchor.fsdev||!r.opts.split(',').any(|o|o=="rw")||
  clean_backing(&r.backing)&&distinct(&r.backing,&anchor.backing))
}
fn sealed_trust(path:&Path,fixed:&str,held:&File)->io::Result<()>{
 ok(path==Path::new(fixed))?;
 let table=rows()?;let here=exact_dir(path)?;
 ok(id(&here)?==id(held)?&&mid(&here)?==mid(held)?)?;
 let r=exact_mount(&table,mid(held)?,path,true)?;
 ok(no_write_alias(&table,r)&&rows()?==table)
}
fn names_exact(dir:&File,want:&[&str])->io::Result<()>{
 let mut names=Vec::new();
 for x in std::fs::read_dir(format!("/proc/self/fd/{}",dir.as_raw_fd()))?{
  ok(names.len()<want.len())?;names.push(x?.file_name().into_string().map_err(|_|bad())?);
 }
 names.sort();ok(names.iter().map(String::as_str).eq(want.iter().copied()))
}
fn emit_bytes(bytes:&[u8])->io::Result<()>{
 let mut out=io::stdout().lock();out.write_all(bytes)?;out.flush()
}
pub fn emit_roster_writer(source:&Path,working:&Path,journal:&Path,ctl:&Path,ro:&Path,rw:&Path,trust:&Path,name:&str,mcp:&str,api:&str)->io::Result<()>{
 production_pair(source,working,journal,ctl)?;
 ok(ro==Path::new(FIXED_RO)&&rw==Path::new(FIXED_RW)&&trust==Path::new(FIXED_WRITER))?;
 let (m,a)=masks(mcp,api)?;
 let td=privdir(trust)?;sealed_trust(trust,FIXED_WRITER,&td)?;
 let want=[".rv-collab-rw-enrollment",".rv-edge-key"];
 names_exact(&td,&want)?;
 with_paired_rw(source,working,journal,ctl,ro,rw,trust,name,false,true,|claim,p,recheck|{
  ok(id(&td)?==p.identity)?;
  sealed_trust(trust,FIXED_WRITER,&p.dir)?;names_exact(&p.dir,&want)?;
  let raw=roster_record(claim.registration(),m,a)?;
  let mut key=existing_edge(&p.dir)?;
  let checked=(||{
   recheck()?;sealed_trust(trust,FIXED_WRITER,&p.dir)?;names_exact(&p.dir,&want)?;
   let mut second=existing_edge(&p.dir)?;let same=key==second;second.fill(0);ok(same)
  })();
  key.fill(0);checked?;
  emit_bytes(&raw)
 })
}
pub fn emit_pr(source:&Path,working:&Path,journal:&Path,ctl:&Path,trust:&Path,name:&str,mode:&str)->io::Result<()>{
 production_pair(source,working,journal,ctl)?;
 ok(trust==Path::new(FIXED_PR))?;
 existing_journals(ctl)?;
 let td=privdir(trust)?;sealed_trust(trust,FIXED_PR,&td)?;names_exact(&td,&[])?;
 pr_checked(source,working,journal,ctl,trust,name,mode,true,|dir,raw|{
  ok(id(dir)?==id(&td)?)?;sealed_trust(trust,FIXED_PR,dir)?;names_exact(dir,&[])?;
  emit_bytes(raw)
 })
}
#[cfg(test)]mod emit_grant_tests{
 use super::*;
 #[test]fn emit_pr_exact_format(){
  let ident=format!("test:{}", "a".repeat(64));let pin="b".repeat(64);
  assert_eq!(pr_record("test",&ident,&pin,1,1).unwrap(),format!("RV-RUST-REGISTERED-PR-V1\ntest\n{ident}\n{pin}\n1\n1\n"));
  assert_eq!(pr_record("test",&ident,&pin,1,0).unwrap().lines().last(),Some("0"));
  for (n,r,p,o,f) in [("other",ident.as_str(),pin.as_str(),1,1),("test",ident.as_str(),"bad",1,1),("test",ident.as_str(),pin.as_str(),0,1),("test",ident.as_str(),pin.as_str(),1,2)]{assert!(pr_record(n,r,p,o,f).is_err());}
 }
 #[test]fn fixed_paths_and_no_writable_alias(){
  assert!(production_pair(Path::new(FIXED_PAIR[0]),Path::new(FIXED_PAIR[1]),Path::new(FIXED_PAIR[2]),Path::new(FIXED_PAIR[3])).is_ok());
  assert!(production_pair(Path::new("/tmp/legacy"),Path::new(FIXED_PAIR[1]),Path::new(FIXED_PAIR[2]),Path::new(FIXED_PAIR[3])).is_err());
  let row=|dev:&str,back:&str,opts:&str|Row{fsdev:dev.into(),backing:back.into(),point:"/irrelevant".into(),opts:opts.into()};
  let anchor=row("9:1","/private/trust","ro,nosuid");let mut table=BTreeMap::from([(1,anchor.clone()),(2,row("9:1","/private/other","rw")),(3,row("9:2","/","rw"))]);
  assert!(no_write_alias(&table,&anchor));
  for p in ["/private/trust","/private/trust/sub","/private","/","/private/unsafe\\040name"]{
   table.insert(4,row("9:1",p,"rw"));assert!(!no_write_alias(&table,&anchor));
  }
  table.insert(4,row("9:1","/private/trust","ro"));assert!(no_write_alias(&table,&anchor));
 }
}

// Separate operator permission to ISSUE a single MCP pr.merge credential.
// The runtime PR lane still independently controls each actual merge and
// the web owner must explicitly confirm issuance. No API scope or token is
// generated here. The external trust is read-only throughout.
const FIXED_BROWSER:&str="/srv/rattlevcs/browser-trust";
const MERGE_ISSUE_REQUEST:&str="allow-mcp-pr-merge-issuance";
fn merge_issue_record(name:&str,registration:&[u8])->io::Result<Vec<u8>>{
 let reg=std::str::from_utf8(registration).map_err(|_|bad())?;
 ok(slug(name)&&reg.strip_prefix(&format!("{name}:")).is_some_and(hex64))?;
 Ok(format!("RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\n{name}\n{reg}\n").into_bytes())
}
fn single_roster(control:&Path)->io::Result<()>{
 existing_journals(control)?;
 let c=privdir(control)?;let m=mid(&c)?;
 names_exact(&sub(&c,"native-enrolled-v2",m)?,&[])?;
 names_exact(&sub(&c,"native-journals-v2",m)?,&[])
}
type RecordStamp=(u64,u64,u64,u32,u32,u32,u64,i64,i64,i64,i64);
fn mark_stamp(m:&std::fs::Metadata)->RecordStamp{
 (m.dev(),m.ino(),m.len(),m.uid(),m.gid(),m.mode(),m.nlink(),m.ctime(),m.ctime_nsec(),m.mtime(),m.mtime_nsec())
}
fn current_pr_mark(trust:&File,expected:&[u8])->io::Result<(File,RecordStamp)>{
 let f=readfile(trust,".rv-rust-pr-lane-v1",mid(trust)?,512)?;
 let w=mark_stamp(&f.metadata()?);
 ok(bounded(&f,512)?==expected&&mark_stamp(&f.metadata()?)==w)?;
 let again=readfile(trust,".rv-rust-pr-lane-v1",mid(trust)?,512)?;
 ok(mark_stamp(&again.metadata()?)==w)?;
 Ok((f,w))
}
pub fn emit_browser_pr_merge_issue(source:&Path,working:&Path,journal:&Path,ctl:&Path,ro:&Path,rw:&Path,browser:&Path,pr:&Path,name:&str,request:&str)->io::Result<()>{
 use rv_owner_custody::PackedObjects;use std::time::{Duration,Instant};
 production_pair(source,working,journal,ctl)?;
 ok(request==MERGE_ISSUE_REQUEST&&ro==Path::new(FIXED_RO)&&rw==Path::new(FIXED_RW)&&browser==Path::new(FIXED_BROWSER)&&pr==Path::new(FIXED_PR))?;
 single_roster(ctl)?;
 let b=privdir(browser)?;let p=privdir(pr)?;
 let browser_names=[".rv-collab-rw-enrollment",".rv-edge-key"];
 let pr_names=[".rv-rust-pr-lane-v1"];
 sealed_trust(browser,FIXED_BROWSER,&b)?;names_exact(&b,&browser_names)?;
 sealed_trust(pr,FIXED_PR,&p)?;names_exact(&p,&pr_names)?;
 ok(distinct(browser,pr)&&id(&b)?!=id(&p)?)?;
 // Same paired cold owner + exclusive publication gate as native writer;
 // one exact anchor only, no copy-born or arbitrary registration.
 with_paired_rw(source,working,journal,ctl,ro,rw,browser,name,false,true,|claim,rw_proof,recheck|{
  single_roster(ctl)?;ok(id(&b)?==rw_proof.identity)?;
  sealed_trust(browser,FIXED_BROWSER,&b)?;names_exact(&b,&browser_names)?;
  sealed_trust(pr,FIXED_PR,&p)?;names_exact(&p,&pr_names)?;
  let table=rows()?;let a=backing(&table,browser,&b)?;let other=backing(&table,pr,&p)?;
  ok(a.0!=other.0||distinct(&a.1,&other.1))?;
  // PR trust must not alias any Forge, mutable control, or journal
  // backing, including via a different read-only mount of the same inode.
  for path in [source,working,journal,ctl]{
   let f=exact_dir(path)?;let x=backing(&table,path,&f)?;
   ok(distinct(pr,path)&&id(&p)?!=id(&f)?&&(x.0!=other.0||distinct(&x.1,&other.1)))?;
  }
  let end=Instant::now()+Duration::from_secs(30);
  let repo=exact_dir(claim.repo_path())?;let objects=sub(&repo,"objects",mid(&repo)?)?;
  let packs=PackedObjects::open(&objects,end)?;
  let pin=packs.pin().iter().map(|b|format!("{b:02x}")).collect::<String>();
  let ident=std::str::from_utf8(claim.registration()).map_err(|_|bad())?;
  let expected=pr_record(name,ident,&pin,1,1)?;
  let (held,w)=current_pr_mark(&p,expected.as_bytes())?;
  let raw=merge_issue_record(name,claim.registration())?;
  let mut key=existing_edge(&b)?;
  let checked=(||{
   recheck()?;single_roster(ctl)?;packs.verify_live(&objects,end)?;
   sealed_trust(browser,FIXED_BROWSER,&b)?;names_exact(&b,&browser_names)?;
   sealed_trust(pr,FIXED_PR,&p)?;names_exact(&p,&pr_names)?;
   let (_,again)=current_pr_mark(&p,expected.as_bytes())?;
   ok(again==w&&mark_stamp(&held.metadata()?)==w&&table==rows()?)?;
   let mut second=existing_edge(&b)?;let same=key==second;second.fill(0);ok(same)
  })();
  key.fill(0);checked?;
  emit_bytes(&raw)
 })
}
#[cfg(test)]mod merge_issue_emit_tests{
 use super::*;
 #[test]fn exact_registration_bound_issue_record(){
  let reg=format!("anchor:{}","a".repeat(64));
  assert_eq!(merge_issue_record("anchor",reg.as_bytes()).unwrap(),
   format!("RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\nanchor\n{reg}\n").into_bytes());
  assert!(merge_issue_record("other",reg.as_bytes()).is_err());
  assert!(merge_issue_record("anchor",b"anchor:bad").is_err());
  assert!(merge_issue_record("../anchor",reg.as_bytes()).is_err());
  assert_eq!(MERGE_ISSUE_REQUEST,"allow-mcp-pr-merge-issuance");
 }
}
