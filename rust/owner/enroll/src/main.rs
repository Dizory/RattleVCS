// SPDX-License-Identifier: MIT
//! Explicit nonroot CLI, before serving. Only private external trust state is
//! written; the paired volumes are opened without write access.
mod operations;
mod emitted;
use std::{collections::BTreeMap,ffi::{c_char,CString},fs::{File,OpenOptions},io::{self,Read,Write},os::{fd::{AsRawFd,FromRawFd},unix::fs::{FileExt,MetadataExt,OpenOptionsExt}},path::{Path,PathBuf},process::ExitCode};
unsafe extern "C"{fn openat(dir:i32,leaf:*const c_char,flags:i32,...)->i32;fn geteuid()->u32;fn getegid()->u32;fn flock(fd:i32,op:i32)->i32;}
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="x86_64")]const DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
#[cfg(target_arch="aarch64")]const DIRECTORY:i32=0o40000;
const FLAGS:i32=0o2000000|0o4000|NOFOLLOW;
fn bad()->io::Error{io::Error::other("enrollment refused")}
fn ok(b:bool)->io::Result<()>{if b{Ok(())}else{Err(bad())}}
fn path(p:&Path)->io::Result<()>{let s=p.to_str().ok_or_else(bad)?;ok(s.len()<=3072&&p.is_absolute()&&p.canonicalize()?.as_os_str()==p.as_os_str()&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"/.+_-".contains(&b)))}
fn distinct(a:&Path,b:&Path)->bool{!a.starts_with(b)&&!b.starts_with(a)}
fn exact_dir(p:&Path)->io::Result<File>{path(p)?;let f=OpenOptions::new().read(true).custom_flags(FLAGS|DIRECTORY).open(p)?;check(&f,true,0)?;Ok(f)}
fn leaf(dir:&File,name:&str,flags:i32)->io::Result<File>{ok(!name.is_empty()&&!name.contains('/')&&name!="."&&name!="..")?;let n=CString::new(name).map_err(|_|bad())?;let fd=unsafe{openat(dir.as_raw_fd(),n.as_ptr(),FLAGS|flags,0o600)};if fd<0{return Err(io::Error::last_os_error())}Ok(unsafe{File::from_raw_fd(fd)})}
fn check(f:&File,d:bool,cap:u64)->io::Result<()>{
 let m=f.metadata()?;ok(m.uid()==unsafe{geteuid()}&&m.gid()==unsafe{getegid()}&&
 if d{m.is_dir()&&m.mode()&0o7777==0o700}else{m.is_file()&&m.nlink()==1&&m.len()<=cap&&m.mode()&0o7777==0o600})}
fn id(f:&File)->io::Result<String>{let s=f.metadata()?;Ok(format!("{}:{}",s.dev(),s.ino()))}
fn text(p:&Path,cap:usize)->io::Result<String>{let mut o=String::new();File::open(p)?.take(cap as u64+1).read_to_string(&mut o)?;ok(o.len()<=cap)?;Ok(o)}
fn mid(f:&File)->io::Result<u64>{let t=text(&PathBuf::from(format!("/proc/self/fdinfo/{}",f.as_raw_fd())),4096)?;
 let rows:Vec<_>=t.lines().filter_map(|s|s.strip_prefix("mnt_id:")).collect();ok(rows.len()==1)?;rows[0].trim().parse().map_err(|_|bad())}
#[derive(Clone,PartialEq,Eq)]struct Row{fsdev:String,backing:PathBuf,point:PathBuf,opts:String}
fn rows()->io::Result<BTreeMap<u64,Row>>{
 let mut out=BTreeMap::new();for row in text(Path::new("/proc/self/mountinfo"),1<<20)?.lines(){let p:Vec<_>=row.split_ascii_whitespace().collect();ok(p.len()>=10)?;
 let n=p[0].parse().map_err(|_|bad())?;ok(out.insert(n,Row{fsdev:p[2].into(),backing:p[3].into(),point:p[4].into(),opts:p[5].into()}).is_none())?;}Ok(out)}
fn non_alias(ro:&Row,trust:&Row,tp:&Path)->io::Result<()>{if ro.fsdev==trust.fsdev{
 for p in [&ro.backing,&trust.backing,&trust.point]{ok(p.is_absolute()&&p.to_str().is_some_and(|s|!s.contains('\\')))?}
 ok(distinct(&ro.backing,&trust.backing.join(tp.strip_prefix(&trust.point).map_err(|_|bad())?)))?}Ok(())}
fn exact_mount<'a>(m:&'a BTreeMap<u64,Row>,id:u64,p:&Path,readonly:bool)->io::Result<&'a Row>{let r=m.get(&id).ok_or_else(bad)?;
 ok(r.point==p&&r.opts.split(',').any(|o|o==if readonly{"ro"}else{"rw"})&&!r.opts.split(',').any(|o|o==if readonly{"rw"}else{"ro"})&&
  !m.iter().any(|(i,r)|*i!=id&&r.point.starts_with(p)))?;Ok(r)}
fn readfile(root:&File,k:&str,m:u64,cap:u64)->io::Result<File>{let f=leaf(root,k,0)?;check(&f,false,cap)?;ok(mid(&f)?==m)?;Ok(f)}
fn sub(root:&File,k:&str,m:u64)->io::Result<File>{let f=leaf(root,k,DIRECTORY)?;check(&f,true,0)?;ok(mid(&f)?==m)?;Ok(f)}
fn clean(auth:&File)->io::Result<()>{for f in ["auth.sqlite3-journal","auth.sqlite3-shm","auth.sqlite3-wal"]{match leaf(auth,f,0){Err(e) if e.kind()==io::ErrorKind::NotFound=>(),_=>return Err(bad())}}Ok(())}
fn run()->io::Result<()>{
 let a:Vec<String>=std::env::args().skip(1).collect();if a.as_slice()==["--help"]{println!("rv-enroll ro READONLY_FORGE TRUST REPOSITORY\nrv-enroll rw READONLY_FORGE WRITABLE_AUTH_ALIAS TRUST REPOSITORY\nrv-enroll copy-fresh READONLY_FRESH EMPTY_WRITABLE_COPY EMPTY_JOURNAL EMPTY_CONTROL REPOSITORY\nrv-enroll preflight-pair READONLY_LEGACY WRITABLE_COPY EMPTY_JOURNAL EMPTY_CONTROL REPOSITORY\nrv-enroll pair READONLY_LEGACY WRITABLE_COPY EMPTY_JOURNAL EMPTY_CONTROL REPOSITORY\nrv-enroll edge-key READER_TRUST REPOSITORY\nrv-enroll edge-key-rw SOURCE WORKING JOURNAL CONTROL READONLY_COPY WRITABLE_AUTH_ALIAS TRUST ANCHOR\nrv-enroll roster-writer SOURCE WORKING JOURNAL CONTROL READONLY_COPY WRITABLE_AUTH_ALIAS WRITER_TRUST ANCHOR MCP_MASK API_MASK\nrv-enroll copy-fresh-lfs SOURCE WORKING JOURNAL CONTROL ORIGINAL_LFS EMPTY_COPY_LFS ANCHOR\nrv-enroll lfs READONLY_LEGACY WRITABLE_COPY JOURNAL CONTROL ORIGINAL_LFS COPY_LFS EMPTY_LFS_TRUST ANCHOR\nrv-enroll pr READONLY_LEGACY WRITABLE_COPY JOURNAL CONTROL EXTERNAL_PR_TRUST REPOSITORY open|open-and-ff-merge\nrv-enroll emit-ro READONLY_FORGE READONLY_READER_TRUST REPOSITORY\nrv-enroll emit-rw READONLY_FORGE WRITABLE_AUTH_ALIAS READONLY_WRITER_OR_BROWSER_TRUST REPOSITORY\nrv-enroll install-emitted WRITABLE_FIXED_TRUST REPOSITORY < RECORD\nrv-enroll install-emitted-grant KIND WRITABLE_FIXED_TRUST REPOSITORY < RECORD\nrv-enroll inspect-cold-ordinary SOURCE EMPTY_WORKING EMPTY_JOURNAL EMPTY_CONTROL ORIGINAL_LFS EMPTY_COPY_LFS ANCHOR\nrv-enroll copy-cold-ordinary SOURCE EMPTY_WORKING EMPTY_JOURNAL EMPTY_CONTROL ORIGINAL_LFS EMPTY_COPY_LFS ANCHOR\nrv-enroll emit-roster-writer SOURCE WORKING JOURNAL CONTROL READONLY_COPY WRITABLE_AUTH_ALIAS WRITER_TRUST ANCHOR MCP_MASK API_MASK\nrv-enroll emit-pr SOURCE WORKING JOURNAL CONTROL PR_TRUST ANCHOR open|open-and-ff-merge\nrv-enroll emit-browser-pr-merge-issue SOURCE WORKING JOURNAL CONTROL READONLY_COPY WRITABLE_AUTH_ALIAS BROWSER_TRUST PR_TRUST ANCHOR allow-mcp-pr-merge-issuance\nrv-enroll inspect-stop-state-full SOURCE WORKING JOURNAL CONTROL ORIGINAL_LFS COPY_LFS ENROLL_LFS ANCHOR\nRun offline as the service account. Explicit copies only write new independent empty working stores; emit only returns verified nonsecret records; installs create only approved private external records. The stopped-state inspector writes nothing and outputs only a digest. Does not create API tokens, mounts or permissions.");return Ok(())}
 if let [op,a,b,state,ctl,original_lfs,copy_lfs,slug]=a.as_slice(){if op=="copy-fresh-lfs"{
  operations::copy_fresh_lfs(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(original_lfs),Path::new(copy_lfs),slug)?;
  println!("Copied the verified pristine immutable LFS store into an independent empty working volume. No LFS binding, ready record or grants were created.");return Ok(())}}
 if let [op,a,b,state,ctl,original_lfs,copy_lfs,trust,slug]=a.as_slice(){if op=="lfs"{
  operations::lfs(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(original_lfs),Path::new(copy_lfs),Path::new(trust),slug)?;
  println!("Recorded a new private LFS binding for the verified cold roster and exactly matching isolated stores. No credentials or ready marker were written.");return Ok(())}}
 if let [op,a,b,state,ctl,ro,rw,trust,slug]=a.as_slice(){if op=="edge-key-rw"{
  operations::edge_rw(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(ro),Path::new(rw),Path::new(trust),slug)?;
  println!("Stored a new private internal edge credential for the verified RW trust. Its value is not displayed.");return Ok(())}}
 if let [op,a,b,state,ctl,ro,rw,trust,slug,mcp,api]=a.as_slice(){if op=="roster-writer"{
  operations::roster_writer(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(ro),Path::new(rw),Path::new(trust),slug,mcp,api)?;
  println!("Recorded the requested paired-anchor writer masks. No bearer credentials or account permissions were created.");return Ok(())}}
 if let [op,trust,slug]=a.as_slice(){if op=="install-emitted"{emitted::install(Path::new(trust),slug)?;println!("Installed approved private enrollment and generated an internal edge credential. Its value is not displayed.");return Ok(())}}
 if let [op,kind,trust,slug]=a.as_slice(){if op=="install-emitted-grant"{emitted::install_grant(kind,Path::new(trust),slug)?;println!("Installed approved private grant. No edge credential was generated or changed.");return Ok(())}}
 if let [op,a,b,state,ctl,original_lfs,copy_lfs,slug]=a.as_slice(){if op=="inspect-cold-ordinary"||op=="copy-cold-ordinary"{
  let print=rv_owner_custody::cold_ordinary(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(original_lfs),Path::new(copy_lfs),slug,op=="copy-cold-ordinary",std::time::Instant::now()+std::time::Duration::from_secs(30))?;
  if let Some(record)=print{print!("{record}");}else{println!("Verified cold ordinary copy and independent pair preflight. No enrollment or grants created. LFS store remains untouched.");}return Ok(())}}
 if let [op,a,b,state,ctl,ro,rw,trust,slug,mcp,api]=a.as_slice(){if op=="emit-roster-writer"{
  operations::emit_roster_writer(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(ro),Path::new(rw),Path::new(trust),slug,mcp,api)?;return Ok(())}}
 if let [op,a,b,state,ctl,trust,slug,mode]=a.as_slice(){if op=="emit-pr"{
  operations::emit_pr(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(trust),slug,mode)?;return Ok(())}}
 if let [op,a,b,state,ctl,ro,rw,browser,pr,slug,request]=a.as_slice(){if op=="emit-browser-pr-merge-issue"{
  operations::emit_browser_pr_merge_issue(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(ro),Path::new(rw),Path::new(browser),Path::new(pr),slug,request)?;return Ok(())}}
 if let [op,trust,slug]=a.as_slice(){if op=="edge-key"{operations::edge(Path::new(trust),slug)?;println!("Stored a new private edge credential. Its value is not displayed.");return Ok(())}}
 if let [op,a,b,state,ctl,trust,slug,mode]=a.as_slice(){if op=="pr"{operations::pr(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),Path::new(trust),slug,mode)?;println!("Recorded the selected PR lane for this repository only. No account or agent permissions were granted.");return Ok(())}}
 if let [op,a,b,state,ctl,slug]=a.as_slice(){if op=="copy-fresh"{
  rv_owner_custody::copy_fresh(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),slug,std::time::Instant::now()+std::time::Duration::from_secs(30))?;
  println!("Copied a verified fresh immutable Forge to an independent empty working volume. No enrollment or grants created. Run preflight-pair and pair explicitly.");return Ok(())}}
 if let [op,a,b,state,ctl,slug]=a.as_slice(){if op=="preflight-pair"{
  rv_owner_custody::preflight_ordinary_pair(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),slug,std::time::Instant::now()+std::time::Duration::from_secs(30))?;
  println!("Cold pair preflight passed. No persistent records written; enrollment must independently repeat all checks.");return Ok(())}}
 if let [op,a,b,state,ctl,slug]=a.as_slice(){if op=="pair"{
  rv_owner_custody::enroll_ordinary_pair(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),slug,std::time::Instant::now()+std::time::Duration::from_secs(30))?;let holders=rv_owner_custody::Admission::cold_registry(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),slug,std::time::Instant::now()+std::time::Duration::from_secs(30))?;ok(holders.len()==1&&holders[0].slug()==slug)?;holders[0].verify()?;drop(holders);println!("Registered matching offline source and independent working copy; neither Forge was modified.");return Ok(())}}
 // Read-only detached full-anchor inspection. No fallback or output
 // inside either lock-bearing callback. Never issue grants or receipts.
 if let [op,slug]=a.as_slice(){if op=="inspect-stop-state-application"{
  let until=std::time::Instant::now()+std::time::Duration::from_secs(30);
  let digest=rv_owner_custody::with_inspected_application_state(slug,until,|claim,forge|{
   rv_owner_lfs::with_stopped_application_lfs_proof(claim,Path::new("/srv/rattlevcs/lfs-original"),
    Path::new("/srv/rattlevcs/lfs-copy"),Path::new("/srv/rattlevcs/lfs-enrollment"),until,|lfs|{
     rv_owner_custody::combine_stopped_full_anchor_digests(forge,lfs)
   })
  })?;
  let hex=digest.iter().map(|b|format!("{b:02x}")).collect::<String>();
  writeln!(std::io::stdout().lock(),"{hex}")?;return Ok(())}}
 if let [op,a,b,state,ctl,original_lfs,copy_lfs,enrollment,slug]=a.as_slice(){if op=="inspect-stop-state-full"{
  let until=std::time::Instant::now()+std::time::Duration::from_secs(30);
  let digest=rv_owner_custody::with_inspected_full_anchor_state(Path::new(a),Path::new(b),Path::new(state),Path::new(ctl),slug,until,|claim,forge|{
   rv_owner_lfs::with_stopped_lfs_proof(claim,Path::new(original_lfs),Path::new(copy_lfs),Path::new(enrollment),until,|lfs|{
    rv_owner_custody::combine_stopped_full_anchor_digests(forge,lfs)
   })
  })?;
  let hex=digest.iter().map(|b|format!("{b:02x}")).collect::<String>();
  writeln!(std::io::stdout().lock(),"{hex}")?;return Ok(())}}
 let (rw,emit,ro,rwp,tp,slug)=match a.as_slice(){[op,ro,tr,slug]if op=="ro"||op=="emit-ro"=>(false,op=="emit-ro",Path::new(ro),None,Path::new(tr),slug),[op,ro,rw,tr,slug]if op=="rw"||op=="emit-rw"=>(true,op=="emit-rw",Path::new(ro),Some(Path::new(rw)),Path::new(tr),slug),_=>return Err(bad())};
 ok(unsafe{geteuid()}!=0&&distinct(tp,ro)&&!slug.is_empty()&&slug.len()<=63&&!slug.starts_with('-')&&!slug.ends_with('-')&&slug.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-'))?;
 let t=exact_dir(tp)?;let r=exact_dir(ro)?;let rm=mid(&r)?;let tm=mid(&t)?;let m=rows()?;let left=exact_mount(&m,rm,ro,true)?;non_alias(left,m.get(&tm).ok_or_else(bad)?,tp)?;
 if emit{emitted::check_emit(rw,ro,rwp,tp,&t,&m)?;}
 let auth=sub(&r,"auth",rm)?;let repos=sub(&r,"repos",rm)?;let repo=sub(&repos,&format!("{slug}.git"),rm)?;
 // Require a genuine idle Forge: no competing owner may be bootstrapping,
 // writing the DB, or changing the catalogue during enrollment.
 let old=readfile(&r,".rv-forge.lock",rm,0)?;ok(unsafe{flock(old.as_raw_fd(),2|4)}==0)?;
 clean(&auth)?;let db=readfile(&auth,"auth.sqlite3",rm,64<<20)?;ok(db.metadata()?.len()>=100)?;let mut hdr=[0;20];ok(db.read_at(&mut hdr,0)?==20&&&hdr[..16]==b"SQLite format 3\0"&&hdr[18..]==[1,1])?;
 let reg=readfile(&repo,".rv-forge-registration",rm,128)?;let mut value=String::new();(&reg).take(129).read_to_string(&mut value)?;
 let h=value.strip_prefix(&format!("{slug}:")).ok_or_else(bad)?;ok(h.len()==64&&h.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))?;
 let (raw,name)=if rw{let p=rwp.ok_or_else(bad)?;ok(distinct(p,tp)&&distinct(p,ro))?;let w=exact_dir(p)?;let wm=mid(&w)?;
 let right=exact_mount(&m,wm,p,false)?;ok(wm!=rm&&wm!=tm&&rm!=tm&&left.fsdev==right.fsdev&&right.backing==left.backing.join("auth")&&id(&w)?==id(&auth)?)?;
 let dbw=readfile(&w,"auth.sqlite3",wm,64<<20)?;ok(id(&dbw)?==id(&db)?)?;clean(&w)?;
 (format!("RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1\n{slug}\n{}\n{}\n{rm}\n{wm}\n{}\n{}\n{}\n{}\n{}\n{}\n{value}\n",ro.display(),p.display(),id(&r)?,id(&auth)?,id(&repos)?,id(&repo)?,id(&db)?,id(&reg)?),".rv-collab-rw-enrollment")
 }else{(format!("RATTLE-FORGE029-RO-ENROLLMENT-V1\n{slug}\n{}\n{rm}\n{}\n{}\n{}\n{}\n{}\n{value}\n",ro.display(),id(&r)?,id(&auth)?,id(&db)?,id(&repos)?,id(&repo)?),".rv-cutover-enrollment")};
 // Freeze registered directories/metadata across the manifest snapshot.
 ok(m==rows()?&&id(&t)?==id(&exact_dir(tp)?)?&&id(&r)?==id(&exact_dir(ro)?)?)?;clean(&auth)?;
 if emit{return emitted::emit(rw,ro,rwp,tp,&t,&m,slug,raw.as_bytes())}
 let mut f=leaf(&t,name,1|0o100|0o200)?;f.write_all(raw.as_bytes())?;f.sync_all()?;t.sync_all()?;
 println!("Created private enrollment. No Forge data or network endpoints were changed.");Ok(())
}
fn main()->ExitCode{match run(){Ok(())=>ExitCode::SUCCESS,Err(e)=>{if let Some(stage)=rv_owner_custody::full_stopped_inspection_stage(&e){eprintln!("Offline stopped inspection refused: {stage}.");}else{eprintln!("Offline enrollment refused; check the selected mounts, existing grants and ownership.");}ExitCode::FAILURE}}}
