// SPDX-License-Identifier: MIT
//! Explicit bounded cold migration. The operator must stop .29, mount its
//! snapshot read-only and approve exact topology and bytes in a root record.
//! Only a single packed main anchor with a pristine LFS store is supported.
use super::*;
use std::os::unix::fs::OpenOptionsExt;
const PERMIT:&str="/etc/rattlevcs/cold-ordinary.v1";
const RO_LFS:&str="/srv/rattlevcs/lfs-original";
const RW_LFS:&str="/srv/rattlevcs/lfs-copy";

fn ordinary(a:&Volume,slug:&str,until:Instant)->io::Result<()>{
 let r=a.repo(slug)?;registration(&r,slug,a.mid)?;
 // Deliberately narrower than all old layouts. Unknown/large/loose
 // layouts and tags, branches, pending ref locks are not adopted here.
 exact(&r,vec![".rv-forge-registration","HEAD","config","objects","refs","packed-refs"])?;
 if read(&r,"HEAD",a.mid,64)?!=b"ref: refs/heads/main\n"||
    read(&r,"config",a.mid,128)?!=crate::refs::CONFIG{return Err(bad())}
 let rf=files::directory(&r,"refs",a.mid)?;exact(&rf,vec!["heads","tags"])?;
 for p in ["heads","tags"]{exact(&files::directory(&rf,p,a.mid)?,vec![])?;}
 let objects=files::directory(&r,"objects",a.mid)?;exact(&objects,vec!["info","pack"])?;
 exact(&files::directory(&objects,"info",a.mid)?,vec![])?;
 let packed=files::directory(&objects,"pack",a.mid)?;
 let names=files::list(&packed,2)?;
 if names.len()!=2||!names[0].ends_with(".idx")||
    names[1]!=format!("{}.pack",&names[0][..names[0].len()-4]){return Err(bad())}
 let raw=read(&r,"packed-refs",a.mid,128)?;
 let tip=raw.strip_prefix(b"# pack-refs with: peeled fully-peeled sorted \n")
 .and_then(|x|x.strip_suffix(b" refs/heads/main\n")).and_then(core::oid).ok_or_else(bad)?;
 let packs=crate::PackedObjects::open(&objects,until)?;
 let proof=crate::graph::check(&objects,a.mid,std::iter::once(tip),[0;20],tip,&core::Core::open()?,&packs,until)?;
 if proof.verified_count()!=packs.count(){return Err(bad())}
 proof.recheck(&objects,a.mid,[0;20],tip,&packs,until)
}
// LFS content migration is not authorized by this command. Prove that the
// source store is exactly empty and belongs to the source Forge, holding
// its real existing lock throughout the Forge copy.
fn empty_lfs(a:&Volume,root:&File)->io::Result<File>{
 let m=files::mount(root)?;
 exact(root,vec![".rv-lfs-binding-v1","store"])?;
 let d=files::directory(root,"store",m)?;
 exact(&d,vec![".rv-lfs-object-store-v1",".rv-lfs-writer.lock","repos","staging"])?;
 let lock=lock_file(&d,".rv-lfs-writer.lock",m)?;files::lock(&lock)?;
 let (mut mark,nonce)=a.marks()?;mark.push(0);mark.extend(b"fresh-v027\n");mark.push(0);mark.extend(nonce);
 let h=core::hex(&sha256(&mark).ok_or_else(bad)?.0);
 if read(root,".rv-lfs-binding-v1",m,128)?!=format!("RattleVCS Forge LFS binding v1\n{h}\n").as_bytes()||
 read(&d,".rv-lfs-object-store-v1",m,128)?!=b"RattleVCS Forge: private per-repository LFS objects v1\n"{return Err(bad())}
 for p in ["repos","staging"]{exact(&files::directory(&d,p,m)?,vec![])?;}
 if files::at(root,".rv-lfs-binding-v1",files::RD)?.metadata()?.mode()&0o7777!=0o600||
 files::at(&d,".rv-lfs-object-store-v1",files::RD)?.metadata()?.mode()&0o7777!=0o400{return Err(bad())}
 Ok(lock)
}
fn permit_text(uid:u32,ids:&[Id],slug:&str,digest:&str,lfs:&str)->String{
 let mut out=format!("RATTLEVCS-RUST-COLD-ORDINARY-V1\nuid {uid}\nslug {slug}\nforge {digest}\nlfs {lfs}\n");
 for (name,i) in ["legacy","active","journal","control","lfs-original","lfs-copy"].into_iter().zip(ids){
  out.push_str(&format!("{name} {} {}\n",i.0,i.1));
 }
 out
}
fn approved(expected:&str)->io::Result<()>{
 for p in ["/","/etc","/etc/rattlevcs"]{
  let m=std::fs::symlink_metadata(p)?;
  if !m.is_dir()||m.uid()!=0||m.mode()&0o022!=0{return Err(bad())}
 }
 let f=std::fs::OpenOptions::new().read(true).custom_flags(files::NOFOLLOW|files::NONBLOCK).open(PERMIT)?;
 let m=f.metadata()?;
 if !m.is_file()||m.uid()!=0||m.nlink()!=1||!matches!(m.mode()&0o7777,0o444|0o440|0o400)||m.len()>1024{return Err(bad())}
 let mut value=Vec::new();(&f).take(1025).read_to_end(&mut value)?;
 if value!=expected.as_bytes()||Stamp::of(&f.metadata()?)!=Stamp::of(&m){return Err(bad())}
 Ok(())
}
fn mount_roles(paths:&[&Path],fds:&[&File])->io::Result<()>{
 distinct_backings(fds,paths)?;
 let mut table=String::new();File::open("/proc/self/mountinfo")?.take(1_048_577).read_to_string(&mut table)?;
 if table.len()>1_048_576||paths.len()!=6||fds.len()!=6{return Err(bad())}
 let mut counts=[0usize;6];
 for l in table.lines(){
  let row=l.split_ascii_whitespace().collect::<Vec<_>>();if row.len()<10{return Err(bad())}
  for (i,p) in paths.iter().enumerate(){
   let name=Path::new(row[4]);
   if name==*p{
    let ro=i==0||i==4;let opts=row[5].split(',').collect::<Vec<_>>();
    if row[0].parse::<u64>().ok()!=Some(files::mount(fds[i])?)||
       opts.contains(&"ro")!=ro||opts.contains(&"rw")==ro{return Err(bad())}
    counts[i]+=1;
   }else if name.starts_with(p){return Err(bad())}
  }
 }
 if counts!=[1;6]{return Err(bad())}
 Ok(())
}
/// Read-only explicit digest request or permit-backed one-time copy.
/// A returned permit is local operator material, not proof after lock release.
pub fn cold_ordinary(source:&Path,target:&Path,state:&Path,control:&Path,origin:&Path,lfs_target:&Path,slug:&str,do_copy:bool,until:Instant)->io::Result<Option<String>>{
 if unsafe{geteuid()}==0||!safe_slug(slug.as_bytes())||!deployment::permitted(source,target,state,control)||
 origin!=Path::new(RO_LFS)||lfs_target!=Path::new(RW_LFS){return Err(bad())}
 let a=Volume::open(source)?;
 let b=files::bare_dir(target)?;let bm=files::mount(&b)?;
 let st=files::bare_dir(state)?;let ctl=files::bare_dir(control)?;
 let o=files::bare_dir(origin)?;let t=files::bare_dir(lfs_target)?;
 let paths=[source,target,state,control,origin,lfs_target];let fds=[&a.fd,&b,&st,&ctl,&o,&t];
 let ids=fds.iter().map(|f|id(f)).collect::<io::Result<Vec<_>>>()?;
 if ids.iter().enumerate().any(|(i,x)|ids[..i].contains(x)){return Err(bad())}
 for f in fds{group(f)?;}
 mount_roles(&paths,&fds)?;
 for f in [&b,&st,&ctl,&t]{exact(f,vec![])?;}
 a.cold_auth()?;a.marks()?;
 let db=AuthWitness::open(&source.join("auth/auth.sqlite3"))?;
 catalogue::rows(&db,&[slug],until)?;
 ordinary(&a,slug,until)?;
 let lfs_lock=empty_lfs(&a,&o)?;
 let before=census(&a.fd,a.mid,until)?;let lfs=census(&o,files::mount(&o)?,until)?;
 let permit=permit_text(unsafe{geteuid()},&ids,slug,&before,&lfs);
 let recheck=||->io::Result<()>{
  a.verify()?;mount_roles(&paths,&fds)?;
  for (p,want) in paths.iter().zip(&ids){if id(&files::bare_dir(p)?)?!=*want{return Err(bad())}}
  if !deployment::permitted(source,target,state,control)||
  census(&a.fd,a.mid,until)?!=before||census(&o,files::mount(&o)?,until)?!=lfs{return Err(bad())}
  let l=files::directory(&o,"store",files::mount(&o)?)?;
  if id(&lock_file(&l,".rv-lfs-writer.lock",files::mount(&o)?)?)?!=id(&lfs_lock)?{return Err(bad())}
  for f in [&st,&ctl,&t]{exact(f,vec![])?;}Ok(())
 };
 recheck()?;
 if !do_copy{return Ok(Some(permit))}
 approved(&permit)?;exact(&b,vec![])?;
 unsafe{umask(0o077);}
 let lease=files::at(&b,LEASE,files::WR|files::CREATE|files::EXCL)?;
 files::lock(&lease)?;group(&lease)?;lease.sync_all()?;b.sync_all()?;
 exact(&b,vec![LEASE])?;
 let mut budget=Budget{n:1,bytes:0,until};
 copy_children(&a.fd,&b,a.mid,bm,0,&mut budget,true)?;
 recheck()?;approved(&permit)?;
 if census(&b,bm,until)?!=before||id(&lock_file(&b,LEASE,bm)?)?!=id(&lease)?{return Err(bad())}
 b.sync_all()?;
 // Independent existing first-cold preflight reacquires the same locks.
 // It writes nothing; failure leaves the nonempty copy for manual review.
 drop(lease);drop(lfs_lock);drop(a);
 super::super::preflight_ordinary_pair(source,target,state,control,slug,until)?;
 Ok(None)
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn exact_permit_has_slug_and_all_six_ids(){
  let ids=(1..7).map(|i|Id(7,i)).collect::<Vec<_>>();
  let p=permit_text(65532,&ids,"fixture","a","b");
  assert_eq!(p,"RATTLEVCS-RUST-COLD-ORDINARY-V1\nuid 65532\nslug fixture\nforge a\nlfs b\nlegacy 7 1\nactive 7 2\njournal 7 3\ncontrol 7 4\nlfs-original 7 5\nlfs-copy 7 6\n");
  assert_ne!(p,permit_text(65532,&ids,"other","a","b"));
 }
}
