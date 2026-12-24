// SPDX-License-Identifier: MIT
use std::fs::{File,OpenOptions};
use std::io::{self,Read};
use std::os::unix::{fs::{MetadataExt,OpenOptionsExt},io::AsRawFd};

unsafe extern "C" { fn geteuid()->u32; }

// Native Rust comparison only. Both target UAPI layouts preserve all three guards.
#[cfg(all(target_os="linux",target_arch="x86_64"))]
const RD:i32=0o400000|0o4000|0o2000000;
#[cfg(all(target_os="linux",target_arch="aarch64"))]
const RD:i32=0o100000|0o4000|0o2000000;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
const DIR:i32=0o200000;
#[cfg(all(target_os="linux",target_arch="aarch64"))]
const DIR:i32=0o40000;
const HEAD:&[u8]=b"ref: refs/heads/main\n";
const CONFIG:&[u8]=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";
fn anchored(f:&File,name:&str)->String{format!("/proc/self/fd/{}/{}",f.as_raw_fd(),name)}

fn mount(f:&File)->Option<u64>{
 let mut input=String::new();
 File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd())).ok()?.take(4096).read_to_string(&mut input).ok()?;
 for line in input.lines(){if let Some(v)=line.strip_prefix("mnt_id:"){return v.trim().parse::<u64>().ok()}}
 None
}
fn owner(f:&File,mid:u64)->Option<std::fs::Metadata>{
 let m=f.metadata().ok()?;
 if m.uid()!=unsafe{geteuid()}||m.mode()&0o022!=0||mount(f)?!=mid{return None}
 if !(m.is_dir()||m.is_file()&&m.nlink()==1){return None}
 Some(m)
}
fn dir_path(path:&str)->Option<File>{
 let f=OpenOptions::new().read(true).custom_flags(RD|DIR).open(path).ok()?;
 let m=owner(&f,mount(&f)?)?;
 m.is_dir().then_some(f)
}
fn root_dir(p:&str)->Option<File>{dir_path(p)}
fn dir_at(f:&File,name:&str,mid:u64)->Option<File>{
 let fd=dir_path(&anchored(f,name))?;
 owner(&fd,mid)?;
 Some(fd)
}
fn same(a:&File,b:&File)->Option<bool>{
 let x=a.metadata().ok()?;let y=b.metadata().ok()?;
 Some((x.dev(),x.ino())==(y.dev(),y.ino())&&mount(a)?==mount(b)?)
}
fn read(f:&File,cap:usize,mid:u64)->Option<Vec<u8>>{
 let m=owner(f,mid)?;
 if !m.is_file()||m.len()>cap as u64{return None}
 let mut data=Vec::new();
 f.take((cap+1) as u64).read_to_end(&mut data).ok()?;
 let fresh=owner(f,mid)?;
 (data.len()<=cap&&data.len() as u64==m.len()&&m.len()==fresh.len()
   && m.mtime()==fresh.mtime()&&m.mtime_nsec()==fresh.mtime_nsec()).then_some(data)
}
fn file_at(f:&File,name:&str)->io::Result<File>{OpenOptions::new().read(true).custom_flags(RD).open(anchored(f,name))}
fn get(f:&File,name:&str,cap:usize,mid:u64)->Option<Vec<u8>>{read(&file_at(f,name).ok()?,cap,mid)}
pub struct Repo{root:File,heads:File,objects:File,mid:u64}
impl Repo{
 pub fn registered(root:File,registration:&[u8])->Option<Self>{
  let mid=mount(&root)?;
  if get(&root,"HEAD",64,mid)?!=HEAD||get(&root,"config",256,mid)?!=CONFIG||
     get(&root,".rv-forge-registration",128,mid)?!=registration{return None}
  let refs=dir_at(&root,"refs",mid)?;let heads=dir_at(&refs,"heads",mid)?;
  let objects=dir_at(&root,"objects",mid)?;
  Some(Self{root,heads,objects,mid})
 }
 // Only a duplicate of the already checked directory. Never raw user path.
 pub(super) fn duplicate_root(&self)->Option<File>{self.root.try_clone().ok()}
 pub fn same_registered(&self,current:&Self)->Option<()>{
  (same(&self.root,&current.root)?&&same(&self.heads,&current.heads)?&&same(&self.objects,&current.objects)?).then_some(())
 }
}
