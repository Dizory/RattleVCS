// SPDX-License-Identifier: MIT
//! Linux host glue: bounded same-mount opens of fixed or independently
//! validated leaves. Original Rattle guests have no authority to publish.
use std::ffi::{c_char,CString};
use std::fs::{File,Metadata,OpenOptions};
use std::io::{self,Read,Write};
use std::os::fd::{AsRawFd,FromRawFd};
use std::os::unix::fs::{MetadataExt,OpenOptionsExt,PermissionsExt};
use std::path::Path;

pub const RD:i32=0;
pub const WR:i32=1;
pub const CREATE:i32=0o100;
pub const EXCL:i32=0o200;
pub const NONBLOCK:i32=0o4000;
pub const CLOEXEC:i32=0o2000000;
#[cfg(target_arch="x86_64")] pub const DIRECTORY:i32=0o200000;
#[cfg(target_arch="x86_64")] pub const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")] pub const DIRECTORY:i32=0o040000;
#[cfg(target_arch="aarch64")] pub const NOFOLLOW:i32=0o100000;
extern "C"{
 fn openat(dir:i32,p:*const c_char,flags:i32,...)->i32;
 fn unlinkat(dir:i32,p:*const c_char,flags:i32)->i32;
 fn renameat(dir:i32,old:*const c_char,to:i32,new:*const c_char)->i32;
 fn renameat2(dir:i32,old:*const c_char,to:i32,new:*const c_char,flags:u32)->i32;
 fn mkdirat(dir:i32,p:*const c_char,mode:u32)->i32;
 fn linkat(srcdir:i32,src:*const c_char,targetdir:i32,dest:*const c_char,flags:i32)->i32;
 fn flock(fd:i32,op:i32)->i32;
 fn geteuid()->u32;
 fn fcntl(fd:i32,mode:i32,...)->i32;
}
pub fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"protected fixture refused")}
pub fn mount(f:&File)->io::Result<u64>{
 let mut info=String::new();
 File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd()))?.take(4096).read_to_string(&mut info)?;
 for line in info.lines(){if let Some(v)=line.strip_prefix("mnt_id:"){return v.trim().parse().map_err(|_|bad());}}
 Err(bad())
}
pub fn owned(file:&File,dir:bool,want_mount:u64)->io::Result<Metadata>{
 let m=file.metadata()?;
 let mode=m.mode()&0o7777;
 if m.uid()!=unsafe{geteuid()}||mount(file)?!=want_mount||mode&0o022!=0||
    (dir&&(!m.is_dir()||mode!=0o700))||(!dir&&(!m.is_file()||m.nlink()!=1)){return Err(bad());}
 Ok(m)
}
pub fn bare_dir(path:&Path)->io::Result<File>{
 if !path.is_absolute()||path.canonicalize()?!=path{return Err(bad());}
 let out=OpenOptions::new().read(true).custom_flags(DIRECTORY|NOFOLLOW|CLOEXEC|NONBLOCK).open(path)?;
 owned(&out,true,mount(&out)?)?;
 Ok(out)
}
pub fn at(dir:&File,name:&str,flags:i32)->io::Result<File>{
 if name.is_empty()||name=="."||name==".."||name.contains('/')||name.len()>255{return Err(bad());}
 let c=CString::new(name).map_err(|_|bad())?;
 let fd=unsafe{openat(dir.as_raw_fd(),c.as_ptr(),flags|NOFOLLOW|CLOEXEC|NONBLOCK,0o600)};
 if fd<0{return Err(io::Error::last_os_error());}
 Ok(unsafe{File::from_raw_fd(fd)})
}
pub fn directory(dir:&File,name:&str,mid:u64)->io::Result<File>{
 let f=at(dir,name,RD|DIRECTORY)?;
 owned(&f,true,mid)?;
 Ok(f)
}
pub fn optional(dir:&File,name:&str)->io::Result<Option<File>>{
 match at(dir,name,RD){
  Ok(f)=>Ok(Some(f)),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(e),
 }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Id(pub u64,pub u64);
impl Id{pub fn of(m:&Metadata)->Self{Self(m.dev(),m.ino())}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Stamp(pub Id,pub u64,pub i64,pub i64,pub i64,pub i64);
impl Stamp{pub fn of(m:&Metadata)->Self{Self(Id::of(m),m.len(),m.ctime(),m.ctime_nsec(),m.mtime(),m.mtime_nsec())}}
pub fn inode(f:&File,dir:bool,mid:u64)->io::Result<Id>{Ok(Id::of(&owned(f,dir,mid)?))}
pub fn content(file:&File,cap:usize,mid:u64)->io::Result<(Vec<u8>,Stamp)>{
 let before=Stamp::of(&owned(file,false,mid)?);
 if before.1>cap as u64{return Err(bad());}
 let mut raw=Vec::new();
 file.take(cap as u64+1).read_to_end(&mut raw)?;
 if raw.len() as u64!=before.1||Stamp::of(&owned(file,false,mid)?)!=before{return Err(bad());}
 Ok((raw,before))
}
pub fn get(dir:&File,name:&str,cap:usize,mid:u64)->io::Result<(Vec<u8>,Stamp)>{
 content(&at(dir,name,RD)?,cap,mid)
}

pub fn lock(file:&File)->io::Result<()>{
 if unsafe{flock(file.as_raw_fd(),2|4)}!=0{return Err(io::Error::last_os_error());}
 Ok(())
}
pub(crate) fn lock_shared(file:&File)->io::Result<()>{
 if unsafe{flock(file.as_raw_fd(),1|4)}!=0{return Err(io::Error::last_os_error());}
 Ok(())
}
/// Publish an fsynced, already verified loose object. The anonymous source
/// has no pathname before this one no-replace link; crash can leave only
/// a complete immutable loose object, never a partial object or temp name.
pub fn install_loose(parent:&File,name:&str,dev:u64,bytes:&[u8])->io::Result<bool> {
    if name.len()!=38 || !name.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) {
        return Err(bad());
    }
    const O_TMPFILE:i32=0o20000000|DIRECTORY;
    let fd=unsafe { openat(parent.as_raw_fd(),b".\0".as_ptr().cast(),O_TMPFILE|2|CLOEXEC,0o600u32) };
    if fd<0 { return Err(io::Error::last_os_error()); }
    let mut f=unsafe {File::from_raw_fd(fd)};
    let meta=f.metadata()?;
    if meta.uid()!=unsafe{geteuid()}||!meta.is_file()||meta.dev()!=dev||meta.nlink()!=0||meta.mode()&0o077!=0 {
        return Err(bad());
    }
    f.write_all(bytes)?;
    f.sync_all()?;
    let pathname=CString::new(format!("/proc/self/fd/{}",f.as_raw_fd())).map_err(|_|bad())?;
    let dest=CString::new(name).map_err(|_|bad())?;
    const AT_FDCWD:i32=-100;
    const AT_SYMLINK_FOLLOW:i32=0x400;
    let linked=unsafe {linkat(AT_FDCWD,pathname.as_ptr(),parent.as_raw_fd(),dest.as_ptr(),AT_SYMLINK_FOLLOW)};
    if linked!=0 {
        let e=io::Error::last_os_error();
        if e.kind()==io::ErrorKind::AlreadyExists { return Ok(false); }
        return Err(e);
    }
    if f.metadata()?.nlink()!=1 { return Err(bad()); }
    f.sync_all()?;
    parent.sync_all()?;
    Ok(true)
}

pub fn mkdir(dir:&File,name:&str,mid:u64)->io::Result<File>{
 if name.is_empty()||name=="."||name==".."||name.contains('/')||name.len()>64{return Err(bad());}
 let c=CString::new(name).map_err(|_|bad())?;
 if unsafe{mkdirat(dir.as_raw_fd(),c.as_ptr(),0o700)}!=0{return Err(io::Error::last_os_error());}
 let next=directory(dir,name,mid)?;
 next.sync_all()?;
 dir.sync_all()?;
 Ok(next)
}
pub fn rename(dir:&File,src:&str,dst:&str,no_replace:bool)->io::Result<()>{
 rename_between(dir,src,dir,dst,no_replace)
}
pub(crate) fn rename_between(from:&File,src:&str,to:&File,dst:&str,no_replace:bool)->io::Result<()>{
 if [src,dst].iter().any(|s|s.is_empty()||s.contains('/')||*s=="."||*s==".."||s.len()>69){return Err(bad());}
 let src=CString::new(src).map_err(|_|bad())?;let dst=CString::new(dst).map_err(|_|bad())?;
 let fd=from.as_raw_fd();let to=to.as_raw_fd();
 let rc=unsafe{if no_replace{renameat2(fd,src.as_ptr(),to,dst.as_ptr(),1)}
    else{renameat(fd,src.as_ptr(),to,dst.as_ptr())}};
 if rc!=0{return Err(io::Error::last_os_error());}
 Ok(())
}
pub fn unlink_same(dir:&File,name:&str,mid:u64,id:Id)->io::Result<()>{
 if inode(&at(dir,name,RD)?,false,mid)?!=id{return Err(bad());}
 let c=CString::new(name).map_err(|_|bad())?;
 if unsafe{unlinkat(dir.as_raw_fd(),c.as_ptr(),0)}!=0{return Err(io::Error::last_os_error());}
 dir.sync_all()
}
pub fn list(dir:&File,max:usize)->io::Result<Vec<String>>{
 let mut names=Vec::new();
 for entry in std::fs::read_dir(format!("/proc/self/fd/{}",dir.as_raw_fd()))?{
  if names.len()>=max{return Err(bad());}
  names.push(entry?.file_name().into_string().map_err(|_|bad())?);
 }
 names.sort_unstable();
 Ok(names)
}
pub fn write_once(dir:&File,name:&str,mid:u64,data:&[u8])->io::Result<Id>{
 let mut file=at(dir,name,WR|CREATE|EXCL)?;
 let id=inode(&file,false,mid)?;
 file.write_all(data)?;
 file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
 file.sync_all()?;
 dir.sync_all()?;
 Ok(id)
}
pub fn nonblocking(fd:i32)->io::Result<()>{
 let value=unsafe{fcntl(fd,3)};
 if value<0||unsafe{fcntl(fd,4,value|NONBLOCK)}<0{Err(io::Error::last_os_error())}else{Ok(())}
}
pub fn inheritable(f:&File)->io::Result<()>{
 if unsafe{fcntl(f.as_raw_fd(),2,0)}<0{Err(io::Error::last_os_error())}else{Ok(())}
}
