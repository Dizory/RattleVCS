// SPDX-License-Identifier: MIT
//! Linux inode and mount pinning for a SQLite database whose data FD must be
//! owned by SQLite alone. Closing ANY ordinary same-process FD for its inode
//! can drop the SQLite unix VFS's traditional fcntl locks. No data-FD opens,
//! dup/close, read, or access mode changes enter this witness layer.
use std::{
    ffi::{c_char,CStr,CString},fs::File, io::{self,Read},
    os::fd::{AsRawFd,FromRawFd,RawFd},os::unix::ffi::OsStrExt,
    path::{Path,PathBuf},
};
const O_CLOEXEC:i32=0o2000000;
const O_PATH:i32=0o10000000;
#[cfg(target_arch="aarch64")] const O_DIRECTORY:i32=0o040000;
#[cfg(target_arch="aarch64")] const O_NOFOLLOW:i32=0o100000;
#[cfg(target_arch="x86_64")] const O_DIRECTORY:i32=0o200000;
#[cfg(target_arch="x86_64")] const O_NOFOLLOW:i32=0o400000;
const AT_SYMLINK_NOFOLLOW:i32=0x100;
const AT_EMPTY_PATH:i32=0x1000;
const REQUIRED:u32=0x1|0x2|0x4|0x8|0x40|0x80|0x100|0x200;
const MOUNT:u32=0x1000;
// Stable Linux UAPI struct statx. Values from linux/stat.h and fcntl.h.
// All trailing extensions are reserved for the kernel; require explicit mask
// bits instead of assuming a populated field on older kernels/filesystems.
#[derive(Clone,Copy,PartialEq,Eq)]
#[repr(C)]
struct Stamp{i:i64,n:u32,_pad:i32}
#[repr(C)]
struct Statx{
    mask:u32,block_size:u32,attributes:u64,
    nlink:u32,uid:u32,gid:u32,mode:u16,spare:u16,
    ino:u64,size:u64,blocks:u64,attributes_mask:u64,
    timestamps:[Stamp;4],
    special_major:u32,special_minor:u32,dev_major:u32,dev_minor:u32,
    mount:u64,_rest:[u64;13],
}
const _: [();256]=[();std::mem::size_of::<Statx>()];
extern "C"{
    fn statx(dir:i32,name:*const c_char,flags:i32,mask:u32,out:*mut Statx)->i32;
    fn openat(dir:i32,path:*const c_char,flags:i32,...)->i32;
    fn geteuid()->u32;
}
fn denied()->io::Error{io::Error::new(io::ErrorKind::PermissionDenied,"SQLite inode/mount witness refused")}
#[derive(Copy,Clone,Debug,PartialEq,Eq)]
struct Id(u32,u32,u64,u64);
#[derive(Copy,Clone,PartialEq,Eq)]
struct Attr{ id:Id,uid:u32,mode:u16,nlink:u32,size:u64,mtime:Stamp,ctime:Stamp }
impl Attr{
    fn dir(self)->bool{self.uid==unsafe{geteuid()}&&self.mode==0o040700}
    fn db(self)->bool{self.uid==unsafe{geteuid()}&&self.mode==0o100600&&self.nlink==1&&
                      (100..=512*1024*1024).contains(&self.size)}
    fn same_inode(self,other:Id)->bool{(self.id.0,self.id.1,self.id.2)==(other.0,other.1,other.2)}
    fn same_mount(self,other:Self)->bool{
        (self.id.0,self.id.1,self.id.3)==(other.id.0,other.id.1,other.id.3)
    }
}
fn stat(dir:RawFd,name:&CStr,flags:i32)->io::Result<Attr>{
    let mut buffer=std::mem::MaybeUninit::<Statx>::zeroed();
    if unsafe{statx(dir,name.as_ptr(),flags,REQUIRED|MOUNT,buffer.as_mut_ptr())}!=0{
        return Err(io::Error::last_os_error());
    }
    let s=unsafe{buffer.assume_init()};
    if (s.mask&REQUIRED)!=REQUIRED||s.ino==0{return Err(denied());}
    Ok(Attr{id:Id(s.dev_major,s.dev_minor,s.ino,if s.mask&MOUNT!=0{s.mount}else{0}),
            uid:s.uid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.timestamps[3],ctime:s.timestamps[2]})
}
fn proc_mount_id(f:&File)->io::Result<u64>{
    let mut raw=String::new();
    File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd()))?.take(4096).read_to_string(&mut raw)?;
    let mut found=raw.lines().filter_map(|line|line.strip_prefix("mnt_id:"));
    let id=found.next().and_then(|x|x.trim().parse().ok()).filter(|id|*id!=0).ok_or_else(denied)?;
    if found.next().is_some(){return Err(denied());}
    Ok(id)
}
#[allow(dead_code)]
pub(crate) fn mount_id(f:&File)->io::Result<u64>{
    // Older kernels, seccomp profiles and some QEMU ABIs may not supply
    // the field. Read the mount ID from fdinfo for this exact descriptor.
    match stat(f.as_raw_fd(),c"",AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW){
        Ok(a) if a.id.3!=0=>Ok(a.id.3),
        _=>proc_mount_id(f),
    }
}
#[cfg(test)]
#[test]
fn mount_id_matches_the_descriptor_witness(){
    for path in [".","/proc/self/mountinfo","/dev/null"]{
        let file=File::open(path).unwrap();
        assert_eq!(mount_id(&file).unwrap(),proc_mount_id(&file).unwrap());
    }
}
fn held(f:&File)->io::Result<Attr>{
    let mut at=stat(f.as_raw_fd(),c"",AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW)?;
    if at.id.3==0{at.id.3=proc_mount_id(f)?;}
    Ok(at)
}
fn relative(dir:&File,name:&CStr)->io::Result<Attr>{
    let at=stat(dir.as_raw_fd(),name,AT_SYMLINK_NOFOLLOW)?;
    if at.id.3!=0{return Ok(at);}
    let pin=tag(dir.as_raw_fd(),name,0)?;
    let observed=held(&pin)?;
    if !observed.same_inode(at.id){return Err(denied());}
    Ok(observed)
}
fn tag(dir:i32,name:&CStr,flags:i32)->io::Result<File>{
    let n=unsafe{openat(dir,name.as_ptr(),O_PATH|O_NOFOLLOW|O_CLOEXEC|flags)};
    if n<0{return Err(io::Error::last_os_error());}
    Ok(unsafe{File::from_raw_fd(n)})
}
fn parent(path:&Path)->io::Result<File>{
    let raw=path.as_os_str().as_bytes();
    if raw.len()>1024||!raw.starts_with(b"/"){return Err(denied());}
    let mut parts=raw[1..].split(|n|*n==b'/').peekable();
    let mut dir=tag(-100,c"/",O_DIRECTORY)?;
    while let Some(part)=parts.next(){
        if part.is_empty()||part==b"."||part==b".."||part.len()>255{return Err(denied());}
        if parts.peek().is_none(){
            return (part==b"auth.sqlite3").then_some(dir).ok_or_else(denied);
        }
        let name=CString::new(part).map_err(|_|denied())?;
        dir=tag(dir.as_raw_fd(),&name,O_DIRECTORY)?;
    }
    Err(denied())
}
pub struct AuthWitness{path:PathBuf,dir:File,leaf:File,dir_id:Id,leaf_id:Id}
impl AuthWitness{
    pub fn open(path:&Path)->io::Result<Self>{
        let dir=parent(path)?;
        let d=held(&dir)?;
        let leaf=tag(dir.as_raw_fd(),c"auth.sqlite3",0)?;
        let f=held(&leaf)?;
        if !d.dir()||!f.db()||!f.same_mount(d){return Err(denied());}
        let result=Self{path:path.to_owned(),dir,leaf,dir_id:d.id,leaf_id:f.id};
        result.path()?;
        Ok(result)
    }
    pub fn path(&self)->io::Result<&Path>{
        self.checked_parent()?;
        Ok(&self.path)
    }
    pub fn checked_parent(&self)->io::Result<&File>{
        let path_dir=parent(&self.path)?;
        let d=held(&path_dir)?;
        let saved=held(&self.dir)?;
        let f=relative(&path_dir,c"auth.sqlite3")?;
        let pin=held(&self.leaf)?;
        if !d.dir()||!saved.dir()||!f.db()||!pin.db()
            ||d.id!=self.dir_id||saved.id!=self.dir_id||f.id!=self.leaf_id||pin.id!=self.leaf_id||
            !f.same_mount(d) || relative(&self.dir,c"auth.sqlite3")?.id!=self.leaf_id
        {return Err(denied());}
        Ok(&self.dir)
    }
    // Enrollment markers are tightly bounded and must never alias the
    // SQLite inode. Pin by O_PATH before reopening only the observed
    // non-DB file; this also rejects a hardlinked marker before any close
    // of a normal descriptor could affect SQLite's inode-level lock.
    pub fn check_marker(&self,name:&CStr,expected:&[u8])->io::Result<()>{
        let key=name.to_bytes();
        if !key.starts_with(b".rv-")||key.len()>72
           ||!key[4..].iter().all(|x|x.is_ascii_lowercase()||*x==b'-')
           ||expected.is_empty()||expected.len()>128{return Err(denied());}
        let parent=self.checked_parent()?;
        let pin=tag(parent.as_raw_fd(),name,0)?;
        let meta=held(&pin)?;
        if meta.same_inode(self.leaf_id)||!meta.same_mount(held(parent)?)||
           meta.uid!=unsafe{geteuid()}||meta.mode!=0o100600||meta.nlink!=1||
           meta.size!=expected.len() as u64{return Err(denied());}
        let mut file=File::open(format!("/proc/self/fd/{}",pin.as_raw_fd()))?;
        if held(&file)?!=meta{return Err(denied());}
        let mut bytes=Vec::new();
        (&mut file).take(expected.len() as u64+1).read_to_end(&mut bytes)?;
        if bytes!=expected||held(&file)?!=meta||relative(parent,name)?!=meta{return Err(denied());}
        Ok(())
    }
    #[allow(dead_code)]
    pub fn metadata(&self)->io::Result<std::fs::Metadata>{
        self.path()?;
        self.leaf.metadata()
    }
}
