// SPDX-License-Identifier: MIT
//! Descriptor-relative Linux filesystem operations for the local Git CLI.
use std::{
    ffi::{OsStr,OsString},fs::{self,File,OpenOptions},
    io::{self,Read,Write},
    os::{fd::AsRawFd,unix::{ffi::OsStrExt,fs::{DirBuilderExt,MetadataExt,OpenOptionsExt}}},
    path::{Component,Path,PathBuf},
};

#[cfg(target_arch="x86_64")]
const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]
const NOFOLLOW:i32=0o100000;
#[cfg(target_arch="x86_64")]
const DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")]
const DIRECTORY:i32=0o40000;
const OPEN_FLAGS:i32=NOFOLLOW|0o4000|0o2000000;

pub fn invalid(msg:&'static str)->io::Error {io::Error::new(io::ErrorKind::InvalidData,msg)}

fn component(s:&OsStr)->io::Result<()>{
    let b=s.as_bytes();
    if b.is_empty() || b==b"." || b==b".." || b.contains(&b'/') || b.contains(&0) {
        return Err(invalid("Invalid filesystem name"))
    }
    Ok(())
}

pub fn safe_path(path:&OsStr)->io::Result<&[u8]>{
    let b=path.as_bytes();
    if b.len()>=4095 || b.split(|&v|v==b'/').count()>64 || b.split(|&v|v==b'/').any(|p|
        !rv_kernel::graph_links::name_ok(p)) {
        return Err(invalid("Unsupported repository path"))
    }
    Ok(b)
}

pub struct Dir(File);

impl Dir {
    pub fn from_path(path:&Path)->io::Result<Self>{
        let mut d=Self(OpenOptions::new().read(true).custom_flags(OPEN_FLAGS|DIRECTORY)
            .open(if path.is_absolute(){"/"}else{"."})?);
        for c in path.components(){
            match c{
                Component::RootDir|Component::CurDir=>{},
                Component::Normal(n)=>d=d.dir(n)?,
                _=>return Err(invalid("Parent traversal in repository location unsupported"))
            }
        }
        Ok(d)
    }

    pub fn clone_fd(&self)->io::Result<Self>{Ok(Self(self.0.try_clone()?))}

    pub fn identity(&self) -> io::Result<(u64, u64)> {
        let meta = self.0.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }

    fn anchor(&self)->PathBuf {PathBuf::from(format!("/proc/self/fd/{}",self.0.as_raw_fd()))}

    pub fn resolved(&self)->io::Result<PathBuf>{fs::read_link(self.anchor())}

    pub fn path(&self,name:&OsStr)->io::Result<PathBuf>{
        component(name)?;
        Ok(self.anchor().join(name))
    }

    pub fn dir(&self,name:&OsStr)->io::Result<Self>{
        let p=self.path(name)?;
        let d=OpenOptions::new().read(true).custom_flags(OPEN_FLAGS|DIRECTORY).open(p)?;
        if !d.metadata()?.is_dir(){return Err(invalid("Expected regular directory"))}
        Ok(Self(d))
    }

    pub fn new_dir_mode(&self,name:&OsStr,mode:u32)->io::Result<Self>{
        fs::DirBuilder::new().mode(mode).create(self.path(name)?)?;
        self.dir(name)
    }

    pub fn new_dir(&self,name:&OsStr)->io::Result<Self>{
        self.new_dir_mode(name,0o755)
    }

    pub fn maybe_dir(&self,name:&OsStr)->io::Result<Option<Self>>{
        match self.dir(name){
            Ok(d)=>Ok(Some(d)),
            Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),
            Err(e)=>Err(e)
        }
    }

    pub fn ensure_dir(&self,name:&OsStr)->io::Result<Self>{
        match self.new_dir(name){
            Ok(d)=>Ok(d),
            Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>self.dir(name),
            Err(e)=>Err(e),
        }
    }

    pub fn regular(&self,name:&OsStr)->io::Result<File>{
        let f=OpenOptions::new().read(true).custom_flags(OPEN_FLAGS).open(self.path(name)?)?;
        let meta=f.metadata()?;
        if meta.is_dir(){return Err(io::ErrorKind::IsADirectory.into())}
        if !meta.is_file(){return Err(invalid("Expected regular file"))}
        Ok(f)
    }

    pub fn exists(&self,name:&OsStr)->io::Result<bool>{
        match fs::symlink_metadata(self.path(name)?){
            Ok(_)=>Ok(true),
            Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),
            Err(e)=>Err(e)
        }
    }

    pub fn names(&self,limit:usize)->io::Result<Vec<OsString>>{
        let mut out=Vec::new();
        for row in fs::read_dir(self.anchor())?{
            if out.len()>=limit{return Err(invalid("Directory too large"))}
            let name=row?.file_name();component(&name)?;
            out.push(name);
        }
        out.sort_unstable();
        Ok(out)
    }

    pub fn sync(&self)->io::Result<()>{self.0.sync_all()}

    pub fn create_mode(&self,name:&OsStr,bytes:&[u8],mode:u32)->io::Result<()>{
        let mut f=OpenOptions::new().write(true).create_new(true).mode(mode)
            .custom_flags(OPEN_FLAGS).open(self.path(name)?)?;
        f.write_all(bytes)?;f.sync_all()?; self.sync()
    }

    pub fn create(&self,name:&OsStr,bytes:&[u8])->io::Result<()>{
        self.create_mode(name,bytes,0o644)
    }

    pub fn read(&self,name:&OsStr,cap:usize)->io::Result<Vec<u8>>{
        self.regular(name).and_then(|f|read_file(&f,cap))
    }

    pub fn read_opt(&self,name:&OsStr,cap:usize)->io::Result<Option<Vec<u8>>>{
        match self.read(name,cap) {
            Ok(b)=>Ok(Some(b)),
            Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),
            Err(e)=>Err(e)
        }
    }
}

pub fn read_file(f:&File,cap:usize)->io::Result<Vec<u8>>{
    let before=f.metadata()?;
    if !before.is_file() || before.len()>cap as u64 {return Err(invalid("File exceeds supported bounds"))}
    let mut body=Vec::new();
    f.take((cap+1) as u64).read_to_end(&mut body)?;
    let after=f.metadata()?;
    if body.len()>cap || body.len() as u64!=before.len() || before.len()!=after.len()
        || before.mtime()!=after.mtime() || before.mtime_nsec()!=after.mtime_nsec()
        || before.ctime()!=after.ctime() || before.ctime_nsec()!=after.ctime_nsec(){
        return Err(invalid("File changed during read"))
    }
    Ok(body)
}

/// Git-compatible exclusive lock with inode-checked cleanup and commit.
pub struct Lock<'a>{
    parent:&'a Dir,name:&'a OsStr,tmp:PathBuf,file:File,identity:(u64,u64),
}

impl<'a> Lock<'a>{
    pub fn new(parent:&'a Dir,name:&'a OsStr)->io::Result<Self>{
        component(name)?;
        let mut tmp=name.to_os_string();tmp.push(".lock");
        let p=parent.path(&tmp)?;
        let file=OpenOptions::new().write(true).create_new(true).mode(0o644)
            .custom_flags(OPEN_FLAGS).open(&p)?;
        let i=file.metadata()?;
        Ok(Self{parent,name,tmp:p,file,identity:(i.dev(),i.ino())})
    }

    fn ours(&self)->io::Result<bool>{
        let a=fs::symlink_metadata(&self.tmp)?;
        Ok(a.is_file()&&a.nlink()==1&&(a.dev(),a.ino())==self.identity)
    }

    fn stage(&mut self,bytes:&[u8])->io::Result<()>{
        self.file.write_all(bytes)?; self.file.sync_all()?;
        self.verify()
    }

    pub fn verify(&self)->io::Result<()>{
        if !self.ours()?{return Err(invalid("Lock custody changed"))}
        Ok(())
    }

    pub fn prepare(mut self, bytes: &[u8]) -> io::Result<PreparedLock<'a>> {
        self.stage(bytes)?;
        Ok(PreparedLock(self))
    }

    // On Ok the actual rename committed. Sync separately when the caller
    // tracks the transaction's irreversible step.
    pub fn replace(mut self,bytes:&[u8])->io::Result<()>{
        self.stage(bytes)?;
        fs::rename(&self.tmp,self.parent.path(self.name)?)
    }

    pub fn install(self,bytes:&[u8])->io::Result<()>{
        let parent=self.parent;
        self.replace(bytes)?;
        parent.sync()
    }

    pub fn install_absent(mut self,bytes:&[u8])->io::Result<()>{
        self.stage(bytes)?;
        // Atomic no-clobber publication: replacing an existing object or
        // symlink is never allowed. Rename cannot provide that condition.
        fs::hard_link(&self.tmp,self.parent.path(self.name)?)?;
        let i=fs::symlink_metadata(&self.tmp)?;
        if (i.dev(),i.ino())!=self.identity || !i.is_file() || i.nlink()!=2{
            return Err(invalid("Object lock custody changed"))
        }
        fs::remove_file(&self.tmp)?;
        self.parent.sync()
    }
}

/// A synced lock file whose contents can be published without more writes.
pub struct PreparedLock<'a>(Lock<'a>);

impl<'a> PreparedLock<'a> {
    pub fn replace(self) -> io::Result<()> {
        self.0.verify()?;
        fs::rename(&self.0.tmp, self.0.parent.path(self.0.name)?)
    }

    pub fn link_absent(self) -> io::Result<LinkedFile<'a>> {
        self.0.verify()?;
        let path = self.0.parent.path(self.0.name)?;
        fs::hard_link(&self.0.tmp, &path)?;
        Ok(LinkedFile { lock: self.0, path })
    }
}

/// A no-clobber publication that retains its Git lock until the caller
/// either commits the related update or rolls back this file.
pub struct LinkedFile<'a> {
    lock: Lock<'a>,
    path: PathBuf,
}

impl LinkedFile<'_> {
    fn verify(&self) -> io::Result<()> {
        for path in [&self.lock.tmp, &self.path] {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_file() || meta.nlink() != 2
                || (meta.dev(), meta.ino()) != self.lock.identity
            {
                return Err(invalid("Published file custody changed"));
            }
        }
        Ok(())
    }

    pub fn sync(&self) -> io::Result<()> {
        self.verify()?;
        self.lock.parent.sync()
    }

    pub fn finish(self) -> io::Result<()> {
        self.verify()?;
        fs::remove_file(&self.lock.tmp)?;
        self.lock.parent.sync()
    }

    pub fn rollback(self) -> io::Result<()> {
        self.verify()?;
        fs::remove_file(&self.path)?;
        self.lock.parent.sync()
    }
}

impl Drop for Lock<'_> {
    fn drop(&mut self) {
        if matches!(self.ours(),Ok(true)){let _=fs::remove_file(&self.tmp);}
    }
}
