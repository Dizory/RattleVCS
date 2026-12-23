use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::linux::fs::MetadataExt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

const O_CLOEXEC: i32 = 0o2000000;
// Linux AArch64 uses the ARM open flag ABI, not x86 asm-generic.
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(target_arch = "aarch64")]
const O_DIRECTORY: i32 = 0o040000;
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "x86_64")]
const O_DIRECTORY: i32 = 0o200000;
const O_NONBLOCK: i32 = 0o4000;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;

extern "C" {
    fn openat(dir: i32, path: *const std::os::raw::c_char, flags: i32, ...) -> i32;
    fn fcntl(fd: i32, op: i32, ...) -> i32;
    fn geteuid() -> u32;
}
fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "fixture path refused") }

fn leaf(dir: RawFd, name: &OsStr, flags: i32) -> io::Result<File> {
    let raw = name.as_bytes();
    if raw.is_empty() || raw.len() > 255 || raw == b"." || raw == b".." || raw.contains(&b'/') {
        return Err(denied());
    }
    let name = CString::new(raw).map_err(|_| denied())?;
    // Paths are single components. Each next open is relative to a held
    // directory, and no open follows a symlink or waits on a FIFO.
    let fd = unsafe { openat(dir, name.as_ptr(), flags | O_NOFOLLOW | O_NONBLOCK) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn split_abs(path: &Path) -> io::Result<(File, &OsStr)> {
    if !path.is_absolute() || path.as_os_str().as_bytes().len() > 1024 {
        return Err(denied());
    }
    let name = path.file_name().ok_or_else(denied)?;
    let mut parent = File::open("/")?;
    for c in path.parent().ok_or_else(denied)?.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(v) => parent = leaf(parent.as_raw_fd(), v, O_DIRECTORY | O_CLOEXEC)?,
            _ => return Err(denied()),
        }
    }
    Ok((parent, name))
}
fn owned(meta: &std::fs::Metadata) -> bool {
    meta.st_uid() == unsafe { geteuid() } && meta.st_mode() & 0o022 == 0
}
pub fn repo_root(path: &Path) -> io::Result<File> {
    let (parent, name) = split_abs(path)?;
    let f = leaf(parent.as_raw_fd(), name, O_DIRECTORY | O_CLOEXEC)?;
    let meta = f.metadata()?;
    if !owned(&meta) || meta.st_mode() & 0o077 != 0 { return Err(denied()); }
    Ok(f)
}
pub fn child_dir(parent: &File, name: &str, device: u64) -> io::Result<File> {
    let f = leaf(parent.as_raw_fd(), OsStr::new(name), O_DIRECTORY | O_CLOEXEC)?;
    let meta = f.metadata()?;
    if !owned(&meta) || meta.st_dev() != device { return Err(denied()); }
    Ok(f)
}
pub fn device(f: &File) -> io::Result<u64> { Ok(f.metadata()?.st_dev()) }
pub fn absent(parent: &File, name: &str) -> io::Result<()> {
    match leaf(parent.as_raw_fd(), OsStr::new(name), O_CLOEXEC) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(denied()),
    }
}
pub fn read_file(parent: &File, name: &str, device: u64, maximum: usize) -> io::Result<Vec<u8>> {
    let mut f = leaf(parent.as_raw_fd(), OsStr::new(name), O_CLOEXEC)?;
    let before = f.metadata()?;
    if !before.is_file() || !owned(&before) || before.st_dev() != device || before.st_nlink() != 1
        || before.st_size() > maximum as u64
    { return Err(denied()); }
    let mut body = Vec::new();
    (&mut f).take(maximum as u64 + 1).read_to_end(&mut body)?;
    let after = f.metadata()?;
    if body.len() as u64 != before.st_size() || after.st_size() != before.st_size()
        || after.st_ctime() != before.st_ctime() || after.st_ctime_nsec() != before.st_ctime_nsec()
        || after.st_nlink() != 1
    { return Err(denied()); }
    Ok(body)
}
pub struct Executable {
    file: File,
    stamp: (u64, u64, u64, i64, i64),
}
fn stamp(meta: &std::fs::Metadata) -> (u64,u64,u64,i64,i64) {
    (meta.st_dev(),meta.st_ino(),meta.st_size(),meta.st_ctime(),meta.st_ctime_nsec())
}
impl Executable {
    pub fn checked_path<'a>(&self,path:&'a Path) -> io::Result<&'a Path> {
        self.fd_path()?;
        if path.canonicalize()?!=path { return Err(denied()); }
        let (parent,name)=split_abs(path)?;
        let now=leaf(parent.as_raw_fd(),name,O_CLOEXEC)?.metadata()?;
        if stamp(&now)!=self.stamp || !owned(&now) || now.st_nlink()!=1 {
            return Err(denied());
        }
        Ok(path)
    }
    pub fn fd_path(&self) -> io::Result<String> {
        let now=self.file.metadata()?;
        if stamp(&now)!=self.stamp || !owned(&now) || now.st_nlink()!=1 {
            return Err(denied());
        }
        Ok(format!("/proc/self/fd/{}",self.file.as_raw_fd()))
    }
}
fn executable(path: &Path, max: u64) -> io::Result<Executable> {
    let (parent,name)=split_abs(path)?;
    let file=leaf(parent.as_raw_fd(),name,0)?;
    // Inherit this particular fd across exec; not a path lookup. All
    // repository descriptors remain CLOEXEC.
    let meta=file.metadata()?;
    if !meta.is_file() || !owned(&meta) || meta.st_nlink()!=1 || meta.st_mode()&0o100==0
        || !(64..=max).contains(&meta.st_size())
    { return Err(denied()); }
    Ok(Executable{file,stamp:stamp(&meta)})
}
pub fn trusted_guest(path:&Path)->io::Result<Executable> {
    exact_executable(path,include_bytes!(env!("RV_CORE_ELF")))
}
pub fn trusted_upload_wire(path:&Path)->io::Result<Executable> {
    exact_executable(path,include_bytes!(env!("RV_WIRE_ELF")))
}
pub fn trusted_pat_policy(path:&Path)->io::Result<Executable> {
    exact_executable(path,include_bytes!(env!("RV_POLICY_ELF")))
}
#[cfg(target_arch = "x86_64")]
pub fn trusted_auth_adapter(path:&Path)->io::Result<Executable> {
    exact_executable(path,include_bytes!(env!("RV_X86_AUTH_ELF")))
}
#[cfg(target_arch = "aarch64")]
pub fn trusted_auth_adapter(path:&Path)->io::Result<Executable> {
    exact_executable(path,include_bytes!(env!("RV_ARM_AUTH_ELF")))
}
fn exact_executable(path:&Path,expected:&[u8])->io::Result<Executable> {
    let mut exe=executable(path,16*1024*1024)?;
    if exe.stamp.2!=expected.len() as u64 { return Err(denied()); }
    let mut chunk=[0u8;8192];
    for wanted in expected.chunks(chunk.len()) {
        exe.file.read_exact(&mut chunk[..wanted.len()])?;
        if &chunk[..wanted.len()]!=wanted { return Err(denied()); }
    }
    exe.fd_path()?;
    Ok(exe)
}
pub fn operator_emulator(path: &Path, machine: u16) -> io::Result<Executable> {
    // Trust is specifically the offline operator's selected ELF, not any
    // location or bytes originating from an HTTP request. Our build evidence
    // records published package digests; the test harness checks those first.
    let mut exe=executable(path,32*1024*1024)?;
    let mut header=[0u8;20];
    exe.file.read_exact(&mut header)?;
    if header[..6] != [0x7f,b'E',b'L',b'F',2,1] || u16::from_le_bytes([header[18],header[19]])!=machine {
        return Err(denied());
    }
    exe.fd_path()?;
    Ok(exe)
}
pub fn nonblocking(fd: RawFd) -> io::Result<()> {
    let value = unsafe { fcntl(fd, F_GETFL) };
    if value < 0 || unsafe { fcntl(fd, F_SETFL, value | O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub struct AuthDatabase { canonical: std::path::PathBuf, file: File, dev: u64, ino: u64, marker: Vec<u8> }
impl AuthDatabase {
    pub fn open(path:&Path,slug:&str) -> io::Result<Self> {
        if path.file_name()!=Some(OsStr::new("auth.sqlite3")) || path.canonicalize()?!=path {
            return Err(denied());
        }
        let (parent,name)=split_abs(path)?;
        let directory=parent.metadata()?;
        if !owned(&directory) || directory.st_mode()&0o777!=0o700 { return Err(denied()); }
        let file=leaf(parent.as_raw_fd(),name,O_CLOEXEC)?;
        let meta=file.metadata()?;
        if !owned(&meta) || !meta.is_file() || meta.st_nlink()!=1 || meta.st_mode()&0o777!=0o600
            || !(100..=512*1024*1024).contains(&meta.st_size()) { return Err(denied()); }
        let marker=format!("Rattle Rust Smart Git synthetic auth v1 {slug}\n").into_bytes();
        let db=Self{canonical:path.to_owned(),file,dev:meta.st_dev(),ino:meta.st_ino(),marker};
        db.path()?;
        Ok(db)
    }
    pub fn path(&self)->io::Result<&Path> {
        let (parent,name)=split_abs(&self.canonical)?;
        let directory=parent.metadata()?;
        if !owned(&directory) || directory.st_mode()&0o777!=0o700
            || read_file(&parent,".rv-smart-auth-fixture",directory.st_dev(),self.marker.len())?!=self.marker
        { return Err(denied()); }
        let now=leaf(parent.as_raw_fd(),name,O_CLOEXEC)?.metadata()?;
        let held=self.file.metadata()?;
        if !owned(&now) || !now.is_file() || now.st_nlink()!=1 || now.st_mode()&0o777!=0o600
            || !(100..=512*1024*1024).contains(&now.st_size())
            || (now.st_dev(),now.st_ino())!=(self.dev,self.ino)
            || (held.st_dev(),held.st_ino())!=(self.dev,self.ino)
        { return Err(denied()); }
        Ok(&self.canonical)
    }
}
