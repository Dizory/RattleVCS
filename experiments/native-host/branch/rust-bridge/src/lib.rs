// SPDX-License-Identifier: MIT
//! Rust host adapter for the proposed Rattle branch-policy executable.
//!
//! The executable path or emulator comes from trusted startup configuration,
//! never from a repository/request. Install it on the immutable app volume.
//! A boolean/allow result is not authorization or a reason to skip anchored
//! filesystem checks. The caller retains its normal repo guard and live CAS.
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

const STAMP: &[u8] = b"RBP1";
const MAX_FRAME: usize = 272 * 1024;
const NAME: usize = 192;
const WIRE: usize = 203;
const BATCH: usize = 256;
const BRANCHES: usize = 128;
const DIRECTORIES: usize = 1280;
const LARGE_BRANCHES: usize = 16;
const LARGE_ENTRIES: usize = 144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    InvalidInput,
    Busy,
    Timeout,
    GuestUnavailable,
    InvalidReply,
    Mismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Allowed,
    Conflict,
    BranchLimit,
    CreateMainFirst,
    InvalidName,
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
struct Executable {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Executable {
    fn new(path: &Path) -> Result<Self> {
        if !path.is_absolute() || path.canonicalize().ok().as_deref() != Some(path) {
            return Err(Error::Configuration);
        }
        let meta = Self::file(path)?;
        Ok(Self { path: path.to_owned(), device: meta.dev(), inode: meta.ino() })
    }

    fn file(path: &Path) -> Result<fs::Metadata> {
        let meta = fs::symlink_metadata(path).map_err(|_| Error::Configuration)?;
        let mode = meta.permissions().mode();
        if !meta.is_file() || mode & 0o022 != 0 || mode & 0o111 == 0 {
            return Err(Error::Configuration);
        }
        Ok(meta)
    }

    fn verify(&self) -> Result<()> {
        let meta = Self::file(&self.path)?;
        if (meta.dev(), meta.ino()) != (self.device, self.inode) {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct BranchPolicy {
    guest: Executable,
    emulator: Option<Executable>,
    slot: Mutex<()>,
}

impl BranchPolicy {
    pub fn new(guest: &Path, emulator: Option<&Path>) -> Result<Self> {
        Ok(Self {
            guest: Executable::new(guest)?,
            emulator: emulator.map(Executable::new).transpose()?,
            slot: Mutex::new(()),
        })
    }

    /// Each element is independent, including invalid/empty raw short names.
    pub fn check_short(&self, names: &[&[u8]], until: Instant) -> Result<Vec<bool>> {
        self.labels(b'V', names, until)
    }

    /// As in the existing Python policy, matches the exact refs/heads/ prefix.
    pub fn check_wire(&self, refs: &[&[u8]], until: Instant) -> Result<Vec<bool>> {
        self.labels(b'W', refs, until)
    }

    fn labels(&self, op: u8, names: &[&[u8]], until: Instant) -> Result<Vec<bool>> {
        let mut f = Frame::new(op);
        f.group(names, BATCH, WIRE)?;
        self.run(f, names.len(), 1, until).map(|v| v.iter().map(|&b| b == 1).collect())
    }

    /// Matches classic Forge's exact directory/prefix conflict semantics.
    /// Names must come from the caller's verified snapshot; true means consistent.
    pub fn inventory(&self, branches: &[&[u8]], dirs: &[&[u8]], until: Instant) -> Result<bool> {
        let mut f = Frame::new(b'I');
        f.group(branches, BRANCHES, NAME)?;
        f.group(dirs, DIRECTORIES, NAME)?;
        Ok(self.run(f, 1, 1, until)?[0] == 1)
    }

    /// Check whether a canonical candidate conflicts with an existing prefix.
    pub fn collision(&self, candidate: &[u8], branches: &[&[u8]], until: Instant) -> Result<bool> {
        let mut f = Frame::new(b'C');
        f.item(candidate, NAME)?;
        f.group(branches, BRANCHES, NAME)?;
        Ok(self.run(f, 1, 1, until)?[0] == 1)
    }

    /// Large Git's namespace, pending lock, 16-branch and first-main decisions.
    /// own_lock is trusted publication state, never a client-controlled flag.
    pub fn large_change(
        &self, candidate: &[u8], current: &[&[u8]], dirs: &[&[u8]], locks: &[&[u8]],
        own_lock: bool, until: Instant,
    ) -> Result<Change> {
        if current.len().checked_add(dirs.len()).and_then(|a| a.checked_add(locks.len()))
            .filter(|&n| n <= LARGE_ENTRIES).is_none() {
            return Err(Error::InvalidInput);
        }
        let mut f = Frame::new(b'L');
        f.item(candidate, WIRE)?;
        f.0.push(own_lock.into());
        f.group(current, LARGE_BRANCHES, NAME)?;
        f.group(dirs, LARGE_ENTRIES, NAME)?;
        f.group(locks, LARGE_ENTRIES, NAME)?;
        match self.run(f, 1, 4, until)?[0] {
            0 => Ok(Change::Allowed),
            1 => Ok(Change::Conflict),
            2 => Ok(Change::BranchLimit),
            3 => Ok(Change::CreateMainFirst),
            4 => Ok(Change::InvalidName),
            _ => Err(Error::InvalidReply),
        }
    }

    /// Optional comparison while porting an existing Rust path. Mismatch does
    /// not fall through; caller must keep its established policy in place.
    pub fn shadow<T: PartialEq>(candidate: Result<T>, reference: T) -> Result<T> {
        if candidate? == reference { Ok(reference) } else { Err(Error::Mismatch) }
    }

    fn run(&self, frame: Frame, count: usize, max_value: u8, until: Instant) -> Result<Vec<u8>> {
        if frame.0.len() > MAX_FRAME {
            return Err(Error::InvalidInput);
        }
        // One child per installed adapter. No unbounded queue, no lock held
        // among threads while waiting for a previous worker.
        let _slot = self.slot.try_lock().map_err(|_| Error::Busy)?;
        let now = Instant::now();
        let until = until.min(now + Duration::from_secs(2));
        left(until)?;
        self.guest.verify()?;
        let mut cmd = if let Some(qemu) = &self.emulator {
            qemu.verify()?;
            let mut cmd = Command::new(&qemu.path);
            cmd.arg(&self.guest.path);
            cmd
        } else {
            Command::new(&self.guest.path)
        };
        let (mut host, guest) = UnixStream::pair().map_err(io_error)?;
        let other: OwnedFd = guest.try_clone().map_err(io_error)?.into();
        let peer: OwnedFd = guest.into();
        let child = cmd.env_clear().stdin(Stdio::from(peer)).stdout(Stdio::from(other))
            .stderr(Stdio::null()).spawn().map_err(io_error)?;
        // Command holds its copy of the connected peer until dropped.
        drop(cmd);
        let mut child = ChildGuard(Some(child));
        write_frame(&mut host, &frame.0, until)?;
        host.shutdown(Shutdown::Write).map_err(io_error)?;
        let mut reply = vec![0; STAMP.len() + count + 1];
        let bytes = read_frame(&mut host, &mut reply, until)?;
        let success = child.complete(until)?;
        if !success || bytes != STAMP.len() + count || !reply.starts_with(STAMP)
            || reply[STAMP.len()..bytes].iter().any(|&v| v > max_value) {
            return Err(Error::InvalidReply);
        }
        reply.truncate(bytes);
        Ok(reply.split_off(STAMP.len()))
    }
}

struct Frame(Vec<u8>);
impl Frame {
    fn new(op: u8) -> Self {
        let mut data = STAMP.to_vec();
        data.push(op);
        Self(data)
    }
    fn bounded(&mut self, len: usize, cap: usize) -> Result<()> {
        if len > cap {
            return Err(Error::InvalidInput);
        }
        self.0.extend_from_slice(&u16::try_from(len).map_err(|_| Error::InvalidInput)?.to_be_bytes());
        Ok(())
    }
    fn item(&mut self, value: &[u8], cap: usize) -> Result<()> {
        if self.0.len().saturating_add(value.len()).saturating_add(2) > MAX_FRAME {
            return Err(Error::InvalidInput);
        }
        self.bounded(value.len(), cap)?;
        self.0.extend_from_slice(value);
        Ok(())
    }
    fn group(&mut self, values: &[&[u8]], count: usize, cap: usize) -> Result<()> {
        self.bounded(values.len(), count)?;
        for value in values {
            self.item(value, cap)?;
        }
        Ok(())
    }
}

fn left(until: Instant) -> Result<Duration> {
    until.checked_duration_since(Instant::now()).filter(|time| !time.is_zero()).ok_or(Error::Timeout)
}

fn io_error(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout,
        _ => Error::GuestUnavailable,
    }
}

fn write_frame(socket: &mut UnixStream, mut data: &[u8], until: Instant) -> Result<()> {
    while !data.is_empty() {
        socket.set_write_timeout(Some(left(until)?)).map_err(io_error)?;
        match socket.write(data) {
            Ok(0) => return Err(Error::GuestUnavailable),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok(())
}

fn read_frame(socket: &mut UnixStream, data: &mut [u8], until: Instant) -> Result<usize> {
    let mut at = 0;
    while at < data.len() {
        socket.set_read_timeout(Some(left(until)?)).map_err(io_error)?;
        match socket.read(&mut data[at..]) {
            Ok(0) => break,
            Ok(n) => at += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_error(e)),
        }
    }
    if at == data.len() { Err(Error::InvalidReply) } else { Ok(at) }
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn complete(&mut self, until: Instant) -> Result<bool> {
        loop {
            let time = left(until)?;
            if let Some(status) = self.0.as_mut().ok_or(Error::GuestUnavailable)?.try_wait().map_err(io_error)? {
                self.0.take();
                return Ok(status.success());
            }
            // Keep syscall overhead low without making a full scheduling tick
            // the median subprocess latency. Bounded by the same deadline.
            thread::sleep(time.min(Duration::from_micros(100)));
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
