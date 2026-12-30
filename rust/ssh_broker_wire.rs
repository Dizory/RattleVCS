// SPDX-License-Identifier: MIT
//! Bounded messages on the private owner/OpenSSH Unix socket.
use rv_kernel::ordinary_limits::{ADVERTISEMENT_BYTES, EXPORT_PACK, INCOMING_PACK};
use std::{io::{self, Read, Write}, net::Shutdown, os::unix::net::UnixStream, time::{Duration, Instant}};

pub const DIRECTORY: &str = "/run/rattlevcs-git-ssh";
pub const SOCKET: &str = "/run/rattlevcs-git-ssh/broker.sock";
pub const LOOKUP_UID: u32 = 65530;
pub const GIT_UID: u32 = 65531;
const MAGIC: &[u8; 6] = b"RVSSH1";
const MAX_UPLOAD_REQUEST: usize = 256 * 1024;

pub fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Git SSH request refused")
}

pub fn valid_slug(slug: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    slug.len() <= 63 && slug.as_bytes().first().copied().is_some_and(alnum)
        && slug.as_bytes().last().copied().is_some_and(alnum)
        && slug.bytes().all(|b| alnum(b) || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Clone, Copy)]
pub enum Command { Lookup, AdvertiseUpload, AdvertiseReceive, Upload, Receive }

impl Command {
    fn marker(self) -> u8 {
        match self { Self::Lookup => b'k', Self::AdvertiseUpload => b'a', Self::AdvertiseReceive => b'b', Self::Upload => b'u', Self::Receive => b'r' }
    }

    fn parse(marker: u8) -> Option<Self> {
        Some(match marker { b'k' => Self::Lookup, b'a' => Self::AdvertiseUpload, b'b' => Self::AdvertiseReceive, b'u' => Self::Upload, b'r' => Self::Receive, _ => return None })
    }

    pub fn write(self) -> bool { matches!(self, Self::AdvertiseReceive | Self::Receive) }
    pub fn rpc(self) -> bool { matches!(self, Self::Upload | Self::Receive) }
    pub fn lookup(self) -> bool { matches!(self, Self::Lookup) }

    pub fn input(self) -> usize {
        match self { Self::Upload => MAX_UPLOAD_REQUEST, Self::Receive => INCOMING_PACK + 2052, _ => 0 }
    }

    pub fn output(self) -> usize {
        match self {
            Self::Lookup => 64,
            Self::AdvertiseUpload | Self::AdvertiseReceive => ADVERTISEMENT_BYTES,
            Self::Upload => EXPORT_PACK + 256 * 1024,
            Self::Receive => 32 * 1024,
        }
    }
}

pub struct Pipe {
    socket: UnixStream,
    until: Instant,
}

impl Pipe {
    pub fn new(socket: UnixStream, duration: Duration) -> Self {
        Self { socket, until: Instant::now() + duration }
    }

    pub fn deadline(&mut self, duration: Duration) {
        self.until = Instant::now() + duration;
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(|| io::ErrorKind::TimedOut.into())
    }

    fn expect_eof(&mut self) -> io::Result<()> {
        if self.read(&mut [0])? == 0 { Ok(()) } else { Err(refused()) }
    }

    pub fn read_request(&mut self, uid: u32) -> io::Result<Request> {
        let mut start = [0; 7];
        self.read_exact(&mut start)?;
        if &start[..6] != MAGIC { return Err(refused()); }
        let command = Command::parse(start[6]).ok_or_else(refused)?;
        if command.lookup() {
            if uid != LOOKUP_UID { return Err(refused()); }
            let mut key = [0; 68];
            self.read_exact(&mut key)?;
            self.expect_eof()?;
            let key = String::from_utf8(key.to_vec()).map_err(|_| refused())?;
            return Ok(Request::Lookup(key));
        }
        if uid != GIT_UID { return Err(refused()); }
        let mut id = [0; 64];
        self.read_exact(&mut id)?;
        let id = String::from_utf8(id.to_vec()).map_err(|_| refused())?;
        let mut lengths = [0; 5];
        self.read_exact(&mut lengths)?;
        let repo_len = usize::from(lengths[0]);
        let body_len = u32::from_be_bytes(lengths[1..].try_into().map_err(|_| refused())?) as usize;
        if !crate::ssh_keys::id(&id) || !(1..=63).contains(&repo_len) || body_len > command.input()
            || (body_len != 0) != command.rpc() { return Err(refused()); }
        let mut slug = vec![0; repo_len];
        self.read_exact(&mut slug)?;
        let slug = String::from_utf8(slug).map_err(|_| refused())?;
        if !valid_slug(&slug) { return Err(refused()); }
        let mut body = vec![0; body_len];
        self.read_exact(&mut body)?;
        self.expect_eof()?;
        Ok(Request::Git { command, id, slug, body })
    }

    pub fn send_response(&mut self, command: Command, data: &[u8]) -> io::Result<()> {
        if data.is_empty() || data.len() > command.output() { return Err(refused()); }
        self.write_all(&(data.len() as u32).to_be_bytes())?;
        self.write_all(data)?;
        self.socket.shutdown(Shutdown::Write)
    }

    fn result(&mut self, command: Command) -> io::Result<Vec<u8>> {
        self.socket.shutdown(Shutdown::Write)?;
        self.deadline(Duration::from_secs(100));
        let mut length = [0; 4];
        self.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > command.output() { return Err(refused()); }
        let mut data = vec![0; length];
        self.read_exact(&mut data)?;
        self.expect_eof()?;
        Ok(data)
    }
}

impl Read for Pipe {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(data)
    }
}

impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(data)
    }

    fn flush(&mut self) -> io::Result<()> { self.socket.flush() }
}

pub enum Request {
    Lookup(String),
    Git { command: Command, id: String, slug: String, body: Vec<u8> },
}

pub fn lookup(encoded: &str) -> io::Result<String> {
    if encoded.len() != 68 { return Err(refused()); }
    let mut pipe = Pipe::new(UnixStream::connect(SOCKET)?, Duration::from_secs(3));
    pipe.write_all(MAGIC)?;
    pipe.write_all(&[Command::Lookup.marker()])?;
    pipe.write_all(encoded.as_bytes())?;
    let id = String::from_utf8(pipe.result(Command::Lookup)?).map_err(|_| refused())?;
    if !crate::ssh_keys::id(&id) { return Err(refused()); }
    Ok(id)
}

pub fn git(command: Command, id: &str, slug: &str, body: &[u8]) -> io::Result<Vec<u8>> {
    if command.lookup() || !crate::ssh_keys::id(id) || !valid_slug(slug)
        || body.len() > command.input() || !body.is_empty() != command.rpc() { return Err(refused()); }
    let mut pipe = Pipe::new(UnixStream::connect(SOCKET)?, Duration::from_secs(15));
    pipe.write_all(MAGIC)?;
    pipe.write_all(&[command.marker()])?;
    pipe.write_all(id.as_bytes())?;
    pipe.write_all(&[slug.len() as u8])?;
    pipe.write_all(&(body.len() as u32).to_be_bytes())?;
    pipe.write_all(slug.as_bytes())?;
    pipe.write_all(body)?;
    pipe.result(command)
}
