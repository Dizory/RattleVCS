// SPDX-License-Identifier: MIT
//! Optional operator contact for a managed Compose service. The socket only
//! requests a launch or records a verified shutdown. Neither reply grants
//! access to the stores. All normal full-v2 checks still run, including the
//! two independent observations of the namespace and protected permits.
use crate::linux;
use std::{
    fs, io::{self, Read, Write},
    net::Shutdown,
    os::{
        fd::AsRawFd,
        linux::net::SocketAddrExt,
        unix::{fs::{FileTypeExt, MetadataExt}, net::{SocketAddr, UnixListener, UnixStream}},
    },
    path::Path,
    time::Duration,
};

const DIR: &str = "/etc/rattlevcs";
const SOCKET: &str = "/etc/rattlevcs/compose.sock";
pub const FLAG: &str = "--operator-compose-v2";

fn exchange(mut s: UnixStream, request: &[u8], timeout: Duration) -> io::Result<()> {
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    s.set_read_timeout(Some(timeout))?;
    s.write_all(request)?;
    s.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    s.take(4).read_to_end(&mut reply)?;
    if reply != b"OK\n" {
        return Err(linux::invalid());
    }
    Ok(())
}

fn contact(request: &[u8], timeout: Duration) -> io::Result<()> {
    if linux::pid() != 1 || linux::uid() != 65532 {
        return Err(linux::invalid());
    }
    let dir = fs::symlink_metadata(DIR)?;
    let socket = fs::symlink_metadata(SOCKET)?;
    if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0
        || fs::canonicalize(DIR)? != Path::new(DIR)
        || !socket.file_type().is_socket() || socket.uid() != 0 || socket.gid() != 65532
        || socket.mode() & 0o7777 != 0o660 || socket.nlink() != 1
    {
        return Err(linux::invalid());
    }
    let s = UnixStream::connect(SOCKET)?;
    linux::peer_is_operator(s.as_raw_fd())?;
    exchange(s, request, timeout)
}

pub fn begin() -> io::Result<()> {
    linux::initialize()?;
    contact(b"START\n", Duration::from_secs(240))
}

pub fn seal() -> io::Result<()> {
    contact(b"STOP\n", Duration::from_secs(25))
}

// Linux abstract Unix sockets are scoped to this network namespace. The
// readiness channel never opens a public port, touches the stores, consumes
// a request from the owner's budget or transmits authentication material.
fn health_address() -> io::Result<SocketAddr> {
    SocketAddr::from_abstract_name(b"rv-owner-supervisor-ready-v1")
}

pub struct Readiness(UnixListener);

impl Readiness {
    pub fn bind() -> io::Result<Self> {
        let listener = UnixListener::bind_addr(&health_address()?)?;
        listener.set_nonblocking(true)?;
        Ok(Self(listener))
    }

    // One bounded reply per poll, only after the epoch's READY frame.
    // Probe failure is local to the probe and never tears down an epoch.
    pub fn respond(&self) {
        if let Ok((mut client, _)) = self.0.accept() {
            if client.set_nonblocking(true).is_ok() {
                let _ = client.write_all(b"RVH1");
            }
        }
    }
}

fn read_health(mut stream: UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply)?;
    if reply == *b"RVH1" { Ok(()) } else { Err(linux::invalid()) }
}

pub fn probe() -> io::Result<()> {
    if linux::uid() != 65532 || linux::pid() == 1 { return Err(linux::invalid()); }
    let stream = UnixStream::connect_addr(&health_address()?)?;
    linux::peer_is_supervisor(stream.as_raw_fd())?;
    read_health(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn readiness_needs_a_reply_from_the_active_supervisor() {
        let name = format!("rv-test-health-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixListener::bind_addr(&addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        let health = Readiness(listener);
        let mut client = UnixStream::connect_addr(&addr).unwrap();
        client.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(client.read(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        if linux::pid() != 1 {
            assert!(linux::peer_is_supervisor(client.as_raw_fd()).is_err());
        }
        client.set_nonblocking(false).unwrap();
        health.respond();
        read_health(client).unwrap();
        health.respond(); // an empty queue cannot stall the supervisor
        drop(health);
        assert!(UnixStream::connect_addr(&addr).is_err());
    }

    #[test]
    fn health_rejects_short_or_incorrect_frames() {
        for reply in [b"".as_slice(), b"RVH", b"FAIL"] {
            let (mut client, server) = UnixStream::pair().unwrap();
            client.write_all(reply).unwrap();
            drop(client);
            assert!(read_health(server).is_err());
        }
    }

    #[test]
    fn only_a_complete_and_exact_operator_reply_is_accepted() {
        for reply in [b"OK\n".as_slice(), b"", b"OK", b"NO\n", b"OK\n!"] {
            let (a, mut b) = UnixStream::pair().unwrap();
            let server = thread::spawn(move || {
                let mut request = vec![];
                b.read_to_end(&mut request).unwrap();
                assert_eq!(request, b"START\n");
                b.write_all(reply).unwrap();
            });
            assert_eq!(exchange(a, b"START\n", Duration::from_secs(2)).is_ok(), reply == b"OK\n");
            server.join().unwrap();
        }
    }

    #[test]
    fn ordinary_process_cannot_request_a_launch() {
        if linux::pid() != 1 {
            assert!(contact(b"START\n", Duration::from_millis(10)).is_err());
        }
    }
}
