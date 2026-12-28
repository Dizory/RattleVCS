// SPDX-License-Identifier: MIT
//! Optional operator contact for a managed Compose service. The socket only
//! requests a launch or records a verified shutdown. Neither reply grants
//! access to the stores. All normal full-v2 checks still run, including the
//! two independent observations of the namespace and protected permits.
use crate::linux;
use std::{
    fs, io::{self, Read, Write},
    net::Shutdown,
    os::{fd::AsRawFd, unix::{fs::{FileTypeExt, MetadataExt}, net::UnixStream}},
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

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
