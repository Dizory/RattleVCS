// SPDX-License-Identifier: MIT
//! Opt-in local OpenSSH broker. Only the two dedicated companion UIDs may
//! look up keys or submit ordinary Git requests, respectively.
use crate::{http::Smart, multi::Roster, ssh_broker_wire::{self as wire, Command, Pipe, Request}};
use rv_owner_custody::ssh_access;
use std::{fs, io, os::{fd::{AsRawFd, RawFd}, unix::{fs::{FileTypeExt, MetadataExt, PermissionsExt}, net::{UnixListener, UnixStream}}}, path::Path, sync::atomic::Ordering, time::Duration};

#[repr(C)]
struct Credentials { pid: i32, uid: u32, gid: u32 }

unsafe extern "C" {
    fn geteuid() -> u32;
    fn getsockopt(fd: i32, level: i32, option: i32, addr: *mut std::ffi::c_void, len: *mut u32) -> i32;
}

fn peer_uid(socket: &UnixStream) -> io::Result<u32> {
    let mut credentials = Credentials { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let expected = size_of::<Credentials>() as u32;
    let mut length = expected;
    // Linux SOL_SOCKET/SO_PEERCRED on x86_64 and aarch64. The kernel writes
    // its ucred layout to the checked, initialized output buffer.
    let status = unsafe { getsockopt(socket.as_raw_fd(), 1, 17, (&mut credentials as *mut Credentials).cast(), &mut length) };
    // The companion may live in a different PID namespace. Only the UID
    // is an authority, and Linux reports it in this process's user namespace.
    if status != 0 || length != expected { return Err(wire::refused()); }
    Ok(credentials.uid)
}

pub struct Broker {
    listener: UnixListener,
    device: u64,
    inode: u64,
}

impl Broker {
    pub fn bind() -> io::Result<Self> {
        let directory = Path::new(wire::DIRECTORY);
        let socket = Path::new(wire::SOCKET);
        let uid = unsafe { geteuid() };
        let dir = directory.symlink_metadata()?;
        if uid == 0 || matches!(uid, wire::LOOKUP_UID | wire::GIT_UID)
            || directory.canonicalize()? != directory || !dir.is_dir() || dir.uid() != uid || dir.mode() & 0o7777 != 0o711
        { return Err(wire::refused()); }
        if let Ok(stale) = socket.symlink_metadata() {
            if !stale.file_type().is_socket() || stale.uid() != uid || stale.nlink() != 1 { return Err(wire::refused()); }
            // A stale inode can remain after an unclean process exit. Never
            // withdraw a live listener, a symlink, or someone else's inode.
            match UnixStream::connect(socket) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    let current = socket.symlink_metadata()?;
                    if (current.dev(), current.ino()) != (stale.dev(), stale.ino()) { return Err(wire::refused()); }
                    fs::remove_file(socket)?;
                }
                _ => return Err(wire::refused()),
            }
        }
        let listener = UnixListener::bind(socket)?;
        let metadata = socket.symlink_metadata()?;
        let broker = Self { listener, device: metadata.dev(), inode: metadata.ino() };
        if !metadata.file_type().is_socket() || metadata.uid() != uid { return Err(wire::refused()); }
        fs::set_permissions(socket, fs::Permissions::from_mode(0o666))?;
        broker.listener.set_nonblocking(true)?;
        Ok(broker)
    }

    pub fn fd(&self) -> RawFd { self.listener.as_raw_fd() }

    pub fn accept(&self) -> io::Result<Option<(UnixStream, u32)>> {
        let socket = match self.listener.accept() {
            Ok((socket, _)) => socket,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(peer_uid(&socket).ok().filter(|uid| matches!(*uid, wire::LOOKUP_UID | wire::GIT_UID)).map(|uid| (socket, uid)))
    }

    pub fn serve(socket: UnixStream, uid: u32, git: &Smart, roster: &Roster) -> bool {
        let mut pipe = Pipe::new(socket, Duration::from_secs(if uid == wire::GIT_UID { 15 } else { 2 }));
        match pipe.read_request(uid) {
            Ok(Request::Lookup(encoded)) => {
                if let Some(key) = ssh_access::by_key(&git.claim, &encoded) {
                    pipe.deadline(Duration::from_secs(2));
                    let _ = pipe.send_response(Command::Lookup, key.id.as_bytes());
                }
                false
            }
            Ok(Request::Git { command, id, slug, body }) => {
                if git.write_halted.load(Ordering::Acquire) { return false; }
                let Some(repo) = roster.select_named(git, &slug) else { return false; };
                let Some(key) = ssh_access::by_id(&repo.claim, &id).flatten() else { return false; };
                let data = repo.ssh_request(key, command.write(), command.rpc(), &body).git_payload();
                if let Some(data) = data {
                    pipe.deadline(Duration::from_secs(30));
                    let _ = pipe.send_response(command, &data);
                }
                true
            }
            Err(_) => false,
        }
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let path = Path::new(wire::SOCKET);
        if path.symlink_metadata().is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == (self.device, self.inode)) {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_unix_peers_are_identified_by_the_kernel() {
        let (one, other) = UnixStream::pair().unwrap();
        let uid = unsafe { geteuid() };
        assert_eq!(peer_uid(&one).unwrap(), uid);
        assert_eq!(peer_uid(&other).unwrap(), uid);
    }
}
