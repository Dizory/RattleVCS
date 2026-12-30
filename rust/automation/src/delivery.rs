// SPDX-License-Identifier: MIT
//! A worker receives a single immutable, signed HTTP request. It has no DB
//! handles and never receives the signing key. Resolve once, connect to the
//! checked address, verify TLS for the original DNS name, refuse redirects.
use std::{
    ffi::{c_int, c_long, c_void, CString},
    net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    os::fd::AsRawFd,
    ptr,
    time::{Duration, Instant},
};
type P = *mut c_void;
#[link(name = "ssl")]
#[link(name = "crypto")]
unsafe extern "C" {
    fn TLS_client_method() -> P;
    fn SSL_CTX_new(method: P) -> P;
    fn SSL_CTX_free(ctx: P);
    fn SSL_CTX_set_verify(ctx: P, mode: c_int, cb: Option<extern "C" fn(c_int, P) -> c_int>);
    fn SSL_CTX_ctrl(ctx: P, cmd: c_int, l: c_long, p: P) -> c_long;
    fn SSL_CTX_load_verify_locations(ctx: P, file: *const u8, dir: *const u8) -> c_int;
    fn SSL_new(ctx: P) -> P;
    fn SSL_free(ssl: P);
    fn SSL_ctrl(ssl: P, cmd: c_int, l: c_long, p: P) -> c_long;
    fn SSL_set1_host(ssl: P, h: *const u8) -> c_int;
    fn SSL_set_fd(ssl: P, fd: c_int) -> c_int;
    fn SSL_connect(ssl: P) -> c_int;
    fn SSL_get_verify_result(ssl: P) -> c_long;
    fn SSL_get_error(ssl: P, r: c_int) -> c_int;
    fn SSL_read(ssl: P, buf: *mut u8, n: c_int) -> c_int;
    fn SSL_write(ssl: P, buf: *const u8, n: c_int) -> c_int;
    fn ERR_clear_error();
    fn poll(fd: *mut PollFd, count: usize, ms: c_int) -> c_int;
}
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}
struct Ctx(P);
struct Session(P);
impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe { SSL_CTX_free(self.0) }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        unsafe { SSL_free(self.0) }
    }
}
fn pointer(p: P) -> Option<P> {
    (!p.is_null()).then_some(p)
}
fn drive(fd: c_int, ssl: P, deadline: Instant, mut op: impl FnMut() -> i32) -> Option<i32> {
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        unsafe { ERR_clear_error() };
        let r = op();
        if r > 0 {
            return Some(r);
        }
        let kind = unsafe { SSL_get_error(ssl, r) };
        let events = match kind {
            2 => 1,
            3 => 4,
            _ => return None,
        };
        let mut d = PollFd {
            fd,
            events,
            revents: 0,
        };
        loop {
            let ms = deadline
                .checked_duration_since(Instant::now())?
                .as_millis()
                .min(5000) as i32;
            if ms < 1 {
                return None;
            }
            let r = unsafe { poll(&mut d, 1, ms) };
            if r > 0 && d.revents & events != 0 {
                break;
            }
            if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
    }
}
fn public(ip: Ipv4Addr) -> bool {
    // Only IPv4 in the ordinary global unicast ranges. In particular decline
    // shared space, link-local metadata, documentation and benchmark blocks.
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}
fn status(bytes: &[u8]) -> Option<i32> {
    let n = bytes.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    if n > 8192 {
        return None;
    }
    let line = &bytes[..bytes.windows(2).position(|w| w == b"\r\n")?];
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    let digits = rest.get(..3)?;
    if !digits.iter().all(u8::is_ascii_digit) || rest.get(3).is_some_and(|x| *x != b' ') {
        return None;
    }
    let n = std::str::from_utf8(digits).ok()?.parse::<i32>().ok()?;
    (200..600).contains(&n).then_some(n)
}
pub struct Request {
    pub url: String,
    pub token: String,
    pub event: String,
    pub mac: String,
    pub body: String,
}
impl Request {
    pub fn send(self) -> i32 {
        self.try_send().unwrap_or(0)
    }
    fn try_send(self) -> Option<i32> {
        let (host, path) = crate::webhooks::target(&self.url)?;
        if self.token.len() != 32
            || self.mac.len() != 64
            || !self
                .token
                .bytes()
                .chain(self.mac.bytes())
                .all(|b| b.is_ascii_hexdigit())
            || self.event.is_empty()
            || self.event.len() > 80
            || !self
                .event
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'.')
            || self.body.is_empty()
            || self.body.len() > 2048
        {
            return None;
        }
        let wire=format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RattleVCS-Forge\r\nContent-Type: application/json\r\nConnection: close\r\nX-Rattle-Delivery: {}\r\nX-Rattle-Event: {}\r\nX-Hub-Signature-256: sha256={}\r\nContent-Length: {}\r\n\r\n{}",self.token,self.event,self.mac,self.body.len(),self.body);
        let name = CString::new(host).ok()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let addr = (host, 443)
            .to_socket_addrs()
            .ok()?
            .find(|v| matches!(v,SocketAddr::V4(a) if public(*a.ip())))?;
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let sock = TcpStream::connect_timeout(&addr, remaining.min(Duration::from_secs(2))).ok()?;
        if sock.peer_addr().ok()? != addr {
            return None;
        }
        sock.set_nonblocking(true).ok()?;
        let fd = sock.as_raw_fd();
        unsafe {
            let ctx = Ctx(pointer(SSL_CTX_new(pointer(TLS_client_method())?))?);
            if SSL_CTX_ctrl(ctx.0, 123, 0x0303, ptr::null_mut()) != 1 {
                return None;
            }
            SSL_CTX_set_verify(ctx.0, 1, None);
            if SSL_CTX_load_verify_locations(
                ctx.0,
                c"/etc/ssl/certs/ca-certificates.crt".as_ptr().cast(),
                ptr::null(),
            ) != 1
            {
                return None;
            }
            let ssl = Session(pointer(SSL_new(ctx.0))?);
            if SSL_set_fd(ssl.0, fd) != 1
                || SSL_set1_host(ssl.0, name.as_ptr().cast()) != 1
                || SSL_ctrl(ssl.0, 55, 0, name.as_ptr() as P) != 1
            {
                return None;
            }
            drive(fd, ssl.0, deadline, || SSL_connect(ssl.0))?;
            if SSL_get_verify_result(ssl.0) != 0 {
                return None;
            }
            let mut at = 0;
            let wire = wire.as_bytes();
            while at < wire.len() {
                at += drive(fd, ssl.0, deadline, || {
                    SSL_write(ssl.0, wire[at..].as_ptr(), (wire.len() - at) as i32)
                })? as usize;
            }
            let mut bytes = Vec::new();
            let mut buf = [0u8; 512];
            while bytes.len() < 8192 {
                let n = drive(fd, ssl.0, deadline, || {
                    SSL_read(ssl.0, buf.as_mut_ptr(), buf.len() as i32)
                })? as usize;
                bytes.extend_from_slice(&buf[..n]);
                if bytes.windows(4).any(|s| s == b"\r\n\r\n") {
                    return status(&bytes);
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_public_destinations_and_bounded_responses() {
        for name in [
            "0.0.0.1",
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.31.0.1",
            "192.0.2.1",
            "198.18.2.3",
            "203.0.113.1",
            "239.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!public(name.parse().unwrap()))
        }
        assert!(public("93.184.216.34".parse().unwrap()));
        assert_eq!(status(b"HTTP/1.1 204 No Content\r\n\r\n"), Some(204));
        assert_eq!(status(b"HTTP/1.1 301 Moved\r\n\r\n"), Some(301));
        assert_eq!(status(b"HTTP/1.1 2000\r\n\r\n"), None);
        assert_eq!(status(b"HTTP/1.1 200 OK\r\n"), None);
    }
}
