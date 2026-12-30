// SPDX-License-Identifier: MIT
//! Bounded HTTPS for one explicitly selected Forge. OpenSSL validates the peer.
use std::{
    ffi::{c_char, c_int, c_long, c_void, CString},
    io::{self, BufRead, BufReader, Read},
    net::{TcpStream, ToSocketAddrs},
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::Path,
    ptr,
    time::{Duration, Instant},
};

const MAX_REPLY: usize = 2 * 1024 * 1024;
type Handle = *mut c_void;

#[link(name = "ssl")]
extern "C" {
    fn TLS_client_method() -> Handle;
    fn SSL_CTX_new(method: Handle) -> Handle;
    fn SSL_CTX_free(ctx: Handle);
    fn SSL_CTX_ctrl(ctx: Handle, cmd: c_int, arg: c_long, data: Handle) -> c_long;
    fn SSL_CTX_set_verify(ctx: Handle, mode: c_int, cb: Option<extern "C" fn(c_int, Handle) -> c_int>);
    fn SSL_CTX_set_default_verify_paths(ctx: Handle) -> c_int;
    fn SSL_CTX_load_verify_locations(ctx: Handle, file: *const c_char, dir: *const c_char) -> c_int;
    fn SSL_new(ctx: Handle) -> Handle;
    fn SSL_free(ssl: Handle);
    fn SSL_set1_host(ssl: Handle, host: *const c_char) -> c_int;
    fn SSL_ctrl(ssl: Handle, cmd: c_int, arg: c_long, data: Handle) -> c_long;
    fn SSL_set_fd(ssl: Handle, fd: c_int) -> c_int;
    fn SSL_connect(ssl: Handle) -> c_int;
    fn SSL_get_verify_result(ssl: Handle) -> c_long;
    fn SSL_read(ssl: Handle, data: *mut u8, size: c_int) -> c_int;
    fn SSL_write(ssl: Handle, data: *const u8, size: c_int) -> c_int;
}

struct Context(Handle);
impl Drop for Context {
    fn drop(&mut self) { unsafe { SSL_CTX_free(self.0) } }
}
struct Session(Handle);
impl Drop for Session {
    fn drop(&mut self) { unsafe { SSL_free(self.0) } }
}

fn fail() -> io::Error {
    io::Error::other("Forge HTTPS request failed")
}

pub(super) struct Origin<'a> {
    pub authority: &'a str,
    host: &'a str,
    port: u16,
}

impl<'a> Origin<'a> {
    pub fn parse(origin: &'a str) -> Option<Self> {
        let authority = origin.strip_prefix("https://")?;
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok().filter(|n| *n > 0 && n.to_string() == p)?),
            None => (authority, 443),
        };
        if host.is_empty() || host.len() > 253 || host.parse::<std::net::IpAddr>().is_ok()
            || !host.split('.').all(|segment| {
                !segment.is_empty() && segment.len() <= 63
                    && !segment.starts_with('-') && !segment.ends_with('-')
                    && segment.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return None;
        }
        Some(Self { authority, host, port })
    }

    fn connect(&self, ca: Option<&Path>) -> io::Result<Connection> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let sock = (self.host, self.port).to_socket_addrs()?.take(8)
            .find_map(|address| TcpStream::connect_timeout(&address, Duration::from_secs(2)).ok())
            .ok_or_else(fail)?;
        sock.set_read_timeout(Some(Duration::from_secs(6)))?;
        sock.set_write_timeout(Some(Duration::from_secs(6)))?;
        let host = CString::new(self.host).map_err(|_| fail())?;
        unsafe {
            let method = TLS_client_method();
            if method.is_null() { return Err(fail()); }
            let ctx = SSL_CTX_new(method);
            if ctx.is_null() { return Err(fail()); }
            let ctx = Context(ctx);
            // SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION.
            if SSL_CTX_ctrl(ctx.0, 123, 0x0303, ptr::null_mut()) != 1 { return Err(fail()); }
            SSL_CTX_set_verify(ctx.0, 1, None);
            let trust = match ca {
                Some(path) => {
                    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| fail())?;
                    SSL_CTX_load_verify_locations(ctx.0, path.as_ptr(), ptr::null())
                }
                None => SSL_CTX_set_default_verify_paths(ctx.0),
            };
            if trust != 1 { return Err(fail()); }
            let ssl = SSL_new(ctx.0);
            if ssl.is_null() { return Err(fail()); }
            let ssl = Session(ssl);
            // SSL_CTRL_SET_TLSEXT_HOSTNAME.
            if SSL_set_fd(ssl.0, sock.as_raw_fd()) != 1
                || SSL_set1_host(ssl.0, host.as_ptr()) != 1
                || SSL_ctrl(ssl.0, 55, 0, host.as_ptr() as Handle) != 1
                || SSL_connect(ssl.0) != 1 || SSL_get_verify_result(ssl.0) != 0
            {
                return Err(fail());
            }
            Ok(Connection { ssl, _ctx: ctx, sock, deadline })
        }
    }
}

struct Connection {
    ssl: Session,
    _ctx: Context,
    sock: TcpStream,
    deadline: Instant,
}

impl Connection {
    fn time(&self) -> io::Result<Duration> {
        self.deadline.checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero()).ok_or_else(fail)
    }
    fn send(&self, mut body: &[u8]) -> io::Result<()> {
        while !body.is_empty() {
            self.sock.set_write_timeout(Some(self.time()?.min(Duration::from_secs(6))))?;
            let n = unsafe { SSL_write(self.ssl.0, body.as_ptr(), body.len().min(32768) as c_int) };
            if n <= 0 { return Err(fail()); }
            body = &body[n as usize..];
        }
        Ok(())
    }
}

impl Read for Connection {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() { return Ok(0); }
        self.sock.set_read_timeout(Some(self.time()?.min(Duration::from_secs(6))))?;
        let n = unsafe { SSL_read(self.ssl.0, data.as_mut_ptr(), data.len().min(32768) as c_int) };
        if n <= 0 { return Err(fail()); }
        Ok(n as usize)
    }
}

fn line(reader: &mut impl BufRead, limit: u64) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    reader.take(limit).read_until(b'\n', &mut result)?;
    if !result.ends_with(b"\r\n") || !result.is_ascii() { return Err(fail()); }
    result.truncate(result.len() - 2);
    Ok(result)
}

fn chunks(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for _ in 0..8192 {
        let head = line(reader, 512)?;
        let size = head.split(|b| *b == b';').next().ok_or_else(fail)?;
        let size = usize::from_str_radix(std::str::from_utf8(size).map_err(|_| fail())?, 16).map_err(|_| fail())?;
        if size == 0 { return Ok(out); }
        if size > MAX_REPLY - out.len() { return Err(fail()); }
        let start = out.len();
        out.resize(start + size, 0);
        reader.read_exact(&mut out[start..])?;
        let mut end = [0; 2];
        reader.read_exact(&mut end)?;
        if end != *b"\r\n" { return Err(fail()); }
    }
    Err(fail())
}

fn response(mut reader: impl BufRead) -> io::Result<(u16, Vec<u8>)> {
    let first = line(&mut reader, 1024)?;
    let text = std::str::from_utf8(&first).map_err(|_| fail())?;
    let mut parts = text.split(' ');
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) { return Err(fail()); }
    let status: u16 = parts.next().ok_or_else(fail)?.parse().map_err(|_| fail())?;
    let mut size = None;
    let mut chunked = false;
    let mut json = None;
    let mut headers = 8192u64;
    loop {
        let row = line(&mut reader, headers)?;
        headers = headers.checked_sub(row.len() as u64 + 2).ok_or_else(fail)?;
        if row.is_empty() { break; }
        let (name, value) = std::str::from_utf8(&row).map_err(|_| fail())?.split_once(':').ok_or_else(fail)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let n = value.parse::<usize>().map_err(|_| fail())?;
            if n > MAX_REPLY || size.replace(n).is_some() { return Err(fail()); }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") { return Err(fail()); }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-type") {
            let mime = value.split(';').next().unwrap_or("").trim();
            if json.replace(mime.eq_ignore_ascii_case("application/json")).is_some() { return Err(fail()); }
        } else if name.eq_ignore_ascii_case("content-encoding") && !value.eq_ignore_ascii_case("identity") {
            return Err(fail());
        }
    }
    if status == 200 && json != Some(true) { return Err(fail()); }
    let body = if chunked {
        if size.is_some() { return Err(fail()); }
        chunks(&mut reader)?
    } else {
        let mut body = vec![0; size.ok_or_else(fail)?];
        reader.read_exact(&mut body)?;
        body
    };
    Ok((status, body))
}

pub(super) fn exchange(origin: &Origin<'_>, ca: Option<&Path>, wire: &mut [u8]) -> io::Result<(u16, Vec<u8>)> {
    let result = (|| {
        let socket = origin.connect(ca)?;
        socket.send(wire)?;
        response(BufReader::new(socket))
    })();
    wire.fill(0);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authorities_and_bounded_http_chunks() {
        assert_eq!(Origin::parse("https://forge.example.org:8443").unwrap().port, 8443);
        for bad in ["http://forge.example.org", "https://forge.example.org/path", "https://a@b", "https://127.0.0.1"] {
            assert!(Origin::parse(bad).is_none());
        }
        let response_bytes = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert_eq!(response(&response_bytes[..]).unwrap(), (200, b"{}".to_vec()));
        assert!(response(&b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n"[..]).is_err());
    }
}
