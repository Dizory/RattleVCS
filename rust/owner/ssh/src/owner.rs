// SPDX-License-Identifier: MIT
use super::{invalid, Operation};
use rv_kernel::ordinary_limits::{ADVERTISEMENT_BYTES, EXPORT_PACK};
use std::fs::OpenOptions;
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddrV4, TcpStream};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

unsafe extern "C" { fn geteuid() -> u32; }
#[cfg(target_arch = "x86_64")]
const NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "aarch64")]
const NOFOLLOW: i32 = 0o100000;

pub struct Owner {
    address: SocketAddrV4,
    auth: String,
}

impl Drop for Owner {
    fn drop(&mut self) {
        // RFC 4648 output is ASCII and this allocation contains the token.
        unsafe { self.auth.as_mut_vec().fill(0) };
    }
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for data in bytes.chunks(3) {
        let a = usize::from(data[0]);
        let b = usize::from(data.get(1).copied().unwrap_or(0));
        let c = usize::from(data.get(2).copied().unwrap_or(0));
        encoded.push(DIGITS[a >> 2] as char);
        encoded.push(DIGITS[(a & 3) << 4 | b >> 4] as char);
        encoded.push(if data.len() > 1 { DIGITS[(b & 15) << 2 | c >> 6] as char } else { '=' });
        encoded.push(if data.len() > 2 { DIGITS[c & 63] as char } else { '=' });
    }
    encoded
}

impl Owner {
    pub fn open(address: SocketAddrV4, credential: &Path) -> io::Result<Self> {
        if !credential.is_absolute() || credential.canonicalize()? != credential {
            return Err(invalid());
        }
        let uid = unsafe { geteuid() };
        if uid == 0 { return Err(invalid()); }
        let parent = credential.parent().ok_or_else(invalid)?.metadata()?;
        if !parent.is_dir() || parent.uid() != uid || parent.mode() & 0o7777 != 0o700 {
            return Err(invalid());
        }
        let file = OpenOptions::new().read(true).custom_flags(NOFOLLOW | 0o4000).open(credential)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o400 {
            return Err(invalid());
        }
        let mut raw = Vec::new();
        file.take(129).read_to_end(&mut raw)?;
        let auth = authorization(&raw).ok_or_else(invalid);
        raw.fill(0);
        Ok(Self { address, auth: auth? })
    }

    pub fn advertisement(&self, root: &str, operation: Operation) -> io::Result<Vec<u8>> {
        let name = operation.service();
        let mime = format!("application/x-{name}-advertisement");
        let bytes = self.request(&format!("{root}/info/refs?service={name}"), name, &mime, None, ADVERTISEMENT_BYTES)?;
        strip_advertisement(&bytes, operation)
    }

    pub fn rpc(&self, root: &str, operation: Operation, payload: &[u8]) -> io::Result<Vec<u8>> {
        let service = operation.service();
        let cap = match operation {
            Operation::Upload => EXPORT_PACK + 256 * 1024,
            Operation::Receive => 32 * 1024,
        };
        self.request(&format!("{root}/{service}"), service, &format!("application/x-{service}-result"), Some(payload), cap)
    }

    fn request(&self, path: &str, service: &str, response_mime: &str, body: Option<&[u8]>, cap: usize) -> io::Result<Vec<u8>> {
        let mut socket = TcpStream::connect_timeout(&self.address.into(), Duration::from_secs(3))?;
        socket.set_read_timeout(Some(Duration::from_secs(65)))?;
        socket.set_write_timeout(Some(Duration::from_secs(20)))?;
        let method = if body.is_some() { "POST" } else { "GET" };
        write!(socket, "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAuthorization: Basic {}\r\n", self.address, self.auth)?;
        if let Some(payload) = body {
            write!(socket, "Content-Type: application/x-{service}-request\r\nContent-Length: {}\r\n", payload.len())?;
        }
        socket.write_all(b"\r\n")?;
        if let Some(payload) = body { socket.write_all(payload)?; }
        let mut input = BufReader::new(socket);
        let mut raw = Vec::new();
        while !raw.ends_with(b"\r\n\r\n") {
            if raw.len() >= 4096 { return Err(invalid()); }
            let mut next = [0];
            input.read_exact(&mut next)?;
            raw.push(next[0]);
        }
        let header = std::str::from_utf8(&raw).map_err(|_| invalid())?;
        let mut lines = header.split("\r\n");
        if lines.next() != Some("HTTP/1.1 200 OK") { return Err(invalid()); }
        let (mut length, mut has_type) = (None, false);
        for line in lines.take_while(|line| !line.is_empty()) {
            let (field, value) = line.split_once(": ").ok_or_else(invalid)?;
            if field.eq_ignore_ascii_case("content-length") {
                if length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) { return Err(invalid()); }
                length = Some(value.parse::<usize>().map_err(|_| invalid())?);
            } else if field.eq_ignore_ascii_case("content-type") {
                if has_type || value != response_mime { return Err(invalid()); }
                has_type = true;
            } else if field.eq_ignore_ascii_case("transfer-encoding") {
                return Err(invalid());
            }
        }
        let count = length.filter(|&n| has_type && n <= cap).ok_or_else(invalid)?;
        let mut bytes = vec![0; count];
        input.read_exact(&mut bytes)?;
        Ok(bytes)
    }
}

pub fn strip_advertisement(bytes: &[u8], operation: Operation) -> io::Result<Vec<u8>> {
    let name = operation.service();
    let preface = format!("# service={name}\n");
    let header = format!("{:04x}{preface}0000", 4 + preface.len());
    let refs = bytes.strip_prefix(header.as_bytes()).ok_or_else(invalid)?;
    if !refs.ends_with(b"0000") || refs.len() <= 4 { return Err(invalid()); }
    Ok(refs.to_vec())
}

fn authorization(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?.strip_prefix("RATTLE-GIT-SSH-V1\n")?.strip_suffix('\n')?;
    let (user, token) = text.split_once('\n')?;
    if user.len() > 32 || !user.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        || !user.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
        || token.len() != 47 || !token.strip_prefix("rvp_")?.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    let mut value = user.as_bytes().to_vec();
    value.push(b':');
    value.extend_from_slice(token.as_bytes());
    let encoded = base64(&value);
    value.fill(0);
    Some(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_credentials_remain_one_header() {
        for (input, encoded) in [("", ""), ("o", "bw=="), ("ow", "b3c="), ("own", "b3du")] {
            assert_eq!(base64(input.as_bytes()), encoded);
        }
        assert!(authorization(format!("RATTLE-GIT-SSH-V1\nowner\nrvp_{}\n", "x".repeat(43)).as_bytes()).is_some());
        assert!(authorization(format!("RATTLE-GIT-SSH-V1\nowner\nrvp_{}\r\n", "x".repeat(43)).as_bytes()).is_none());
    }
}
