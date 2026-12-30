// SPDX-License-Identifier: MIT
//! Deterministic ZIP with UTF-8 paths, Unix mode bits and no time-dependent
//! metadata. Bounded by the native snapshot reader before encoding begins.
use super::*;
use rv_git::{ReadError, SourceSnapshot};
use std::io::Write;

#[link(name = "z")]
unsafe extern "C" {
    fn crc32(crc: std::ffi::c_ulong, p: *const u8, len: u32) -> std::ffi::c_ulong;
}
fn put16(out: &mut Vec<u8>, n: u16) {
    out.extend(n.to_le_bytes())
}
fn put32(out: &mut Vec<u8>, n: u32) {
    out.extend(n.to_le_bytes())
}

fn zip(tree: SourceSnapshot, prefix: &str) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut directory = Vec::new();
    let count = u16::try_from(tree.files.len()).map_err(|_| Error::Full)?;
    for file in tree.files {
        let path = format!("{prefix}/{}", file.name);
        let path_len = u16::try_from(path.len()).map_err(|_| Error::Full)?;
        let size = u32::try_from(file.bytes.len()).map_err(|_| Error::Full)?;
        let start = u32::try_from(body.len()).map_err(|_| Error::Full)?;
        // SAFETY: size is exactly the length of the immutable input slice.
        let sum = unsafe { crc32(0, file.bytes.as_ptr(), size) } as u32;
        put32(&mut body, 0x04034b50);
        put32(&mut directory, 0x02014b50);
        put16(&mut directory, 0x0314);
        for out in [&mut body, &mut directory] {
            for n in [20, 1 << 11, 0, 0, 0x21] {
                put16(out, n)
            }
            for n in [sum, size, size] {
                put32(out, n)
            }
            put16(out, path_len);
            put16(out, 0);
        }
        directory.extend([0; 6]);
        put32(
            &mut directory,
            if file.executable {
                0o100755 << 16
            } else {
                0o100644 << 16
            },
        );
        put32(&mut directory, start);
        directory.extend(path.as_bytes());
        body.extend(path.as_bytes());
        body.extend(file.bytes);
    }
    let size = u32::try_from(directory.len()).map_err(|_| Error::Full)?;
    let start = u32::try_from(body.len()).map_err(|_| Error::Full)?;
    body.extend(directory);
    put32(&mut body, 0x06054b50);
    for n in [0, 0, count, count] {
        put16(&mut body, n)
    }
    put32(&mut body, size);
    put32(&mut body, start);
    put16(&mut body, 0);
    Ok(body)
}
pub(super) fn digest(bytes: &[u8]) -> Result<String> {
    Ok(sha(bytes)
        .ok_or(Error::Io)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
pub(super) fn error(err: ReadError) -> Error {
    match err {
        ReadError::Stale => Error::Conflict,
        ReadError::Denied => Error::Denied,
        ReadError::Invalid => Error::Invalid,
        ReadError::TooLarge => Error::Full,
        _ => Error::Io,
    }
}
pub(super) enum Export {
    Tree { id: i64, files: SourceSnapshot },
    Patch { id: i64, bytes: Vec<u8> },
    Site {id:i64, files:SourceSnapshot},
    Report {
        id: i64,
        bytes: Vec<u8>,
    },
    Zip {
        branch: String,
        oid: String,
    },
    File {
        branch: String,
        oid: String,
        path: String,
        expected: String,
        name: String,
    },
}
pub(crate) struct Download {
    bytes: Vec<u8>,
    name: String,
    kind: &'static str,
}
impl Export {
    pub(super) fn build(self, repo: &git_session::Repository, slug: &str) -> Result<Download> {
        let out = match self {
            Export::Tree { id, files } => {
                let prefix = format!("{slug}-work-{id}");
                Download { bytes: zip(files, &prefix)?, name: format!("{prefix}.zip"), kind: "application/zip" }
            }
            Export::Patch { id, bytes } => Download {
                bytes,
                name: format!("{slug}-work-{id}.patch"),
                kind: "text/plain; charset=utf-8",
            },
            Export::Site{id,files}=>{
                let prefix=format!("{slug}-site-{id}");
                Download{bytes:zip(files,&prefix)?,name:format!("{prefix}.zip"),kind:"application/zip"}
            }
            Export::Report { id, bytes } => Download {
                bytes,
                name: format!("run-{id}.txt"),
                kind: "text/plain; charset=utf-8",
            },
            Export::Zip { branch, oid } => {
                let snapshot = repo.snapshot(&branch, &oid, None).map_err(error)?;
                let prefix = format!("{}-{}", slug, &snapshot.oid[..12]);
                Download {
                    bytes: zip(snapshot, &prefix)?,
                    name: format!("{prefix}.zip"),
                    kind: "application/zip",
                }
            }
            Export::File {
                branch,
                oid,
                path,
                expected,
                name,
            } => {
                let file = repo
                    .snapshot(&branch, &oid, Some(&path))
                    .map_err(error)?
                    .files
                    .pop()
                    .ok_or(Error::Missing)?;
                if digest(&file.bytes)? != expected {
                    return Err(Error::Conflict);
                }
                Download {
                    bytes: file.bytes,
                    name,
                    kind: "application/octet-stream",
                }
            }
        };
        if out.name.is_empty()
            || out.name.starts_with('.')
            || out.name.len() > 192
            || !out
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::Invalid);
        }
        Ok(out)
    }
}
impl Download {
    pub(crate) fn send(self, s: &mut TcpStream) {
        let size = self.bytes.len();
        let head=format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {size}\r\nContent-Disposition: attachment; filename=\"{}\"\r\nContent-Security-Policy: default-src 'none'; sandbox\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n\r\n",self.kind,self.name);
        let deadline = Instant::now() + Duration::from_secs(8);
        for mut bytes in [head.as_bytes(), self.bytes.as_slice()] {
            while !bytes.is_empty() {
                let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                    return;
                };
                if s.set_write_timeout(Some(left)).is_err() {
                    return;
                }
                match s.write(bytes) {
                    Ok(n) if n > 0 => bytes = &bytes[n..],
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    _ => return,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zip_has_utf8_names_crc_and_central_directory() {
        let tree = SourceSnapshot {
            oid: "a".repeat(40),
            files: vec![rv_git::SourceFile {
                name: "src/тест.rs".into(),
                executable: true,
                bytes: b"123456789".to_vec(),
            }],
        };
        let zip = zip(tree, "repo").unwrap();
        assert_eq!(&zip[0..4], b"PK\x03\x04");
        assert_eq!(&zip[14..18], &0xcbf43926u32.to_le_bytes());
        let end = zip.len() - 22;
        assert_eq!(&zip[end..end + 4], b"PK\x05\x06");
        let p = u32::from_le_bytes(zip[end + 16..end + 20].try_into().unwrap()) as usize;
        assert_eq!(&zip[p..p + 4], b"PK\x01\x02");
        assert_eq!(&zip[p + 46..end], "repo/src/тест.rs".as_bytes());
    }
}
