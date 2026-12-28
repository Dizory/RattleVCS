// SPDX-License-Identifier: MIT
//! Docker recreates the mount namespace on each replacement. A separate,
//! operator-installed format pins the persistent device/inode witnesses and
//! registration, while taking only the two transient mount IDs from this task.
//! Existing v1 records still require their original namespace, byte for byte.
use std::{borrow::Cow, fs, os::unix::fs::MetadataExt, path::Path};

const CFG: &str = "/etc/rattlevcs/docker-application.v1";
const RO: &str = "/srv/rattlevcs/active-ro";
const RW: &str = "/srv/rattlevcs/active-auth-rw";
const READER: &str = "/srv/rattlevcs/reader-trust";
const WRITER: &str = "/srv/rattlevcs/writer-trust";
const BROWSER: &str = "/srv/rattlevcs/browser-trust";
const PREFIX: &[u8] = b"RATTLEVCS-DOCKER-";
const READ: &str = "RATTLEVCS-DOCKER-RO-V1";
const WRITE: &str = "RATTLEVCS-DOCKER-RW-V1";

fn mounted(table: &str, path: &str, ro: bool) -> Option<u64> {
    let mut found = None;
    for row in table.lines() {
        let parts: Vec<_> = row.split_ascii_whitespace().collect();
        if parts.len() < 10 {
            return None;
        }
        if parts[4] == path {
            let mode = |value| parts[5].split(',').any(|m| m == value);
            if found.is_some() || mode("ro") != ro || mode("rw") == ro {
                return None;
            }
            found = Some(parts[0].parse().ok()?);
        } else if Path::new(parts[4]).starts_with(path) {
            return None;
        }
    }
    found.filter(|n| *n > 0)
}

fn bind(raw: &[u8], trust: &str, table: &str) -> Option<Vec<u8>> {
    let mut fields = std::str::from_utf8(raw)
        .ok()?
        .strip_suffix('\n')?
        .split('\n');
    let kind = fields.next()?;
    let slug = fields.next()?;
    if fields.next()? != RO {
        return None;
    }
    let ro = mounted(table, RO, true)?;
    let mut out = match (kind, trust) {
        (READ, READER) => format!("RATTLE-FORGE029-RO-ENROLLMENT-V1\n{slug}\n{RO}\n{ro}\n"),
        (WRITE, WRITER | BROWSER) if fields.next()? == RW => {
            let rw = mounted(table, RW, false)?;
            if ro == rw {
                return None;
            }
            format!("RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1\n{slug}\n{RO}\n{RW}\n{ro}\n{rw}\n")
        }
        _ => return None,
    };
    let tail: Vec<_> = fields.collect();
    if tail.len() != if kind == READ { 6 } else { 7 } {
        return None;
    }
    // Existing parsers and live descriptor checks validate every identity.
    for field in tail {
        out.push_str(field);
        out.push('\n');
    }
    Some(out.into_bytes())
}

#[link(name = "crypto")]
unsafe extern "C" {
    fn SHA256(input: *const u8, len: usize, out: *mut u8) -> *mut u8;
}

pub fn resolve<'a>(raw: &'a [u8], trust: &Path) -> Option<Cow<'a, [u8]>> {
    if !raw.starts_with(PREFIX) {
        return Some(Cow::Borrowed(raw));
    }
    let role = trust.to_str()?;
    let idx = match role {
        READER => 9,
        WRITER => 1,
        BROWSER => 4,
        _ => return None,
    };
    let file = fs::symlink_metadata(CFG).ok()?;
    if !file.is_file()
        || file.uid() != 0
        || file.gid() != 0
        || file.len() > 4096
        || file.mode() & 0o7777 != 0o444
        || file.nlink() != 1
        || fs::canonicalize(CFG).ok()? != Path::new(CFG)
    {
        return None;
    }
    let table = fs::read_to_string("/proc/self/mountinfo").ok()?;
    if table.len() > 1 << 20 {
        return None;
    }
    mounted(&table, "/etc/rattlevcs", true)?;
    mounted(&table, role, true)?;
    let config = fs::read_to_string(CFG).ok()?;
    let mut digest = [0u8; 32];
    // SAFETY: OpenSSL reads the supplied immutable slice and writes 32 bytes.
    if unsafe { SHA256(raw.as_ptr(), raw.len(), digest.as_mut_ptr()) }.is_null() {
        return None;
    }
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let expected = format!("record-{idx} {hex}");
    if !config.starts_with("RATTLEVCS-DOCKER-APPLICATION-V1\n")
        || config.lines().filter(|s| *s == expected).count() != 1
    {
        return None;
    }
    Some(Cow::Owned(bind(raw, role, &table)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_container_records_follow_a_fresh_namespace() {
        let m = format!("42 1 1:1 /a {RO} ro - ext4 x rw\n43 1 1:1 /a/auth {RW} rw - ext4 x rw\n");
        let fixture = format!(
            "{WRITE}\nrepo\n{RO}\n{RW}\n1:2\n1:3\n1:4\n1:5\n1:6\n1:7\nrepo:{}\n",
            "a".repeat(64)
        );
        let raw = fixture.as_bytes();
        let body = String::from_utf8(bind(raw, WRITER, &m).unwrap()).unwrap();
        assert!(body.contains("\n42\n43\n1:2\n"));
        assert_eq!(
            resolve(body.as_bytes(), Path::new(WRITER))
                .unwrap()
                .as_ref(),
            body.as_bytes()
        );
        assert!(bind(raw, READER, &m).is_none());
        assert!(bind(raw, WRITER, &m.replace(" ro ", " rw ")).is_none());
        assert!(bind(raw, BROWSER, &m.replace("43 ", "42 ")).is_none());
        assert!(bind(raw, WRITER, &format!("{m}{m}")).is_none());
        assert!(bind(raw, WRITER, &m.replace("/active-ro", "/any")).is_none());
        assert!(bind(raw, WRITER, &m.replace("/active-auth-rw", "/other")).is_none());
        assert!(bind(raw, WRITER, &m.replace(" rw -", " ro -")).is_none());
        assert!(bind(raw, BROWSER, &m.replace("43 1", "83 1")).is_some());
        let r = format!(
            "{READ}\nrepo\n{RO}\n1:2\n1:3\n1:4\n1:5\n1:6\nrepo:{}\n",
            "b".repeat(64)
        );
        assert!(bind(r.as_bytes(), READER, &m).is_some());
        assert!(bind(r.as_bytes(), WRITER, &m).is_none());
    }
}
