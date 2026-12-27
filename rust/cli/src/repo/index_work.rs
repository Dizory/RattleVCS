// SPDX-License-Identifier: MIT
use super::{core_bool, hex, index_paths, Repo};
use crate::{file_args, fs::invalid};
use std::{
    ffi::OsString,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
};

impl Repo {
    pub fn ls_files(&self, mut args: &[OsString], mut out: impl Write) -> io::Result<()> {
        let mut stage = false;
        let mut nul = false;
        while let Some((arg, rest)) = args.split_first() {
            match arg.to_str() {
                Some("--cached" | "-c") => {}
                Some("--stage" | "-s") => stage = true,
                Some("-z") => nul = true,
                Some("--") => break,
                _ if arg.as_bytes().starts_with(b"-") => {
                    return Err(invalid("Unsupported ls-files option"));
                }
                _ => break,
            }
            args = rest;
        }
        let paths = file_args(args)?;
        let selected = if paths.is_empty() {
            None
        } else {
            Some(index_paths(paths)?)
        };
        let entries = self.read_index()?;
        let quote_high = !nul && core_bool(&self.config, "quotepath", true)?;
        for (path, entry) in entries {
            if selected
                .as_ref()
                .is_some_and(|paths| !paths.contains(path.as_slice()))
            {
                continue;
            }
            if stage {
                write!(out, "{:06o} {} 0\t", entry.fields[6], hex(&entry.oid))?;
            }
            write_path(&mut out, &path, nul, quote_high, false)?;
        }
        Ok(())
    }
}

pub(super) fn write_path(
    out: &mut impl Write,
    path: &[u8],
    nul: bool,
    quote_high: bool,
    quote_spaces: bool,
) -> io::Result<()> {
    if nul {
        out.write_all(path)?;
        return out.write_all(b"\0");
    }
    let octal = |byte| byte < b' ' || byte == 0x7f || (byte >= 0x80 && quote_high);
    if path
        .iter()
        .copied()
        .any(|b| octal(b) || matches!(b, b'"' | b'\\') || (quote_spaces && b == b' '))
    {
        out.write_all(b"\"")?;
        for &byte in path {
            match byte {
                b'"' | b'\\' => out.write_all(&[b'\\', byte])?,
                7 => out.write_all(b"\\a")?,
                8 => out.write_all(b"\\b")?,
                b'\t' => out.write_all(b"\\t")?,
                b'\n' => out.write_all(b"\\n")?,
                11 => out.write_all(b"\\v")?,
                12 => out.write_all(b"\\f")?,
                b'\r' => out.write_all(b"\\r")?,
                byte if octal(byte) => write!(out, "\\{byte:03o}")?,
                _ => out.write_all(&[byte])?,
            }
        }
        out.write_all(b"\"")?;
    } else {
        out.write_all(path)?;
    }
    out.write_all(b"\n")
}
