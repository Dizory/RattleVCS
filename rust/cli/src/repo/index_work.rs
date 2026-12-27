// SPDX-License-Identifier: MIT
use super::{core_bool, hex, Repo};
use crate::{
    file_args,
    fs::{invalid, safe_path},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    io::{self, Write},
    ops::Bound::{Included, Unbounded},
    os::unix::ffi::OsStrExt,
};

pub(super) const MAX_PATHS: usize = 100_000;

/// A literal path and whether a trailing slash selects only descendants.
/// The empty path denotes the worktree root.
pub(super) type Selection<'a> = BTreeSet<(&'a [u8], bool)>;

/// Validate a repository-relative argument, preserving a directory marker.
/// Only an explicit dot may become an empty prefix (the whole repository).
pub(super) fn directory_operand(arg: &OsStr) -> io::Result<&[u8]> {
    let raw = arg.as_bytes();
    if matches!(raw, b"." | b"./") {
        return Ok(b"");
    }
    let raw = raw.strip_prefix(b"./").unwrap_or(raw);
    safe_path(OsStr::from_bytes(raw.strip_suffix(b"/").unwrap_or(raw)))?;
    Ok(raw)
}

pub(super) fn directory_paths(paths: &[OsString]) -> io::Result<Selection<'_>> {
    if paths.len() > MAX_PATHS {
        return Err(invalid("Provide a bounded list of paths"));
    }
    paths
        .iter()
        .map(|arg| {
            let raw = directory_operand(arg)?;
            Ok((raw.strip_suffix(b"/").unwrap_or(raw), raw.ends_with(b"/")))
        })
        .collect()
}

pub(super) fn parent_paths(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &byte)| byte == b'/')
        .map(|(i, _)| &path[..i])
}

pub(super) fn has_children<T>(files: &BTreeMap<Vec<u8>, T>, path: &[u8]) -> bool {
    if path.is_empty() {
        return !files.is_empty();
    }
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    files
        .range::<[u8], _>((Included(prefix.as_slice()), Unbounded))
        .next()
        .is_some_and(|(key, _)| key.starts_with(&prefix))
}

pub(super) fn selects(paths: &Selection<'_>, file: &[u8]) -> bool {
    paths.is_empty()
        || paths.contains(&(b"".as_slice(), false))
        || paths.contains(&(file, false))
        || parent_paths(file)
            .any(|parent| paths.contains(&(parent, false)) || paths.contains(&(parent, true)))
}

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
        let paths = directory_paths(file_args(args)?)?;
        let entries = self.read_index()?;
        let quote_high = !nul && core_bool(&self.config, "quotepath", true)?;
        for (path, entry) in entries {
            if !selects(&paths, &path) {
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
    write_path_name(out, path, quote_high, quote_spaces)?;
    out.write_all(b"\n")
}

pub(super) fn write_path_name(
    out: &mut impl Write,
    path: &[u8],
    quote_high: bool,
    quote_spaces: bool,
) -> io::Result<()> {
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
    Ok(())
}
