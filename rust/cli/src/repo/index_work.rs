// SPDX-License-Identifier: MIT
use super::{core_bool, hex, index_paths, os, work_ignore::IgnorePaths, Entry, Repo};
use crate::{
    file_args,
    fs::{invalid, Lock},
};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Write},
    os::unix::ffi::OsStrExt,
};

impl Repo {
    pub fn add(&self, args: &[OsString]) -> io::Result<()> {
        let (update, force, paths) = match args.split_first() {
            Some((flag, rest)) if flag == "-u" || flag == "--update" => {
                (true, false, file_args(rest)?)
            }
            Some((flag, rest)) if flag == "-f" || flag == "--force" => {
                (false, true, file_args(rest)?)
            }
            Some((flag, rest)) if flag == "--" => (false, false, rest),
            Some((flag, _)) if flag.as_bytes().starts_with(b"-") => {
                return Err(invalid("Use -- before paths beginning with '-'"));
            }
            _ => (false, false, args),
        };
        if self.bare {
            return Err(invalid("Working tree not present for bare repository"));
        }
        let selected = if update && paths.is_empty() {
            None
        } else {
            Some(index_paths(paths)?)
        };
        let lock = Lock::new(&self.git, os("index"))?;
        let mut entries = self.read_index()?;
        let paths: Vec<Vec<u8>> = match selected {
            Some(paths) => paths.into_iter().map(<[u8]>::to_vec).collect(),
            None => entries.keys().cloned().collect(),
        };
        if update && paths.iter().any(|path| !entries.contains_key(path)) {
            return Err(invalid(
                "add --update requires exact paths present in the index",
            ));
        }
        if !update && !force {
            let mut untracked = paths
                .iter()
                .filter(|path| !entries.contains_key(*path))
                .peekable();
            if untracked.peek().is_some() {
                let mut ignores = IgnorePaths::new(self)?;
                for path in untracked {
                    if ignores.ignored(path, false)? {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "Path {:?} is ignored. Use add -f to stage it explicitly",
                                OsStr::from_bytes(path)
                            ),
                        ));
                    }
                }
            }
        }

        let mut changed = false;
        for path in paths {
            let prior = entries.get(&path).copied();
            let (fields, data) = match self.workdata(&path, prior.map(|e| e.fields[6])) {
                Ok(file) => file,
                Err(e)
                    if prior.is_some()
                        && matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::IsADirectory
                        ) =>
                {
                    entries.remove(&path);
                    changed = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            // Compare content even when the indexed stat fields still match.
            if let Some(entry) = prior.filter(|e| update && e.fields[6] == fields[6]) {
                if self.put(b'B', &data, false)? == entry.oid {
                    continue;
                }
            }
            let oid = self.put(b'B', &data, true)?;
            entries.insert(path, Entry { fields, oid });
            changed = true;
        }
        if changed {
            lock.install(&Self::encode_index(&entries)?)?;
        }
        Ok(())
    }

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
