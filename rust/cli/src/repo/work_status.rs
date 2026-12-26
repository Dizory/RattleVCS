// SPDX-License-Identifier: MIT
use super::{
    core_bool,
    index_work::write_path,
    os,
    work_ignore::{entry_type, WorkIgnore},
    Index, Repo,
};
use crate::fs::{invalid, safe_path, Dir};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    io::{self, Write},
    ops::Bound::{Included, Unbounded},
    os::unix::ffi::OsStrExt,
};

type StatusRow = ([u8; 2], Vec<u8>);

#[derive(Clone, Copy)]
enum Untracked {
    None,
    Normal,
    All,
}

impl Repo {
    pub fn status(&self, args: &[OsString], mut out: impl Write) -> io::Result<()> {
        let mut machine = false;
        let mut nul = false;
        let mut untracked = None;
        for arg in args {
            match arg.to_str() {
                Some("--porcelain" | "--porcelain=v1" | "--short" | "-s") => machine = true,
                Some("-z") => {
                    nul = true;
                    machine = true;
                }
                Some("--untracked-files=no" | "-uno") => untracked = Some(Untracked::None),
                Some("--untracked-files=normal" | "-unormal") => {
                    untracked = Some(Untracked::Normal)
                }
                Some("--untracked-files=all" | "-uall") => untracked = Some(Untracked::All),
                _ => return Err(invalid("Unsupported status option")),
            }
        }
        let untracked = untracked.unwrap_or(if machine {
            Untracked::Normal
        } else {
            Untracked::All
        });
        let quote_high = machine && !nul && core_bool(&self.config, "quotepath", true)?;
        let rows = self.status_rows(untracked, machine)?;
        if !machine && rows.is_empty() {
            out.write_all(b"clean\n")?;
        }
        for (state, path) in rows {
            out.write_all(&state)?;
            out.write_all(b" ")?;
            if machine {
                write_path(&mut out, &path, nul, quote_high, true)?;
            } else {
                out.write_all(&path)?;
                out.write_all(b"\n")?;
            }
        }
        Ok(())
    }

    fn status_rows(&self, untracked: Untracked, machine: bool) -> io::Result<Vec<StatusRow>> {
        if self.bare {
            return Err(invalid("No working tree for bare repository"));
        }
        let committed = self.committed_files(&self.head()?)?;
        let entries = self.read_index()?;
        let names: BTreeSet<_> = committed.keys().chain(entries.keys()).collect();
        let mut rows = Vec::new();
        for path in names {
            let prior = committed.get(path).copied();
            let staged = entries.get(path).map(|entry| (entry.fields[6], entry.oid));
            let x = match (prior, staged) {
                (prior, staged) if prior == staged => b' ',
                (None, Some(_)) => b'A',
                (Some(_), None) => b'D',
                _ => b'M',
            };
            let mut y = b' ';
            if let Some((mode, id)) = staged {
                match self.workdata(path, Some(mode)) {
                    Ok((meta, body)) => {
                        if meta[6] != mode || self.put(b'B', &body, false)? != id {
                            y = b'M';
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::IsADirectory
                        ) =>
                    {
                        y = b'D';
                    }
                    Err(e) => return Err(e),
                }
            }
            if [x, y] != [b' '; 2] {
                rows.push(([x, y], path.clone()));
            }
        }

        if !matches!(untracked, Untracked::None) {
            let mut files = Vec::new();
            let mut ignores = WorkIgnore::at_root(self)?;
            Self::work_names(&self.work, &[], 0, &entries, &mut ignores, &mut files)?;
            let mut paths: Vec<_> = files
                .into_iter()
                .filter_map(|path| match untracked {
                    Untracked::Normal => untracked_directory(path, &entries),
                    _ => Some(path),
                })
                .collect();
            if machine || matches!(untracked, Untracked::Normal) {
                paths.sort_unstable();
                paths.dedup();
            }
            rows.extend(paths.into_iter().map(|path| (*b"??", path)));
        }
        Ok(rows)
    }

    fn work_names(
        dir: &Dir,
        prefix: &[u8],
        depth: usize,
        entries: &Index,
        ignores: &mut WorkIgnore,
        out: &mut Vec<Vec<u8>>,
    ) -> io::Result<()> {
        if depth > 64 {
            return Err(invalid("Working tree depth exceeds limit"));
        }
        for name in dir.names(100_000)? {
            if prefix.is_empty() && name == os(".git") {
                continue;
            }
            let mut path = prefix.to_vec();
            if !prefix.is_empty() {
                path.push(b'/');
            }
            path.extend(name.as_bytes());
            safe_path(OsStr::from_bytes(&path))?;
            let kind = entry_type(dir, &name)?.ok_or(io::ErrorKind::NotFound)?;
            if (!kind.is_dir() && entries.contains_key(&path))
                || ignores.ignored(&path, kind.is_dir())?
            {
                continue;
            }
            if kind.is_dir() {
                let sub = dir.dir(&name)?;
                let mark = ignores.enter(&sub, &path)?;
                Self::work_names(&sub, &path, depth + 1, entries, ignores, out)?;
                ignores.leave(mark);
            } else {
                dir.regular(&name)?;
                out.push(path);
                if out.len() > 100_000 {
                    return Err(invalid("Working tree exceeds limit"));
                }
            }
        }
        Ok(())
    }
}

fn untracked_directory(mut path: Vec<u8>, entries: &Index) -> Option<Vec<u8>> {
    for (i, _) in path.iter().enumerate().filter(|(_, byte)| **byte == b'/') {
        // Normal mode hides an untracked directory at an indexed file's path.
        if entries.contains_key(&path[..i]) {
            return None;
        }
        let prefix = &path[..=i];
        let tracked = entries
            .range::<[u8], _>((Included(prefix), Unbounded))
            .next();
        if !tracked.is_some_and(|(name, _)| name.starts_with(prefix)) {
            path.truncate(i + 1);
            break;
        }
    }
    Some(path)
}
