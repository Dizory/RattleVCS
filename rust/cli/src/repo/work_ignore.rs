// SPDX-License-Identifier: MIT
use super::{
    core_bool,
    ignore::{Rules, MAX_FILE_BYTES},
    index_work::write_path,
    os, Index, Repo,
};
use crate::{
    file_args,
    fs::{invalid, safe_path, Dir},
};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, FileType},
    io::{self, Write},
    ops::Bound::{Included, Unbounded},
    os::unix::ffi::OsStrExt,
};

const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;
const MAX_QUERY_PATHS: usize = 100_000;

pub(super) struct WorkIgnore {
    rules: Rules,
    source_bytes: usize,
}

pub(super) fn entry_type(dir: &Dir, name: &OsStr) -> io::Result<Option<FileType>> {
    match fs::symlink_metadata(dir.path(name)?) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl WorkIgnore {
    pub(super) fn at_root(repo: &Repo) -> io::Result<Self> {
        let mut result = Self {
            rules: Rules::default(),
            source_bytes: 0,
        };
        if let Some(info) = repo.git.maybe_dir(os("info"))? {
            result.load(&info, os("exclude"), b"")?;
        }
        result.enter(&repo.work, b"")?;
        Ok(result)
    }

    fn load(&mut self, dir: &Dir, name: &OsStr, base: &[u8]) -> io::Result<()> {
        let data = match dir.read_opt(name, MAX_FILE_BYTES) {
            Ok(Some(data)) => data,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::IsADirectory => return Ok(()),
            Err(e) => return Err(e),
        };
        self.source_bytes += data.len();
        if self.source_bytes > MAX_SOURCE_BYTES {
            return Err(invalid("Ignore sources exceed worktree read limit"));
        }
        self.rules.extend(base, &data)
    }

    pub(super) fn enter(&mut self, dir: &Dir, base: &[u8]) -> io::Result<usize> {
        let mark = self.rules.mark();
        self.load(dir, os(".gitignore"), base)?;
        Ok(mark)
    }

    pub(super) fn leave(&mut self, mark: usize) {
        self.rules.truncate(mark);
    }

    pub(super) fn ignored(&self, path: &[u8], dir: bool) -> io::Result<bool> {
        self.rules.ignored(path, dir)
    }
}

struct Scope {
    base: Vec<u8>,
    dir: Dir,
    mark: usize,
}

/// Reuses the parent directory descriptors and ignore rules across a batch of
/// exact paths. Callers sort queries so paths with a common parent stay nearby.
pub(super) struct IgnorePaths {
    ignores: WorkIgnore,
    scopes: Vec<Scope>,
}

impl IgnorePaths {
    pub(super) fn new(repo: &Repo) -> io::Result<Self> {
        Ok(Self {
            ignores: WorkIgnore::at_root(repo)?,
            scopes: vec![Scope {
                base: Vec::new(),
                dir: repo.work.clone_fd()?,
                mark: 0,
            }],
        })
    }

    pub(super) fn ignored(&mut self, path: &[u8], directory_hint: bool) -> io::Result<bool> {
        let mut start = loop {
            let base = &self.scopes.last().expect("root scope").base;
            if base.is_empty() {
                break 0;
            }
            if path.starts_with(base) && path.get(base.len()) == Some(&b'/') {
                break base.len() + 1;
            }
            let scope = self.scopes.pop().expect("nested scope");
            self.ignores.leave(scope.mark);
        };
        let mut missing_parent = false;
        loop {
            let slash = path[start..].iter().position(|&b| b == b'/');
            let end = slash.map_or(path.len(), |i| start + i);
            let name = OsStr::from_bytes(&path[start..end]);
            let parent = &self.scopes.last().expect("root scope").dir;
            let kind = if missing_parent {
                None
            } else {
                entry_type(parent, name)?
            };
            if slash.is_some() && kind.is_some_and(|kind| kind.is_symlink()) {
                return Err(invalid("Ignore query traverses a symlink"));
            }
            // A slash marks a lexical directory for queries, even when the
            // corresponding component does not exist on disk.
            let is_dir = kind.is_some_and(|kind| kind.is_dir());
            let match_dir = slash.is_some() || directory_hint || is_dir;
            if self.ignores.ignored(&path[..end], match_dir)? {
                return Ok(true);
            }
            if slash.is_none() {
                return Ok(false);
            }
            if is_dir {
                let dir = parent.dir(name)?;
                let base = path[..end].to_vec();
                let mark = self.ignores.enter(&dir, &base)?;
                self.scopes.push(Scope { base, dir, mark });
            } else {
                missing_parent = true;
            }
            start = end + 1;
        }
    }

    /// Visit an explicitly selected directory using the rules of its parents.
    /// The visitor can enter and leave scopes during its recursive walk.
    pub(super) fn visit_dir(
        &mut self,
        dir: &Dir,
        path: &[u8],
        visit: impl FnOnce(&mut WorkIgnore) -> io::Result<()>,
    ) -> io::Result<bool> {
        if path.is_empty() {
            visit(&mut self.ignores)?;
            return Ok(true);
        }
        if self.ignored(path, true)? {
            return Ok(false);
        }
        let mark = self.ignores.enter(dir, path)?;
        let result = visit(&mut self.ignores);
        self.ignores.leave(mark);
        result.map(|()| true)
    }
}

fn tracked(index: &Index, path: &[u8]) -> bool {
    if index.contains_key(path) {
        return true;
    }
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    index
        .range::<[u8], _>((Included(prefix.as_slice()), Unbounded))
        .next()
        .is_some_and(|(name, _)| name.starts_with(&prefix))
}

impl Repo {
    pub fn check_ignore(&self, mut args: &[OsString], mut out: impl Write) -> io::Result<bool> {
        if self.bare {
            return Err(invalid("Working tree not present for bare repository"));
        }
        let mut quiet = false;
        let mut nul = false;
        let mut no_index = false;
        while let Some((arg, rest)) = args.split_first() {
            match arg.to_str() {
                Some("-q" | "--quiet") => quiet = true,
                Some("-z") => nul = true,
                Some("--no-index") => no_index = true,
                Some("--") => break,
                _ if arg.as_bytes().starts_with(b"-") => {
                    return Err(invalid("Unsupported check-ignore option"))
                }
                _ => break,
            }
            args = rest;
        }
        let paths = file_args(args)?;
        if paths.is_empty() || paths.len() > MAX_QUERY_PATHS || (quiet && paths.len() != 1) {
            return Err(invalid(
                "Provide a bounded list of paths, or one for check-ignore --quiet",
            ));
        }
        let index = if no_index {
            None
        } else {
            Some(self.read_index()?)
        };
        let mut queries = Vec::new();
        for (position, original) in paths.iter().enumerate() {
            let path = original
                .as_bytes()
                .strip_prefix(b"./")
                .unwrap_or(original.as_bytes());
            let directory_hint = path.ends_with(b"/");
            let path = safe_path(OsStr::from_bytes(path.strip_suffix(b"/").unwrap_or(path)))?;
            if !index.as_ref().is_some_and(|index| tracked(index, path)) {
                queries.push((path, directory_hint, position));
            }
        }
        if queries.is_empty() {
            return Ok(false);
        }
        // Query shared scopes once and still report matches in argument order.
        queries.sort_unstable();
        let mut matches = vec![false; paths.len()];
        let mut matcher = IgnorePaths::new(self)?;
        for (path, directory_hint, position) in queries {
            matches[position] = matcher.ignored(path, directory_hint)?;
        }
        let quote_high = !quiet && !nul && core_bool(&self.config, "quotepath", true)?;
        let mut ignored = false;
        for (original, matched) in paths.iter().zip(matches) {
            if matched {
                ignored = true;
                if !quiet {
                    write_path(&mut out, original.as_bytes(), nul, quote_high, false)?;
                }
            }
        }
        Ok(ignored)
    }
}
