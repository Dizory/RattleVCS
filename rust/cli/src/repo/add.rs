// SPDX-License-Identifier: MIT
use super::{
    os,
    work_ignore::{entry_type, IgnorePaths, WorkIgnore},
    Entry, Index, Repo, CAP,
};
use crate::{
    file_args,
    fs::{invalid, safe_path, Dir, Lock},
};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::FileType,
    io,
    ops::Bound::{Included, Unbounded},
    os::unix::ffi::OsStrExt,
};

const MAX_PATHS: usize = 100_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Paths,
    All,
    Update,
}

struct Options<'a> {
    mode: Mode,
    force: bool,
    paths: BTreeSet<(&'a [u8], bool)>,
}

impl<'a> Options<'a> {
    fn parse(mut args: &'a [OsString]) -> io::Result<Self> {
        let mut mode = Mode::Paths;
        let mut force = false;
        while let Some((arg, rest)) = args.split_first() {
            match arg.to_str() {
                Some("-A" | "--all") if mode != Mode::Update => mode = Mode::All,
                Some("-u" | "--update") if mode != Mode::All => mode = Mode::Update,
                Some("-f" | "--force") => force = true,
                _ => break,
            }
            args = rest;
        }
        let paths = file_args(args)?;
        if mode == Mode::Update && force {
            return Err(invalid("Cannot force add --update"));
        }
        if paths.len() > MAX_PATHS || (paths.is_empty() && mode == Mode::Paths) {
            return Err(invalid("Provide a bounded list of add paths"));
        }

        let mut selections = BTreeSet::new();
        if paths.is_empty() {
            selections.insert((b"".as_slice(), false));
        }
        for arg in paths {
            let raw = arg.as_bytes();
            if matches!(raw, b"." | b"./") {
                selections.insert((b"".as_slice(), false));
                continue;
            }
            let raw = raw.strip_prefix(b"./").unwrap_or(raw);
            let dir_hint = raw.ends_with(b"/");
            let path = raw.strip_suffix(b"/").unwrap_or(raw);
            selections.insert((safe_path(OsStr::from_bytes(path))?, dir_hint));
        }
        Ok(Self {
            mode,
            force,
            paths: selections,
        })
    }
}

#[derive(Default)]
struct Plan<'a> {
    exact: BTreeSet<&'a [u8]>,
    directories: BTreeSet<&'a [u8]>,
    additions: BTreeSet<Vec<u8>>,
    visited: usize,
    addition_bytes: usize,
}

fn parent_paths(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &byte)| byte == b'/')
        .map(|(i, _)| &path[..i])
}

fn has_index_children(index: &Index, path: &[u8]) -> bool {
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    index
        .range::<[u8], _>((Included(prefix.as_slice()), Unbounded))
        .next()
        .is_some_and(|(key, _)| key.starts_with(&prefix))
}

fn path_error(path: &[u8], reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("Path {:?} {reason}", OsStr::from_bytes(path)),
    )
}

fn ignored_path(path: &[u8]) -> io::Error {
    path_error(path, "is ignored. Use add -f to stage it explicitly")
}

impl<'a> Plan<'a> {
    fn inside_directory(&self, path: &[u8]) -> bool {
        self.directories.contains(b"".as_slice())
            || parent_paths(path).any(|parent| self.directories.contains(parent))
    }

    fn select_index_ancestors(&mut self, index: &Index, path: &'a [u8]) {
        self.exact
            .extend(parent_paths(path).filter(|parent| index.contains_key(*parent)));
    }

    fn add_new(&mut self, path: Vec<u8>) -> io::Result<()> {
        let bytes = 62 + path.len();
        if self.additions.insert(path) {
            self.addition_bytes += bytes;
        }
        if self.additions.len() > MAX_PATHS || self.addition_bytes > CAP {
            return Err(invalid("New add paths exceed index limits"));
        }
        Ok(())
    }

    fn walk(
        &mut self,
        dir: &Dir,
        base: &[u8],
        index: &Index,
        mut ignores: Option<&mut WorkIgnore>,
    ) -> io::Result<()> {
        for name in dir.names(MAX_PATHS)? {
            if base.is_empty() && name == os(".git") {
                continue;
            }
            self.visited += 1;
            if self.visited > MAX_PATHS {
                return Err(invalid("Working tree exceeds add path limit"));
            }
            let mut path = base.to_vec();
            if !base.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name.as_bytes());
            safe_path(OsStr::from_bytes(&path))?;
            let kind = entry_type(dir, &name)?.ok_or(io::ErrorKind::NotFound)?;
            if !kind.is_dir() && index.contains_key(&path) {
                continue;
            }
            if let Some(rules) = &ignores {
                if rules.ignored(&path, kind.is_dir())? {
                    continue;
                }
            }
            if kind.is_dir() {
                let sub = dir.dir(&name)?;
                if let Some(rules) = ignores.as_deref_mut() {
                    let mark = rules.enter(&sub, &path)?;
                    self.walk(&sub, &path, index, Some(rules))?;
                    rules.leave(mark);
                } else {
                    self.walk(&sub, &path, index, None)?;
                }
            } else {
                if !kind.is_file() {
                    return Err(path_error(&path, "is not a regular file"));
                }
                self.add_new(path)?;
            }
        }
        Ok(())
    }
}

impl Repo {
    fn add_target(&self, path: &[u8]) -> io::Result<Option<(Dir, OsString, FileType)>> {
        let (dir, name) = match self.parent(path, true) {
            Ok(parent) => parent,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(entry_type(&dir, &name)?.map(|kind| (dir, name, kind)))
    }

    fn plan_add<'a>(&self, options: Options<'a>, index: &Index) -> io::Result<Plan<'a>> {
        let mut plan = Plan::default();
        let mut ignores = None;
        let update = options.mode == Mode::Update;
        for (path, dir_hint) in options.paths {
            let target = if path.is_empty() {
                None
            } else {
                self.add_target(path)?
            };
            let is_dir =
                path.is_empty() || target.as_ref().is_some_and(|(_, _, kind)| kind.is_dir());
            let tracked = !dir_hint && index.contains_key(path);
            if is_dir {
                let covered = plan.inside_directory(path) || plan.directories.contains(path);
                plan.directories.insert(path);
                if tracked {
                    plan.exact.insert(path);
                }
                if update {
                    continue;
                }
                let before = plan.additions.len();
                let matcher = if options.force {
                    None
                } else {
                    Some(match &mut ignores {
                        Some(existing) => existing,
                        empty => empty.insert(IgnorePaths::new(self)?),
                    })
                };
                if covered {
                    if let Some(matcher) = matcher {
                        if !path.is_empty() && matcher.ignored(path, true)? {
                            return Err(ignored_path(path));
                        }
                    }
                } else {
                    let dir = match target {
                        Some((parent, name, _)) => parent.dir(&name)?,
                        None => self.work.clone_fd()?,
                    };
                    if let Some(matcher) = matcher {
                        if !matcher.visit_dir(&dir, path, |rules| {
                            plan.walk(&dir, path, index, Some(rules))
                        })? {
                            return Err(ignored_path(path));
                        }
                    } else {
                        plan.walk(&dir, path, index, None)?;
                    }
                }
                if before != plan.additions.len() {
                    plan.select_index_ancestors(index, path);
                    // A directory argument ending with '/' still displaces a
                    // conflicting old file if new children will be staged.
                    if index.contains_key(path) {
                        plan.exact.insert(path);
                    }
                }
                continue;
            }

            // Preserve explicit-file behavior in the plain form of add. A
            // missing directory, or one replaced by a file in -A/-u, selects
            // its old descendants by prefix.
            let descendants = (target.is_none() || dir_hint || options.mode != Mode::Paths)
                && has_index_children(index, path);
            if descendants {
                plan.directories.insert(path);
            }
            if tracked {
                plan.exact.insert(path);
            } else if let Some((_, _, kind)) = target.filter(|_| !dir_hint && !update) {
                if !options.force {
                    let matcher = match &mut ignores {
                        Some(existing) => existing,
                        empty => empty.insert(IgnorePaths::new(self)?),
                    };
                    if matcher.ignored(path, false)? {
                        return Err(ignored_path(path));
                    }
                }
                if !kind.is_file() {
                    return Err(path_error(path, "is not a regular file"));
                }
                plan.add_new(path.to_vec())?;
                if options.mode == Mode::All {
                    plan.select_index_ancestors(index, path);
                }
            } else if !descendants {
                return Err(path_error(path, "did not match any files"));
            }
        }
        Ok(plan)
    }

    pub fn add(&self, args: &[OsString]) -> io::Result<()> {
        if self.bare {
            return Err(invalid("Working tree not present for bare repository"));
        }
        let options = Options::parse(args)?;
        let update = options.mode == Mode::Update;
        let lock = Lock::new(&self.git, os("index"))?;
        let mut entries = self.read_index()?;
        let plan = self.plan_add(options, &entries)?;
        let tracked: Vec<_> = entries
            .keys()
            .filter(|path| plan.exact.contains(path.as_slice()) || plan.inside_directory(path))
            .cloned()
            .collect();

        let mut changed = false;
        for path in tracked.into_iter().chain(plan.additions) {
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
}
