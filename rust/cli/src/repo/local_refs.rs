// SPDX-License-Identifier: MIT
use super::{hex, os, parse_oid, some, Head, Oid, Repo, CAP};
use crate::fs::{invalid, Dir, Lock};
use rv_kernel::{packed_refs, refs};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs, io,
    ops::Bound::{Included, Unbounded},
    os::unix::fs::MetadataExt,
};

// Match the branch_policy short-name limits while leaving the legacy
// single-component kernel operations and the server policy intact.
const MAX_NAME: usize = 192;
const MAX_DEPTH: usize = 8;
const MAX_REF_ENTRIES: usize = 100_000;
const HEAD_PREFIX: &[u8] = b"ref: refs/heads/";

fn valid_branch(name: &[u8]) -> bool {
    name.len() <= MAX_NAME
        && name != b"HEAD"
        && name
            .split(|&b| b == b'/')
            .enumerate()
            .all(|(i, part)| i < MAX_DEPTH && refs::local(part).is_some())
}

pub(super) fn branch(name: &str) -> io::Result<&str> {
    valid_branch(name.as_bytes())
        .then_some(name)
        .ok_or_else(|| invalid("Unsupported local branch name"))
}

pub(super) type PackedRefs = BTreeMap<String, Oid>;

fn check_namespace(name: &str, refs: &PackedRefs) -> io::Result<()> {
    let children = format!("{name}/");
    let ancestor = name
        .match_indices('/')
        .any(|(i, _)| refs.contains_key(&name[..i]));
    let descendant = refs
        .range::<str, _>((Included(children.as_str()), Unbounded))
        .next()
        .is_some_and(|(child, _)| child.starts_with(&children));
    if ancestor || descendant {
        return Err(invalid("Branch has a file/directory conflict"));
    }
    Ok(())
}

fn read_ref(dir: &Dir, name: &OsStr) -> io::Result<Option<Oid>> {
    dir.read_opt(name, 41)?
        .map(|bytes| parse_oid(some(bytes.strip_suffix(b"\n"), "Malformed branch ref")?))
        .transpose()
}

pub(super) struct RefPath<'a> {
    dir: Dir,
    leaf: &'a OsStr,
}

impl RefPath<'_> {
    pub(super) fn lock(&self) -> io::Result<Lock<'_>> {
        Lock::new(&self.dir, self.leaf)
    }

    pub(super) fn sync(&self) -> io::Result<()> {
        self.dir.sync()
    }
}

struct CreatedDirectory {
    parent: Dir,
    name: OsString,
    identity: (u64, u64),
}

#[derive(Default)]
pub(super) struct RefDirectories(Vec<CreatedDirectory>);

impl RefDirectories {
    fn open_or_create(&mut self, parent: &Dir, name: &OsStr) -> io::Result<Dir> {
        if let Some(dir) = parent.maybe_dir(name)? {
            return Ok(dir);
        }
        let saved = parent.clone_fd()?;
        match parent.new_dir(name) {
            Ok(dir) => {
                self.0.push(CreatedDirectory {
                    parent: saved,
                    name: name.to_owned(),
                    identity: dir.identity()?,
                });
                parent.sync()?;
                Ok(dir)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => parent.dir(name),
            Err(e) => Err(e),
        }
    }
}

impl Drop for RefDirectories {
    fn drop(&mut self) {
        for made in self.0.iter().rev() {
            let Ok(path) = made.parent.path(&made.name) else {
                continue;
            };
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.is_dir()
                    && (meta.dev(), meta.ino()) == made.identity
                    && fs::remove_dir(path).is_ok()
                {
                    let _ = made.parent.sync();
                }
            }
        }
    }
}

impl Repo {
    pub(super) fn packed_refs(&self) -> io::Result<PackedRefs> {
        let lock = os("packed-refs.lock");
        if self.git.exists(lock)? {
            return Err(invalid("Packed refs update in progress"));
        }
        let refs = self.read_packed_refs()?;
        if self.git.exists(lock)? {
            return Err(invalid("Packed refs update in progress"));
        }
        Ok(refs)
    }

    fn read_packed_refs(&self) -> io::Result<PackedRefs> {
        let mut rows = PackedRefs::new();
        if let Some(bytes) = self.git.read_opt(os("packed-refs"), CAP)? {
            let out = some(
                packed_refs::parse_with(&bytes, valid_branch),
                "Malformed or unsupported packed-refs",
            )?;
            for line in out[1..].split(|&b| b == b'\n').filter(|v| !v.is_empty()) {
                let name = std::str::from_utf8(&line[41..])
                    .map_err(|_| invalid("Malformed packed ref name"))?;
                rows.insert(name.to_owned(), parse_oid(&line[..40])?);
            }
            for name in rows.keys() {
                check_namespace(name, &rows)?;
            }
        }
        Ok(rows)
    }

    pub(super) fn lock_packed_refs(&self) -> io::Result<(Lock<'_>, PackedRefs)> {
        // In addition to guarding packed-only tips, this keeps pack-refs from
        // removing a competing loose namespace between the D/F check and publication.
        let lock = Lock::new(&self.git, os("packed-refs"))?;
        Ok((lock, self.read_packed_refs()?))
    }

    fn branch_path<'a>(
        &self,
        name: &'a str,
        mut created: Option<&mut RefDirectories>,
    ) -> io::Result<Option<RefPath<'a>>> {
        branch(name)?;
        let (prefix, leaf) = name.rsplit_once('/').unwrap_or(("", name));
        let mut dir = self.heads.clone_fd()?;
        for part in prefix.split('/').filter(|part| !part.is_empty()) {
            dir = if let Some(created) = created.as_deref_mut() {
                created.open_or_create(&dir, os(part))?
            } else {
                let Some(child) = dir.maybe_dir(os(part))? else {
                    return Ok(None);
                };
                child
            };
        }
        Ok(Some(RefPath {
            dir,
            leaf: os(leaf),
        }))
    }

    pub(super) fn writable_branch<'a>(
        &self,
        name: &'a str,
        created: &mut RefDirectories,
    ) -> io::Result<RefPath<'a>> {
        some(
            self.branch_path(name, Some(created))?,
            "Could not open reference parent",
        )
    }

    fn loose_ref(&self, name: &str) -> io::Result<Option<Oid>> {
        match self.branch_path(name, None)? {
            Some(path) => read_ref(&path.dir, path.leaf),
            None => Ok(None),
        }
    }

    pub(super) fn ref_tip_at(&self, name: &str, packed: &PackedRefs) -> io::Result<Option<Oid>> {
        check_namespace(branch(name)?, packed)?;
        Ok(self.loose_ref(name)?.or_else(|| packed.get(name).copied()))
    }

    pub(super) fn ref_tip(&self, name: &str) -> io::Result<Option<Oid>> {
        // A cooperating pack-refs publishes packed records before pruning
        // loose files. In the absence of locks, observe them in that order.
        let loose = self.loose_ref(name)?;
        let packed = self.packed_refs()?;
        check_namespace(name, &packed)?;
        Ok(loose.or_else(|| packed.get(name).copied()))
    }

    fn read_head(
        &self,
        named_tip: impl FnOnce(&str) -> io::Result<Option<Oid>>,
    ) -> io::Result<Head> {
        let data = self
            .git
            .read(os("HEAD"), HEAD_PREFIX.len() + MAX_NAME + 1)?;
        let data = some(data.strip_suffix(b"\n"), "Malformed HEAD")?;
        if let Some(name) = data.strip_prefix(HEAD_PREFIX) {
            let name = std::str::from_utf8(name).map_err(|_| invalid("Malformed HEAD"))?;
            let tip = named_tip(name)?;
            Ok(Head {
                name: Some(name.to_owned()),
                tip,
            })
        } else {
            Ok(Head {
                name: None,
                tip: Some(parse_oid(data)?),
            })
        }
    }

    pub(super) fn head(&self) -> io::Result<Head> {
        self.read_head(|name| self.ref_tip(name))
    }

    pub(super) fn head_at(&self, packed: &PackedRefs) -> io::Result<Head> {
        self.read_head(|name| self.ref_tip_at(name, packed))
    }

    pub fn has_branch(&self, name: &str) -> io::Result<bool> {
        Ok(self.ref_tip(name)?.is_some())
    }

    pub fn current_branch(&self) -> io::Result<Option<String>> {
        Ok(self.head()?.name)
    }

    pub fn branches(&self) -> io::Result<Vec<(bool, String)>> {
        let mut rows = self.packed_refs()?;
        let h = self.head_at(&rows)?;
        let mut visited = 0;
        visit_heads(&self.heads, "", &mut rows, &mut visited)?;
        Ok(rows
            .into_keys()
            .map(|name| (h.name.as_ref() == Some(&name), name))
            .collect())
    }

    pub fn new_branch(&self, name: &str) -> io::Result<()> {
        branch(name)?;
        let (_packed_lock, packed) = self.lock_packed_refs()?;
        let head = self.head_at(&packed)?;
        let id = some(head.tip, "Cannot branch before first commit")?;
        self.commit_object(&id)?;
        if self.ref_tip_at(name, &packed)?.is_some() {
            return Err(invalid("Branch already exists"));
        }
        let mut created = RefDirectories::default();
        let path = self.writable_branch(name, &mut created)?;
        let lock = path.lock()?;
        if self.ref_tip_at(name, &packed)?.is_some() || self.head_at(&packed)? != head {
            return Err(invalid("Branch already exists or HEAD changed"));
        }
        lock.install_absent(format!("{}\n", hex(&id)).as_bytes())
    }

    fn check_create_switch_state(&self) -> io::Result<()> {
        for marker in [
            "MERGE_HEAD",
            "CHERRY_PICK_HEAD",
            "rebase-merge",
            "rebase-apply",
        ] {
            if self.git.exists(os(marker))? {
                return Err(invalid(
                    "Cannot switch branches during an unfinished operation",
                ));
            }
        }
        Ok(())
    }

    pub fn create_and_switch(&self, name: &str) -> io::Result<()> {
        branch(name)?;
        self.check_checkout_state()?;
        self.check_create_switch_state()?;
        let _index = Lock::new(&self.git, os("index"))?;
        let head_lock = Lock::new(&self.git, os("HEAD"))?;
        let (packed_lock, packed) = self.lock_packed_refs()?;
        let initial = self.head_at(&packed)?;
        if self.ref_tip_at(name, &packed)?.is_some() {
            return Err(invalid("Branch already exists"));
        }
        if let Some(tip) = initial.tip {
            self.commit_object(&tip)?;
        }

        let mut created = RefDirectories::default();
        let mut paths = BTreeMap::new();
        paths.insert(name, self.writable_branch(name, &mut created)?);
        if let Some(current) = initial.name.as_deref().filter(|current| *current != name) {
            let source = if initial.tip.is_some() {
                Some(self.writable_branch(current, &mut created)?)
            } else {
                // Git locks HEAD when updating its current symbolic target.
                // An unborn source need not have a directory for its own lock.
                self.branch_path(current, None)?
            };
            if let Some(source) = source {
                paths.insert(current, source);
            }
        }
        let mut locks = BTreeMap::new();
        for (&branch, path) in &paths {
            locks.insert(branch, path.lock()?);
        }
        let target_lock = locks.remove(name).expect("new branch locked");

        let verify = |target_tip| -> io::Result<()> {
            packed_lock.verify()?;
            self.check_create_switch_state()?;
            if self.read_packed_refs()? != packed {
                return Err(invalid("Packed refs changed before switching"));
            }
            for (&branch, path) in &paths {
                let current = some(self.branch_path(branch, None)?, "Branch parent disappeared")?;
                if path.dir.identity()? != current.dir.identity()? {
                    return Err(invalid("Branch parent changed before switching"));
                }
            }
            for lock in locks.values() {
                lock.verify()?;
            }
            let head = self.read_head(|current| {
                // The target lock can require a directory at the old unborn
                // branch's exact name, which is still absent as a reference.
                if initial.tip.is_none()
                    && initial.name.as_deref() == Some(current)
                    && name
                        .strip_prefix(current)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                    && self
                        .branch_path(current, None)?
                        .is_some_and(|path| path.dir.dir(path.leaf).is_ok())
                {
                    return Ok(None);
                }
                self.ref_tip_at(current, &packed)
            })?;
            if head != initial || self.ref_tip_at(name, &packed)? != target_tip {
                return Err(invalid("HEAD or target branch changed before switching"));
            }
            Ok(())
        };

        let staged_head = head_lock.prepare(format!("ref: refs/heads/{name}\n").as_bytes())?;
        if let Some(tip) = initial.tip {
            let staged_ref = target_lock.prepare(format!("{}\n", hex(&tip)).as_bytes())?;
            verify(None)?;
            let new_ref = staged_ref.link_absent()?;
            let switched = new_ref
                .sync()
                .and_then(|_| verify(Some(tip)))
                .and_then(|_| staged_head.replace());
            if let Err(error) = switched {
                // A process ignoring the HEAD lock may already have pointed
                // HEAD at the new branch. Keep the ref if that state is uncertain.
                let safe_to_rollback = self
                    .read_head(|current| branch(current).map(|_| None))
                    .is_ok_and(|head| head.name.as_deref() != Some(name));
                if !safe_to_rollback {
                    let _ = new_ref.finish();
                    return Err(invalid(
                        "New branch retained because HEAD changed or could not be verified",
                    ));
                }
                if new_ref.rollback().is_err() {
                    return Err(invalid(
                        "Could not switch HEAD or roll back the new branch safely",
                    ));
                }
                return Err(error);
            }
            let head_sync = self.git.sync();
            let ref_sync = new_ref.finish();
            if head_sync.is_err() || ref_sync.is_err() {
                return Err(invalid("Branch switched, but sync or lock cleanup failed"));
            }
        } else {
            verify(None)?;
            target_lock.verify()?;
            staged_head.replace()?;
            self.git
                .sync()
                .map_err(|_| invalid("Branch switched, but HEAD sync failed"))?;
        }
        Ok(())
    }
}

fn visit_heads(
    dir: &Dir,
    prefix: &str,
    rows: &mut PackedRefs,
    visited: &mut usize,
) -> io::Result<()> {
    for leaf in dir.names(MAX_REF_ENTRIES - *visited)? {
        if *visited == MAX_REF_ENTRIES {
            return Err(invalid("Too many reference files and directories"));
        }
        *visited += 1;
        let name = leaf
            .to_str()
            .ok_or_else(|| invalid("Unsupported ref encoding"))?;
        let full = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        branch(&full)?;
        match dir.dir(&leaf) {
            Ok(child) => {
                if full.len() + 2 > MAX_NAME || full.split('/').count() >= MAX_DEPTH {
                    return Err(invalid("Unsupported reference directory depth or length"));
                }
                if rows.contains_key(&full) {
                    return Err(invalid("Branch has a file/directory conflict"));
                }
                visit_heads(&child, &full, rows, visited)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotADirectory => {
                check_namespace(&full, rows)?;
                let oid = some(read_ref(dir, &leaf)?, "Reference disappeared while listing")?;
                rows.insert(full, oid);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
