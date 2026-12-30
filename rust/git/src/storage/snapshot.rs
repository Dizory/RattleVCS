// SPDX-License-Identifier: MIT
//! Immutable, reachable source snapshots for archives, build inputs and
//! packages. Never turn a path from a request or a Git tree into an OS path.
use super::{commit, Catalogue, Repo, Rows, MAX_PARTS, MAX_PATH};
use crate::{direct::owned, hex_id, valid_branch, ReadError};
use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::time::Instant;
use ReadError::{Denied, Invalid, Stale, TooLarge, Unavailable};

type Result<T> = std::result::Result<T, ReadError>;
const FILES: usize = 16_384;
const EXPANDED: usize = 64 * 1024 * 1024;
const NAME_BYTES: usize = 2 * 1024 * 1024;
pub struct SourceFile {
    pub name: String,
    pub executable: bool,
    pub bytes: Vec<u8>,
}
pub struct SourceSnapshot {
    pub oid: String,
    pub files: Vec<SourceFile>,
}
pub struct PreparedSnapshot {
    repo: Repo,
    refs: Rows,
    packs: Catalogue,
    until: Instant,
    snapshot: SourceSnapshot,
}
impl PreparedSnapshot {
    /// Check repository and reference freshness before releasing private data
    /// to the calling service. It must still check the requester's authority.
    pub fn finish(self, root: File, registration: &[u8], until: Instant) -> Result<SourceSnapshot> {
        let until = self.until.min(until);
        let fresh = owned(root, registration).ok_or(Denied)?;
        self.repo.same_registered(&fresh).ok_or(Denied)?;
        if fresh.refs(until).ok_or(Unavailable)? != self.refs || !self.packs.still(&fresh, until) {
            return Err(Stale);
        }
        if Instant::now() >= until {
            return Err(Unavailable);
        }
        Ok(self.snapshot)
    }
}
fn valid_part(s: &str) -> bool {
    !s.is_empty()
        && !matches!(s, "." | "..")
        && !s.eq_ignore_ascii_case(".git")
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}
struct Source<'a> {
    repo: &'a Repo,
    pack: &'a Catalogue,
    until: Instant,
    consumed: usize,
}
impl Source<'_> {
    fn object(&mut self, oid: &str, kind: &[u8]) -> Result<Vec<u8>> {
        let mut read = 0;
        let bytes = self
            .repo
            .object(oid, kind, &mut read, self.until, Some(self.pack))
            .ok_or(Unavailable)?;
        self.consumed = self.consumed.checked_add(read).ok_or(TooLarge)?;
        if self.consumed > EXPANDED * 3 {
            return Err(TooLarge);
        }
        Ok(bytes)
    }
    fn tree(&mut self, tip: &str, want: &str) -> Result<String> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::from([tip.to_string()]);
        while let Some(oid) = queue.pop_front() {
            if !seen.insert(oid.clone()) {
                continue;
            }
            if seen.len() > 16384 {
                return Err(TooLarge);
            }
            let c = commit::parse(&self.object(&oid, b"commit")?).ok_or(Unavailable)?;
            if want == oid {
                return Ok(c.tree);
            }
            queue.extend(c.parents);
        }
        Err(Stale)
    }
    fn files(&mut self, tree: String, only: Option<&str>) -> Result<Vec<SourceFile>> {
        let mut pending = vec![(tree, String::new(), 0usize)];
        let mut files = Vec::new();
        let (mut entries, mut names, mut bytes) = (0usize, 0usize, 0usize);
        while let Some((id, prefix, depth)) = pending.pop() {
            if depth >= MAX_PARTS {
                return Err(TooLarge);
            }
            let mut used = 0;
            let rows = self
                .repo
                .native_tree(&id, &mut used, self.until, Some(self.pack))
                .ok_or(Unavailable)?;
            entries += rows.len();
            self.consumed = self.consumed.checked_add(used).ok_or(TooLarge)?;
            if entries > FILES || self.consumed > EXPANDED * 3 {
                return Err(TooLarge);
            }
            for row in rows {
                let name = std::str::from_utf8(&row.label).map_err(|_| Invalid)?;
                if !valid_part(name) {
                    return Err(Invalid);
                }
                let path = format!("{prefix}{name}");
                names += path.len();
                if path.len() > MAX_PATH || names > NAME_BYTES {
                    return Err(TooLarge);
                }
                if row.dir {
                    let dir = path + "/";
                    if only.is_none_or(|f| f.starts_with(&dir)) {
                        pending.push((row.id, dir, depth + 1))
                    }
                } else if only.is_none_or(|f| f == path) {
                    let data = self.object(&row.id, b"blob")?;
                    bytes += data.len();
                    if bytes > EXPANDED {
                        return Err(TooLarge);
                    }
                    files.push(SourceFile {
                        name: path,
                        executable: row.executable,
                        bytes: data,
                    });
                }
            }
        }
        files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        if files.windows(2).any(|p| p[0].name == p[1].name) || only.is_some() && files.len() != 1 {
            return Err(Invalid);
        }
        Ok(files)
    }
}
pub fn prepare_snapshot(
    root: File,
    registration: &[u8],
    branch: &str,
    revision: &str,
    only: Option<&str>,
    until: Instant,
) -> Result<PreparedSnapshot> {
    if !valid_branch(branch.as_bytes())
        || !hex_id(revision.as_bytes())
        || only.is_some_and(|p| p.len() > MAX_PATH || !p.split('/').all(valid_part))
    {
        return Err(Invalid);
    }
    let repo = owned(root, registration).ok_or(Denied)?;
    let refs = repo.refs(until).ok_or(Unavailable)?;
    let tip = &refs.iter().find(|(b, _)| b == branch).ok_or(Stale)?.1;
    let mut packs = Catalogue::load(&repo, until).ok_or(Unavailable)?;
    packs.retain_merge_reads();
    let mut source = Source {
        repo: &repo,
        pack: &packs,
        until,
        consumed: 0,
    };
    let tree = source.tree(tip, revision)?;
    let files = source.files(tree, only)?;
    Ok(PreparedSnapshot {
        repo,
        refs,
        packs,
        until,
        snapshot: SourceSnapshot {
            oid: revision.to_owned(),
            files,
        },
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn safe_archive_components() {
        for name in [".", "..", ".GIT", "a/b", "a\\b", "D:", "a\n", ""] {
            assert!(!super::valid_part(name))
        }
        for name in ["README.md", ".gitignore", "Документы", "a b"] {
            assert!(super::valid_part(name))
        }
    }
}
