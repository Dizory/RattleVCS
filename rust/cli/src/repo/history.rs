// SPDX-License-Identifier: MIT
use super::{branch, invalid, parse_oid, safe_path, some, tree_rows, Commit, Flat, Oid, Repo};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    io,
};

mod paths;
use paths::{PathSelection, TreeComparison};

const MAX_COMMITS: usize = 10_000;
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

pub fn history_count(value: &str) -> io::Result<usize> {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        match value.parse::<usize>() {
            Ok(count) if count <= MAX_COMMITS => return Ok(count),
            _ => {}
        }
    }
    Err(invalid("Expected a decimal history count from 0 to 10000"))
}

fn account_message(bytes: &mut usize, message: &[u8]) -> io::Result<()> {
    *bytes = bytes
        .checked_add(message.len())
        .filter(|&size| size <= MAX_MESSAGE_BYTES)
        .ok_or_else(|| invalid("History exceeds limit"))?;
    Ok(())
}

impl Repo {
    // Classify a positional diff argument without loading a commit or walking
    // its ancestry. Explicit revisions always go through `revision` directly.
    pub(super) fn revision_candidate(&self, value: &str) -> io::Result<bool> {
        let base = value.split_once('~').map_or(value, |(base, _)| base);
        if base == "HEAD" || base.starts_with("refs/heads/") || parse_oid(base.as_bytes()).is_ok() {
            return Ok(true);
        }
        Ok(branch(base).is_ok() && self.ref_tip(base)?.is_some())
    }

    pub(super) fn revision(&self, revision: &str) -> io::Result<(Oid, Commit)> {
        let (base, hops) = match revision.split_once('~') {
            Some((base, "")) => (base, 1),
            Some((base, count)) => (base, history_count(count)?),
            None => (revision, 0),
        };
        let mut id = if base == "HEAD" {
            some(self.head()?.tip, "HEAD has no commit")?
        } else if let Ok(id) = parse_oid(base.as_bytes()) {
            id
        } else {
            some(
                self.ref_tip(base.strip_prefix("refs/heads/").unwrap_or(base))?,
                "Unknown local branch",
            )?
        };

        let mut seen = BTreeSet::new();
        let mut bytes = 0;
        for _ in 0..hops {
            if !seen.insert(id) {
                return Err(invalid("Cyclic history"));
            }
            let (_, parents, message) = self.commit_object(&id)?;
            account_message(&mut bytes, &message)?;
            id = some(parents.first().copied(), "First parent does not exist")?;
        }
        if seen.contains(&id) {
            return Err(invalid("Cyclic history"));
        }
        Ok((id, self.commit_object(&id)?))
    }

    pub fn verify_revision(&self, revision: &str) -> io::Result<Oid> {
        Ok(self.revision(revision)?.0)
    }

    pub(super) fn revision_files(&self, revision: &str) -> io::Result<Flat> {
        let (_, (tree, _, _)) = self.revision(revision)?;
        self.flat(&tree)
    }

    pub fn log(
        &self,
        revision: Option<&str>,
        limit: Option<usize>,
        paths: &[OsString],
    ) -> io::Result<Vec<(Oid, Vec<u8>)>> {
        let selection = (!paths.is_empty())
            .then(|| PathSelection::new(paths))
            .transpose()?;
        let mut comparison = TreeComparison::new(self);
        let (mut current, mut loaded) = match revision {
            Some(rev) => {
                let (id, commit) = self.revision(rev)?;
                (Some(id), Some(commit))
            }
            None => (self.head()?.tip, None),
        };
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut bytes = 0;

        while let Some(id) = current {
            if limit == Some(items.len()) {
                break;
            }
            if seen.len() >= MAX_COMMITS || !seen.insert(id) {
                return Err(invalid("Cyclic or oversized history"));
            }
            let (tree, parents, message) = match loaded.take() {
                Some(commit) => commit,
                None => self.commit_object(&id)?,
            };
            account_message(&mut bytes, &message)?;
            current = parents.first().copied();
            if let Some(selection) = &selection {
                if current.is_some_and(|parent| seen.contains(&parent)) {
                    return Err(invalid("Cyclic history"));
                }
                // Compare with the first parent and retain its commit for the next step.
                loaded = current
                    .map(|parent| self.commit_object(&parent))
                    .transpose()?;
                let parent_tree = loaded.as_ref().map(|(tree, _, _)| *tree);
                if !comparison.changed(parent_tree, tree, selection)? {
                    continue;
                }
            }
            items.push((id, message));
        }
        Ok(items)
    }

    pub fn revision_blob(&self, revision: &str, path: &OsStr) -> io::Result<Vec<u8>> {
        let mut parts = safe_path(path)?.split(|&b| b == b'/').peekable();
        let (_, (mut tree, _, _)) = self.revision(revision)?;
        while let Some(part) = parts.next() {
            let (mode, child) = some(
                self.tree_entry(&tree, part)?,
                "Path does not exist in revision",
            )?;
            if parts.peek().is_some() {
                if mode != 0o40000 {
                    return Err(invalid("Path component is not a tree"));
                }
                tree = child;
            } else {
                if mode == 0o40000 {
                    return Err(invalid("Path names a tree, expected a file"));
                }
                let (kind, blob) = self.get(&child)?;
                if kind != b'B' {
                    return Err(invalid("Tree file points to non-blob object"));
                }
                return Ok(blob);
            }
        }
        Err(invalid("Empty repository path"))
    }

    pub(super) fn head_has_file(&self, path: &[u8]) -> io::Result<bool> {
        let Some(tip) = self.head()?.tip else {
            return Ok(false);
        };
        let (mut tree, _, _) = self.commit_object(&tip)?;
        let mut parts = path.split(|&b| b == b'/').peekable();
        while let Some(part) = parts.next() {
            let Some((mode, child)) = self.tree_entry(&tree, part)? else {
                return Ok(false);
            };
            if mode != 0o40000 {
                return Ok(parts.peek().is_none());
            }
            tree = child;
        }
        Ok(false)
    }

    fn tree_entry(&self, tree: &Oid, part: &[u8]) -> io::Result<Option<(u32, Oid)>> {
        let (kind, body) = self.get(tree)?;
        if kind != b'T' {
            return Err(invalid("Tree points to non-tree object"));
        }
        Ok(tree_rows(&body)?
            .into_iter()
            .find_map(|(mode, name, child)| (name == part).then_some((mode, child))))
    }
}
