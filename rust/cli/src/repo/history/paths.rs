// SPDX-License-Identifier: MIT
use super::{invalid, tree_rows, Oid, Repo};
use crate::repo::index_work::directory_paths;
use std::{collections::BTreeMap, ffi::OsString, io};

const MAX_PATH_COMPONENTS: usize = 100_000;
const TREE_MODE: u32 = 0o40000;
const MAX_TREE_DEPTH: usize = 64;
const MAX_TREE_READS: usize = 100_000;
const MAX_TREE_BYTES: usize = 256 * 1024 * 1024;

type Entry = (u32, Oid);
type Entries = BTreeMap<Vec<u8>, Entry>;

#[derive(Default)]
pub(super) struct PathSelection<'a> {
    all: bool,
    directory_only: bool,
    children: BTreeMap<&'a [u8], PathSelection<'a>>,
}

impl<'a> PathSelection<'a> {
    pub(super) fn new(paths: &'a [OsString]) -> io::Result<Self> {
        let mut root = Self::default();
        let mut remaining = MAX_PATH_COMPONENTS;
        for (path, directory_only) in directory_paths(paths)? {
            if path.is_empty() {
                root.all = true;
                break;
            }
            let mut selected = &mut root;
            for part in path.split(|&byte| byte == b'/') {
                if selected.all {
                    break;
                }
                remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| invalid("History path selection exceeds limit"))?;
                selected = selected.children.entry(part).or_default();
            }
            if !selected.all {
                selected.all = true;
                selected.directory_only = directory_only;
                selected.children.clear();
            }
        }
        Ok(root)
    }
}

pub(super) struct TreeComparison<'repo> {
    repo: &'repo Repo,
    reads_left: usize,
    bytes_left: usize,
}

impl<'repo> TreeComparison<'repo> {
    pub(super) fn new(repo: &'repo Repo) -> Self {
        Self {
            repo,
            reads_left: MAX_TREE_READS,
            bytes_left: MAX_TREE_BYTES,
        }
    }

    pub(super) fn changed(
        &mut self,
        before: Option<Oid>,
        after: Oid,
        selection: &PathSelection<'_>,
    ) -> io::Result<bool> {
        self.trees_changed(
            before,
            Some(after),
            (!selection.all).then_some(selection),
            0,
        )
    }

    fn trees_changed(
        &mut self,
        before: Option<Oid>,
        after: Option<Oid>,
        selection: Option<&PathSelection<'_>>,
        depth: usize,
    ) -> io::Result<bool> {
        if before == after {
            return Ok(false);
        }
        if depth > MAX_TREE_DEPTH {
            return Err(invalid("Tree depth exceeds limit"));
        }
        let before = self.read_entries(before, selection)?;
        let after = self.read_entries(after, selection)?;

        for (name, &entry) in &before {
            let selected = selection.and_then(|node| node.children.get(name.as_slice()));
            if self.entry_changed(Some(entry), after.get(name).copied(), selected, depth)? {
                return Ok(true);
            }
        }
        for (name, &entry) in &after {
            if !before.contains_key(name) {
                let selected = selection.and_then(|node| node.children.get(name.as_slice()));
                if self.entry_changed(None, Some(entry), selected, depth)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn entry_changed(
        &mut self,
        before: Option<Entry>,
        after: Option<Entry>,
        selection: Option<&PathSelection<'_>>,
        depth: usize,
    ) -> io::Result<bool> {
        if before == after {
            return Ok(false);
        }
        let directory_only = selection.is_some_and(|node| node.directory_only);
        let selection = selection.filter(|node| !node.all);
        if selection.is_none()
            && !directory_only
            && [before, after]
                .into_iter()
                .flatten()
                .any(|(mode, _)| mode != TREE_MODE)
        {
            return Ok(true);
        }
        // A non-tree ancestor has no descendants. For a selected directory,
        // compare changed subtrees so an empty subtree alone is not a change.
        let directory = |entry: Option<Entry>| {
            entry
                .filter(|(mode, _)| *mode == TREE_MODE)
                .map(|(_, id)| id)
        };
        self.trees_changed(directory(before), directory(after), selection, depth + 1)
    }

    fn read_entries(
        &mut self,
        tree: Option<Oid>,
        selection: Option<&PathSelection<'_>>,
    ) -> io::Result<Entries> {
        let Some(tree) = tree else {
            return Ok(Entries::new());
        };
        let limit = || invalid("History tree comparison exceeds limit");
        self.reads_left = self.reads_left.checked_sub(1).ok_or_else(limit)?;
        let (kind, body) = self.repo.get(&tree)?;
        if kind != b'T' {
            return Err(invalid("Tree points to non-tree object"));
        }
        self.bytes_left = self.bytes_left.checked_sub(body.len()).ok_or_else(limit)?;
        Ok(tree_rows(&body)?
            .into_iter()
            .filter(|(_, name, _)| {
                selection.is_none_or(|node| node.children.contains_key(name.as_slice()))
            })
            .map(|(mode, name, id)| (name, (mode, id)))
            .collect())
    }
}
