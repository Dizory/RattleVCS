// SPDX-License-Identifier: MIT
//! Follow only pinned, visible branches. A commit detail uses its first-parent
//! window, while a branch comparison uses all parents of both visible tips.
pub(crate) mod branches;
pub(crate) mod insights;
use super::{Catalogue, MAX_COMMITS, MAX_PARTS, MAX_PATH, Repo, graph_links, hex, search};
use crate::ReadError::{self, Invalid, TooLarge, Unavailable};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

type Result<T> = std::result::Result<T, ReadError>;
const MAX_SNAPSHOT_ROWS: usize = 2 * crate::ordinary_limits::GRAPH_OBJECTS;
const MAX_SNAPSHOT_PATH_BYTES: usize = 2 * 1024 * 1024;

pub struct ChangedFile {
    pub path: String,
    pub before: Option<u32>,
    pub after: Option<u32>,
}

pub enum FilePatch {
    Text { before: String, after: String },
    Binary,
    Lfs,
    Limited,
    ModeOnly,
}

pub struct CommitReport {
    pub subject: String,
    pub parent: Option<String>,
    pub parent_visible: bool,
    pub merge: bool,
    /// Parent identifiers are part of the selected commit. A link needs a
    /// separate, currently visible branch pinned to that exact parent.
    pub other_parents: Vec<(String, Option<String>)>,
    pub description: String,
    pub files: Vec<ChangedFile>,
    /// None for an empty change. Only the two selected versions are read.
    pub patch: Option<FilePatch>,
}

pub(super) struct Commit {
    pub tree: String,
    pub parents: Vec<String>,
    message_offset: usize,
    pub subject: String,
}

// Use the same metadata and subject projection for history and the detail
// view. Do not expose addresses, raw headers or unbounded commit messages.
pub(super) fn parse(body: &[u8]) -> Option<Commit> {
    let mut cmd = vec![b'C'];
    cmd.extend_from_slice(body);
    let links = graph_links::packet(&cmd)?;
    if links.len() < 26 || links[0] != b'+' || links.len() != 26 + 20 * links[5] as usize {
        return None;
    }
    let offset = u32::from_be_bytes(links[1..5].try_into().ok()?) as usize;
    let message = body.get(offset..)?;
    Some(Commit {
        tree: hex(&links[6..26]),
        parents: links[26..].chunks_exact(20).map(hex).collect(),
        message_offset: offset,
        subject: projection(message, 256, false),
    })
}

fn projection(text: &[u8], limit: usize, multiline: bool) -> String {
    let line = if multiline {
        text
    } else {
        text.split(|&b| b == b'\n').next().unwrap_or_default()
    };
    let prefix = &line[..line.len().min(limit)];
    let mut result: String = String::from_utf8_lossy(prefix)
        .chars()
        .map(|ch| {
            if ch == '\t' || (multiline && ch == '\n') || crate::printable::ok(ch) {
                ch
            } else {
                '�'
            }
        })
        .collect();
    if line.len() > prefix.len() {
        result.push('…');
    }
    result
}

#[derive(PartialEq, Eq)]
struct Version {
    id: String,
    mode: u32,
}
type Files = BTreeMap<String, Version>;

struct Reader<'a> {
    repo: &'a Repo,
    pack: &'a Catalogue,
    until: Instant,
    bytes: usize,
    entries: usize,
    trees: usize,
    names: usize,
}

impl<'a> Reader<'a> {
    fn new(repo: &'a Repo, pack: &'a Catalogue, until: Instant) -> Self {
        Self {
            repo,
            pack,
            until,
            bytes: 0,
            entries: 0,
            trees: 0,
            names: 0,
        }
    }

    fn object(&mut self, id: &str, kind: &[u8]) -> Result<Vec<u8>> {
        self.repo
            .object(id, kind, &mut self.bytes, self.until, Some(self.pack))
            .ok_or(Unavailable)
    }

    fn snapshot(&mut self, tree: String) -> Result<Files> {
        let mut files = Files::new();
        let mut stack = vec![(tree, String::new(), 0)];
        while let Some((id, prefix, depth)) = stack.pop() {
            // Count expanded paths, not just distinct object IDs. Sibling
            // directories can refer to the same tree any number of times.
            self.trees += 1;
            if self.trees > MAX_SNAPSHOT_ROWS || depth >= MAX_PARTS {
                return Err(TooLarge);
            }
            let rows = self
                .repo
                .native_tree(&id, &mut self.bytes, self.until, Some(self.pack))
                .ok_or(Unavailable)?;
            self.entries += rows.len();
            if self.entries > MAX_SNAPSHOT_ROWS {
                return Err(TooLarge);
            }
            for row in rows {
                let name = std::str::from_utf8(&row.label).map_err(|_| TooLarge)?;
                let path = format!("{prefix}{name}");
                self.names += path.len();
                if path.len() > MAX_PATH
                    || self.names > MAX_SNAPSHOT_PATH_BYTES
                    || name.chars().any(search::unicode::name)
                {
                    return Err(TooLarge);
                }
                if row.dir {
                    stack.push((row.id, path + "/", depth + 1));
                } else {
                    let mode = if row.executable { 0o100755 } else { 0o100644 };
                    files.insert(path, Version { id: row.id, mode });
                }
            }
        }
        Ok(files)
    }

    fn blob(&mut self, version: Option<&Version>) -> Result<Vec<u8>> {
        match version {
            Some(v) => self.object(&v.id, b"blob"),
            None => Ok(Vec::new()),
        }
    }

    fn patch(&mut self, old: Option<&Version>, new: Option<&Version>) -> Result<FilePatch> {
        if matches!((old, new), (Some(a), Some(b)) if a.id == b.id) {
            return Ok(FilePatch::ModeOnly);
        }
        let a = self.blob(old)?;
        let b = self.blob(new)?;
        if a.len().max(b.len()) > crate::ordinary_limits::PREVIEW_BYTES {
            return Ok(FilePatch::Limited);
        }
        if search::lfs(&a) || search::lfs(&b) {
            return Ok(FilePatch::Lfs);
        }
        let text = |raw| {
            String::from_utf8(raw)
                .ok()
                .filter(|s| !s.chars().any(search::control))
        };
        Ok(match (text(a), text(b)) {
            (Some(before), Some(after)) => FilePatch::Text { before, after },
            _ => FilePatch::Binary,
        })
    }
}

pub(crate) enum Selection<'a> {
    First,
    Index(usize),
    Path(&'a str),
}

pub(crate) fn read(
    repo: &Repo,
    pack: &Catalogue,
    tip: &str,
    requested: &str,
    selection: Selection<'_>,
    until: Instant,
) -> Result<CommitReport> {
    let mut reader = Reader::new(repo, pack, until);
    let mut current = tip.to_owned();
    let mut seen = BTreeSet::new();
    let (selected, description) = loop {
        if seen.len() == MAX_COMMITS {
            return Err(Invalid);
        }
        if !seen.insert(current.clone()) {
            return Err(Unavailable);
        }
        let body = reader.object(&current, b"commit")?;
        let mut commit = parse(&body).ok_or(Unavailable)?;
        if current == requested {
            let mut description = String::new();
            if commit.parents.len() > 1 {
                // Keep the entire approved UTF-8 merge message, without
                // carrying raw commit bodies through the history window.
                let message = &body[commit.message_offset..];
                commit.subject = projection(message, 128 * 4, false);
                if let Some(newline) = message.iter().position(|&b| b == b'\n') {
                    let rest = &message[newline + 1..];
                    let rest = rest.strip_prefix(b"\n").unwrap_or(rest);
                    description = projection(rest, 256 * 4 + 1, true).trim().to_owned();
                }
            }
            break (commit, description);
        }
        current = commit.parents.into_iter().next().ok_or(Invalid)?;
    };
    let parent_tree = match selected.parents.first() {
        None => None,
        Some(parent) => {
            if seen.contains(parent) {
                return Err(Unavailable);
            }
            Some(
                parse(&reader.object(parent, b"commit")?)
                    .ok_or(Unavailable)?
                    .tree,
            )
        }
    };
    let (files, patch) = reader.changes(parent_tree, selected.tree, selection)?;
    Ok(CommitReport {
        subject: selected.subject,
        parent_visible: !selected.parents.is_empty() && seen.len() < MAX_COMMITS,
        merge: selected.parents.len() > 1,
        parent: selected.parents.first().cloned(),
        other_parents: selected
            .parents
            .into_iter()
            .skip(1)
            .map(|id| (id, None))
            .collect(),
        description,
        files,
        patch,
    })
}

impl Reader<'_> {
    /// Share the tree, path and blob limits across both kinds of review.
    fn changes(
        &mut self,
        parent_tree: Option<String>,
        tree: String,
        selection: Selection<'_>,
    ) -> Result<(Vec<ChangedFile>, Option<FilePatch>)> {
        let mut files = Vec::new();
        let mut patch = None;
        if parent_tree.as_ref() != Some(&tree) {
            let old = match parent_tree {
                Some(id) => self.snapshot(id)?,
                None => Files::new(),
            };
            let new = self.snapshot(tree)?;
            let paths: BTreeSet<_> = old.keys().chain(new.keys()).collect();
            let mut size = 0;
            for path in paths {
                let a = old.get(path);
                let b = new.get(path);
                if a == b {
                    continue;
                }
                size += path.len();
                if files.len() >= 256 || size > 64 * 1024 {
                    return Err(TooLarge);
                }
                files.push(ChangedFile {
                    path: path.clone(),
                    before: a.map(|v| v.mode),
                    after: b.map(|v| v.mode),
                });
            }
            let item = match selection {
                Selection::First => files.first(),
                Selection::Index(index) => files.get(index),
                Selection::Path(path) => files.iter().find(|item| item.path == path),
            };
            if let Some(item) = item {
                patch = Some(self.patch(old.get(&item.path), new.get(&item.path))?);
            }
        }
        if !matches!(selection, Selection::First) && patch.is_none() {
            return Err(Invalid);
        }
        if Instant::now() >= self.until {
            return Err(Unavailable);
        }
        Ok((files, patch))
    }
}
