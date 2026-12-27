// SPDX-License-Identifier: MIT
//! The only starting point is a pinned, visible branch. The requested object
//! name is a filter on its first-parent history, never an object lookup key.
use super::{graph_links, hex, search, Catalogue, Repo, MAX_COMMITS, MAX_PARTS, MAX_PATH};
use crate::ReadError::{self, Invalid, TooLarge, Unavailable};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

type Result<T> = std::result::Result<T, ReadError>;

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
    pub files: Vec<ChangedFile>,
    /// None for an empty change. Only the two selected versions are read.
    pub patch: Option<FilePatch>,
}

pub(super) struct Commit {
    pub tree: String,
    pub parent: Option<String>,
    pub subject: String,
    merge: bool,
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
    let prefix = &message[..message.len().min(256)];
    let end = prefix.iter().position(|&b| b == b'\n');
    let mut subject: String = String::from_utf8_lossy(&prefix[..end.unwrap_or(prefix.len())])
        .chars()
        .map(|ch| {
            if ch == '\t' || crate::printable::ok(ch) {
                ch
            } else {
                '�'
            }
        })
        .collect();
    if message.len() > prefix.len() && end.is_none() {
        subject.push('…');
    }
    Some(Commit {
        tree: hex(&links[6..26]),
        parent: links.get(26..46).map(hex),
        merge: links[5] > 1,
        subject,
    })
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

impl Reader<'_> {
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
            if self.trees > 256 || depth >= MAX_PARTS {
                return Err(TooLarge);
            }
            let rows = self
                .repo
                .native_tree(&id, &mut self.bytes, self.until, Some(self.pack))
                .ok_or(Unavailable)?;
            self.entries += rows.len();
            if self.entries > 4096 {
                return Err(TooLarge);
            }
            for row in rows {
                let name = std::str::from_utf8(&row.label).map_err(|_| TooLarge)?;
                let path = format!("{prefix}{name}");
                self.names += path.len();
                if path.len() > MAX_PATH
                    || self.names > 256 * 1024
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
        if a.len().max(b.len()) > crate::ordinary_limits::BLOB_BYTES {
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
    let mut reader = Reader {
        repo,
        pack,
        until,
        bytes: 0,
        entries: 0,
        trees: 0,
        names: 0,
    };
    let mut current = tip.to_owned();
    let mut seen = BTreeSet::new();
    let selected = loop {
        if seen.len() == MAX_COMMITS {
            return Err(Invalid);
        }
        if !seen.insert(current.clone()) {
            return Err(Unavailable);
        }
        let commit = parse(&reader.object(&current, b"commit")?).ok_or(Unavailable)?;
        if current == requested {
            break commit;
        }
        current = commit.parent.ok_or(Invalid)?;
    };
    let parent_tree = match &selected.parent {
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
    let mut report = CommitReport {
        subject: selected.subject,
        parent_visible: selected.parent.is_some() && seen.len() < MAX_COMMITS,
        parent: selected.parent,
        merge: selected.merge,
        files: Vec::new(),
        patch: None,
    };
    if parent_tree.as_ref() != Some(&selected.tree) {
        let old = match parent_tree {
            Some(id) => reader.snapshot(id)?,
            None => Files::new(),
        };
        let new = reader.snapshot(selected.tree)?;
        let paths: BTreeSet<_> = old.keys().chain(new.keys()).collect();
        let mut size = 0;
        for path in paths {
            let a = old.get(path);
            let b = new.get(path);
            if a == b {
                continue;
            }
            size += path.len();
            if report.files.len() >= 256 || size > 64 * 1024 {
                return Err(TooLarge);
            }
            report.files.push(ChangedFile {
                path: path.clone(),
                before: a.map(|v| v.mode),
                after: b.map(|v| v.mode),
            });
        }
        let item = match selection {
            Selection::First => report.files.first(),
            Selection::Index(index) => report.files.get(index),
            Selection::Path(path) => report.files.iter().find(|item| item.path == path),
        };
        if let Some(item) = item {
            report.patch = Some(reader.patch(old.get(&item.path), new.get(&item.path))?);
        }
    }
    if !matches!(selection, Selection::First) && report.patch.is_none() {
        return Err(Invalid);
    }
    if Instant::now() >= until {
        return Err(Unavailable);
    }
    Ok(report)
}
