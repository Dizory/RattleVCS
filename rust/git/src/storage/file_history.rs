// SPDX-License-Identifier: MIT
//! History of an exact file path under a verified first-parent branch pin.
use super::{
    commit, graph_links, search, Catalogue, Repo, MAX_COMMITS, MAX_PARTS, MAX_PATH, READ_TOTAL,
};
use crate::ReadError::{self, Invalid, TooLarge, Unavailable};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

type Result<T> = std::result::Result<T, ReadError>;

#[derive(Debug, Eq, PartialEq)]
pub struct FileHistory {
    pub entries: Vec<FileChange>,
    /// Also true for files with no changes in this window.
    pub at_tip: bool,
    /// The branch has ancestors outside the returned 20-commit window.
    pub limited: bool,
    /// The explicitly requested version, if the file exists in that commit.
    pub snapshot: Option<FileSnapshot>,
    /// The base version when comparing two revisions of the same path.
    pub base: Option<FileSnapshot>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct FileChange {
    pub oid: String,
    pub subject: String,
    pub before: Option<u32>,
    pub after: Option<u32>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct FileSnapshot {
    pub oid: String,
    pub mode: u32,
    pub content: FileContent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileContent {
    Text(String),
    Binary,
    Lfs,
    Limited,
}

#[derive(Clone, Copy)]
pub(crate) enum Selection<'a> {
    History(Option<&'a str>),
    Comparison { base: &'a str, revision: &'a str },
}

impl<'a> Selection<'a> {
    fn revisions(self) -> [Option<&'a str>; 2] {
        match self {
            Self::History(revision) => [None, revision],
            Self::Comparison { base, revision } => [Some(base), Some(revision)],
        }
    }

    pub(crate) fn valid(self) -> bool {
        self.revisions()
            .into_iter()
            .flatten()
            .all(|id| crate::hex_id(id.as_bytes()))
    }
}

pub(crate) fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH
        && path.split('/').count() <= MAX_PARTS
        && path.split('/').all(|part| {
            graph_links::name_ok(part.as_bytes()) && !part.chars().any(search::unicode::name)
        })
}

#[derive(Clone, Eq, PartialEq)]
struct Version {
    id: String,
    mode: u32,
}

impl Version {
    fn snapshot(self, oid: String, content: FileContent) -> FileSnapshot {
        FileSnapshot {
            oid,
            mode: self.mode,
            content,
        }
    }
}

struct Reader<'a> {
    repo: &'a Repo,
    pack: &'a Catalogue,
    path: Vec<&'a [u8]>,
    until: Instant,
    bytes: usize,
    // A shared subtree at the same path depth gives the same result.
    versions: BTreeMap<(usize, String), Option<Version>>,
}

impl Reader<'_> {
    fn required<T>(&self, value: Option<T>) -> Result<T> {
        value.ok_or(if self.bytes > READ_TOTAL {
            TooLarge
        } else {
            Unavailable
        })
    }

    fn object(&mut self, id: &str, kind: &[u8]) -> Result<Vec<u8>> {
        let result = self
            .repo
            .object(id, kind, &mut self.bytes, self.until, Some(self.pack));
        self.required(result)
    }

    fn commit(&mut self, id: &str) -> Result<commit::Commit> {
        commit::parse(&self.object(id, b"commit")?).ok_or(Unavailable)
    }

    fn version(&mut self, mut tree: String) -> Result<Option<Version>> {
        let mut visited = Vec::new();
        let mut result = None;
        for (depth, name) in self.path.iter().enumerate() {
            let key = (depth, tree);
            if let Some(known) = self.versions.get(&key) {
                result = known.clone();
                break;
            }
            let rows = self
                .repo
                .native_tree(&key.1, &mut self.bytes, self.until, Some(self.pack));
            let found = self
                .required(rows)?
                .into_iter()
                .find(|row| row.label == *name);
            visited.push(key);
            let Some(row) = found else { break };
            if depth + 1 == self.path.len() {
                if !row.dir {
                    let mode = if row.executable { 0o100755 } else { 0o100644 };
                    result = Some(Version { id: row.id, mode });
                }
                break;
            }
            if !row.dir {
                break;
            }
            tree = row.id;
        }
        for key in visited {
            self.versions.insert(key, result.clone());
        }
        Ok(result)
    }

    fn content(&mut self, id: &str) -> Result<FileContent> {
        let raw = self.object(id, b"blob")?;
        if raw.len() > crate::ordinary_limits::BLOB_BYTES {
            return Ok(FileContent::Limited);
        }
        if search::lfs(&raw) {
            return Ok(FileContent::Lfs);
        }
        Ok(match String::from_utf8(raw) {
            Ok(text) if !text.chars().any(search::control) => FileContent::Text(text),
            _ => FileContent::Binary,
        })
    }
}

pub(crate) fn read(
    repo: &Repo,
    pack: &Catalogue,
    tip: &str,
    path: &str,
    selection: Selection<'_>,
    until: Instant,
) -> Result<FileHistory> {
    let mut reader = Reader {
        repo,
        pack,
        path: path.split('/').map(str::as_bytes).collect(),
        until,
        bytes: 0,
        versions: BTreeMap::new(),
    };
    let mut chain = Vec::new();
    let mut seen = BTreeSet::new();
    let mut next = Some(tip.to_owned());
    for _ in 0..MAX_COMMITS {
        let Some(oid) = next else { break };
        if !seen.insert(oid.clone()) {
            return Err(Unavailable);
        }
        let commit = reader.commit(&oid)?;
        next = commit.parent.clone();
        chain.push((oid, commit));
    }
    let find = |revision: Option<&str>| {
        revision
            .map(|name| chain.iter().position(|(oid, _)| oid == name).ok_or(Invalid))
            .transpose()
    };
    let [base, revision] = selection.revisions();
    let base_index = find(base)?;
    let revision_index = find(revision)?;

    let limited = next.is_some();
    // The first parent beyond the window is needed to classify its oldest row.
    // It is never a selectable revision.
    let mut before = if let Some(oid) = next {
        if seen.contains(&oid) {
            return Err(Unavailable);
        }
        let parent = reader.commit(&oid)?;
        reader.version(parent.tree)?
    } else {
        None
    };
    let mut entries = Vec::new();
    let mut base_version = None;
    let mut revision_version = None;
    for (index, (oid, commit)) in chain.into_iter().enumerate().rev() {
        let after = reader.version(commit.tree)?;
        if base_index == Some(index) {
            base_version = after.clone().map(|version| (oid.clone(), version));
        }
        if revision_index == Some(index) {
            revision_version = after.clone().map(|version| (oid.clone(), version));
        }
        if before != after {
            entries.push(FileChange {
                oid,
                subject: commit.subject,
                before: before.map(|version| version.mode),
                after: after.as_ref().map(|version| version.mode),
            });
        }
        before = after;
    }
    entries.reverse();

    let (base, snapshot) = match selection {
        Selection::History(_) => {
            let snapshot = revision_version
                .map(|(oid, version)| {
                    reader
                        .content(&version.id)
                        .map(|content| version.snapshot(oid, content))
                })
                .transpose()?;
            (None, snapshot)
        }
        Selection::Comparison { .. } => {
            let (base_oid, base_version) = base_version.ok_or(Invalid)?;
            let (oid, version) = revision_version.ok_or(Invalid)?;
            let base_content = reader.content(&base_version.id)?;
            let content = if base_version.id == version.id {
                base_content.clone()
            } else {
                reader.content(&version.id)?
            };
            (
                Some(base_version.snapshot(base_oid, base_content)),
                Some(version.snapshot(oid, content)),
            )
        }
    };
    if Instant::now() >= until {
        return Err(Unavailable);
    }
    Ok(FileHistory {
        entries,
        at_tip: before.is_some(),
        limited,
        snapshot,
        base,
    })
}
