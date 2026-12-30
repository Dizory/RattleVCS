// SPDX-License-Identifier: MIT
//! Rebuild only the directories on the edited Git path. No filesystem paths
//! are opened here, and unaffected names and Git modes remain byte-exact.
use super::{
    graph::{Entry, Graph},
    hex, valid_message, Id, Output, Publication, COMMIT_ROOM,
};
use crate::{canonical, graph_links::name_ok, oid, ordinary_limits::TREE_ENTRIES};
use std::{collections::BTreeMap, time::Instant};

pub const EDIT_TEXT_BYTES: usize = 8192;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EditOperation {
    Add,
    Modify,
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EditError {
    Invalid,
    Conflict,
    Unsupported,
}

pub struct FileEdit<'a> {
    pub operation: EditOperation,
    pub path: &'a str,
    pub text: &'a str,
    pub actor: &'a str,
    pub timestamp: i64,
    pub subject: &'a str,
}

pub fn valid_edit_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && path.split('/').count() <= 16
        && path.split('/').all(|part| name_ok(part.as_bytes()))
}

fn editable(raw: &[u8]) -> Option<&str> {
    if raw.len() > EDIT_TEXT_BYTES {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let line_endings = if text.contains('\r') {
        !text.replace("\r\n", "").contains(['\r', '\n'])
    } else {
        true
    };
    (line_endings
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')))
    .then_some(text)
}

pub fn editable_text(text: &str) -> bool {
    editable(text.as_bytes()).is_some()
}

fn next_text(previous: &str, new: &str) -> String {
    if previous.contains("\r\n") {
        new.replace('\n', "\r\n")
    } else {
        new.to_owned()
    }
}

fn rewrite(
    output: &mut Output<'_>,
    base: Option<Id>,
    path: &[&[u8]],
    edit: &FileEdit<'_>,
    root: bool,
    until: Instant,
) -> Result<Option<Id>, EditError> {
    if Instant::now() >= until {
        return Err(EditError::Unsupported);
    }
    let mut entries = match base {
        Some(tree) => output
            .graph
            .trees
            .get(&tree)
            .ok_or(EditError::Unsupported)?
            .clone(),
        None => Vec::new(),
    };
    let (&name, rest) = path.split_first().ok_or(EditError::Invalid)?;
    let at = entries.iter().position(|(key, _)| key == name);
    let previous = at.map(|index| entries[index].1);
    let next = if rest.is_empty() {
        match (edit.operation, previous) {
            (EditOperation::Add, None) => Some(Entry {
                mode: 1,
                id: output
                    .object(b'B', edit.text.as_bytes())
                    .map_err(|_| EditError::Unsupported)?,
            }),
            (
                EditOperation::Modify | EditOperation::Delete,
                Some(Entry {
                    mode: mode @ (1 | 2),
                    id,
                }),
            ) => {
                let old = output
                    .graph
                    .objects
                    .get(&id)
                    .filter(|object| object.kind == b'B')
                    .and_then(|object| editable(&object.body))
                    .ok_or(EditError::Unsupported)?;
                if edit.operation == EditOperation::Delete {
                    None
                } else {
                    let body = next_text(old, edit.text);
                    if body == old {
                        return Err(EditError::Conflict);
                    }
                    if body.len() > EDIT_TEXT_BYTES {
                        return Err(EditError::Invalid);
                    }
                    let id = output
                        .object(b'B', body.as_bytes())
                        .map_err(|_| EditError::Unsupported)?;
                    Some(Entry { mode, id })
                }
            }
            _ => return Err(EditError::Conflict),
        }
    } else {
        let child = match previous {
            Some(Entry { mode: 0, id }) => Some(id),
            None if edit.operation == EditOperation::Add => None,
            _ => return Err(EditError::Conflict),
        };
        rewrite(output, child, rest, edit, false, until)?.map(|id| Entry { mode: 0, id })
    };
    if let Some(at) = at {
        entries.remove(at);
    }
    if let Some(entry) = next {
        entries.push((name.to_vec(), entry));
    }
    if entries.is_empty() && !root {
        return Ok(None);
    }
    if entries.len() > TREE_ENTRIES {
        return Err(EditError::Unsupported);
    }
    entries.sort_unstable_by(|(left, a), (right, b)| {
        left.iter()
            .copied()
            .chain((a.mode == 0).then_some(b'/'))
            .cmp(right.iter().copied().chain((b.mode == 0).then_some(b'/')))
    });
    let mut body = Vec::new();
    for (name, entry) in entries {
        let mode = match entry.mode {
            0 => &b"40000 "[..],
            1 => b"100644 ",
            2 => b"100755 ",
            _ => return Err(EditError::Unsupported),
        };
        body.extend_from_slice(mode);
        body.extend_from_slice(&name);
        body.push(0);
        body.extend_from_slice(&entry.id);
    }
    let tree = output
        .object(b'T', &body)
        .map_err(|_| EditError::Unsupported)?;
    Ok(Some(tree))
}

pub fn edit_file(
    roots: impl Iterator<Item = Id>,
    parent: Option<Id>,
    edit: &FileEdit<'_>,
    read: impl FnMut(Id, &[u8]) -> Option<Vec<u8>>,
    until: Instant,
) -> Result<Publication, EditError> {
    if !valid_edit_path(edit.path)
        || editable(edit.text.as_bytes()).is_none()
        || edit.text.contains('\r')
        || edit.operation == EditOperation::Delete && !edit.text.is_empty()
        || edit.actor.is_empty()
        || edit.actor.len() > 32
        || !edit
            .actor
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        || edit.timestamp < 0
        || !valid_message(edit.subject, "")
    {
        return Err(EditError::Invalid);
    }
    let graph = if parent.is_some() {
        Graph::load(roots, read, until).map_err(|_| EditError::Unsupported)?
    } else {
        if edit.operation != EditOperation::Add || roots.into_iter().next().is_some() {
            return Err(EditError::Conflict);
        }
        Graph {
            bytes: 4,
            objects: BTreeMap::new(),
            trees: BTreeMap::new(),
            commits: BTreeMap::new(),
        }
    };
    let original = match parent {
        Some(id) => Some(graph.commits.get(&id).ok_or(EditError::Conflict)?.0),
        None => None,
    };
    let mut output = Output::new(&graph);
    let parts = edit.path.split('/').map(str::as_bytes).collect::<Vec<_>>();
    let tree =
        rewrite(&mut output, original, &parts, edit, true, until)?.ok_or(EditError::Unsupported)?;
    output
        .check_commit_room(until)
        .map_err(|_| EditError::Unsupported)?;
    let identity = format!(
        "{} <{}@users.noreply.forge.local> {} +0000",
        edit.actor, edit.actor, edit.timestamp
    );
    let header = parent.map_or_else(String::new, |id| format!("parent {}\n", hex(id)));
    let body = format!(
        "tree {}\n{header}author {identity}\ncommitter {identity}\n\n{}\n",
        hex(tree),
        edit.subject
    );
    let raw = canonical(b'C', body.as_bytes())
        .filter(|raw| raw.len() <= COMMIT_ROOM)
        .ok_or(EditError::Unsupported)?;
    let commit = oid::digest_bytes(&raw);
    if commit == [0; 20] || Some(commit) == parent || output.additions.insert(commit, raw).is_some()
    {
        return Err(EditError::Unsupported);
    }
    Ok(Publication {
        commit,
        additions: output.additions,
    })
}
