// SPDX-License-Identifier: MIT
//! A bounded merge of two *divergent* ordinary Git tips. Reads verified
//! object bodies through the caller's snapshot. Neither planning nor creating
//! the canonical objects touches refs, a work tree, Git config or the network.
mod alignment;
mod graph;
mod editor;
pub use editor::{edit_file, editable_text, valid_edit_path, EditError, EditOperation, FileEdit, EDIT_TEXT_BYTES};
mod packed_cache;
pub use packed_cache::PackedCache;
mod resolution;
pub use resolution::{
    check_replacements, resolution, Chunk, ConflictFile, ReplacementError, ResolutionPlan,
};
#[allow(dead_code)]
#[path = "../../../line_diff.rs"]
mod line_diff;
mod text;
mod trees;

use crate::{canonical, oid, ordinary_limits::METADATA_BYTES};
use std::collections::BTreeMap;
use std::time::Instant;

pub type Id = [u8; 20];
pub use crate::ordinary_limits::{GRAPH_OBJECTS as MAX_OBJECTS, GRAPH_BYTES as MAX_BYTES};
const MAX_CONFLICTS: usize = 32;
// Enough for two parents, two server identities and the bounded web form.
const COMMIT_ROOM: usize = 2048;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    Overlap,
    Binary,
    Mode,
    AddAdd,
    ModifyDelete,
    FileDirectory,
    TooLarge,
    UnsafePath,
    Attributes,
    Rename,
    Ambiguous,
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Conflict {
    pub path: String,
    pub reason: Reason,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    NotDiverged,
    Unsupported,
    Limited(Conflict),
    Conflicts { paths: Vec<Conflict>, count: usize },
}

type Result<T> = std::result::Result<T, Refusal>;
use Refusal::Unsupported;

#[derive(Debug)]
pub struct Plan {
    pub ancestor: Id,
    pub tree: Id,
    parents: [Id; 2],
    squash: bool,
    additions: BTreeMap<Id, Vec<u8>>,
}

pub const SQUASH_SOURCE_HEADER: &str = "rattlevcs-squash-source";

#[derive(Debug)]
pub struct Publication {
    pub commit: Id,
    /// Only canonical objects absent from the advertised closure.
    pub additions: BTreeMap<Id, Vec<u8>>,
}

/// Roots are the complete advertised snapshot, including the two selected
/// tips. Read callbacks receive a binary id and a Git type, returning a body
/// without the header. Check content and type again before following links.
pub fn prepare(
    roots: impl Iterator<Item = Id>,
    target: Id,
    source: Id,
    read: impl FnMut(Id, &[u8]) -> Option<Vec<u8>>,
    until: Instant,
) -> Result<Plan> {
    let (graph, ancestor) = load(roots, target, source, read, until)?;
    let mut output = Output::new(&graph);
    let tree = trees::resolve(&mut output, [ancestor, target, source], until)?;
    output.plan(ancestor, tree, [target, source], until)
}

/// A squash uses the exact clean merge tree with a single target parent.
/// When the target is already an ancestor, the source tree is the result.
pub fn prepare_squash(
    roots: impl Iterator<Item = Id>,
    target: Id,
    source: Id,
    read: impl FnMut(Id, &[u8]) -> Option<Vec<u8>>,
    until: Instant,
) -> Result<Plan> {
    let graph = load_roots(roots, target, source, read, until)?;
    let ancestor = graph.ancestor_for(target, source, true)?;
    let mut output = Output::new(&graph);
    let tree = if ancestor == target {
        graph.commits.get(&source).ok_or(Unsupported)?.0
    } else {
        trees::resolve(&mut output, [ancestor, target, source], until)?
    };
    let mut plan = output.plan(ancestor, tree, [target, source], until)?;
    plan.squash = true;
    Ok(plan)
}

fn load(
    roots: impl Iterator<Item = Id>,
    target: Id,
    source: Id,
    read: impl FnMut(Id, &[u8]) -> Option<Vec<u8>>,
    until: Instant,
) -> Result<(graph::Graph, Id)> {
    let graph = load_roots(roots, target, source, read, until)?;
    let ancestor = graph.ancestor(target, source)?;
    Ok((graph, ancestor))
}

fn load_roots(
    roots: impl Iterator<Item = Id>, target: Id, source: Id,
    read: impl FnMut(Id, &[u8]) -> Option<Vec<u8>>, until: Instant,
) -> Result<graph::Graph> {
    let (mut have_target, mut have_source) = (false, false);
    let roots = roots.inspect(|id| {
        have_target |= *id == target;
        have_source |= *id == source;
    });
    let graph = graph::Graph::load(roots, read, until)?;
    if !have_target || !have_source {
        return Err(Unsupported);
    }
    Ok(graph)
}

struct Output<'a> {
    graph: &'a graph::Graph,
    additions: BTreeMap<Id, Vec<u8>>,
    bytes: usize,
}

impl<'a> Output<'a> {
    fn new(graph: &'a graph::Graph) -> Self {
        Self {
            graph,
            additions: BTreeMap::new(),
            bytes: graph.bytes,
        }
    }

    fn check_commit_room(&self, until: Instant) -> Result<()> {
        if Instant::now() >= until
            || self.bytes + 4 + COMMIT_ROOM > MAX_BYTES
            || self.graph.objects.len() + self.additions.len() >= MAX_OBJECTS
        {
            return Err(Unsupported);
        }
        Ok(())
    }

    fn plan(self, ancestor: Id, tree: Id, parents: [Id; 2], until: Instant) -> Result<Plan> {
        self.check_commit_room(until)?;
        Ok(Plan {
            ancestor,
            tree,
            parents,
            squash: false,
            additions: self.additions,
        })
    }

    fn object(&mut self, kind: u8, body: &[u8]) -> Result<Id> {
        let raw = canonical(kind, body).ok_or(Unsupported)?;
        if kind == b'T' && raw.len() > METADATA_BYTES {
            return Err(Unsupported);
        }
        let id = oid::digest_bytes(&raw);
        if let Some(existing) = self.graph.objects.get(&id) {
            if existing.kind != kind || existing.body != body {
                return Err(Unsupported);
            }
        } else if let Some(existing) = self.additions.get(&id) {
            if *existing != raw {
                return Err(Unsupported);
            }
        } else {
            self.bytes += 4 + raw.len();
            if self.bytes > MAX_BYTES
                || self.graph.objects.len() + self.additions.len() >= MAX_OBJECTS
            {
                return Err(Unsupported);
            }
            self.additions.insert(id, raw);
        }
        Ok(id)
    }
}

pub fn hex(id: Id) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(40);
    for b in id {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn commit_message(subject: &str, description: &str) -> String {
    if description.is_empty() {
        format!("{subject}\n")
    } else {
        format!("{subject}\n\n{description}\n")
    }
}

impl Plan {
    /// Use the same clean tree that was previewed for merging into the PR
    /// target, but keep the source branch's current tip as first parent.
    pub fn onto_source(mut self) -> Self {
        self.parents.swap(0, 1);
        self
    }

    /// Parents, provenance and tree come exclusively from the verified plan.
    /// The caller supplies the authenticated username and the owner's clock.
    pub fn commit(
        mut self,
        actor: &str,
        timestamp: i64,
        subject: &str,
        description: &str,
    ) -> Option<Publication> {
        if actor.is_empty()
            || actor.len() > 32
            || !actor
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            || timestamp < 0
            || !valid_message(subject, description)
        {
            return None;
        }
        let identity = format!("{actor} <{actor}@users.noreply.forge.local> {timestamp} +0000");
        let target = hex(self.parents[0]);
        let source = hex(self.parents[1]);
        let mut body = if self.squash {
            format!("tree {}\nparent {target}\nauthor {identity}\ncommitter {identity}\n{SQUASH_SOURCE_HEADER} {source}\n\n", hex(self.tree))
        } else {
            format!("tree {}\nparent {target}\nparent {source}\nauthor {identity}\ncommitter {identity}\n\n", hex(self.tree))
        };
        body.push_str(&commit_message(subject, description));
        let raw = canonical(b'C', body.as_bytes())?;
        if raw.len() > COMMIT_ROOM {
            return None;
        }
        let commit = oid::digest_bytes(&raw);
        if commit == [0; 20]
            || self.parents.contains(&commit)
            || self.additions.insert(commit, raw).is_some()
        {
            return None;
        }
        Some(Publication {
            commit,
            additions: self.additions,
        })
    }
}

#[path = "../../../merge_message.rs"]
mod message;
pub use message::valid_message;

#[cfg(test)]
mod tests;
