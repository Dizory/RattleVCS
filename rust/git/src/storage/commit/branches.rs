// SPDX-License-Identifier: MIT
//! Compare advertised tips or a recorded PR pair still reachable from them.
//! Unlike the file-history window, reachability follows every parent.
use super::{
    Catalogue, ChangedFile, Commit, FilePatch, Invalid, MAX_COMMITS, Reader, Repo, Result,
    Selection, TooLarge, Unavailable, parse,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

const MAX_GRAPH: usize = crate::ordinary_limits::GRAPH_OBJECTS;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CompareMode {
    /// Pull request metadata needs ancestry only, never a tree or a blob.
    History,
    /// Also compute a write-free merge plan for a current, divergent PR.
    MergePreview,
    /// The changes introduced on the head branch (base...head).
    Changes,
    /// Compare the two trees directly (base..head).
    Tips,
    /// Compute the same write-free plan alongside a live changes or tips diff.
    ChangesWithMerge,
    TipsWithMerge,
}

impl CompareMode {
    pub(crate) fn previews_merge(self) -> bool {
        matches!(
            self,
            Self::MergePreview | Self::ChangesWithMerge | Self::TipsWithMerge
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum MergeBase {
    Unique(String),
    Unrelated,
    Ambiguous,
}

pub struct BranchCommit {
    pub oid: String,
    pub subject: String,
    /// Commit details are only routable in the head's first-parent window.
    pub linkable: bool,
}

pub struct BranchComparison {
    pub merge: Option<crate::MergePreview>,
    /// Tree of the pinned head, including when a squash is a fast-forward.
    pub head_tree: String,
    /// Only a still-advertised head can back live source and history links.
    pub head_current: bool,
    pub merge_base: MergeBase,
    pub ahead: usize,
    pub behind: usize,
    pub commits: Vec<BranchCommit>,
    /// None for a history-only read or no unique base for a three-dot comparison.
    pub files: Option<Vec<ChangedFile>>,
    pub patch: Option<FilePatch>,
}

pub(super) type Graph = BTreeMap<String, Commit>;

// A bounded, iterative DFS, shared commit cache and read budget for both
// branches. Finish order reversed puts children before their parents.
fn visit(reader: &mut Reader<'_>, graph: &mut Graph, root: &str) -> Result<Vec<String>> {
    visit_commits(reader, graph, root, |_, _| {})
}

pub(super) fn visit_commits(
    reader: &mut Reader<'_>, graph: &mut Graph, root: &str,
    mut observe: impl FnMut(&str, &[u8]),
) -> Result<Vec<String>> {
    let mut order = Vec::new();
    let mut visited = BTreeSet::new();
    let mut pending = BTreeSet::new();
    let mut stack = vec![(root.to_owned(), false)];
    while let Some((id, exit)) = stack.pop() {
        if Instant::now() >= reader.until {
            return Err(Unavailable);
        }
        if exit {
            pending.remove(&id);
            visited.insert(id.clone());
            order.push(id);
            continue;
        }
        if visited.contains(&id) {
            continue;
        }
        if !pending.insert(id.clone()) {
            return Err(Unavailable);
        }
        if !graph.contains_key(&id) {
            if graph.len() >= MAX_GRAPH {
                return Err(TooLarge);
            }
            let raw = reader.object(&id, b"commit")?;
            let commit = parse(&raw).ok_or(Unavailable)?;
            observe(&id, &raw);
            graph.insert(id.clone(), commit);
        }
        stack.push((id.clone(), true));
        stack.extend(graph[&id].parents.iter().map(|p| (p.clone(), false)));
    }
    Ok(order)
}

fn common_base(graph: &Graph, left: &BTreeSet<&str>, right: &BTreeSet<&str>) -> MergeBase {
    // All parents of a common ancestor are also common ancestors. Removing
    // them from the intersection leaves exactly the maximal ones, including
    // multiple best candidates in criss-cross merges.
    let mut best: BTreeSet<_> = left.intersection(right).copied().collect();
    for &both in left.intersection(right) {
        for parent in &graph[both].parents {
            best.remove(parent.as_str());
        }
    }
    match best.len() {
        0 => MergeBase::Unrelated,
        1 => MergeBase::Unique(best.into_iter().next().unwrap().to_owned()),
        _ => MergeBase::Ambiguous,
    }
}

/// A normal comparison uses the advertised tip. For a PR, first prove
/// membership in that specific branch's history. A hit in the shared
/// object cache alone would also admit commits unique to the other branch.
pub(crate) struct Point<'a> {
    pub advertised: &'a str,
    pub recorded: &'a str,
}

fn history(reader: &mut Reader<'_>, graph: &mut Graph, point: &Point<'_>) -> Result<Vec<String>> {
    let order = visit(reader, graph, point.advertised)?;
    if point.recorded == point.advertised {
        return Ok(order);
    }
    if !order.iter().any(|id| id == point.recorded) {
        return Err(crate::ReadError::Stale);
    }
    // The full walk above has cached these commits. Re-root the traversal
    // to exclude later commits and side branches from the reviewed diff.
    visit(reader, graph, point.recorded)
}

pub(crate) fn read(
    repo: &Repo,
    pack: &Catalogue,
    base: Point<'_>,
    head: Point<'_>,
    mode: CompareMode,
    file: Option<usize>,
    until: Instant,
) -> Result<BranchComparison> {
    let mut reader = Reader::new(repo, pack, until);
    let head_current = head.recorded == head.advertised;
    if head_current && base.advertised == base.recorded && base.recorded == head.recorded {
        if file.is_some() {
            return Err(Invalid);
        }
        let head_tree = parse(&reader.object(head.recorded, b"commit")?).ok_or(Unavailable)?.tree;
        return Ok(BranchComparison {
            merge: None,
            head_tree,
            head_current,
            merge_base: MergeBase::Unique(head.recorded.to_owned()),
            ahead: 0,
            behind: 0,
            commits: vec![],
            files: Some(vec![]),
            patch: None,
        });
    }
    let mut graph = Graph::new();
    let left_order = history(&mut reader, &mut graph, &base)?;
    let right_order = history(&mut reader, &mut graph, &head)?;
    let (base, head) = (base.recorded, head.recorded);
    let left: BTreeSet<_> = left_order.iter().map(String::as_str).collect();
    let right: BTreeSet<_> = right_order.iter().map(String::as_str).collect();
    let merge_base = common_base(&graph, &left, &right);
    let ahead = right.difference(&left).count();
    let behind = left.difference(&right).count();
    let mut linkable = BTreeSet::new();
    let mut cursor = Some(head);
    while let Some(id) = cursor {
        linkable.insert(id);
        if linkable.len() == MAX_COMMITS {
            break;
        }
        cursor = graph[id].parents.first().map(String::as_str);
    }
    let commits = right_order
        .iter()
        .rev()
        .filter(|id| !left.contains(id.as_str()))
        .take(MAX_COMMITS)
        .map(|id| BranchCommit {
            oid: id.clone(),
            subject: graph[id].subject.clone(),
            linkable: head_current && linkable.contains(id.as_str()),
        })
        .collect();

    let from = match (mode, &merge_base) {
        (CompareMode::History | CompareMode::MergePreview, _) => None,
        (CompareMode::Tips | CompareMode::TipsWithMerge, _) => Some(base),
        (CompareMode::Changes | CompareMode::ChangesWithMerge, MergeBase::Unique(id)) => {
            Some(id.as_str())
        }
        _ => None,
    };
    let (files, patch) = if let Some(id) = from {
        let selection = file.map_or(Selection::First, Selection::Index);
        let (files, patch) = reader.changes(
            Some(graph[id].tree.clone()),
            graph[head].tree.clone(),
            selection,
        )?;
        (Some(files), patch)
    } else if file.is_some() {
        return Err(Invalid);
    } else {
        (None, None)
    };
    Ok(BranchComparison {
        merge: None,
        head_tree: graph[head].tree.clone(),
        head_current,
        merge_base,
        ahead,
        behind,
        commits,
        files,
        patch,
    })
}
