// SPDX-License-Identifier: MIT
use super::{
    graph::{Entry, Graph},
    line_diff,
    resolution::Pending,
    text, Conflict, Id, Instant, Output, Reason, Refusal, Result, Unsupported, MAX_CONFLICTS,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Files = BTreeMap<String, Entry>;
const MAX_COMPONENTS: usize = 64;
const MAX_PATH: usize = 4094;
const MAX_ENTRIES: usize = 4096;
const MAX_CONFLICT_BYTES: usize = 16 * 1024;

pub(super) fn limited(path: &str, reason: Reason) -> Refusal {
    Refusal::Limited(Conflict {
        path: path.to_owned(),
        reason,
    })
}

#[derive(Default)]
struct Problems {
    paths: Vec<Conflict>,
    count: usize,
    bytes: usize,
}
impl Problems {
    fn add(&mut self, path: &str, reason: Reason) {
        self.bytes += path.len();
        if self.paths.len() < MAX_CONFLICTS && self.bytes <= MAX_CONFLICT_BYTES {
            self.paths.push(Conflict {
                path: path.to_owned(),
                reason,
            });
        }
        self.count += 1;
    }
    fn check(self) -> Result<()> {
        if self.count == 0 {
            Ok(())
        } else {
            Err(Refusal::Conflicts {
                paths: self.paths,
                count: self.count,
            })
        }
    }
}

// Include directory identities for type conflicts. Rebuild directories from
// the merged leaves afterwards. Bound expansion even for repeated subtrees.
fn snapshot(graph: &Graph, commit: Id, until: Instant) -> Result<Files> {
    let mut files = Files::new();
    let mut todo = vec![(String::new(), graph.commits[&commit].0, 0)];
    let mut path_bytes = 0;
    while let Some((prefix, tree, depth)) = todo.pop() {
        let entries = &graph.trees[&tree];
        if depth >= MAX_COMPONENTS || (depth != 0 && entries.is_empty()) || Instant::now() >= until
        {
            return Err(Unsupported);
        }
        for (name, entry) in entries {
            let name = std::str::from_utf8(name).map_err(|_| Unsupported)?;
            let path = format!("{prefix}{name}");
            path_bytes += path.len();
            if files.len() >= MAX_ENTRIES || path.len() > MAX_PATH || path_bytes > 2 * 1024 * 1024 {
                return Err(Unsupported);
            }
            if entry.mode == 0 {
                todo.push((format!("{path}/"), entry.id, depth + 1));
            }
            files.insert(path, *entry);
        }
    }
    Ok(files)
}

fn pick<T: PartialEq + Copy>(a: T, b: T, c: T) -> Option<T> {
    if b == c || a == c {
        Some(b)
    } else if a == b {
        Some(c)
    } else {
        None
    }
}

// Match only unambiguous exact moves. Never guess a similarity percentage
// or arbitrarily pair duplicate blobs.
fn moves(base: &Files, side: &Files) -> BTreeMap<String, String> {
    let removed = base
        .iter()
        .filter(|(p, e)| e.mode != 0 && !side.contains_key(*p));
    let added = side
        .iter()
        .filter(|(p, e)| e.mode != 0 && !base.contains_key(*p));
    let mut pairs = BTreeMap::<Id, (Vec<&String>, Vec<&String>)>::new();
    for (p, e) in removed {
        pairs.entry(e.id).or_default().0.push(p);
    }
    for (p, e) in added {
        pairs.entry(e.id).or_default().1.push(p);
    }
    pairs
        .into_values()
        .filter_map(|(old, new)| match (&old[..], &new[..]) {
            ([a], [b]) => Some(((*a).clone(), (*b).clone())),
            _ => None,
        })
        .collect()
}
// An unmatched deletion paired with new paths can be a rename with edits.
// Refuse uncertain pairings when the other side also removed the original,
// or added a file below a directory which may have moved. Otherwise plain
// per-path merging could silently keep two copies, or resurrect an old path.
fn uncertain_moves(
    base: &Files,
    left: &Files,
    right: &Files,
    a: &BTreeMap<String, String>,
    b: &BTreeMap<String, String>,
) -> Result<()> {
    let additions = |side: &Files, known: &BTreeMap<String, String>| {
        let destinations: BTreeSet<_> = known.values().collect();
        side.iter()
            .filter(|(p, e)| e.mode != 0 && !base.contains_key(*p) && !destinations.contains(*p))
            .map(|(p, e)| (p.clone(), *e))
            .collect::<Files>()
    };
    let left_new = additions(left, a);
    let right_new = additions(right, b);
    if left_new != right_new {
        for (src, entry) in base {
            if entry.mode != 0
                && !left.contains_key(src)
                && !right.contains_key(src)
                && !a.contains_key(src)
                && !b.contains_key(src)
            {
                return Err(limited(src, Reason::Rename));
            }
        }
    }
    for (side, other, moved) in [
        (left, right, !a.is_empty() || !left_new.is_empty()),
        (right, left, !b.is_empty() || !right_new.is_empty()),
    ] {
        if !moved {
            continue;
        }
        for (name, e) in other {
            if e.mode == 0 || base.contains_key(name) {
                continue;
            }
            for (end, _) in name.rmatch_indices('/') {
                let folder = &name[..end];
                if base.get(folder).is_some_and(|e| e.mode == 0) && !side.contains_key(folder) {
                    return Err(limited(name, Reason::Rename));
                }
            }
        }
    }
    Ok(())
}

fn align_moves(base: &mut Files, left: &mut Files, right: &mut Files) -> Result<()> {
    let a = moves(base, left);
    let b = moves(base, right);
    uncertain_moves(base, left, right, &a, &b)?;
    let mut conflicts = Problems::default();
    let mut destinations = BTreeSet::new();
    for src in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let dst = match (a.get(src), b.get(src)) {
            (Some(x), Some(y)) if x == y => x,
            (Some(x), None)
                if right.get(src).is_some_and(|e| e.mode != 0) && !right.contains_key(x) =>
            {
                x
            }
            (None, Some(y))
                if left.get(src).is_some_and(|e| e.mode != 0) && !left.contains_key(y) =>
            {
                y
            }
            _ => {
                conflicts.add(src, Reason::Rename);
                continue;
            }
        };
        if !destinations.insert(dst) {
            conflicts.add(src, Reason::Rename);
            continue;
        }
        for files in [&mut *base, &mut *left, &mut *right] {
            if let Some(entry) = files.remove(src) {
                files.insert(dst.clone(), entry);
            }
        }
    }
    conflicts.check()
}

// Only accept built-in attributes which cannot select a merge driver.
// Unfamiliar attributes block a two-sided content merge, but do not prevent
// choosing an unchanged blob or adding unrelated files.
fn plain_attributes(data: &[u8]) -> bool {
    let Ok(data) = std::str::from_utf8(data) else {
        return false;
    };
    data.lines().all(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return true;
        }
        if line.starts_with("[attr]") || line.contains(['"', '\\', '\0']) {
            return false;
        }
        let mut fields = line.split_ascii_whitespace();
        fields.next().is_some()
            && fields.all(|word| {
                matches!(
                    word,
                    "text"
                        | "-text"
                        | "!text"
                        | "text=auto"
                        | "eol=lf"
                        | "eol=crlf"
                        | "!eol"
                        | "export-ignore"
                        | "-export-ignore"
                        | "export-subst"
                        | "-export-subst"
                        | "diff"
                        | "-diff"
                        | "!diff"
                        | "crlf"
                        | "-crlf"
                        | "crlf=input"
                )
            })
    })
}

fn custom_attributes(graph: &Graph, views: [&Files; 3]) -> Option<String> {
    for view in views {
        for (path, e) in view {
            if path
                .rsplit('/')
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case(".gitattributes"))
                && (e.mode == 0 || !plain_attributes(&graph.objects[&e.id].body))
            {
                return Some(path.clone());
            }
        }
    }
    None
}

enum Resolution {
    Keep(Entry),
    Omit,
    Edit(u8, text::Manual),
    Conflict(Reason),
    Limited(Reason),
}

fn merge_file(
    output: &mut Output<'_>,
    base: Option<Entry>,
    left: Option<Entry>,
    right: Option<Entry>,
    budget: &mut usize,
    attributes: Option<&str>,
    manual: bool,
) -> Result<Resolution> {
    use Resolution::*;
    if let Some(choice) = pick(base, left, right) {
        return Ok(choice.map_or(Omit, Keep));
    }
    let mut present = [base, left, right].into_iter().flatten();
    if present.clone().any(|e| e.mode == 0) {
        if present.any(|e| e.mode != 0) {
            return Ok(Conflict(Reason::FileDirectory));
        }
        return Ok(Omit); // children determine the merged directory
    }
    let body = |e: Entry| output.graph.objects[&e.id].body.as_slice();
    let Some(base) = base else {
        if let (true, Some(left), Some(right)) = (manual, left, right) {
            if left.mode != right.mode {
                return Ok(Conflict(Reason::Mode));
            }
            if let Some(path) = attributes {
                return Err(limited(path, Reason::Attributes));
            }
            return Ok(match text::added(body(left), body(right)) {
                Ok(edit) => Edit(left.mode, edit),
                Err(reason) => Conflict(reason),
            });
        }
        return Ok(Conflict(Reason::AddAdd));
    };
    let (Some(left), Some(right)) = (left, right) else {
        return Ok(Conflict(Reason::ModifyDelete));
    };
    let Some(mode) = pick(base.mode, left.mode, right.mode) else {
        return Ok(Conflict(Reason::Mode));
    };
    let id = if let Some(id) = pick(base.id, left.id, right.id) {
        id
    } else {
        if let Some(path) = attributes {
            return Err(limited(path, Reason::Attributes));
        }
        let merged = if manual {
            text::manual(body(base), body(left), body(right), budget)
        } else {
            text::combine(body(base), body(left), body(right), budget).map(text::Merged::Automatic)
        };
        match merged {
            Ok(text::Merged::Automatic(raw)) => output.object(b'B', &raw)?,
            Ok(text::Merged::Manual(edit)) => {
                if base.mode != left.mode || base.mode != right.mode {
                    return Ok(Conflict(Reason::Mode));
                }
                return Ok(Edit(mode, edit));
            }
            Err(reason @ (Reason::Ambiguous | Reason::TooLarge)) => return Ok(Limited(reason)),
            Err(reason) => return Ok(Conflict(reason)),
        }
    };
    Ok(Keep(Entry { mode, id }))
}

// Non-empty directories sort after their own parent. Emit children first,
// sorting entries as if tree names ended in '/' (Git base_name_compare).
pub(super) fn build(output: &mut Output<'_>, files: &Files) -> Result<Id> {
    let mut pending = BTreeMap::<&str, Vec<(&str, Entry)>>::new();
    pending.insert("", vec![]);
    for (path, &entry) in files {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        pending.entry(parent).or_default().push((name, entry));
    }
    while let Some((path, mut entries)) = pending.pop_last() {
        if entries.len() > 64 || files.contains_key(path) {
            return Err(Unsupported);
        }
        entries.sort_by_cached_key(|(name, e)| {
            if e.mode == 0 {
                format!("{name}/")
            } else {
                name.to_string()
            }
        });
        let mut raw = Vec::new();
        for (name, entry) in entries {
            let mode: &[u8] = match entry.mode {
                0 => b"40000 ",
                1 => b"100644 ",
                2 => b"100755 ",
                _ => return Err(Unsupported),
            };
            raw.extend_from_slice(mode);
            raw.extend_from_slice(name.as_bytes());
            raw.push(0);
            raw.extend_from_slice(&entry.id);
        }
        let id = output.object(b'T', &raw)?;
        if path.is_empty() {
            return Ok(id);
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        pending
            .entry(parent)
            .or_default()
            .push((name, Entry { mode: 0, id }));
    }
    Err(Unsupported)
}

pub(super) fn resolve(
    output: &mut Output<'_>,
    [ancestor, target, source]: [Id; 3],
    until: Instant,
) -> Result<Id> {
    let files = leaves(output, [ancestor, target, source], until, None)?;
    build(output, &files)
}

pub(super) fn leaves(
    output: &mut Output<'_>,
    [ancestor, target, source]: [Id; 3],
    until: Instant,
    mut pending: Option<&mut Pending>,
) -> Result<Files> {
    let mut base = snapshot(output.graph, ancestor, until)?;
    let mut left = snapshot(output.graph, target, until)?;
    let mut right = snapshot(output.graph, source, until)?;
    let mut problems = Problems::default();
    let mut files = Files::new();
    let mut budget = line_diff::COMPARISON_BUDGET;
    let attributes = custom_attributes(output.graph, [&base, &left, &right]);
    align_moves(&mut base, &mut left, &mut right)?;
    let maybe_rename = pending.is_some()
        && base.iter().any(|(path, entry)| {
            entry.mode != 0 && (!left.contains_key(path) || !right.contains_key(path))
        });
    for path in base
        .keys()
        .chain(left.keys())
        .chain(right.keys())
        .collect::<BTreeSet<_>>()
    {
        if Instant::now() >= until {
            return Err(Unsupported);
        }
        let get = |map: &Files| map.get(path).copied();
        match merge_file(
            output,
            get(&base),
            get(&left),
            get(&right),
            &mut budget,
            attributes.as_deref(),
            pending.is_some(),
        )? {
            Resolution::Keep(e) if e.mode != 0 => {
                files.insert(path.clone(), e);
            }
            Resolution::Keep(_) | Resolution::Omit => {}
            Resolution::Edit(mode, edit) => {
                if path
                    .rsplit('/')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case(".gitattributes"))
                {
                    return Err(limited(path, Reason::Attributes));
                }
                if maybe_rename && !base.contains_key(path) {
                    return Err(limited(path, Reason::Rename));
                }
                let source = get(&right).ok_or(Unsupported)?;
                pending
                    .as_deref_mut()
                    .ok_or(Unsupported)?
                    .add(path, mode, edit)?;
                // Use the source entry for tree shape verification. The
                // resolved object replaces it before building the real tree.
                files.insert(path.clone(), source);
            }
            Resolution::Conflict(reason) => problems.add(path, reason),
            Resolution::Limited(reason) => return Err(limited(path, reason)),
        }
    }
    problems.check()?;
    Ok(files)
}
