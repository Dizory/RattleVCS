// SPDX-License-Identifier: MIT
use super::{Id, Instant, Refusal, Result, Unsupported, MAX_BYTES, MAX_OBJECTS};
use crate::{canonical, graph_links, oid, ordinary_limits::canonical_limit, ordinary_tree};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Object {
    pub kind: u8,
    pub body: Vec<u8>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Entry {
    pub mode: u8,
    pub id: Id,
}
type Directory = Vec<(Vec<u8>, Entry)>;

pub(super) struct Graph {
    pub bytes: usize,
    pub objects: BTreeMap<Id, Object>,
    pub trees: BTreeMap<Id, Directory>,
    pub commits: BTreeMap<Id, (Id, Vec<Id>)>,
}
impl Graph {
    pub fn load(
        roots: impl Iterator<Item = Id>,
        mut read: impl FnMut(Id, &[u8]) -> Option<Vec<u8>>,
        until: Instant,
    ) -> Result<Self> {
        let mut work: Vec<_> = roots.take(MAX_OBJECTS + 1).map(|id| (id, b'C')).collect();
        if work.is_empty() || work.len() > MAX_OBJECTS {
            return Err(Unsupported);
        }
        let mut graph = Self {
            bytes: 4,
            objects: BTreeMap::new(),
            trees: BTreeMap::new(),
            commits: BTreeMap::new(),
        };
        while let Some((id, kind)) = work.pop() {
            if Instant::now() >= until || id == [0; 20] {
                return Err(Unsupported);
            }
            if let Some(obj) = graph.objects.get(&id) {
                if obj.kind != kind {
                    return Err(Unsupported);
                }
                continue;
            }
            if graph.objects.len() >= MAX_OBJECTS {
                return Err(Unsupported);
            }
            let name: &[u8] = match kind {
                b'C' => b"commit",
                b'T' => b"tree",
                b'B' => b"blob",
                _ => return Err(Unsupported),
            };
            let body = read(id, name).ok_or(Unsupported)?;
            if body.len() > canonical_limit(name) {
                return Err(Unsupported);
            }
            let raw = canonical(kind, &body).ok_or(Unsupported)?;
            graph.bytes += 4 + raw.len();
            if raw.len() > canonical_limit(name)
                || graph.bytes > MAX_BYTES
                || oid::digest_bytes(&raw) != id
            {
                return Err(Unsupported);
            }
            if kind != b'B' {
                let links =
                    graph_links::packet(&[&[kind][..], &body].concat()).ok_or(Unsupported)?;
                let rows = &links[1..];
                if kind == b'C' {
                    let tree: Id = rows[5..25].try_into().map_err(|_| Unsupported)?;
                    let parents: Vec<Id> = rows[25..]
                        .chunks_exact(20)
                        .map(|p| p.try_into().unwrap())
                        .collect();
                    work.push((tree, b'T'));
                    work.extend(parents.iter().map(|&id| (id, b'C')));
                    graph.commits.insert(id, (tree, parents));
                } else {
                    let entries = ordinary_tree::decode_named(rows, |name, mode, id| {
                        (name.to_owned(), Entry { mode, id })
                    })
                    .ok_or(Unsupported)?;
                    work.extend(
                        entries.iter().map(|(_, entry)| {
                            (entry.id, if entry.mode == 0 { b'T' } else { b'B' })
                        }),
                    );
                    graph.trees.insert(id, entries);
                }
            }
            if work.len() > MAX_OBJECTS * 16 {
                return Err(Unsupported);
            }
            graph.objects.insert(id, Object { kind, body });
        }
        Ok(graph)
    }
    fn reachable(&self, tip: Id) -> Result<BTreeSet<Id>> {
        let mut seen = BTreeSet::new();
        let mut work = vec![tip];
        while let Some(id) = work.pop() {
            if seen.insert(id) {
                work.extend(&self.commits.get(&id).ok_or(Unsupported)?.1);
            }
        }
        Ok(seen)
    }
    pub fn ancestor(&self, target: Id, source: Id) -> Result<Id> {
        self.ancestor_for(target, source, false)
    }
    pub fn ancestor_for(&self, target: Id, source: Id, allow_fast_forward: bool) -> Result<Id> {
        let left = self.reachable(target)?;
        let right = self.reachable(source)?;
        if left.contains(&source) {
            return Err(Refusal::NotDiverged);
        }
        if right.contains(&target) {
            return if allow_fast_forward { Ok(target) } else { Err(Refusal::NotDiverged) };
        }
        // Parents of a common commit are common too. Remove every dominated
        // ancestor, including parents reached via a previous merge's side.
        let mut best: BTreeSet<_> = left.intersection(&right).copied().collect();
        for id in left.intersection(&right) {
            for parent in &self.commits[id].1 {
                best.remove(parent);
            }
        }
        if best.len() != 1 {
            return Err(Unsupported);
        }
        best.pop_first().ok_or(Unsupported)
    }
}
