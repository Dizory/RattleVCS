// SPDX-License-Identifier: MIT
//! Read only the pinned commit's tree closure, then construct a parentless
//! commit. The input commit and objects reachable only through history never
//! enter the destination object store.
use super::{bad, core, get, Kind, COUNT, GRAPH, GRAPH_PENDING, OBJECT};
use crate::{ledger::Journal, safe_user, Oid};
use rv_kernel::{canonical, merge::Publication, ordinary_tree};
use std::{collections::BTreeMap, io};

pub(crate) fn prepare_template(
    source: &Journal<'_>,
    source_tip: Oid,
    target: &str,
    user: &str,
    timestamp: i64,
) -> io::Result<Publication> {
    if !safe_user(user.as_bytes()) || timestamp < 0 {
        return Err(bad());
    }
    let read = |id, kind| {
        get(
            source.f.objects(),
            source.f.mid,
            id,
            kind,
            source.guest,
            source.packs,
            source.until,
        )
    };
    let (source_commit, _, offset) = read(source_tip, Kind::Commit)?;
    let links = source
        .guest
        .call(b"LC", &source_commit[offset..], 345, source.until)?;
    let root: Oid = links
        .get(5..25)
        .and_then(|bytes| bytes.try_into().ok())
        .filter(|id| *id != [0; 20])
        .ok_or_else(bad)?;
    let identity = format!("{user} <{user}@users.noreply.forge.local> {timestamp} +0000");
    let body = format!("tree {}\nauthor {identity}\ncommitter {identity}\n\nInitialize {target} from a repository template\n", core::hex(&root));
    let commit_bytes = canonical(b'C', body.as_bytes()).ok_or_else(bad)?;
    let commit: Oid = source
        .guest
        .call(b"H", &commit_bytes, 20, source.until)?
        .try_into()
        .map_err(|_| bad())?;
    if commit == [0; 20] || commit == source_tip {
        return Err(bad());
    }

    let mut bytes = 8 + commit_bytes.len();
    let mut additions = BTreeMap::from([(commit, commit_bytes)]);
    let mut work = vec![(root, Kind::Tree)];
    while let Some((id, kind)) = work.pop() {
        core::time(source.until)?;
        if let Some(raw) = additions.get(&id) {
            if !raw.starts_with(kind.wire()) {
                return Err(bad());
            }
            continue;
        }
        if additions.len() == COUNT {
            return Err(bad());
        }
        let (raw, _, start) = read(id, kind)?;
        bytes = bytes
            .checked_add(4 + raw.len())
            .filter(|n| *n <= GRAPH)
            .ok_or_else(bad)?;
        if kind == Kind::Tree {
            let links = source
                .guest
                .call(b"LT", &raw[start..], OBJECT, source.until)?;
            let entries = ordinary_tree::decode(&links).ok_or_else(bad)?;
            for entry in entries {
                let kind = if entry.is_tree {
                    Kind::Tree
                } else {
                    Kind::Blob
                };
                work.push((entry.oid, kind));
            }
        }
        if work.len() > GRAPH_PENDING {
            return Err(bad());
        }
        additions.insert(id, raw);
    }
    source.packs.verify_live(source.f.objects(), source.until)?;
    Ok(Publication { commit, additions })
}
