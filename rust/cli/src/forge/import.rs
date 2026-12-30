// SPDX-License-Identifier: MIT
//! Offline admission check for a self-contained, initial main push.
//! Use the owner's packet decoder, tree decoder and object budgets. No worktree,
//! repository credentials or network access are required.
use crate::{hex, invalid, parse_oid};
use rv_kernel::{graph_links, ordinary_limits as limits, ordinary_tree, pack_reader};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::process::ExitCode;
use std::time::{Duration, Instant};

type Id = [u8; 20];
const COMMIT: u8 = 1;
const TREE: u8 = 2;
const BLOB: u8 = 3;

pub(super) fn run(tip: &str) -> io::Result<ExitCode> {
    let oid = parse_oid(tip.as_bytes())?;
    let mut pack = Vec::new();
    io::stdin()
        .lock()
        .take(limits::INCOMING_PACK as u64 + 1)
        .read_to_end(&mut pack)?;
    if pack.len() > limits::INCOMING_PACK {
        return Err(invalid("PACK exceeds the initial push size limit"));
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    let objects = pack_reader::receive(&pack, deadline, |_| None)
        .ok_or_else(|| invalid("Expected a complete ordinary Git PACK v2 within the server's object, delta, file and memory limits"))?;
    let stats = check(&objects, oid, deadline)?;
    println!(
        "{{\"commit\":\"{tip}\",\"objects\":{},\"commits\":{},\"trees\":{},\"blobs\":{},\"graph_bytes\":{},\"pack_bytes\":{},\"largest_blob\":{},\"lfs_pointers\":{}}}",
        objects.len(), stats.commits, stats.trees, stats.blobs, stats.bytes, pack.len(), stats.largest, stats.lfs
    );
    Ok(ExitCode::SUCCESS)
}

#[derive(Default, Debug)]
struct Stats {
    commits: usize,
    trees: usize,
    blobs: usize,
    bytes: usize,
    largest: usize,
    lfs: usize,
}

fn check(objects: &BTreeMap<Id, (u8, Vec<u8>)>, tip: Id, deadline: Instant) -> io::Result<Stats> {
    let mut pending = vec![(tip, COMMIT)];
    let mut seen = BTreeSet::new();
    let mut stats = Stats {
        bytes: 4,
        ..Stats::default()
    };
    while let Some((id, kind)) = pending.pop() {
        if Instant::now() >= deadline {
            return Err(invalid("The local import check timed out"));
        }
        let error = |why: &str| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Object {}: {why}", hex(&id)),
            )
        };
        let (actual, body) = objects
            .get(&id)
            .ok_or_else(|| error("incomplete history"))?;
        if *actual != kind {
            return Err(error("unexpected object type in the reachable graph"));
        }
        if !seen.insert(id) {
            continue;
        }
        let label: &[u8] = match kind {
            COMMIT => b"commit",
            TREE => b"tree",
            BLOB => b"blob",
            _ => return Err(error("unsupported Git object")),
        };
        let canonical = label.len() + 2 + body.len().to_string().len() + body.len();
        if body.len() > limits::body_limit(label) || canonical > limits::canonical_limit(label) {
            return Err(error("object is too large for ordinary Git"));
        }
        stats.bytes += 4 + canonical;
        if stats.bytes > limits::GRAPH_BYTES || seen.len() > limits::GRAPH_OBJECTS {
            return Err(invalid("Import exceeds the reachable graph budget"));
        }
        if kind == BLOB {
            stats.blobs += 1;
            stats.largest = stats.largest.max(body.len());
            if body.len() <= 1024
                && body.starts_with(b"version https://git-lfs.github.com/spec/v1\n")
                && body.windows(12).any(|s| s == b"\noid sha256:")
            {
                stats.lfs += 1;
            }
            continue;
        }
        let mut input = Vec::with_capacity(body.len() + 1);
        input.push(if kind == COMMIT { b'C' } else { b'T' });
        input.extend_from_slice(body);
        let frame = graph_links::packet(&input).ok_or_else(|| {
            error(if kind == COMMIT {
                "unsupported commit headers"
            } else {
                "unsupported tree (check symlinks, submodules and names)"
            })
        })?;
        if kind == COMMIT {
            stats.commits += 1;
            let ids = frame
                .get(6..)
                .ok_or_else(|| error("missing commit links"))?;
            if ids.len() != 20 * (1 + frame[5] as usize) {
                return Err(error("incomplete commit links"));
            }
            for (i, chunk) in ids.chunks_exact(20).enumerate() {
                let oid: Id = chunk
                    .try_into()
                    .map_err(|_| error("incomplete object ID"))?;
                pending.push((oid, if i == 0 { TREE } else { COMMIT }));
            }
        } else {
            stats.trees += 1;
            let rows = ordinary_tree::decode(&frame[1..])
                .ok_or_else(|| error("unsupported tree size or entry"))?;
            pending.extend(
                rows.into_iter()
                    .map(|row| (row.oid, if row.is_tree { TREE } else { BLOB })),
            );
        }
        if pending.len() > limits::GRAPH_PENDING {
            return Err(invalid("Too many pending graph references"));
        }
    }
    if objects.len() != seen.len() {
        return Err(invalid(
            "PACK includes objects unreachable from this commit",
        ));
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> BTreeMap<Id, (u8, Vec<u8>)> {
        BTreeMap::from([
            ([1; 20], (COMMIT, format!("tree {}\nauthor QA <q@example.org> 2 +0000\ncommitter QA <q@example.org> 2 +0000\n\nTest\n",hex(&[2;20])).into_bytes())),
            ([2; 20], (TREE, [b"100644 foo\0".as_slice(), &[3;20], b"100755 run\0", &[3;20]].concat())),
            ([3; 20], (BLOB, vec![b'a'; 128])),
        ])
    }

    #[test]
    fn exact_closure_deduplicates_files() {
        let until = Instant::now() + Duration::from_secs(1);
        let mut map = root();
        let stats = check(&map, [1; 20], until).unwrap();
        assert_eq!(
            (stats.commits, stats.trees, stats.blobs, stats.largest),
            (1, 1, 1, 128)
        );
        assert!(check(&map, [3; 20], until).is_err());
        map.insert([4; 20], (BLOB, vec![]));
        assert!(check(&map, [1; 20], until).is_err());
        map.remove(&[3; 20]);
        assert!(check(&map, [1; 20], until).is_err());
    }

    #[test]
    fn historical_links_and_modes_are_validated() {
        let mut map = root();
        let until = Instant::now() + Duration::from_secs(1);
        for prefix in [
            b"120000 link\0".as_slice(),
            b"160000 submodule\0",
            b"100644 a\\b\0",
        ] {
            map.insert([2; 20], (TREE, [prefix, &[3; 20]].concat()));
            assert!(check(&map, [1; 20], until).is_err());
        }
        assert!(check(&root(), [1; 20], Instant::now()).is_err());
    }
}
