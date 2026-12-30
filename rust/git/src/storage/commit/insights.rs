// SPDX-License-Identifier: MIT
//! Metadata from all commits reachable from an advertised branch.
use super::{
    branches::{visit_commits, Graph},
    projection, Catalogue, Reader, Repo, Result, Unavailable, MAX_COMMITS,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

pub struct HistoryCommit {
    pub oid: String,
    pub subject: String,
    pub author: Option<Author>,
    /// The commit detail route supports the latest first-parent window.
    pub linkable: bool,
}

pub struct Author {
    pub name: String,
    pub stamp: i64,
}

fn author(body: &[u8]) -> Option<Author> {
    // The verified parser validated the leading tree/parents/author rows.
    let id = body
        .split(|&v| v == b'\n')
        .find_map(|row| row.strip_prefix(b"author "))?;
    let end = id.iter().rposition(|&b| b == b'>')?;
    let start = id[..end].iter().rposition(|&b| b == b'<')?;
    let mut time = std::str::from_utf8(&id[end + 1..])
        .ok()?
        .split_ascii_whitespace();
    let stamp = time.next()?.parse().ok()?;
    let zone = time.next()?.as_bytes();
    if zone.len() != 5
        || !matches!(zone[0], b'+' | b'-')
        || !zone[1..].iter().all(u8::is_ascii_digit)
        || time.next().is_some()
    {
        return None;
    }
    // Only the display name and UTC instant leave this parser.
    let name = projection(&id[..start], 128, false).trim().to_owned();
    Some(Author { name, stamp })
}

pub(crate) fn read(
    repo: &Repo,
    pack: &Catalogue,
    tip: &str,
    until: Instant,
) -> Result<Vec<HistoryCommit>> {
    let mut actors = BTreeMap::new();
    let mut graph = Graph::new();
    let mut reader = Reader::new(repo, pack, until);
    let order = visit_commits(&mut reader, &mut graph, tip, |oid, raw| {
        if let Some(person) = author(raw) {
            actors.insert(oid.to_owned(), person);
        }
    })?;
    let mut linked = BTreeSet::new();
    let mut cursor = Some(tip);
    while let Some(oid) = cursor {
        linked.insert(oid.to_owned());
        if linked.len() == MAX_COMMITS {
            break;
        }
        cursor = graph
            .get(oid)
            .ok_or(Unavailable)?
            .parents
            .first()
            .map(String::as_str);
    }
    order
        .into_iter()
        .rev()
        .map(|oid| {
            let subject = graph.remove(&oid).ok_or(Unavailable)?.subject;
            let linkable = linked.contains(&oid);
            let author = actors.remove(&oid);
            Ok(HistoryCommit {
                oid,
                subject,
                author,
                linkable,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn author_display_and_timestamp_do_not_include_the_address() {
        let raw = b"tree id\nparent id\nauthor Build Runner <hidden@example.invalid> 1780566723 +0530\ncommitter Different <also-hidden@example.invalid> 1780566800 -0700\n\nSubject\n";
        let found = author(raw).unwrap();
        assert_eq!(found.name, "Build Runner");
        assert_eq!(found.stamp, 1780566723);
        for raw in [
            b"author Legacy row with opaque metadata".as_slice(),
            b"author Missing <x@y> +0530",
            b"author Bad zone <x@y> 1780566723 Z",
        ] {
            assert!(author(raw).is_none());
        }
    }
}
