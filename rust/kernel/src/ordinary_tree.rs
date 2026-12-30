// SPDX-License-Identifier: MIT
//! Decode the kernel's LT response for ordinary Git graph walks.
//! Both the receiving and publishing sides validate the same object links.
//! A Git name is a byte string here. No checkout path is constructed.

use crate::graph_links::name_ok;
use std::collections::BTreeSet;

use crate::ordinary_limits::TREE_ENTRIES;

#[derive(Debug, PartialEq, Eq)]
pub struct Link {
    pub is_tree: bool,
    pub oid: [u8; 20],
}

/// The caller has consumed the success marker. Each link has a mode byte,
/// a length-prefixed name and a raw SHA-1 object ID.
pub fn decode(raw: &[u8]) -> Option<Vec<Link>> {
    decode_named(raw, |_, mode, oid| Link {
        is_tree: mode == 0,
        oid,
    })
}

pub(crate) fn decode_named<T>(
    raw: &[u8],
    mut entry: impl FnMut(&[u8], u8, [u8; 20]) -> T,
) -> Option<Vec<T>> {
    let (header, mut bytes) = raw.split_first_chunk::<4>()?;
    let count = u32::from_be_bytes(*header) as usize;
    if count > TREE_ENTRIES {
        return None;
    }
    let mut links = Vec::with_capacity(count);
    let mut names = BTreeSet::new();
    for _ in 0..count {
        let ([mode, length], rest) = bytes.split_first_chunk::<2>()?;
        if *mode > 2 {
            return None;
        }
        let (name, rest) = rest.split_at_checked(*length as usize)?;
        if !name_ok(name) || !names.insert(name) {
            return None;
        }
        let (oid, rest) = rest.split_first_chunk::<20>()?;
        if oid == &[0; 20] {
            return None;
        }
        links.push(entry(name, *mode, *oid));
        bytes = rest;
    }
    bytes.is_empty().then_some(links)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_links_accept_the_same_names_as_the_git_reader() {
        let mut tree = vec![b'T'];
        for (mode, name, id) in [
            ("40000", &b"src"[..], 1),
            ("100644", "экран 1.txt".as_bytes(), 2),
            ("100755", &b"\xff.bin"[..], 3),
        ] {
            tree.extend_from_slice(mode.as_bytes());
            tree.push(b' ');
            tree.extend_from_slice(name);
            tree.push(0);
            tree.extend([id; 20]);
        }
        let packet = crate::graph_links::packet(&tree).unwrap();
        assert_eq!(packet[0], b'+');
        let rows = decode(&packet[1..]).unwrap();
        assert_eq!(rows.len(), 3);
        for (link, id) in rows.iter().zip(1..=3) {
            assert_eq!(link.is_tree, id == 1);
            assert_eq!(link.oid, [id; 20]);
        }
    }

    #[test]
    fn count_bound_and_exact_consumption_apply_before_publication() {
        let mut wire = vec![0; 4];
        assert_eq!(decode(&wire), Some(vec![]));
        wire[..4].copy_from_slice(&(TREE_ENTRIES as u32).to_be_bytes());
        for n in 0..TREE_ENTRIES {
            wire.extend([1, 5]);
            wire.extend_from_slice(format!("f{n:04}").as_bytes());
            wire.extend([1; 20]);
        }
        assert_eq!(decode(&wire).unwrap().len(), TREE_ENTRIES);
        wire.push(0);
        assert!(decode(&wire).is_none());
        wire.truncate(wire.len() - 2);
        assert!(decode(&wire).is_none());
        wire[..4].copy_from_slice(&((TREE_ENTRIES + 1) as u32).to_be_bytes());
        assert!(decode(&wire).is_none());
    }
}
