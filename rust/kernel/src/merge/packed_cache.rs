// SPDX-License-Identifier: MIT
//! Reuse an already verified packed body when a single pinned snapshot
//! needs a second pass (diff and preview, or plan and publication proof).
//! This never caches loose reads or persists across snapshot boundaries.
use super::{Id, MAX_BYTES, MAX_OBJECTS};
use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(Default)]
struct Bodies {
    size: usize,
    entries: BTreeMap<(Id, u8), Vec<u8>>,
}

#[derive(Default)]
pub struct PackedCache(RefCell<Bodies>);

impl PackedCache {
    pub fn get(&self, id: Id, kind: u8) -> Option<Vec<u8>> {
        self.0.borrow().entries.get(&(id, kind)).cloned()
    }
    pub fn remember(&self, id: Id, kind: u8, body: &[u8]) {
        let mut cache = self.0.borrow_mut();
        if cache.entries.len() >= MAX_OBJECTS
            || body.len() > MAX_BYTES - cache.size
            || cache.entries.contains_key(&(id, kind))
        {
            return;
        }
        cache.size += body.len();
        cache.entries.insert((id, kind), body.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn types_are_distinct_and_total_retained_bytes_are_bounded() {
        let one = PackedCache::default();
        one.remember([1; 20], 3, b"x");
        one.remember([1; 20], 3, b"y");
        assert_eq!(one.get([1; 20], 3).unwrap(), b"x");
        assert!(one.get([1; 20], 2).is_none());
        one.remember([2; 20], 3, &vec![0; MAX_BYTES]);
        assert!(one.get([2; 20], 3).is_none());
        assert!(PackedCache::default().get([1; 20], 3).is_none());
    }
}
