// SPDX-License-Identifier: MIT
//! Presentation only. This read runs under the same hot gate as the Git
//! snapshot. Pair every intent with its terminal before exposing any move.
//! The owner independently verifies the journal, graph and live refs.
use super::*;

const RECORD: usize = 421;
pub(super) const FILE_LIMIT: usize = 2 * rv_git::BRANCH_TRANSACTIONS as usize;

fn bound(raw: &[u8], index: u32, repo: (u64, u64), db: (u64, u64)) -> bool {
    raw.len() == RECORD
        && raw[4..8] == index.to_be_bytes()
        && raw[8..16] == repo.0.to_be_bytes()
        && raw[16..24] == repo.1.to_be_bytes()
        && raw[24..32] == db.0.to_be_bytes()
        && raw[32..40] == db.1.to_be_bytes()
}

impl Handoff {
    pub fn published_moves(&self, f: &volume::Fence) -> Option<Vec<Vec<u8>>> {
        if self.anchor != f.slug || self.hot.is_none() {
            return Some(Vec::new());
        }
        let (_, repo, db, _, _) = f.copy_binding()?;
        let dir = dir(&self.hot.as_ref()?.side, "receipts")?;
        let list = names(&dir, FILE_LIMIT)?;
        if list.len() % 2 != 0 {
            return None;
        }
        let mut moves = Vec::new();
        for i in 1..=list.len() / 2 {
            let raw = read_mode(&dir, &format!("{i:04}.i"), RECORD, 0o400)?;
            if !bound(&raw, i as u32, repo, db) {
                return None;
            }
            let published = format!("{i:04}.p");
            let aborted = format!("{i:04}.a");
            let (name, phase) = match (list.binary_search(&published).is_ok(), list.binary_search(&aborted).is_ok()) {
                (true, false) => (published, b'p'),
                (false, true) => (aborted, b'a'),
                _ => return None,
            };
            let terminal = read_mode(&dir, &name, RECORD + 1, 0o400)?;
            if terminal.split_first()? != (&phase, &raw[..]) {
                return None;
            }
            if phase == b'p' {
                moves.push(raw);
            }
        }
        (list == names(&dir, FILE_LIMIT)?).then_some(moves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_belong_to_one_position_repository_and_database() {
        let mut raw = [0; RECORD];
        raw[4..8].copy_from_slice(&5u32.to_be_bytes());
        for (i, n) in [10u64, 11, 12, 13].into_iter().enumerate() {
            raw[8 + 8 * i..16 + 8 * i].copy_from_slice(&n.to_be_bytes());
        }
        let matches = |raw: &[u8]| bound(raw, 5, (10, 11), (12, 13));
        assert!(matches(&raw));
        assert!(!matches(&raw[..RECORD - 1]));
        for index in [5, 12, 22, 27, 39] {
            raw[index] ^= 1;
            assert!(!matches(&raw));
            raw[index] ^= 1;
        }
    }
}
