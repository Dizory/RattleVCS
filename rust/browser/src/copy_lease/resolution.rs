// SPDX-License-Identifier: MIT
//! Presentation only. Never infer a resolved PR from the Git subject or
//! parents. The browser has the original paired anchor's pinned side directory
//! and holds the publication gate while reading. The owner independently
//! verifies the complete journal and graph before moving any branch.
use super::*;

const RECORD: usize = 421;

fn witness(
    raw: &[u8],
    index: u32,
    repo: (u64, u64),
    db: (u64, u64),
    number: u32,
    branch: &str,
    original: &str,
    base: &str,
    result: &str,
) -> bool {
    fn object(bytes: &[u8], value: &str) -> bool {
        value.len() == 40
            && bytes
                .iter()
                .zip(value.as_bytes().chunks_exact(2))
                .all(|(byte, pair)| {
                    let digits = b"0123456789abcdef";
                    pair == [
                        digits[usize::from(byte >> 4)],
                        digits[usize::from(byte & 15)],
                    ]
                })
    }
    raw.len() == RECORD
        && &raw[..4] == b"RPR1"
        && raw[4..8] == index.to_be_bytes()
        && raw[8..16] == repo.0.to_be_bytes()
        && raw[16..24] == repo.1.to_be_bytes()
        && raw[24..32] == db.0.to_be_bytes()
        && raw[32..40] == db.1.to_be_bytes()
        && matches!(raw[56], 1 | 2)
        && raw[109] == 2
        && raw[162] == 24
        && raw[163..167] == number.to_be_bytes()
        && (1..=192).contains(&branch.len())
        && raw[195..197] == (branch.len() as u16).to_be_bytes()
        && &raw[197..197 + branch.len()] == branch.as_bytes()
        && original != base
        && original != result
        && base != result
        && object(&raw[57..77], original)
        && object(&raw[167..187], base)
        && object(&raw[110..130], result)
}

impl Handoff {
    pub fn resolution_published(
        &self,
        f: &volume::Fence,
        row: &repo_facts::Pull,
        result: &str,
    ) -> Option<bool> {
        if self.anchor != f.slug || !self.pr_merge_commit() {
            return Some(false);
        }
        let hot = self.hot.as_ref()?;
        let (_, repo, db, _, _) = f.copy_binding()?;
        let dir = dir(&hot.side, "receipts")?;
        let list = names(&dir, 64)?;
        if list.len() % 2 != 0 {
            return None;
        }
        let mut matched = false;
        for i in 1..=list.len() / 2 {
            let published = format!("{i:04}.p");
            if !list.contains(&published) {
                continue;
            }
            let terminal = read_mode(&dir, &published, RECORD + 1, 0o400)?;
            let raw = terminal.strip_prefix(b"p")?;
            if !witness(
                raw,
                i as u32,
                repo,
                db,
                row.id.get(),
                &row.source,
                &row.src,
                &row.dst,
                result,
            ) {
                continue;
            }
            if matched || read_mode(&dir, &format!("{i:04}.i"), RECORD, 0o400)? != raw {
                return None;
            }
            matched = true;
        }
        if list != names(&dir, 64)? {
            return None;
        }
        Some(matched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_exact_repository_pull_and_all_three_revisions() {
        let mut raw = [0; RECORD];
        raw[..4].copy_from_slice(b"RPR1");
        raw[4..8].copy_from_slice(&5u32.to_be_bytes());
        for (i, n) in [10u64, 11, 12, 13].into_iter().enumerate() {
            raw[8 + 8 * i..16 + 8 * i].copy_from_slice(&n.to_be_bytes());
        }
        raw[56] = 2;
        raw[109] = 2;
        raw[162] = 24;
        raw[163..167].copy_from_slice(&7u32.to_be_bytes());
        raw[57..77].fill(0x1a);
        raw[110..130].fill(0x2b);
        raw[167..187].fill(0x3c);
        raw[196] = 5;
        raw[197..202].copy_from_slice(b"topic");
        let matches = |b: &[u8]| {
            witness(
                b,
                5,
                (10, 11),
                (12, 13),
                7,
                "topic",
                &"1a".repeat(20),
                &"3c".repeat(20),
                &"2b".repeat(20),
            )
        };
        assert!(matches(&raw));
        assert!(!matches(&raw[1..]));
        for index in [0, 5, 12, 22, 27, 39, 58, 112, 162, 165, 171, 196, 197] {
            raw[index] ^= 1;
            assert!(!matches(&raw));
            raw[index] ^= 1;
        }
    }
}
