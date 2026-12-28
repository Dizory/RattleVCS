// SPDX-License-Identifier: MIT
//! Myers produces one shortest edit script. Another optimal alignment can
//! leave an identical inserted line at a different location. Such a choice
//! is harmless for review, but it can duplicate text in a three-way merge.
use super::{line_diff::Line, Reason};
use std::collections::HashMap;

/// Check the uniqueness of matched line pairs, ignoring the order of '+' and
/// '-' operations within a replacement. For an optimal script with D deletions
/// and A additions every possible match (i,j) lies in i-D <= j <= i+A.
/// A second DP row suffices. Charge the whole band to the shared work limit.
pub(super) fn check(edits: &[Line<'_>], budget: &mut usize) -> Result<(), Reason> {
    let common = edits.iter().filter(|(op, _)| *op == b' ').count();
    if common == 0 {
        return Ok(());
    }
    let removed = edits.iter().filter(|(op, _)| *op == b'-').count();
    let added = edits.len() - common - removed;
    let width = removed + added + 1;
    let cost = (common + removed)
        .checked_mul(width)
        .ok_or(Reason::TooLarge)?;
    *budget = budget.checked_sub(cost).ok_or(Reason::TooLarge)?;

    let mut ids = HashMap::new();
    let mut old = Vec::with_capacity(common + removed);
    let mut new = Vec::with_capacity(common + added);
    for &(op, line) in edits {
        let next = ids.len();
        let id = *ids.entry(line).or_insert(next);
        if op != b'+' {
            old.push((id, (op == b' ').then_some(new.len())));
        }
        if op != b'-' {
            new.push(id);
        }
    }

    // Scores compare lexicographically. On a tie, remember if *any*
    // longest path uses a pair outside the selected alignment.
    let mut previous = vec![(0usize, false); width + 1];
    let mut current = previous.clone();
    for (row, (value, expected)) in old.into_iter().enumerate() {
        let i = row + 1;
        for j in i.saturating_sub(removed)..=new.len().min(i + added) {
            let k = j + removed - i;
            if j == 0 {
                current[k] = (0, false);
                continue;
            }
            let mut best = previous[k + 1];
            if k > 0 {
                best = best.max(current[k - 1]);
            }
            if value == new[j - 1] {
                let (length, other) = previous[k];
                best = best.max((length + 1, other || expected != Some(j - 1)));
            }
            current[k] = best;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    if previous[added] != (common, false) {
        return Err(Reason::Ambiguous);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merge::line_diff;
    // Independent exhaustive oracle for all alignments of short pairs.
    fn alignments(a: &[u8], b: &[u8]) -> (usize, usize) {
        let (mut longest, mut count) = (0, 1);
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                if x != y {
                    continue;
                }
                let (n, c) = alignments(&a[i + 1..], &b[j + 1..]);
                match (n + 1).cmp(&longest) {
                    std::cmp::Ordering::Greater => {
                        longest = n + 1;
                        count = c;
                    }
                    std::cmp::Ordering::Equal => count += c,
                    _ => (),
                }
            }
        }
        (longest, count)
    }
    #[test]
    fn band_matches_exhaustive_enumeration() {
        let samples: Vec<_> = (1u32..64)
            .map(|bits| format!("{bits:b}")[1..].as_bytes().to_owned())
            .collect();
        let lines = |a: &[u8]| a.iter().flat_map(|&x| [x, b'\n']).collect::<Vec<_>>();
        for a in &samples {
            for b in &samples {
                let (left, right) = (lines(a), lines(b));
                let script = line_diff::edits(&left, &right, &mut 10_000, true).unwrap();
                assert_eq!(
                    check(&script, &mut 10_000).is_ok(),
                    alignments(a, b).1 == 1,
                    "{a:?} {b:?}"
                );
            }
        }
    }
}
