// SPDX-License-Identifier: MIT
use super::line_diff::Line;
use std::ops::Range;

pub(super) const BUDGET: usize = 2_000_000;
const MAX_LINE_CELLS: usize = 4_096;
const MAX_CHAR_CELLS: usize = 32_768;
const SAMPLE: usize = 48;

type Pair = (Option<usize>, Option<usize>);
type Highlight = (Range<usize>, Range<usize>);

fn spend(budget: &mut usize, work: usize) -> bool {
    let Some(left) = budget.checked_sub(work) else {
        return false;
    };
    *budget = left;
    true
}

pub(super) fn pairs(lines: &[Line<'_>], budget: &mut usize) -> Vec<Pair> {
    let mut result = Vec::with_capacity(lines.len());
    let mut old = Vec::new();
    let mut new = Vec::new();
    for (index, &(op, _)) in lines.iter().enumerate() {
        match op {
            b'-' => old.push(index),
            b'+' => new.push(index),
            _ => {
                align_block(lines, &old, &new, budget, &mut result);
                old.clear();
                new.clear();
                result.push((Some(index), Some(index)));
            }
        }
    }
    align_block(lines, &old, &new, budget, &mut result);
    result
}

fn align_block(
    lines: &[Line<'_>],
    old: &[usize],
    new: &[usize],
    budget: &mut usize,
    result: &mut Vec<Pair>,
) {
    let cols = new.len() + 1;
    let cells = (old.len() + 1).saturating_mul(cols);
    if old.is_empty()
        || new.is_empty()
        || cells > MAX_LINE_CELLS
        || !spend(budget, cells + (old.len() + new.len()) * (16 * SAMPLE))
    {
        positional(old, new, result);
        return;
    }

    let old_text: Vec<_> = old.iter().map(|&i| Sample::new(lines[i].1)).collect();
    let new_text: Vec<_> = new.iter().map(|&i| Sample::new(lines[i].1)).collect();
    let old_grams: usize = old_text.iter().map(|sample| sample.grams.len()).sum();
    let new_grams: usize = new_text.iter().map(|sample| sample.grams.len()).sum();
    if !spend(budget, old_grams * new.len() + new_grams * old.len()) {
        positional(old, new, result);
        return;
    }
    let mut scores = vec![0u32; cells];
    let mut match_here = vec![false; cells];
    // Maximize total similarity subject to preserving order on both sides.
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            let k = i * cols + j;
            let x = &old_text[i];
            let y = &new_text[j];
            let gap = scores[k + cols].max(scores[k + 1]);
            let similarity = x.similarity(y);
            let matched = scores[k + cols + 1] + similarity;
            match_here[k] = similarity != 0 && matched >= gap;
            scores[k] = if match_here[k] { matched } else { gap };
        }
    }
    let (mut i, mut j) = (0, 0);
    let (mut old_start, mut new_start) = (0, 0);
    while i < old.len() && j < new.len() {
        let k = i * cols + j;
        if match_here[k] {
            // Similar lines are anchors. Pair completely rewritten lines
            // between anchors instead of displaying two runs of empty cells.
            positional(&old[old_start..i], &new[new_start..j], result);
            result.push((Some(old[i]), Some(new[j])));
            i += 1;
            j += 1;
            (old_start, new_start) = (i, j);
        } else if scores[k + cols] >= scores[k + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    positional(&old[old_start..], &new[new_start..], result);
}

fn positional(old: &[usize], new: &[usize], result: &mut Vec<Pair>) {
    result
        .extend((0..old.len().max(new.len())).map(|i| (old.get(i).copied(), new.get(i).copied())));
}

struct Sample {
    grams: Vec<u16>,
    first: Option<u8>,
    last: Option<u8>,
}

pub(super) fn highlights(before: &str, after: &str, budget: &mut usize) -> Vec<Highlight> {
    let bytes = before.len().saturating_add(after.len());
    if bytes == 0 || !spend(budget, bytes.saturating_mul(4)) {
        return Vec::new();
    }
    let (mut prefix, mut shared) = (0, 0);
    for (a, b) in before.chars().zip(after.chars()) {
        if a != b {
            break;
        }
        prefix += a.len_utf8();
        shared += 1;
    }
    let mut suffix = 0;
    for (a, b) in before[prefix..]
        .chars()
        .rev()
        .zip(after[prefix..].chars().rev())
    {
        if a != b {
            break;
        }
        suffix += a.len_utf8();
        shared += 1;
    }
    let old_end = before.len() - suffix;
    let new_end = after.len() - suffix;
    let old = &before[prefix..old_end];
    let new = &after[prefix..new_end];
    if old.is_empty() && new.is_empty() {
        return Vec::new();
    }
    let (old_len, new_len) = (old.chars().count(), new.chars().count());
    let related = |common: usize| {
        let longest = shared + old_len.max(new_len);
        common * 3 >= longest && (common >= 2 || (shared > 0 && longest <= 3))
    };
    let cols = new_len + 1;
    let cells = (old_len + 1).saturating_mul(cols);
    if old.is_empty() || new.is_empty() || cells > MAX_CHAR_CELLS || !spend(budget, cells) {
        return related(shared)
            .then_some((prefix..old_end, prefix..new_end))
            .into_iter()
            .collect();
    }

    let a: Vec<_> = old.char_indices().collect();
    let b: Vec<_> = new.char_indices().collect();
    let mut common = vec![0u16; cells];
    for i in (0..old_len).rev() {
        for j in (0..new_len).rev() {
            let k = i * cols + j;
            common[k] = if a[i].1 == b[j].1 {
                1 + common[k + cols + 1]
            } else {
                common[k + cols].max(common[k + 1])
            };
        }
    }
    if !related(shared + usize::from(common[0])) {
        return Vec::new();
    }

    let mut result = Vec::new();
    let (mut i, mut j) = (0, 0);
    let (mut old_start, mut new_start) = (prefix, prefix);
    while i < old_len && j < new_len {
        if a[i].1 == b[j].1 {
            let (old_match, new_match) = (prefix + a[i].0, prefix + b[j].0);
            if old_start != old_match || new_start != new_match {
                result.push((old_start..old_match, new_start..new_match));
            }
            old_start = old_match + a[i].1.len_utf8();
            new_start = new_match + b[j].1.len_utf8();
            i += 1;
            j += 1;
        } else if common[(i + 1) * cols + j] >= common[i * cols + j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    if old_start != old_end || new_start != new_end {
        result.push((old_start..old_end, new_start..new_end));
    }
    result
}

impl Sample {
    fn new(line: &[u8]) -> Self {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let mut sample = Self {
            grams: Vec::new(),
            first: None,
            last: None,
        };
        // Keep both ends of a long line without reading its whole body for each block.
        let head = line.len().min(2 * SAMPLE);
        let (head, tail) = if head < line.len() {
            (&line[..SAMPLE], &line[line.len() - SAMPLE..])
        } else {
            (line, &[][..])
        };
        for part in [head, tail] {
            let mut previous = None;
            for byte in part.iter().copied().filter(|b| !matches!(b, b' ' | b'\t')) {
                sample.first.get_or_insert(byte);
                sample.last = Some(byte);
                if let Some(previous) = previous {
                    sample.grams.push(u16::from_be_bytes([previous, byte]));
                }
                previous = Some(byte);
            }
        }
        sample.grams.sort_unstable();
        sample
    }

    fn similarity(&self, other: &Self) -> u32 {
        let (mut i, mut j, mut shared) = (0, 0, 0);
        while let (Some(a), Some(b)) = (self.grams.get(i), other.grams.get(j)) {
            use std::cmp::Ordering::*;
            match a.cmp(b) {
                Less => i += 1,
                Greater => j += 1,
                Equal => {
                    shared += 1;
                    i += 1;
                    j += 1;
                }
            }
        }
        let total = self.grams.len() + other.grams.len();
        if total == 0 {
            return u32::from(self.first == other.first) * 100;
        }
        if total <= 4 && shared == 0 {
            return u32::from(
                self.first.is_some() && (self.first == other.first || self.last == other.last),
            ) * 20;
        }
        let score = (200 * shared / total) as u32;
        if score >= 35 { score } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_complete_rewrites_between_anchors() {
        let lines: &[Line<'_>] = &[
            (b'-', b"prepare(1);"),
            (b'-', b"cat"),
            (b'-', b"cleanup(1);"),
            (b'+', b"prepare(2);"),
            (b'+', b"dog"),
            (b'+', b"cleanup(2);"),
        ];
        assert_eq!(
            pairs(lines, &mut { BUDGET }),
            vec![(Some(0), Some(3)), (Some(1), Some(4)), (Some(2), Some(5))]
        );
    }

    #[test]
    fn aligns_changed_lines_around_insertions_and_context() {
        let lines: &[Line<'_>] = &[
            (b' ', b"context\n"),
            (b'+', b"unrelated();\n"),
            (b'-', b"let alpha = 1;\n"),
            (b'+', b"let alpha = 3;\n"),
            (b'-', b"let beta = 2;\n"),
            (b'+', b"let beta = 4;\n"),
            (b' ', b"context\n"),
        ];
        assert_eq!(
            pairs(lines, &mut { BUDGET }),
            vec![
                (Some(0), Some(0)),
                (None, Some(1)),
                (Some(2), Some(3)),
                (Some(4), Some(5)),
                (Some(6), Some(6)),
            ]
        );
    }

    #[test]
    fn aligns_changed_lines_around_removals() {
        let lines: &[Line<'_>] = &[
            (b'-', b"prepare();"),
            (b'+', b"prepare(1);"),
            (b'-', b"an old line"),
            (b'-', b"cleanup();"),
            (b'+', b"cleanup(1);"),
        ];
        assert_eq!(
            pairs(lines, &mut { BUDGET }),
            vec![(Some(0), Some(1)), (Some(2), None), (Some(3), Some(4)),]
        );
    }

    #[test]
    fn preserves_every_line_for_all_operation_orders_and_budgets() {
        let ops = [b'-', b'+', b' '];
        for mut pattern in 0..3_usize.pow(6) {
            let lines = ["ab", "abc", "de", "dfe", "ghi", "jkl"].map(|s| {
                let op = ops[pattern % ops.len()];
                pattern /= ops.len();
                (op, s.as_bytes())
            });
            let old = lines
                .iter()
                .enumerate()
                .filter_map(|(i, line)| (line.0 != b'+').then_some(i))
                .collect::<Vec<_>>();
            let new = lines
                .iter()
                .enumerate()
                .filter_map(|(i, line)| (line.0 != b'-').then_some(i))
                .collect::<Vec<_>>();
            for mut budget in [0, 100, BUDGET] {
                let rows = pairs(&lines, &mut budget);
                assert_eq!(rows.iter().filter_map(|row| row.0).collect::<Vec<_>>(), old);
                assert_eq!(rows.iter().filter_map(|row| row.1).collect::<Vec<_>>(), new);
                assert!(
                    rows.iter()
                        .all(|&(left, right)| left.is_some() || right.is_some())
                );
            }
        }
    }

    #[test]
    fn falls_back_on_large_blocks_without_spending_comparison_budget() {
        let lines: Vec<Line<'_>> = (0..1000)
            .flat_map(|_| [(b'-', &b"old"[..]), (b'+', &b"new"[..])])
            .collect();
        let mut budget = BUDGET;
        let rows = pairs(&lines, &mut budget);
        assert_eq!(rows.len(), 1000);
        assert_eq!(rows[999], (Some(1998), Some(1999)));
        assert_eq!(budget, BUDGET);
    }

    #[test]
    fn highlights_multiple_unicode_changes_without_including_cr() {
        let before = "let α = 🚀; width = 8;\r";
        let after = "let α = 🌍; width = 12;\r";
        let fragments: Vec<_> = highlights(before, after, &mut { BUDGET })
            .into_iter()
            .map(|(old, new)| (&before[old], &after[new]))
            .collect();
        assert_eq!(fragments, vec![("🚀", "🌍"), ("8", "12")]);
    }

    #[test]
    fn handles_empty_ranges_and_unrelated_text() {
        assert_eq!(
            highlights("abc", "abéc", &mut { BUDGET }),
            vec![(2..2, 2..4)]
        );
        assert_eq!(
            highlights("abéc", "abc", &mut { BUDGET }),
            vec![(2..4, 2..2)]
        );
        assert!(highlights("abc", "XYZ", &mut { BUDGET }).is_empty());
        assert!(highlights("one", "two", &mut { BUDGET }).is_empty());
        assert!(highlights("abc", "abc", &mut { BUDGET }).is_empty());
        assert!(highlights("abc", "abéc", &mut 0).is_empty());
    }
}
