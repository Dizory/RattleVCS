// SPDX-License-Identifier: MIT
//! Bounded line comparison shared by the standalone CLI and the HTML view.
//! All offsets refer to original bytes. Presentation is the caller's job.
use std::{collections::HashMap, io};

pub type Line<'a> = (u8, &'a [u8]);
const CONTEXT: usize = 3;
const MAX_LINES: usize = 100_000;
pub const COMPARISON_BUDGET: usize = 2_000_000;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub struct Hunk<'a, 'b> {
    /// Lines consumed before this hunk, on each side.
    pub old: usize,
    pub new: usize,
    pub removed_span: usize,
    pub added_span: usize,
    pub lines: &'b [Line<'a>],
}

impl Hunk<'_, '_> {
    pub fn header(&self) -> String {
        format!(
            "@@ -{} +{} @@",
            range(self.old, self.removed_span),
            range(self.new, self.added_span)
        )
    }
}

pub fn hunks<'a, 'b>(lines: &'b [Line<'a>]) -> Vec<Hunk<'a, 'b>> {
    let mut result = Vec::new();
    let mut changes = lines
        .iter()
        .enumerate()
        .filter_map(|(i, &(op, _))| (op != b' ').then_some(i))
        .peekable();
    let (mut cursor, mut old, mut new) = (0, 0, 0);
    while let Some(first) = changes.next() {
        let start = first.saturating_sub(CONTEXT);
        let mut end = first + CONTEXT + 1;
        while let Some(&next) = changes.peek() {
            if next > end + CONTEXT {
                break;
            }
            changes.next();
            end = next + CONTEXT + 1;
        }
        end = end.min(lines.len());
        old += start - cursor;
        new += start - cursor;
        let hunk = &lines[start..end];
        let n = hunk.iter().filter(|(op, _)| *op != b'+').count();
        let m = hunk.iter().filter(|(op, _)| *op != b'-').count();
        result.push(Hunk {
            old,
            new,
            removed_span: n,
            added_span: m,
            lines: hunk,
        });
        old += n;
        new += m;
        cursor = end;
    }
    result
}

fn range(before: usize, count: usize) -> String {
    match count {
        0 => format!("{before},0"),
        1 => (before + 1).to_string(),
        _ => format!("{},{count}", before + 1),
    }
}

fn split(data: &[u8]) -> io::Result<Vec<&[u8]>> {
    let lines: Vec<_> = data
        .split_inclusive(|&b| b == b'\n')
        .take(MAX_LINES + 1)
        .collect();
    if lines.len() > MAX_LINES {
        return Err(invalid("Diff exceeds 100000 lines per file"));
    }
    Ok(lines)
}

pub fn edits<'a>(
    before: &'a [u8],
    after: &'a [u8],
    budget: &mut usize,
    exact: bool,
) -> io::Result<Vec<Line<'a>>> {
    let a = split(before)?;
    let b = split(after)?;
    let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[start..]
        .iter()
        .rev()
        .zip(b[start..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mut result = Vec::with_capacity(a.len() + b.len());
    result.extend(a[..start].iter().map(|&line| (b' ', line)));
    let x = &a[start..a.len() - suffix];
    let y = &b[start..b.len() - suffix];
    match shortest_changes(x, y, budget) {
        Ok(Some(changes)) => result.extend(changes),
        Err(()) if exact => {
            return Err(invalid(
                "Diff exceeds line comparison budget. Select fewer files",
            ))
        }
        Ok(None) | Err(()) => {
            // The patch remains applicable if the search budget runs out.
            result.extend(x.iter().map(|&line| (b'-', line)));
            result.extend(y.iter().map(|&line| (b'+', line)));
        }
    }
    result.extend(a[a.len() - suffix..].iter().map(|&line| (b' ', line)));
    Ok(result)
}

// Myers' shortest edit path. After d edits, row[k] is the furthest x
// reachable using k deletions and d-k insertions. The common prefix was
// already consumed, so the first row starts at (0, 0).
fn shortest_changes<'a>(
    x: &[&'a [u8]],
    y: &[&'a [u8]],
    budget: &mut usize,
) -> Result<Option<Vec<Line<'a>>>, ()> {
    if x.is_empty() || y.is_empty() {
        return Ok(None);
    }
    // Intern whole lines once to avoid comparing long strings at each step.
    let mut ids = HashMap::new();
    let mut id = |line: &&'a [u8]| {
        let next = ids.len();
        *ids.entry(*line).or_insert(next)
    };
    let left: Vec<_> = x.iter().map(&mut id).collect();
    let n = ids.len();
    let right: Vec<_> = y
        .iter()
        .map(|line| ids.get(line).copied().unwrap_or(n))
        .collect();
    if right.iter().all(|&id| id == n) {
        return Ok(None);
    }

    let mut trace = vec![vec![0usize]];
    for d in 1..=x.len() + y.len() {
        let previous = &trace[d - 1];
        let mut row = Vec::with_capacity(d + 1);
        for k in 0..=d {
            *budget = budget.checked_sub(1).ok_or(())?;
            let del = usize::from(delete_step(previous, k));
            let mut i = previous[k - del] + del;
            let mut j = (i - k) + (d - k);
            while i < x.len() && j < y.len() && left[i] == right[j] {
                *budget = budget.checked_sub(1).ok_or(())?;
                i += 1;
                j += 1;
            }
            if i == x.len() && j == y.len() {
                return Ok(Some(backtrack(&trace, k, x, y)));
            }
            row.push(i);
        }
        trace.push(row);
    }
    Err(())
}

fn delete_step(previous: &[usize], k: usize) -> bool {
    k != 0 && (k == previous.len() || previous[k - 1] >= previous[k])
}

fn backtrack<'a>(
    trace: &[Vec<usize>],
    mut k: usize,
    x: &[&'a [u8]],
    y: &[&'a [u8]],
) -> Vec<Line<'a>> {
    let mut steps = Vec::new();
    let mut i = x.len();
    for (d, previous) in trace.iter().enumerate().rev() {
        let delete = delete_step(previous, k);
        k -= usize::from(delete);
        let start = previous[k];
        while i > start + usize::from(delete) {
            i -= 1;
            steps.push((b' ', x[i]));
        }
        if delete {
            steps.push((b'-', x[start]));
        } else {
            let j = (start - k) + (d - k);
            steps.push((b'+', y[j]));
        }
        i = start;
    }
    steps.reverse();
    steps
}
