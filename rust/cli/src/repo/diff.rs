// SPDX-License-Identifier: MIT
//! Read-only unified diffs for exact paths. Git is only used as a test oracle.
use super::{hex, index_paths, invalid, Flat, Oid, Repo, CAP};
use std::{
    collections::{BTreeSet, HashMap},
    ffi::OsString,
    io::{self, Write},
};

type Version = (u32, Oid);
type Line<'a> = (u8, &'a [u8]);
const CONTEXT: usize = 3;
const MAX_LINES: usize = 100_000;

// Keep the full patch until all objects and paths have been validated. A failed
// read must not leave a valid-looking partial patch on stdout.
#[derive(Default)]
struct Patch(Vec<u8>);

impl Write for Patch {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > CAP - self.0.len() {
            return Err(invalid("Diff exceeds 16 MiB. Select fewer files"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Repo {
    pub fn diff(&self, staged: bool, paths: &[OsString]) -> io::Result<Vec<u8>> {
        if self.bare {
            return Err(invalid("No working tree for bare repository"));
        }
        let entries = self.read_index()?;
        let head = if staged {
            self.committed_files(&self.head()?)?
        } else {
            Flat::new()
        };
        let names: BTreeSet<&[u8]> = if paths.is_empty() {
            entries
                .keys()
                .chain(head.keys())
                .map(Vec::as_slice)
                .collect()
        } else {
            index_paths(paths)?
        };
        let mut patch = Patch::default();
        let mut budget = 2_000_000;
        for path in names {
            let index = entries.get(path).map(|e| (e.fields[6], e.oid));
            let old = if staged {
                head.get(path).copied()
            } else {
                index
            };
            let mut work = None;
            let new = if staged {
                index
            } else if let Some((mode, _)) = index {
                match self.workdata(path, Some(mode)) {
                    Ok((meta, data)) => {
                        let oid = self.put(b'B', &data, false)?;
                        work = Some(data);
                        Some((meta[6], oid))
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::IsADirectory
                        ) =>
                    {
                        None
                    }
                    Err(e) => return Err(e),
                }
            } else {
                continue; // An untracked file is not part of a working tree diff.
            };
            if old == new {
                continue;
            }
            let before = self.diff_blob(old)?;
            let after = match work {
                Some(data) => data,
                None => self.diff_blob(new)?,
            };
            patch.file(path, old, new, &before, &after, &mut budget)?;
        }
        Ok(patch.0)
    }

    fn diff_blob(&self, entry: Option<Version>) -> io::Result<Vec<u8>> {
        let Some((_, id)) = entry else {
            return Ok(Vec::new());
        };
        let (kind, bytes) = self.get(&id)?;
        if kind != b'B' {
            return Err(invalid("Expected a blob for diff"));
        }
        Ok(bytes)
    }
}

fn label(side: char, path: &[u8]) -> String {
    // Keep ordinary Unicode readable. Git accepts C-style quoting for unusual
    // names, including non-UTF-8 bytes and whitespace at either end.
    if let Ok(name) = std::str::from_utf8(path) {
        if !name.chars().any(char::is_control) {
            if name
                .chars()
                .any(|c| c.is_whitespace() || c == '"' || c == '\\')
            {
                let escaped = name.replace('\\', "\\\\").replace('"', "\\\"");
                return format!("\"{side}/{escaped}\"");
            }
            return format!("{side}/{name}");
        }
    }
    let mut name = format!("\"{side}/");
    for &byte in path {
        match byte {
            b'"' | b'\\' => {
                name.push('\\');
                name.push(byte as char);
            }
            32..=126 => name.push(byte as char),
            _ => name.push_str(&format!("\\{byte:03o}")),
        }
    }
    name.push('"');
    name
}

impl Patch {
    fn file(
        &mut self,
        path: &[u8],
        old: Option<Version>,
        new: Option<Version>,
        before: &[u8],
        after: &[u8],
        budget: &mut usize,
    ) -> io::Result<()> {
        let a = label('a', path);
        let b = label('b', path);
        writeln!(self, "diff --git {a} {b}")?;
        let (left, from) = old.unwrap_or_default();
        let (right, to) = new.unwrap_or_default();
        match (left, right) {
            (0, _) => writeln!(self, "new file mode {right:o}")?,
            (_, 0) => writeln!(self, "deleted file mode {left:o}")?,
            _ if left != right => writeln!(self, "old mode {left:o}\nnew mode {right:o}")?,
            _ => {}
        }
        if from == to {
            return Ok(());
        }
        write!(self, "index {}..{}", hex(&from), hex(&to))?;
        if left == right {
            write!(self, " {left:o}")?;
        }
        writeln!(self)?;
        if before == after {
            return Ok(()); // An added or deleted empty file only needs the header.
        }
        let a = if old.is_some() { &a } else { "/dev/null" };
        let b = if new.is_some() { &b } else { "/dev/null" };
        if before.contains(&0) || after.contains(&0) {
            return writeln!(self, "Binary files {a} and {b} differ");
        }
        let lines = edits(before, after, budget)?;
        writeln!(self, "--- {a}\n+++ {b}")?;
        self.hunks(&lines)
    }

    fn hunks(&mut self, lines: &[Line<'_>]) -> io::Result<()> {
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
            writeln!(self, "@@ -{} +{} @@", range(old, n), range(new, m))?;
            for &(op, line) in hunk {
                self.write_all(&[op])?;
                self.write_all(line)?;
                if !line.ends_with(b"\n") {
                    self.write_all(b"\n\\ No newline at end of file\n")?;
                }
            }
            old += n;
            new += m;
            cursor = end;
        }
        Ok(())
    }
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

fn edits<'a>(before: &'a [u8], after: &'a [u8], budget: &mut usize) -> io::Result<Vec<Line<'a>>> {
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
    if let Some(changes) = shortest_changes(x, y, budget) {
        result.extend(changes);
    } else {
        // With no common lines or an exhausted search budget, the changed
        // span is still emitted in full, so the patch remains applicable.
        result.extend(x.iter().map(|&line| (b'-', line)));
        result.extend(y.iter().map(|&line| (b'+', line)));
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
) -> Option<Vec<Line<'a>>> {
    if x.is_empty() || y.is_empty() || *budget == 0 {
        return None;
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
        return None;
    }

    let mut trace = vec![vec![0usize]];
    for d in 1..=x.len() + y.len() {
        let previous = &trace[d - 1];
        let mut row = Vec::with_capacity(d + 1);
        for k in 0..=d {
            *budget = budget.checked_sub(1)?;
            let del = usize::from(delete_step(previous, k));
            let mut i = previous[k - del] + del;
            let mut j = (i - k) + (d - k);
            while i < x.len() && j < y.len() && left[i] == right[j] {
                *budget = budget.checked_sub(1)?;
                i += 1;
                j += 1;
            }
            if i == x.len() && j == y.len() {
                return Some(backtrack(&trace, k, x, y));
            }
            row.push(i);
        }
        trace.push(row);
    }
    None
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_repeated_lines_round_trip_with_minimal_edit_counts() {
        // All pairs of binary words up to six lines. Compare against an
        // independent quadratic dynamic program on these tiny inputs.
        let words: Vec<Vec<u8>> = (1u32..128)
            .map(|bits| {
                (0..bits.ilog2())
                    .flat_map(|i| [b'a' + ((bits >> i) & 1) as u8, b'\n'])
                    .collect()
            })
            .collect();
        for a in &words {
            for b in &words {
                let mut cost: Vec<usize> = (0..=b.len() / 2).collect();
                for (i, x) in a.chunks(2).enumerate() {
                    let mut diag = cost[0];
                    cost[0] = i + 1;
                    for (j, y) in b.chunks(2).enumerate() {
                        let best = if x == y {
                            diag
                        } else {
                            1 + cost[j].min(cost[j + 1])
                        };
                        diag = cost[j + 1];
                        cost[j + 1] = best;
                    }
                }
                let changes = edits(a, b, &mut 1000).unwrap();
                let without = |skip| {
                    changes
                        .iter()
                        .filter(|(op, _)| *op != skip)
                        .flat_map(|(_, line)| line.iter().copied())
                        .collect::<Vec<_>>()
                };
                assert_eq!(without(b'+'), *a);
                assert_eq!(without(b'-'), *b);
                assert_eq!(
                    changes.iter().filter(|(op, _)| *op != b' ').count(),
                    *cost.last().unwrap()
                );
            }
        }
    }

    #[test]
    fn budget_exhaustion_preserves_all_bytes_and_context() {
        let actions = edits(b"A\nb\nc\nd\nZ", b"A\nx\nc\ny\nZ", &mut 1).unwrap();
        assert_eq!(actions.iter().map(|v| v.0).collect::<Vec<_>>(), b" ---+++ ");
        assert_eq!(actions.last().unwrap().1, b"Z");
    }
}
