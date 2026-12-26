// SPDX-License-Identifier: MIT
//! Read-only patches and summaries for exact paths. Git is only a test oracle.
use super::{core_bool, hex, index_paths, invalid, Flat, Index, Oid, Repo, CAP};
use std::{
    collections::{BTreeSet, HashMap},
    ffi::OsString,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
};

type Version = (u32, Oid);
type Line<'a> = (u8, &'a [u8]);
const CONTEXT: usize = 3;
const MAX_LINES: usize = 100_000;
const COMPARISON_BUDGET: usize = 2_000_000;

mod show;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Format {
    #[default]
    Patch,
    NameOnly,
    NameStatus,
    Numstat,
}

#[derive(Default)]
struct Options {
    staged: bool,
    format: Format,
    nul: bool,
    quiet: bool,
    exit_code: bool,
    operands: Vec<usize>,
    last_option: Option<usize>,
    separator: Option<usize>,
}

impl Options {
    fn parse(args: &[OsString]) -> io::Result<Self> {
        let mut options = Self::default();
        for (i, arg) in args.iter().enumerate() {
            if arg == "--" {
                options.separator = Some(i);
                break;
            }
            if !arg.as_bytes().starts_with(b"-") {
                options.operands.push(i);
                continue;
            }
            options.last_option = Some(i);
            let format = match arg.as_bytes() {
                b"--staged" | b"--cached" => {
                    options.staged = true;
                    continue;
                }
                b"-z" => {
                    options.nul = true;
                    continue;
                }
                b"--quiet" => {
                    options.quiet = true;
                    continue;
                }
                b"--exit-code" => {
                    options.exit_code = true;
                    continue;
                }
                b"--no-renames" => continue,
                b"--name-only" => Format::NameOnly,
                b"--name-status" => Format::NameStatus,
                b"--numstat" => Format::Numstat,
                _ => {
                    return Err(invalid(
                        "Unknown diff option. Use -- before paths beginning with '-'",
                    ));
                }
            };
            if options.format != Format::Patch && options.format != format {
                return Err(invalid("Choose only one diff summary format"));
            }
            options.format = format;
        }
        if options.nul && options.format == Format::Patch {
            return Err(invalid(
                "Diff -z requires --name-only, --name-status or --numstat",
            ));
        }
        Ok(options)
    }
}

struct Selection<'a> {
    before: Option<&'a str>,
    after: Option<&'a str>,
    paths: &'a [OsString],
}

// Buffer the result so a failed read cannot leave a partial diff on stdout.
struct DiffOutput {
    bytes: Vec<u8>,
    format: Format,
    nul: bool,
    quote_high_bytes: bool,
    budget: usize,
}

impl Write for DiffOutput {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > CAP - self.bytes.len() {
            return Err(invalid("Diff exceeds 16 MiB. Select fewer files"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Repo {
    pub fn diff(&self, args: &[OsString]) -> io::Result<(Vec<u8>, bool)> {
        let options = Options::parse(args)?;
        let selection = self.diff_selection(&options, args)?;
        let compare_commits = selection.after.is_some();
        if self.bare && !compare_commits {
            return Err(invalid("Bare repository diff requires two revisions"));
        }
        let mut out = DiffOutput::new(self, options.format, options.nul, options.quiet)?;
        let entries = if compare_commits {
            Index::new()
        } else {
            self.read_index()?
        };
        if options.separator.is_none() && !self.bare {
            for revision in [selection.before, selection.after].into_iter().flatten() {
                let path = revision.as_bytes();
                // A staged deletion may only have a file in the current HEAD.
                if self.diff_path_exists(path, &entries)?
                    || (options.staged && self.head_has_file(path)?)
                {
                    return Err(invalid(
                        "Ambiguous diff revision and path. Use REV -- or -- PATH",
                    ));
                }
            }
        }
        let before = match selection.before {
            Some(revision) => self.revision_files(revision)?,
            None if options.staged => self.committed_files(&self.head()?)?,
            None => Flat::new(),
        };
        let after = match selection.after {
            Some(revision) => self.revision_files(revision)?,
            None => Flat::new(),
        };
        let names: BTreeSet<&[u8]> = if selection.paths.is_empty() {
            entries
                .keys()
                .chain(before.keys())
                .chain(after.keys())
                .map(Vec::as_slice)
                .collect()
        } else {
            let names = index_paths(selection.paths)?;
            if options.separator.is_none() {
                for &path in &names {
                    if !before.contains_key(path) && !self.diff_path_exists(path, &entries)? {
                        return Err(invalid(
                            "Unknown diff revision or path. Use -- before exact paths",
                        ));
                    }
                }
            }
            names
        };
        let mut changed = false;
        for path in names {
            let index = entries.get(path).map(|e| (e.fields[6], e.oid));
            let old = if options.staged || selection.before.is_some() {
                before.get(path).copied()
            } else {
                index
            };
            let mut work = None;
            let new = if compare_commits {
                after.get(path).copied()
            } else if options.staged {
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
                // A path removed from the index stays deleted relative to HEAD,
                // even if an untracked file now exists at the same path.
                None
            };
            changed |= out.change(self, path, old, new, work, options.quiet)?;
        }
        Ok((out.bytes, changed && (options.quiet || options.exit_code)))
    }

    fn diff_selection<'a>(
        &self,
        options: &Options,
        args: &'a [OsString],
    ) -> io::Result<Selection<'a>> {
        let count = if options.separator.is_some() || self.bare {
            options.operands.len()
        } else {
            let mut count = 0;
            for &i in options.operands.iter().take(2) {
                let Some(word) = args[i].to_str() else { break };
                if !self.revision_candidate(word)? {
                    break;
                }
                count += 1;
            }
            count
        };
        let limit = if options.staged { 1 } else { 2 };
        if count > limit {
            return Err(invalid(
                "Diff accepts up to two revisions and --staged accepts one",
            ));
        }
        let paths = if let Some(separator) = options.separator {
            &args[separator + 1..]
        } else if let Some(&i) = options.operands.get(count) {
            if count == 2 || options.last_option.is_some_and(|flag| flag > i) {
                return Err(invalid(
                    "Put diff options before paths and use -- with two revisions and paths",
                ));
            }
            &args[i..]
        } else {
            &[]
        };
        let mut revisions = options.operands[..count].iter().map(|&i| {
            args[i]
                .to_str()
                .ok_or_else(|| invalid("Expected a UTF-8 diff revision"))
        });
        Ok(Selection {
            before: revisions.next().transpose()?,
            after: revisions.next().transpose()?,
            paths,
        })
    }

    fn diff_path_exists(&self, path: &[u8], entries: &Index) -> io::Result<bool> {
        if entries.contains_key(path) {
            return Ok(true);
        }
        match self.parent(path, true) {
            Ok((dir, name)) => dir.exists(&name),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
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

impl DiffOutput {
    fn new(repo: &Repo, format: Format, nul: bool, quiet: bool) -> io::Result<Self> {
        let quote_high_bytes = if format != Format::Patch && !nul && !quiet {
            core_bool(&repo.config, "quotepath", true)?
        } else {
            true
        };
        Ok(Self {
            bytes: Vec::new(),
            format,
            nul,
            quote_high_bytes,
            budget: COMPARISON_BUDGET,
        })
    }

    fn change(
        &mut self,
        repo: &Repo,
        path: &[u8],
        old: Option<Version>,
        new: Option<Version>,
        work: Option<Vec<u8>>,
        quiet: bool,
    ) -> io::Result<bool> {
        if old == new {
            return Ok(false);
        }
        let before = repo.diff_blob(old)?;
        let after = match work {
            Some(data) => data,
            None => repo.diff_blob(new)?,
        };
        if quiet {
            return Ok(true);
        }
        match self.format {
            Format::Patch => self.file(path, old, new, &before, &after)?,
            Format::NameOnly => self.path(path)?,
            Format::NameStatus => {
                let status = match (old, new) {
                    (None, _) => b'A',
                    (_, None) => b'D',
                    _ => b'M',
                };
                self.write_all(&[status, if self.nul { 0 } else { b'\t' }])?;
                self.path(path)?;
            }
            Format::Numstat => {
                self.numstat(&before, &after)?;
                self.path(path)?;
            }
        }
        Ok(true)
    }

    fn path(&mut self, path: &[u8]) -> io::Result<()> {
        if self.nul {
            self.write_all(path)?;
            return self.write_all(b"\0");
        }
        if path.iter().all(|&b| {
            b >= 32 && b != 127 && b != b'"' && b != b'\\' && (b < 128 || !self.quote_high_bytes)
        }) {
            self.write_all(path)?;
            return self.write_all(b"\n");
        }
        self.write_all(b"\"")?;
        for &byte in path {
            match byte {
                b'"' => self.write_all(b"\\\"")?,
                b'\\' => self.write_all(b"\\\\")?,
                7 => self.write_all(b"\\a")?,
                8 => self.write_all(b"\\b")?,
                b'\t' => self.write_all(b"\\t")?,
                b'\n' => self.write_all(b"\\n")?,
                11 => self.write_all(b"\\v")?,
                12 => self.write_all(b"\\f")?,
                b'\r' => self.write_all(b"\\r")?,
                32..=126 => self.write_all(&[byte])?,
                128..=255 if !self.quote_high_bytes => self.write_all(&[byte])?,
                _ => write!(self, "\\{byte:03o}")?,
            }
        }
        self.write_all(b"\"\n")
    }

    fn numstat(&mut self, before: &[u8], after: &[u8]) -> io::Result<()> {
        if before.contains(&0) || after.contains(&0) {
            return self.write_all(b"-\t-\t");
        }
        if before == after {
            return self.write_all(b"0\t0\t");
        }
        let lines = edits(before, after, &mut self.budget, true)?;
        let additions = lines.iter().filter(|&&(op, _)| op == b'+').count();
        let deletions = lines.iter().filter(|&&(op, _)| op == b'-').count();
        write!(self, "{additions}\t{deletions}\t")
    }

    fn file(
        &mut self,
        path: &[u8],
        old: Option<Version>,
        new: Option<Version>,
        before: &[u8],
        after: &[u8],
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
        let lines = edits(before, after, &mut self.budget, false)?;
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

fn edits<'a>(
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
                let changes = edits(a, b, &mut 1000, true).unwrap();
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
        let before = b"A\nb\nc\nd\nZ";
        let after = b"A\nx\nc\ny\nZ";
        let actions = edits(before, after, &mut 1, false).unwrap();
        assert_eq!(actions.iter().map(|v| v.0).collect::<Vec<_>>(), b" ---+++ ");
        assert_eq!(actions.last().unwrap().1, b"Z");
        assert!(edits(before, after, &mut 1, true).is_err());
    }
}
