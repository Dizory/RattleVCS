// SPDX-License-Identifier: MIT
//! Read-only patches and summaries for literal paths. Git is only a test oracle.
use super::{core_bool, hex, invalid, tree_rows, Flat, Index, Oid, Repo, CAP};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
};

type Version = (u32, Oid);
#[path = "../../../line_diff.rs"]
mod line_diff;
use line_diff::{edits, Line, COMPARISON_BUDGET};

mod path_filter;
mod show;
use path_filter::{PathFilter, Selector};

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
        let paths = PathFilter::parse(selection.paths)?;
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
                let path = Selector::parse(OsStr::new(revision))?;
                // A staged deletion may only have the path in the current HEAD.
                if self.diff_path_exists(&path, &entries)?
                    || (options.staged
                        && (self.head_has_file(path.path())?
                            || self.diff_head_has_tree(path.path())?))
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
        if options.separator.is_none() {
            for path in &paths.selectors {
                if !path.exists_in(&before) && !self.diff_path_exists(path, &entries)? {
                    return Err(invalid(
                        "Unknown diff revision or path. Use -- before paths",
                    ));
                }
            }
        }
        let mut names = BTreeSet::new();
        paths.extend_names(&entries, &mut names);
        paths.extend_names(&before, &mut names);
        paths.extend_names(&after, &mut names);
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

    fn diff_path_exists(&self, path: &Selector, entries: &Index) -> io::Result<bool> {
        if path.path().is_empty() || path.exists_in(entries) {
            return Ok(true);
        }
        match self.parent(path.path(), true) {
            Ok((dir, name)) if path.directory_only => {
                match fs::symlink_metadata(dir.path(&name)?) {
                    Ok(metadata) => Ok(metadata.is_dir()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                    Err(e) => Err(e),
                }
            }
            Ok((dir, name)) => dir.exists(&name),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn diff_head_has_tree(&self, path: &[u8]) -> io::Result<bool> {
        let Some(tip) = self.head()?.tip else {
            return Ok(false);
        };
        let (mut tree, _, _) = self.commit_object(&tip)?;
        for component in path.split(|&byte| byte == b'/') {
            let (kind, body) = self.get(&tree)?;
            if kind != b'T' {
                return Err(invalid("Tree points to non-tree object"));
            }
            let Some((_, _, child)) = tree_rows(&body)?
                .into_iter()
                .find(|(mode, name, _)| *mode == 0o40000 && name == component)
            else {
                return Ok(false);
            };
            tree = child;
        }
        Ok(true)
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
        let (nul, quote_high) = (self.nul, self.quote_high_bytes);
        super::index_work::write_path(self, path, nul, quote_high, false)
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
        for hunk in line_diff::hunks(lines) {
            writeln!(self, "{}", hunk.header())?;
            for &(op, line) in hunk.lines {
                self.write_all(&[op])?;
                self.write_all(line)?;
                if !line.ends_with(b"\n") {
                    self.write_all(b"\n\\ No newline at end of file\n")?;
                }
            }
        }
        Ok(())
    }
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
