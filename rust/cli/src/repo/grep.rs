// SPDX-License-Identifier: MIT
use super::{
    core_bool,
    index_work::{directory_paths, selects, write_path_name, Selection},
    invalid, safe_path, tree_rows, Oid, Repo, CAP,
};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Write},
    ops::Bound::{Included, Unbounded},
    os::unix::ffi::OsStrExt,
};

const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_TREE_ENTRIES: usize = 100_000;
const MAX_PATTERN_BYTES: usize = 64 * 1024;
const BINARY_SAMPLE_BYTES: usize = 8000;

#[derive(Clone, Copy)]
enum Source<'a> {
    Worktree,
    Index,
    Revision(&'a str),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Format {
    #[default]
    Lines,
    Names,
    Count,
    Quiet,
}

struct Options<'a> {
    source: Source<'a>,
    format: Format,
    line_numbers: bool,
    nul: bool,
    pattern: &'a [u8],
    paths: &'a [OsString],
}

impl<'a> Options<'a> {
    fn parse(mut args: &'a [OsString]) -> io::Result<Self> {
        let mut cached = false;
        let mut format = Format::Lines;
        let mut line_numbers = false;
        let mut nul = false;
        let mut pattern = None;
        while let Some((arg, rest)) = args.split_first() {
            match arg.as_bytes() {
                b"--cached" => cached = true,
                b"--fixed-strings" => {}
                b"--line-number" => line_numbers = true,
                b"--null" => nul = true,
                b"--files-with-matches" => set_format(&mut format, Format::Names)?,
                b"--count" => set_format(&mut format, Format::Count)?,
                b"--quiet" => set_format(&mut format, Format::Quiet)?,
                b"-e" => {
                    let (value, rest) = rest
                        .split_first()
                        .ok_or_else(|| invalid("Expected a grep pattern after -e"))?;
                    if pattern.replace(value.as_bytes()).is_some() {
                        return Err(invalid("Expected one fixed grep pattern"));
                    }
                    args = rest;
                    continue;
                }
                b"--" => break,
                [b'-', first, flags @ ..] if *first != b'-' => {
                    for flag in std::iter::once(first).chain(flags) {
                        match flag {
                            b'F' | b'I' => {}
                            b'n' => line_numbers = true,
                            b'z' => nul = true,
                            b'l' => set_format(&mut format, Format::Names)?,
                            b'c' => set_format(&mut format, Format::Count)?,
                            b'q' => set_format(&mut format, Format::Quiet)?,
                            _ => return Err(invalid("Unknown grep option")),
                        }
                    }
                }
                flag if flag.starts_with(b"--") => return Err(invalid("Unknown grep option")),
                _ => break,
            }
            args = rest;
        }

        let pattern = match pattern {
            Some(pattern) => pattern,
            None => {
                let pattern_after_separator = args.first().is_some_and(|arg| arg == "--");
                if pattern_after_separator {
                    args = &args[1..];
                }
                let (pattern, rest) = args
                    .split_first()
                    .ok_or_else(|| invalid("Expected one fixed grep pattern"))?;
                args = rest;
                pattern.as_bytes()
            }
        };
        if pattern.len() > MAX_PATTERN_BYTES || pattern.contains(&b'\n') {
            return Err(invalid(
                "Expected a single-line grep pattern of at most 64 KiB",
            ));
        }

        let mut source = if cached {
            Source::Index
        } else {
            Source::Worktree
        };
        if let Some((rev, rest)) = args.split_first() {
            if rev != "--" {
                if cached {
                    return Err(invalid("Grep --cached does not accept a revision"));
                }
                let revision = rev
                    .to_str()
                    .ok_or_else(|| invalid("Invalid UTF-8 revision"))?;
                if revision.starts_with('-') {
                    return Err(invalid(
                        "Put grep options before the pattern and -- before paths",
                    ));
                }
                source = Source::Revision(revision);
                args = rest;
            }
        }
        let paths = match args.split_first() {
            None => args,
            Some((separator, paths)) if separator == "--" => paths,
            _ => return Err(invalid("Expected one revision. Use -- before grep paths")),
        };

        Ok(Self {
            source,
            format,
            line_numbers,
            nul,
            pattern,
            paths,
        })
    }
}

fn set_format(format: &mut Format, value: Format) -> io::Result<()> {
    if *format != Format::Lines && *format != value {
        return Err(invalid("Choose only one of grep -l, -c and -q"));
    }
    *format = value;
    Ok(())
}

struct Literal<'a> {
    bytes: &'a [u8],
    prefixes: Vec<usize>,
}

impl<'a> Literal<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        // Long, repetitive patterns still take linear time to check.
        let mut prefixes = vec![0; bytes.len()];
        let mut matched = 0;
        for i in 1..bytes.len() {
            while matched > 0 && bytes[i] != bytes[matched] {
                matched = prefixes[matched - 1];
            }
            if bytes[i] == bytes[matched] {
                matched += 1;
            }
            prefixes[i] = matched;
        }
        Self { bytes, prefixes }
    }

    fn matches(&self, line: &[u8]) -> bool {
        if self.bytes.is_empty() {
            return true;
        }
        if self.bytes.len() == 1 {
            return line.contains(&self.bytes[0]);
        }
        let mut matched = 0;
        for &byte in line {
            while matched > 0 && byte != self.bytes[matched] {
                matched = self.prefixes[matched - 1];
            }
            if byte == self.bytes[matched] {
                matched += 1;
                if matched == self.bytes.len() {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Default)]
struct Output(Vec<u8>);

impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > CAP - self.0.len() {
            return Err(invalid("Grep output exceeds 16 MiB. Select fewer paths"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Search<'a> {
    options: Options<'a>,
    paths: Selection<'a>,
    pattern: Literal<'a>,
    quote_high: bool,
    bytes_remaining: usize,
    entries_remaining: usize,
    found: bool,
    out: Output,
}

impl Search<'_> {
    fn account(&mut self, size: usize) -> io::Result<()> {
        self.bytes_remaining = self
            .bytes_remaining
            .checked_sub(size)
            .ok_or_else(|| invalid("Grep input exceeds 64 MiB. Select fewer paths"))?;
        Ok(())
    }

    fn scan(&mut self, path: &[u8], data: &[u8]) -> io::Result<()> {
        self.account(data.len())?;
        if data[..data.len().min(BINARY_SAMPLE_BYTES)].contains(&0) {
            return Ok(());
        }
        let pattern = &self.pattern;
        let mut hits = data
            .split_inclusive(|&byte| byte == b'\n')
            .enumerate()
            .filter_map(|(i, line)| {
                let line = line.strip_suffix(b"\n").unwrap_or(line);
                pattern.matches(line).then_some((i + 1, line))
            });
        let Some(first) = hits.next() else {
            return Ok(());
        };
        self.found = true;
        if self.options.format == Format::Quiet {
            return Ok(());
        }

        let mut label = Vec::new();
        if let Source::Revision(rev) = self.options.source {
            write!(label, "{rev}:")?;
        }
        if self.options.nul {
            label.write_all(path)?;
        } else {
            write_path_name(&mut label, path, self.quote_high, false)?;
        }
        let separator = if self.options.nul { '\0' } else { ':' };
        match self.options.format {
            Format::Names => {
                self.out.write_all(&label)?;
                self.out
                    .write_all(if self.options.nul { b"\0" } else { b"\n" })?;
            }
            Format::Count => {
                self.out.write_all(&label)?;
                writeln!(self.out, "{separator}{}", 1 + hits.count())?;
            }
            Format::Lines => {
                for (number, line) in std::iter::once(first).chain(hits) {
                    self.out.write_all(&label)?;
                    write!(self.out, "{separator}")?;
                    if self.options.line_numbers {
                        write!(self.out, "{number}{separator}")?;
                    }
                    self.out.write_all(line)?;
                    self.out.write_all(b"\n")?;
                }
            }
            Format::Quiet => {}
        }
        Ok(())
    }

    fn stop(&self) -> bool {
        self.found && self.options.format == Format::Quiet
    }

    fn blob(&mut self, repo: &Repo, path: &[u8], oid: &Oid) -> io::Result<()> {
        let (kind, data) = repo.get(oid)?;
        if kind != b'B' {
            return Err(invalid("Expected a blob for grep"));
        }
        self.scan(path, &data)
    }

    fn selected_tree(&self, path: &[u8]) -> bool {
        let directory = &path[..path.len() - 1];
        selects(&self.paths, directory)
            || self.paths.contains(&(directory, true))
            || self
                .paths
                .range((Included((path, false)), Unbounded))
                .next()
                .is_some_and(|(candidate, _)| candidate.starts_with(path))
    }

    fn tree(&mut self, repo: &Repo, tree: &Oid, path: &mut Vec<u8>) -> io::Result<()> {
        let (kind, body) = repo.get(tree)?;
        if kind != b'T' {
            return Err(invalid("Tree points to non-tree object"));
        }
        self.account(body.len())?;
        let rows = tree_rows(&body)?;
        drop(body);
        self.entries_remaining = self
            .entries_remaining
            .checked_sub(rows.len())
            .ok_or_else(|| invalid("Too many tree entries for grep"))?;
        for (mode, name, oid) in rows {
            let prefix_len = path.len();
            path.extend_from_slice(&name);
            safe_path(OsStr::from_bytes(path))?;
            if mode == 0o40000 {
                path.push(b'/');
                if self.selected_tree(path) {
                    self.tree(repo, &oid, path)?;
                }
            } else if selects(&self.paths, path) {
                self.blob(repo, path, &oid)?;
            }
            path.truncate(prefix_len);
            if self.stop() {
                break;
            }
        }
        Ok(())
    }
}

impl Repo {
    pub fn grep(&self, args: &[OsString], mut out: impl Write) -> io::Result<bool> {
        let options = Options::parse(args)?;
        if self.bare && matches!(options.source, Source::Worktree) {
            return Err(invalid(
                "Bare repository grep requires a revision or --cached",
            ));
        }
        let paths = directory_paths(options.paths)?;
        let quote_high = !options.nul
            && options.format != Format::Quiet
            && core_bool(&self.config, "quotepath", true)?;
        let mut search = Search {
            paths,
            pattern: Literal::new(options.pattern),
            options,
            quote_high,
            bytes_remaining: MAX_INPUT_BYTES,
            entries_remaining: MAX_TREE_ENTRIES,
            found: false,
            out: Output::default(),
        };

        match search.options.source {
            Source::Revision(revision) => {
                let (_, (tree, _, _)) = self.revision(revision)?;
                search.tree(self, &tree, &mut Vec::new())?;
            }
            source => {
                for (path, entry) in self.read_index()? {
                    if !selects(&search.paths, &path) {
                        continue;
                    }
                    if matches!(source, Source::Index) {
                        search.blob(self, &path, &entry.oid)?;
                    } else {
                        match self.workdata(&path, Some(entry.fields[6])) {
                            Ok((_, data)) => search.scan(&path, &data)?,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::NotFound | io::ErrorKind::IsADirectory
                                ) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    if search.stop() {
                        break;
                    }
                }
            }
        }

        // Reading and formatting must succeed before any result is published.
        out.write_all(&search.out.0)?;
        out.flush()?;
        Ok(search.found)
    }
}
