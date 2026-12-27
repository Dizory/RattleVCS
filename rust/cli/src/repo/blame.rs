// SPDX-License-Identifier: MIT
//! Attribute committed lines by following the first parent at the same path.
use super::{
    core_bool, hex,
    index_work::write_path,
    invalid,
    line_diff::{edits, Line, COMPARISON_BUDGET},
    safe_path, tree_rows, Commit, Oid, Repo, CAP,
};
use std::{
    borrow::Cow,
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    io::{self, Write},
    ops::Range,
    os::unix::ffi::OsStrExt,
};

const MAX_COMMITS: usize = 10_000;
const MAX_TREE_READS: usize = 100_000;
const MAX_HISTORY_BYTES: usize = 256 * 1024 * 1024;
const MAX_LINES: usize = 100_000;
const TREE: u32 = 0o40000;

struct Options<'a> {
    revision: &'a str,
    path: &'a [u8],
    range: Option<(usize, usize)>,
    porcelain: bool,
}

impl<'a> Options<'a> {
    fn parse(mut args: &'a [OsString]) -> io::Result<Self> {
        let mut range = None;
        let mut porcelain = false;
        while let Some((arg, rest)) = args.split_first() {
            match arg.as_bytes() {
                b"-L" if range.is_none() => {
                    let (value, rest) = rest.split_first().ok_or_else(bad_range)?;
                    range = Some(parse_range(value)?);
                    args = rest;
                }
                b"--line-porcelain" => {
                    porcelain = true;
                    args = rest;
                }
                _ => break,
            }
        }
        let (revision, path) = match args {
            [path] if !path.as_bytes().starts_with(b"-") => ("HEAD", path),
            [separator, path] if separator == "--" => ("HEAD", path),
            [revision, separator, path]
                if separator == "--" && !revision.as_bytes().starts_with(b"-") =>
            {
                (
                    revision
                        .to_str()
                        .ok_or_else(|| invalid("Invalid revision"))?,
                    path,
                )
            }
            _ => {
                return Err(invalid(
                    "Usage: rv blame [-L START,END] [--line-porcelain] [REV] -- PATH",
                ));
            }
        };
        let path = path.as_bytes();
        let path = safe_path(OsStr::from_bytes(path.strip_prefix(b"./").unwrap_or(path)))?;
        Ok(Self {
            revision,
            path,
            range,
            porcelain,
        })
    }

    fn lines(&self, len: usize) -> io::Result<Range<usize>> {
        match self.range {
            Some((start, _)) if start > len => Err(invalid("Blame range starts past end of file")),
            Some((start, end)) => Ok(start - 1..end.min(len)),
            None => Ok(0..len),
        }
    }
}

fn bad_range() -> io::Error {
    invalid("Expected -L with positive decimal START,END in order")
}

fn parse_range(arg: &OsStr) -> io::Result<(usize, usize)> {
    let (start, end) = arg
        .to_str()
        .and_then(|s| s.split_once(','))
        .ok_or_else(bad_range)?;
    let number = |value: &str| {
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad_range());
        }
        value.parse::<usize>().map_err(|_| bad_range())
    };
    let (start, end) = (number(start)?, number(end)?);
    if start == 0 || start > end {
        return Err(bad_range());
    }
    Ok((start, end))
}

struct Budget {
    seen: BTreeSet<Oid>,
    reads: usize,
    bytes: usize,
    edits: usize,
    metadata: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            seen: BTreeSet::new(),
            reads: MAX_TREE_READS,
            bytes: MAX_HISTORY_BYTES,
            edits: COMPARISON_BUDGET,
            metadata: CAP,
        }
    }

    fn visit(&mut self, id: Oid) -> io::Result<()> {
        if self.seen.len() >= MAX_COMMITS || !self.seen.insert(id) {
            return Err(invalid("Blame exceeds commit limit or history is cyclic"));
        }
        Ok(())
    }

    fn account(&mut self, size: usize) -> io::Result<()> {
        self.bytes = self
            .bytes
            .checked_sub(size)
            .ok_or_else(|| invalid("Blame history exceeds byte limit"))?;
        Ok(())
    }
}

type TreeEntry = (u32, Oid);

struct CachedEntry {
    tree: Oid,
    entry: Option<TreeEntry>,
}

struct PathLookup<'a>(Vec<(&'a [u8], Option<CachedEntry>)>);

impl<'a> PathLookup<'a> {
    fn new(path: &'a [u8]) -> Self {
        Self(
            path.split(|&b| b == b'/')
                .map(|part| (part, None))
                .collect(),
        )
    }

    fn blob(&mut self, repo: &Repo, mut tree: Oid, budget: &mut Budget) -> io::Result<Option<Oid>> {
        let depth = self.0.len();
        for (i, (part, cache)) in self.0.iter_mut().enumerate() {
            let entry = if let Some(hit) = cache.as_ref().filter(|hit| hit.tree == tree) {
                hit.entry
            } else {
                budget.reads = budget
                    .reads
                    .checked_sub(1)
                    .ok_or_else(|| invalid("Blame exceeds tree read limit"))?;
                let (kind, body) = repo.get(&tree)?;
                if kind != b'T' {
                    return Err(invalid("Tree points to non-tree object"));
                }
                budget.account(body.len())?;
                let entry = tree_rows(&body)?
                    .into_iter()
                    .find_map(|(mode, name, child)| (name == *part).then_some((mode, child)));
                *cache = Some(CachedEntry { tree, entry });
                entry
            };
            let Some((mode, child)) = entry else {
                return Ok(None);
            };
            if i + 1 == depth {
                return Ok((mode != TREE).then_some(child));
            }
            if mode != TREE {
                return Ok(None);
            }
            tree = child;
        }
        Err(invalid("Empty blame path"))
    }
}

struct Version {
    id: Oid,
    first_parent: Option<Oid>,
    blob: Option<Oid>,
    body: Vec<u8>,
    message_offset: usize,
}

impl Version {
    fn load(
        repo: &Repo,
        id: Oid,
        (tree, parents, message): Commit,
        body: Vec<u8>,
        path: &mut PathLookup<'_>,
        budget: &mut Budget,
    ) -> io::Result<Self> {
        budget.account(body.len())?;
        let blob = path.blob(repo, tree, budget)?;
        Ok(Self {
            id,
            first_parent: parents.first().copied(),
            blob,
            message_offset: body.len() - message.len(),
            body,
        })
    }
}

fn read_text(repo: &Repo, id: &Oid, budget: &mut Budget) -> io::Result<Vec<u8>> {
    let (kind, bytes) = repo.get(id)?;
    if kind != b'B' {
        return Err(invalid("Tree file points to non-blob object"));
    }
    budget.account(bytes.len())?;
    if bytes.contains(&0) {
        return Err(invalid("Blame does not support binary files"));
    }
    Ok(bytes)
}

type Pending = (usize, usize); // current file line, output row, both zero-based

// A matched line retains its attribution candidate in the parent. An added
// line is finalized at this commit. Deletions only advance the parent offset.
fn pass_lines(changes: &[Line<'_>], pending: &mut Vec<Pending>, credited: &mut Vec<Pending>) {
    let mut remaining = std::mem::take(pending).into_iter().peekable();
    let (mut old, mut new) = (0, 0);
    for &(op, _) in changes {
        if op == b'-' {
            old += 1;
            continue;
        }
        if remaining.peek().is_some_and(|&(line, _)| line == new) {
            let (_, row) = remaining.next().expect("pending line");
            if op == b'+' {
                credited.push((new, row));
            } else {
                pending.push((old, row));
            }
        }
        old += usize::from(op == b' ');
        new += 1;
    }
    debug_assert!(remaining.next().is_none());
}

#[derive(Clone, Copy)]
struct Credit {
    origin: usize,
    original_line: usize,
}

struct Identity<'a> {
    name: &'a [u8],
    mail: &'a [u8],
    time: &'a [u8],
    tz: &'a [u8],
}

impl<'a> Identity<'a> {
    fn read(value: &'a [u8]) -> io::Result<Self> {
        let bad = || invalid("Unsupported commit identity in blame");
        let open = value.iter().position(|&b| b == b'<').ok_or_else(bad)?;
        let close = value[open..]
            .iter()
            .position(|&b| b == b'>')
            .ok_or_else(bad)?
            + open;
        let name = value[..open].trim_ascii();
        let mail = &value[open..=close];
        let mut tail = value[close + 1..]
            .split(|b| b.is_ascii_whitespace())
            .filter(|field| !field.is_empty());
        let (time, tz) = (tail.next().ok_or_else(bad)?, tail.next().ok_or_else(bad)?);
        if name.is_empty()
            || !time.iter().all(u8::is_ascii_digit)
            || tz.len() != 5
            || !matches!(tz[0], b'+' | b'-')
            || !tz[1..].iter().all(u8::is_ascii_digit)
            || tail.next().is_some()
        {
            return Err(bad());
        }
        Ok(Self {
            name,
            mail,
            time,
            tz,
        })
    }

    fn write(&self, out: &mut impl Write, label: &str) -> io::Result<()> {
        for (suffix, value) in [
            ("", self.name),
            ("-mail", self.mail),
            ("-time", self.time),
            ("-tz", self.tz),
        ] {
            write!(out, "{label}{suffix} ")?;
            out.write_all(value)?;
            out.write_all(b"\n")?;
        }
        Ok(())
    }
}

struct Origin {
    oid: String,
    root: bool,
    fields: Vec<u8>,
}

impl Origin {
    fn new(
        version: &Version,
        previous: Option<Oid>,
        options: &Options<'_>,
        quote_high: bool,
        budget: &mut Budget,
    ) -> io::Result<Self> {
        let find = |prefix| {
            let value = version.body[..version.message_offset]
                .split(|&b| b == b'\n')
                .find_map(|line| line.strip_prefix(prefix))
                .ok_or_else(|| invalid("Commit identity is missing"))?;
            Identity::read(value)
        };
        let author = find(b"author ".as_slice())?;
        let root = version.first_parent.is_none();
        let fields = if options.porcelain {
            let mut fields = Vec::new();
            author.write(&mut fields, "author")?;
            find(b"committer ".as_slice())?.write(&mut fields, "committer")?;
            let summary = version.body[version.message_offset..]
                .split(|&b| b == b'\n')
                .find(|line| !line.trim_ascii().is_empty())
                .unwrap_or_default();
            if summary.contains(&0) {
                return Err(invalid("Unsupported commit summary in blame"));
            }
            fields.write_all(b"summary ")?;
            fields.write_all(summary.trim_ascii_end())?;
            fields.write_all(b"\n")?;
            if root {
                fields.write_all(b"boundary\n")?;
            }
            if let Some(id) = previous {
                write!(fields, "previous {} ", hex(&id))?;
                write_path(&mut fields, options.path, false, quote_high, false)?;
            }
            fields.write_all(b"filename ")?;
            write_path(&mut fields, options.path, false, quote_high, false)?;
            fields
        } else {
            author.name.to_vec()
        };
        budget.metadata = budget
            .metadata
            .checked_sub(fields.len())
            .ok_or_else(output_limit)?;
        Ok(Self {
            oid: hex(&version.id),
            root,
            fields,
        })
    }
}

fn output_limit() -> io::Error {
    invalid("Blame output exceeds 16 MiB. Select a smaller line range")
}

#[derive(Default)]
struct Output(Vec<u8>);

impl Write for Output {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > CAP - self.0.len() {
            return Err(output_limit());
        }
        self.0.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn render(
    lines: &[&[u8]],
    start: usize,
    assignments: &[Credit],
    origins: &[Origin],
    porcelain: bool,
) -> io::Result<Vec<u8>> {
    let mut out = Output::default();
    let mut group_end = 0;
    for (i, (&line, &credit)) in lines.iter().zip(assignments).enumerate() {
        let origin = &origins[credit.origin];
        let line_number = start + i + 1;
        if porcelain {
            write!(
                out,
                "{} {} {line_number}",
                origin.oid,
                credit.original_line + 1
            )?;
            if i == group_end {
                group_end = i + assignments[i..]
                    .iter()
                    .enumerate()
                    .take_while(|&(offset, next)| {
                        next.origin == credit.origin
                            && next.original_line == credit.original_line + offset
                    })
                    .count();
                write!(out, " {}", group_end - i)?;
            }
            out.write_all(b"\n")?;
            out.write_all(&origin.fields)?;
            out.write_all(b"\t")?;
        } else {
            if origin.root {
                write!(out, "^{} (", &origin.oid[..7])?;
            } else {
                write!(out, "{} (", &origin.oid[..8])?;
            }
            out.write_all(&origin.fields)?;
            write!(out, " {line_number}) ")?;
        }
        out.write_all(line)?;
        if !line.ends_with(b"\n") {
            out.write_all(b"\n")?;
        }
    }
    Ok(out.0)
}

impl Repo {
    pub fn blame(&self, args: &[OsString]) -> io::Result<Vec<u8>> {
        let options = Options::parse(args)?;
        let quote_high = options.porcelain && core_bool(&self.config, "quotepath", true)?;
        let mut budget = Budget::new();
        let mut path = PathLookup::new(options.path);
        let (tip, commit) = self.revision(options.revision)?;
        budget.visit(tip)?;
        let (_, body) = self.get(&tip)?;
        let mut current = Version::load(self, tip, commit, body, &mut path, &mut budget)?;
        let blob = current
            .blob
            .ok_or_else(|| invalid("Blame path does not name a file in revision"))?;
        let original = read_text(self, &blob, &mut budget)?;
        let lines: Vec<_> = original
            .split_inclusive(|&b| b == b'\n')
            .take(MAX_LINES + 1)
            .collect();
        if lines.len() > MAX_LINES {
            return Err(invalid("Blame exceeds 100000 lines per file"));
        }
        let range = options.lines(lines.len())?;
        let mut content = Cow::Borrowed(original.as_slice());
        let mut assignments = vec![None; range.len()];
        let mut pending: Vec<_> = range
            .clone()
            .enumerate()
            .map(|(row, line)| (line, row))
            .collect();
        let mut origins = Vec::new();

        while !pending.is_empty() {
            let parent = current
                .first_parent
                .map(|id| {
                    budget.visit(id)?;
                    let (commit, body) = self.commit_with_body(&id)?;
                    Version::load(self, id, commit, body, &mut path, &mut budget)
                })
                .transpose()?;
            let parent_blob = parent.as_ref().and_then(|version| version.blob);
            let mut credited = Vec::new();
            if let Some(id) = parent_blob {
                if Some(id) != current.blob {
                    let older = read_text(self, &id, &mut budget)?;
                    let changes = match edits(&older, &content, &mut budget.edits, true) {
                        Err(_) if budget.edits == 0 => {
                            return Err(invalid("Blame exceeds line comparison budget"));
                        }
                        result => result?,
                    };
                    pass_lines(&changes, &mut pending, &mut credited);
                    content = Cow::Owned(older);
                }
            } else {
                credited = std::mem::take(&mut pending);
            }
            if !credited.is_empty() {
                let previous = parent.as_ref().filter(|v| v.blob.is_some()).map(|v| v.id);
                let origin = origins.len();
                origins.push(Origin::new(
                    &current,
                    previous,
                    &options,
                    quote_high,
                    &mut budget,
                )?);
                for (line, row) in credited {
                    assignments[row] = Some(Credit {
                        origin,
                        original_line: line,
                    });
                }
            }
            if let Some(parent) = parent {
                current = parent;
            }
        }

        let credits: Vec<_> = assignments
            .into_iter()
            .map(|credit| credit.expect("attribution for every selected line"))
            .collect();
        render(
            &lines[range.clone()],
            range.start,
            &credits,
            &origins,
            options.porcelain,
        )
    }
}
