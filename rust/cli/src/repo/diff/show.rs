// SPDX-License-Identifier: MIT
use super::{hex, index_paths, invalid, DiffOutput, Flat, Format, Repo};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Write},
    os::unix::ffi::OsStrExt,
};

struct Show<'a> {
    revision: &'a str,
    paths: &'a [OsString],
    format: Format,
    no_patch: bool,
}

impl<'a> Show<'a> {
    fn parse(args: &'a [OsString]) -> io::Result<Self> {
        let mut revision = None;
        let mut paths = &[][..];
        let mut format = Format::Patch;
        let mut no_patch = false;
        for (i, arg) in args.iter().enumerate() {
            let summary = match arg.as_bytes() {
                b"--" => {
                    paths = &args[i + 1..];
                    break;
                }
                b"--no-patch" | b"-s" => {
                    no_patch = true;
                    continue;
                }
                b"--name-only" => Format::NameOnly,
                b"--name-status" => Format::NameStatus,
                b"--numstat" => Format::Numstat,
                flag if flag.starts_with(b"-") => return Err(invalid("Unknown show option")),
                _ => {
                    if revision
                        .replace(
                            arg.to_str()
                                .ok_or_else(|| invalid("Invalid UTF-8 argument"))?,
                        )
                        .is_some()
                    {
                        return Err(invalid("Show accepts one revision. Use -- before paths"));
                    }
                    continue;
                }
            };
            if format != Format::Patch && format != summary {
                return Err(invalid("Choose only one show summary format"));
            }
            format = summary;
        }
        Ok(Self {
            revision: revision.unwrap_or("HEAD"),
            paths,
            format,
            no_patch,
        })
    }
}

impl Repo {
    pub fn show(&self, args: &[OsString]) -> io::Result<Vec<u8>> {
        if let [spec] = args {
            let spec = spec.as_bytes();
            if let Some(colon) = spec.iter().position(|&b| b == b':') {
                let revision = std::str::from_utf8(&spec[..colon])
                    .map_err(|_| invalid("Invalid UTF-8 argument"))?;
                return self.revision_blob(revision, OsStr::from_bytes(&spec[colon + 1..]));
            }
        }

        let options = Show::parse(args)?;
        let selected = (!options.paths.is_empty())
            .then(|| index_paths(options.paths))
            .transpose()?;
        let (id, (tree, parents, message)) = self.revision(options.revision)?;
        let (_, body) = self.get(&id)?;
        // The revision resolver has validated the commit header. The raw object
        // also contains the author identity that the graph parser omits.
        let author = body
            .split(|&b| b == b'\n')
            .take_while(|line| !line.is_empty())
            .find_map(|line| line.strip_prefix(b"author "))
            .ok_or_else(|| invalid("Commit has no author"))?;
        let author_end = author
            .iter()
            .rposition(|&b| b == b'>')
            .map_or(author.len(), |end| end + 1);

        let mut out = DiffOutput::new(self, options.format, false, options.no_patch)?;
        writeln!(out, "commit {}", hex(&id))?;
        if parents.len() > 1 {
            writeln!(out, "Diff against first parent: {}", hex(&parents[0]))?;
        }
        out.write_all(b"Author: ")?;
        out.write_all(&author[..author_end])?;
        out.write_all(b"\n\n")?;
        for line in message.split_inclusive(|&b| b == b'\n') {
            if line != b"\n" {
                out.write_all(b"    ")?;
            }
            out.write_all(line)?;
        }
        if !message.is_empty() && !message.ends_with(b"\n") {
            out.write_all(b"\n")?;
        }

        if !options.no_patch {
            let before = match parents.first() {
                Some(parent) => self.flat(&self.commit_object(parent)?.0)?,
                None => Flat::new(),
            };
            let after = self.flat(&tree)?;
            let names = selected.unwrap_or_else(|| {
                before
                    .keys()
                    .chain(after.keys())
                    .map(Vec::as_slice)
                    .collect()
            });
            let mut emitted = false;
            for path in names {
                let old = before.get(path).copied();
                let new = after.get(path).copied();
                if !emitted && old != new {
                    out.write_all(b"\n")?;
                }
                emitted |= out.change(self, path, old, new, None, false)?;
            }
        }
        Ok(out.bytes)
    }
}
