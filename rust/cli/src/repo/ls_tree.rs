// SPDX-License-Identifier: MIT
use super::{
    core_bool, hex, index_work::write_path, invalid, parse_oid, safe_path, tree_rows, Oid, Repo,
    TreeRow, CAP,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    io::{self, Write},
    ops::Bound::{Included, Unbounded},
    os::unix::ffi::OsStrExt,
};

const MAX_ENTRIES: usize = 100_000;
const MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default)]
struct Flags {
    recursive: bool,
    trees_only: bool,
    show_trees: bool,
    nul: bool,
    names_only: bool,
    long: bool,
}

struct Options<'a> {
    flags: Flags,
    revision: &'a OsStr,
    paths: BTreeSet<&'a [u8]>,
}

impl<'a> Options<'a> {
    fn parse(args: &'a [OsString]) -> io::Result<Self> {
        let mut flags = Flags::default();
        let mut revision = None;
        let mut paths = BTreeSet::new();
        let mut path_count = 0;
        let mut end_options = false;
        for arg in args {
            let bytes = arg.as_bytes();
            if !end_options {
                match bytes {
                    b"--" => {
                        end_options = true;
                        continue;
                    }
                    b"--long" => {
                        flags.long = true;
                        continue;
                    }
                    b"--name-only" | b"--name-status" => {
                        flags.names_only = true;
                        continue;
                    }
                    [b'-', first, ..] if *first != b'-' => {
                        for flag in &bytes[1..] {
                            match flag {
                                b'r' => flags.recursive = true,
                                b'd' => flags.trees_only = true,
                                b't' => flags.show_trees = true,
                                b'z' => flags.nul = true,
                                b'l' => flags.long = true,
                                _ => return Err(invalid("Unknown ls-tree option")),
                            }
                        }
                        continue;
                    }
                    _ if bytes.starts_with(b"-") => return Err(invalid("Unknown ls-tree option")),
                    _ => {}
                }
            }

            if revision.is_none() {
                revision = Some(arg.as_os_str());
            } else {
                path_count += 1;
                if path_count > MAX_ENTRIES {
                    return Err(invalid("Too many ls-tree paths"));
                }
                // A trailing slash selects the contents of the named tree.
                let path = bytes.strip_suffix(b"/").unwrap_or(bytes);
                safe_path(OsStr::from_bytes(path))?;
                paths.insert(bytes);
            }
        }
        let revision = revision.ok_or_else(|| invalid("Expected an ls-tree revision"))?;
        if flags.long && flags.names_only {
            return Err(invalid(
                "ls-tree --name-only and --name-status are incompatible with -l",
            ));
        }
        Ok(Self {
            flags,
            revision,
            paths,
        })
    }
}

struct Listing<'a, 'p> {
    repo: &'a Repo,
    options: Options<'p>,
    quote_high: bool,
    entries_remaining: usize,
    blob_bytes_remaining: usize,
    blob_sizes: BTreeMap<Oid, usize>,
    output: Vec<u8>,
}

impl Write for Listing<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > CAP - self.output.len() {
            return Err(invalid("ls-tree output exceeds 16 MiB. Select fewer paths"));
        }
        self.output.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Listing<'_, '_> {
    fn read_tree(&mut self, oid: &Oid) -> io::Result<Vec<TreeRow>> {
        let (kind, body) = self.repo.get(oid)?;
        if kind != b'T' {
            return Err(invalid("Expected a tree object"));
        }
        let rows = tree_rows(&body)?;
        self.entries_remaining = self
            .entries_remaining
            .checked_sub(rows.len())
            .ok_or_else(|| invalid("Too many tree entries"))?;
        Ok(rows)
    }

    fn root(&mut self) -> io::Result<Oid> {
        let revision = self.options.revision.as_bytes();
        let colon = revision.iter().position(|&b| b == b':');
        let (revision, path) = match colon {
            Some(i) => (&revision[..i], &revision[i + 1..]),
            None => (revision, &[][..]),
        };
        let revision = revision.strip_suffix(b"^{tree}").unwrap_or(revision);
        let revision =
            std::str::from_utf8(revision).map_err(|_| invalid("Invalid UTF-8 revision"))?;
        let mut tree = match parse_oid(revision.as_bytes()) {
            Ok(id) => {
                let (kind, body) = self.repo.get(&id)?;
                match kind {
                    b'T' => id,
                    // Object loading has already validated the canonical commit header.
                    b'C' => parse_oid(&body[5..45])?,
                    _ => return Err(invalid("Expected a tree or commit revision")),
                }
            }
            Err(_) => {
                let (_, (tree, _, _)) = self.repo.revision(revision)?;
                tree
            }
        };
        if !path.is_empty() {
            let path = safe_path(OsStr::from_bytes(path))?;
            for component in path.split(|&byte| byte == b'/') {
                tree = self
                    .read_tree(&tree)?
                    .into_iter()
                    .find_map(|(mode, name, child)| {
                        (mode == 0o40000 && name == component).then_some(child)
                    })
                    .ok_or_else(|| invalid("Revision path does not name a tree"))?;
            }
        }
        Ok(tree)
    }

    fn walk(&mut self, tree: &Oid, path: &mut Vec<u8>, all: bool) -> io::Result<()> {
        for (mode, name, oid) in self.read_tree(tree)? {
            let prefix_len = path.len();
            path.extend_from_slice(&name);
            safe_path(OsStr::from_bytes(path))?;

            let directory = mode == 0o40000;
            let included = all || self.options.paths.contains(path.as_slice());
            let mut descend = false;
            let mut all_descendants = included;
            if directory {
                path.push(b'/');
                // Only visit ancestors of requested paths unless recursing in a selected tree.
                let nested = self
                    .options
                    .paths
                    .range::<[u8], _>((Included(path.as_slice()), Unbounded))
                    .next()
                    .is_some_and(|candidate| candidate.starts_with(path));
                all_descendants |= self.options.paths.contains(path.as_slice());
                descend = nested || (included && self.options.flags.recursive);
                path.pop();
            }

            let flags = &self.options.flags;
            let emit = if descend {
                flags.show_trees || (flags.trees_only && flags.recursive)
            } else {
                included && (directory || !flags.trees_only)
            };
            if emit {
                self.write_row(mode, &oid, path)?;
            }
            if descend {
                path.push(b'/');
                self.walk(&oid, path, all_descendants)?;
            }
            path.truncate(prefix_len);
        }
        Ok(())
    }

    fn write_row(&mut self, mode: u32, oid: &Oid, path: &[u8]) -> io::Result<()> {
        let directory = mode == 0o40000;
        if !self.options.flags.names_only {
            let kind = if directory { "tree" } else { "blob" };
            write!(self, "{mode:06o} {kind} {}", hex(oid))?;
            if self.options.flags.long {
                if directory {
                    write!(self, " {:>7}", "-")?;
                } else {
                    let size = self.blob_size(oid)?;
                    write!(self, " {size:>7}")?;
                }
            }
            self.write_all(b"\t")?;
        }
        let nul = self.options.flags.nul;
        let quote_high = self.quote_high;
        write_path(self, path, nul, quote_high, false)
    }

    fn blob_size(&mut self, oid: &Oid) -> io::Result<usize> {
        if let Some(&size) = self.blob_sizes.get(oid) {
            return Ok(size);
        }
        let (kind, data) = self.repo.get(oid)?;
        if kind != b'B' {
            return Err(invalid("Tree file points to non-blob object"));
        }
        let size = data.len();
        self.blob_bytes_remaining =
            self.blob_bytes_remaining.checked_sub(size).ok_or_else(|| {
                invalid("ls-tree --long exceeds 64 MiB of blob reads. Select fewer paths")
            })?;
        self.blob_sizes.insert(*oid, size);
        Ok(size)
    }
}

impl Repo {
    pub fn ls_tree(&self, args: &[OsString]) -> io::Result<Vec<u8>> {
        let options = Options::parse(args)?;
        let quote_high = !options.flags.nul && core_bool(&self.config, "quotepath", true)?;
        let all = options.paths.is_empty();
        let mut listing = Listing {
            repo: self,
            options,
            quote_high,
            entries_remaining: MAX_ENTRIES,
            blob_bytes_remaining: MAX_BLOB_BYTES,
            blob_sizes: BTreeMap::new(),
            output: Vec::new(),
        };
        // Finish validating and formatting before publishing any output.
        let root = listing.root()?;
        listing.walk(&root, &mut Vec::new(), all)?;
        Ok(listing.output)
    }
}
