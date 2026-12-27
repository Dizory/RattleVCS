// SPDX-License-Identifier: MIT
use super::super::{invalid, safe_path};
use std::{
    collections::{btree_map::Range, BTreeMap, BTreeSet},
    ffi::OsStr,
    io,
    ops::Bound::{Included, Unbounded},
    os::unix::ffi::OsStrExt,
};

const MAX_PATHS: usize = 100_000;

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Selector {
    // The separator makes all descendants one contiguous range.
    prefix: Vec<u8>,
    pub(super) directory_only: bool,
}

impl Selector {
    pub(super) fn parse(path: &OsStr) -> io::Result<Self> {
        let path = path.as_bytes();
        if path.is_empty() || path.starts_with(b"/") || path.len() >= 4095 {
            return Err(invalid("Unsupported repository path"));
        }
        let directory_only = path.ends_with(b"/") || path.ends_with(b"/.");
        let mut prefix = Vec::new();
        for part in path.split(|&byte| byte == b'/') {
            if part.is_empty() || part == b"." {
                continue;
            }
            if !prefix.is_empty() {
                prefix.push(b'/');
            }
            prefix.extend_from_slice(part);
        }
        if !prefix.is_empty() {
            safe_path(OsStr::from_bytes(&prefix))?;
            prefix.push(b'/');
        }
        Ok(Self {
            prefix,
            directory_only,
        })
    }

    pub(super) fn path(&self) -> &[u8] {
        self.prefix.strip_suffix(b"/").unwrap_or(&self.prefix)
    }

    fn descendants<'a, V>(&self, files: &'a BTreeMap<Vec<u8>, V>) -> Range<'a, Vec<u8>, V> {
        files.range::<[u8], _>((Included(self.prefix.as_slice()), Unbounded))
    }

    pub(super) fn exists_in<V>(&self, files: &BTreeMap<Vec<u8>, V>) -> bool {
        (!self.directory_only && files.contains_key(self.path()))
            || self
                .descendants(files)
                .next()
                .is_some_and(|(path, _)| path.starts_with(&self.prefix))
    }
}

pub(super) struct PathFilter {
    pub(super) selectors: BTreeSet<Selector>,
}

impl PathFilter {
    pub(super) fn parse(paths: &[std::ffi::OsString]) -> io::Result<Self> {
        if paths.len() > MAX_PATHS {
            return Err(invalid("Provide a bounded list of paths"));
        }
        let selectors = paths
            .iter()
            .map(|path| Selector::parse(path))
            .collect::<io::Result<_>>()?;
        Ok(Self { selectors })
    }

    pub(super) fn extend_names<'a, V>(
        &self,
        paths: &'a BTreeMap<Vec<u8>, V>,
        names: &mut BTreeSet<&'a [u8]>,
    ) {
        if self
            .selectors
            .first()
            .is_none_or(|selector| selector.prefix.is_empty())
        {
            names.extend(paths.keys().map(Vec::as_slice));
            return;
        }

        let mut covered: Option<&[u8]> = None;
        for selector in &self.selectors {
            if covered.is_some_and(|prefix| selector.prefix.starts_with(prefix)) {
                continue;
            }
            if !selector.directory_only {
                if let Some((path, _)) = paths.get_key_value(selector.path()) {
                    names.insert(path);
                }
            }
            names.extend(
                selector
                    .descendants(paths)
                    .take_while(|(path, _)| path.starts_with(&selector.prefix))
                    .map(|(path, _)| path.as_slice()),
            );
            covered = Some(&selector.prefix);
        }
    }
}
