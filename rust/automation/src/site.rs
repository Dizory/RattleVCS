// SPDX-License-Identifier: MIT
//! One bounded Markdown compiler for manual builds, CI deployments, private
//! working copies and published archives. It never follows filesystem paths.
use rv_git::SourceSnapshot;
use std::str;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Missing,
    Full,
    Io,
}
const MAX_DOCS: usize = 32;
const MAX_INPUT: usize = 384 * 1024;
const MAX_BODY: usize = 192 * 1024;
pub struct Document {
    pub path: String,
    pub title: String,
    pub body: String,
}
pub struct Site {
    pub manifest: String,
    pub docs: Vec<Document>,
}
pub fn input(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 384
        && path.split('/').all(|part| {
            !part.is_empty()
                && !matches!(part, "." | "..")
                && !part.eq_ignore_ascii_case(".git")
                && !part
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\\' | ':'))
        })
}
pub fn build(snapshot: &SourceSnapshot, source: &str) -> Result<Site, Error> {
    if !input(source) {
        return Err(Error::Invalid);
    }
    let prefix = format!("{source}/");
    let mut files = snapshot
        .files
        .iter()
        .filter(|f| {
            (f.name == source || f.name.starts_with(&prefix))
                && f.name.to_ascii_lowercase().ends_with(".md")
        })
        .collect::<Vec<_>>();
    if files.is_empty() {
        return Err(Error::Missing);
    }
    if files.len() > MAX_DOCS {
        return Err(Error::Full);
    }
    files.sort_by_cached_key(|f| {
        let name = f.name.strip_prefix(&prefix).unwrap_or(&f.name);
        let pos = if name.eq_ignore_ascii_case("index.md") {
            0
        } else if name.eq_ignore_ascii_case("readme.md") {
            1
        } else {
            2
        };
        (pos, f.name.clone())
    });
    let mut docs = Vec::new();
    let mut manifest = Vec::new();
    for file in files {
        if file.bytes.len() > 64 * 1024 || file.name.len() > 512 {
            return Err(Error::Full);
        }
        for bytes in [file.name.as_bytes(), &file.bytes] {
            manifest.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            manifest.extend_from_slice(bytes);
        }
        if manifest.len() > MAX_INPUT {
            return Err(Error::Full);
        }
        let text = str::from_utf8(&file.bytes).map_err(|_| Error::Invalid)?;
        if text.contains('\0') {
            return Err(Error::Invalid);
        }
        let title = text
            .lines()
            .take(24)
            .find_map(|s| {
                s.strip_prefix("# ")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| file.name.strip_prefix(&prefix).unwrap_or(&file.name))
            .chars()
            .take(90)
            .collect();
        let body = rv_ui::workspace::document_body(text).ok_or(Error::Full)?;
        if body.len() > MAX_BODY {
            return Err(Error::Full);
        }
        docs.push(Document {
            path: file.name.clone(),
            title,
            body,
        });
    }
    Ok(Site {
        manifest: super::digest(&manifest).ok_or(Error::Io)?,
        docs,
    })
}
