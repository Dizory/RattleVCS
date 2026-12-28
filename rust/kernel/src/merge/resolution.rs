// SPDX-License-Identifier: MIT
use super::{graph, load, text, trees, Id, Instant, Output, Plan, Reason, Result, Unsupported};

const MAX_FILES: usize = 8;
const MAX_BLOCKS: usize = 24;
const MAX_DISPLAY_BYTES: usize = 20 * 1024;
const MAX_REPLACEMENT_BYTES: usize = 8 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chunk {
    Common(String),
    Conflict { source: String, target: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictFile {
    pub path: String,
    pub chunks: Vec<Chunk>,
}

pub struct ResolutionPlan {
    pub ancestor: Id,
    pub files: Vec<ConflictFile>,
    ancestor_id: Id,
    parents: [Id; 2],
    until: Instant,
    graph: graph::Graph,
    auto: trees::Files,
    additions: std::collections::BTreeMap<Id, Vec<u8>>,
    bytes: usize,
    pending: Pending,
}

impl std::fmt::Debug for ResolutionPlan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResolutionPlan")
            .field("ancestor", &self.ancestor)
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
pub(super) struct Pending {
    files: Vec<(ConflictFile, u8, bool)>,
    blocks: usize,
    display_bytes: usize,
}

impl Pending {
    pub(super) fn add(&mut self, path: &str, mode: u8, edit: text::Manual) -> Result<()> {
        for chunk in &edit.chunks {
            match chunk {
                Chunk::Common(common) => {
                    // This part cannot be changed in the editor. Do not offer
                    // a form which can never produce a valid resolution.
                    if !valid_text(common, false) {
                        return Err(Unsupported);
                    }
                    self.display_bytes += common.len();
                }
                Chunk::Conflict { source, target } => {
                    self.blocks += 1;
                    self.display_bytes += source.len() + target.len();
                }
            }
        }
        if self.files.len() >= MAX_FILES
            || self.blocks > MAX_BLOCKS
            || self.display_bytes > MAX_DISPLAY_BYTES
        {
            return Err(trees::limited(path, Reason::TooLarge));
        }
        self.files.push((
            ConflictFile {
                path: path.to_owned(),
                chunks: edit.chunks,
            },
            mode,
            edit.crlf,
        ));
        Ok(())
    }
}

/// Prepare the editable text regions for two divergent tips. The open view
/// and the submission may build separate plans from the same verified tips.
pub fn resolution(
    roots: impl Iterator<Item = Id>,
    target: Id,
    source: Id,
    read: impl FnMut(Id, &[u8]) -> Option<Vec<u8>>,
    until: Instant,
) -> Result<ResolutionPlan> {
    let (graph, ancestor) = load(roots, target, source, read, until)?;
    let mut output = Output::new(&graph);
    let mut pending = Pending::default();
    let auto = trees::leaves(
        &mut output,
        [ancestor, target, source],
        until,
        Some(&mut pending),
    )?;
    if pending.files.is_empty() {
        return Err(Unsupported);
    }
    // Verify tree shape and publication room with the original source blobs
    // before showing an editor. The completed tree is checked again.
    let mut preflight = Output {
        graph: &graph,
        additions: output.additions.clone(),
        bytes: output.bytes,
    };
    trees::build(&mut preflight, &auto)?;
    preflight.check_commit_room(until)?;
    let Output {
        additions, bytes, ..
    } = output;
    let files = pending
        .files
        .iter()
        .map(|(file, _, _)| file.clone())
        .collect();
    Ok(ResolutionPlan {
        ancestor,
        files,
        ancestor_id: ancestor,
        parents: [source, target],
        until,
        graph,
        auto,
        additions,
        bytes,
        pending,
    })
}

fn valid_text(data: &str, replacement: bool) -> bool {
    !data
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
        && !data.lines().any(|line| {
            let line = line.trim_start();
            // An unchanged Markdown heading can have a line of '=' under it.
            // Reject a new separator in a choice, but preserve existing ones
            // in the read-only context. All chunks start on line boundaries.
            (replacement && line.starts_with("======="))
                || ["<<<<<<<", "|||||||", ">>>>>>>"]
                    .iter()
                    .any(|marker| line.starts_with(marker))
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplacementError {
    InvalidBlock(usize),
    TooLarge(usize),
}

/// Check the exact selected text, including EOLs inserted between regions.
/// The UI uses the same block numbers (starting at 1) as the owner.
pub fn check_replacements(replacements: &[&str]) -> std::result::Result<(), ReplacementError> {
    let bytes = replacements
        .iter()
        .fold(0usize, |n, s| n.saturating_add(s.len()));
    if bytes > MAX_REPLACEMENT_BYTES {
        return Err(ReplacementError::TooLarge(bytes));
    }
    if let Some(i) = replacements.iter().position(|s| !valid_text(s, true)) {
        return Err(ReplacementError::InvalidBlock(i + 1));
    }
    Ok(())
}

impl ResolutionPlan {
    /// Assemble the complete LF files for preview, in the same file order
    /// as the editor. Empty replacements remove their regions.
    pub fn results(&self, replacements: &[&str]) -> Result<Vec<String>> {
        if replacements.len() != self.pending.blocks || Instant::now() >= self.until {
            return Err(Unsupported);
        }
        check_replacements(replacements).map_err(|_| Unsupported)?;
        let mut results = Vec::with_capacity(self.pending.files.len());
        let mut replacements = replacements.iter();
        for (file, _, crlf) in &self.pending.files {
            let mut merged = String::new();
            for (index, chunk) in file.chunks.iter().enumerate() {
                match chunk {
                    Chunk::Common(common) => merged.push_str(common),
                    Chunk::Conflict { .. } => {
                        let replacement = replacements.next().ok_or(Unsupported)?;
                        if index + 1 < file.chunks.len()
                            && !replacement.is_empty()
                            && !replacement.ends_with('\n')
                        {
                            return Err(Unsupported);
                        }
                        merged.push_str(replacement);
                    }
                }
            }
            if merged.starts_with("version https://git-lfs.github.com/spec/") {
                return Err(Unsupported);
            }
            let cr_bytes = if *crlf {
                merged.bytes().filter(|&byte| byte == b'\n').count()
            } else {
                0
            };
            if merged.len() + cr_bytes > crate::ordinary_limits::BLOB_BYTES {
                return Err(trees::limited(&file.path, Reason::TooLarge));
            }
            results.push(merged);
        }
        Ok(results)
    }

    /// Replace the editable regions in file and chunk order, with exactly
    /// one LF string per conflict. The source branch is the first parent.
    pub fn resolve(self, replacements: &[&str]) -> Result<Plan> {
        let results = self.results(replacements)?;
        let Self {
            ancestor_id,
            parents,
            until,
            graph,
            mut auto,
            additions,
            bytes,
            pending,
            ..
        } = self;
        let mut output = Output {
            graph: &graph,
            additions,
            bytes,
        };
        for ((file, mode, crlf), merged) in pending.files.into_iter().zip(results) {
            let encoded = if crlf {
                merged.replace('\n', "\r\n")
            } else {
                merged
            };
            let id = output.object(b'B', encoded.as_bytes())?;
            auto.insert(file.path, graph::Entry { mode, id });
        }
        let tree = trees::build(&mut output, &auto)?;
        output.plan(ancestor_id, tree, parents, until)
    }
}
