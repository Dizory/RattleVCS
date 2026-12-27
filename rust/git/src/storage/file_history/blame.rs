// SPDX-License-Identifier: MIT
//! Attribute one selected snapshot within its already verified first-parent window.
use super::{FileContent, LineOrigin, Reader};
use std::{borrow::Cow, collections::btree_map::Entry, collections::BTreeMap, time::Instant};

#[allow(dead_code)]
#[path = "../../../../line_diff.rs"]
mod line_diff;
use line_diff::{edits, Line, COMPARISON_BUDGET};

const MAX_LINES: usize = 4096;
const MAX_PREVIEW_BYTES: usize = 1024 * 1024;

pub(super) struct Revision {
    pub(super) oid: String,
    pub(super) blob: Option<String>,
}

fn line_count(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes
        .iter()
        .enumerate()
        .any(|(i, &byte)| byte == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
    {
        return None;
    }
    let count = bytes
        .split_inclusive(|&byte| byte == b'\n')
        .take(MAX_LINES + 1)
        .count();
    (count <= MAX_LINES).then_some(count)
}

// The pending line index is relative to the current commit. Its row in the
// requested revision remains fixed as the line moves back through parents.
type Pending = (usize, usize);

fn credit(assigned: &mut [Option<LineOrigin>], row: usize, oid: &str, line: usize) {
    assigned[row] = Some(LineOrigin {
        oid: oid.to_owned(),
        line: line + 1,
    });
}

fn propagate(
    changes: &[Line<'_>],
    pending: &mut Vec<Pending>,
    assigned: &mut [Option<LineOrigin>],
    oid: &str,
) {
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
                credit(assigned, row, oid, new);
            } else {
                pending.push((old, row));
            }
        }
        old += usize::from(op == b' ');
        new += 1;
    }
    debug_assert!(remaining.next().is_none());
}

pub(super) fn project(
    reader: &mut Reader<'_>,
    revisions: &[Revision],
    mut boundary_has_file: bool,
    content: &FileContent,
) -> Option<Vec<Option<LineOrigin>>> {
    let FileContent::Text(original) = content else {
        return None;
    };
    let count = line_count(original)?;
    let mut assigned = vec![None; count];
    if assigned.is_empty() {
        return Some(assigned);
    }

    let (mut current, parents) = revisions.split_last()?;
    let mut texts = BTreeMap::new();
    texts.insert(current.blob.as_deref()?, Cow::Borrowed(original.as_str()));
    let mut bytes_remaining = MAX_PREVIEW_BYTES.checked_sub(original.len())?;
    let mut comparisons = COMPARISON_BUDGET;
    let mut pending = (0..count).map(|row| (row, row)).collect::<Vec<_>>();

    for parent in parents.iter().rev() {
        if pending.is_empty() {
            return Some(assigned);
        }
        if Instant::now() >= reader.until {
            return None;
        }
        let current_id = current.blob.as_deref()?;
        let Some(parent_id) = parent.blob.as_deref() else {
            // The exact file was created here. Do not follow another path or
            // skip backwards across the gap.
            boundary_has_file = false;
            break;
        };
        if parent_id != current_id {
            if let Entry::Vacant(slot) = texts.entry(parent_id) {
                let FileContent::Text(older) = reader.content(parent_id).ok()? else {
                    return None;
                };
                bytes_remaining = bytes_remaining.checked_sub(older.len())?;
                line_count(&older)?;
                slot.insert(Cow::Owned(older));
            }
            let changes = edits(
                texts.get(parent_id)?.as_bytes(),
                texts.get(current_id)?.as_bytes(),
                &mut comparisons,
                true,
            )
            .ok()?;
            propagate(&changes, &mut pending, &mut assigned, &current.oid);
        }
        current = parent;
    }

    // The out-of-window parent's tree can prove a creation, but we do not
    // read its blob to assign any unresolved line when the file existed.
    if !boundary_has_file {
        for (line, row) in pending {
            credit(&mut assigned, row, &current.oid, line);
        }
    }
    Some(assigned)
}
