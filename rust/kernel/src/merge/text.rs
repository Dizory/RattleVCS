// SPDX-License-Identifier: MIT
//! Use the same exact, bounded Myers diff as review. Offsets refer to
//! untouched base bytes, so CRLF and an absent final LF survive the merge.
use super::{line_diff, Chunk, Reason};
use crate::ordinary_limits::BLOB_BYTES;

#[derive(Debug, PartialEq, Eq)]
struct Change {
    start: usize,
    end: usize,
    data: Vec<u8>,
}
fn changes(base: &[u8], side: &[u8], budget: &mut usize) -> Result<Vec<Change>, Reason> {
    let mut changes = Vec::new();
    let mut offset = 0;
    let mut active = None;
    let script = line_diff::edits(base, side, budget, true).map_err(|_| Reason::TooLarge)?;
    super::alignment::check(&script, budget)?;
    for (op, line) in script {
        if op == b' ' {
            if let Some(change) = active.take() {
                changes.push(change);
            }
            offset += line.len();
            continue;
        }
        let edit = active.get_or_insert_with(|| Change {
            start: offset,
            end: offset,
            data: Vec::new(),
        });
        match op {
            b'-' => {
                offset += line.len();
                edit.end = offset;
            }
            b'+' => edit.data.extend_from_slice(line),
            _ => return Err(Reason::Overlap),
        }
    }
    if let Some(change) = active {
        changes.push(change);
    }
    Ok(changes)
}
pub(super) fn combine(
    base: &[u8],
    left: &[u8],
    right: &[u8],
    budget: &mut usize,
) -> Result<Vec<u8>, Reason> {
    for data in [base, left, right] {
        if data.contains(&0)
            || std::str::from_utf8(data).is_err()
            || data.starts_with(b"version https://git-lfs.github.com/spec/")
        {
            return Err(Reason::Binary);
        }
        *budget = budget.checked_sub(data.len()).ok_or(Reason::TooLarge)?;
    }
    let mut edits = changes(base, left, budget)?;
    edits.extend(changes(base, right, budget)?);
    edits.sort_unstable_by_key(|e| (e.start, e.end));
    edits.dedup();
    let mut out = Vec::new();
    let mut cursor = 0;
    for (n, edit) in edits.into_iter().enumerate() {
        // Touching hunks, including insertions at a replacement boundary,
        // are ambiguous. Identical concurrent hunks were coalesced above.
        if n > 0 && edit.start <= cursor {
            return Err(Reason::Overlap);
        }
        out.extend_from_slice(&base[cursor..edit.start]);
        out.extend_from_slice(&edit.data);
        cursor = edit.end;
    }
    out.extend_from_slice(&base[cursor..]);
    if out.len() > BLOB_BYTES {
        return Err(Reason::TooLarge);
    }
    Ok(out)
}

pub(super) struct Manual {
    pub chunks: Vec<Chunk>,
    pub crlf: bool,
}

pub(super) enum Merged {
    Automatic(Vec<u8>),
    Manual(Manual),
}

fn text_style(sides: &[&[u8]]) -> Result<bool, Reason> {
    let mut lf = false;
    let mut crlf = false;
    for &side in sides {
        let text = std::str::from_utf8(side).map_err(|_| Reason::Binary)?;
        if text.starts_with("version https://git-lfs.github.com/spec/")
            || text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        {
            return Err(Reason::Binary);
        }
        for (i, &byte) in side.iter().enumerate() {
            match byte {
                b'\r' if side.get(i + 1) != Some(&b'\n') => return Err(Reason::Binary),
                b'\n' if i > 0 && side[i - 1] == b'\r' => crlf = true,
                b'\n' => lf = true,
                _ => {}
            }
        }
    }
    if lf && crlf {
        return Err(Reason::Binary);
    }
    Ok(crlf)
}

fn normalized(side: &[u8]) -> String {
    std::str::from_utf8(side)
        .expect("validated textual lines")
        .replace("\r\n", "\n")
}

pub(super) fn added(target: &[u8], source: &[u8]) -> Result<Manual, Reason> {
    let crlf = text_style(&[target, source])?;
    Ok(Manual {
        crlf,
        chunks: vec![Chunk::Conflict {
            source: normalized(source),
            target: normalized(target),
        }],
    })
}

fn render_side(base: &[u8], start: usize, end: usize, edits: &[(Change, u8)], side: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut cursor = start;
    for (edit, mask) in edits {
        if mask & side != 0 {
            bytes.extend_from_slice(&base[cursor..edit.start]);
            bytes.extend_from_slice(&edit.data);
            cursor = edit.end;
        }
    }
    bytes.extend_from_slice(&base[cursor..end]);
    bytes
}

pub(super) fn manual(
    base: &[u8],
    target: &[u8],
    source: &[u8],
    budget: &mut usize,
) -> Result<Merged, Reason> {
    for data in [base, target, source] {
        if data.contains(&0)
            || std::str::from_utf8(data).is_err()
            || data.starts_with(b"version https://git-lfs.github.com/spec/")
        {
            return Err(Reason::Binary);
        }
        *budget = budget.checked_sub(data.len()).ok_or(Reason::TooLarge)?;
    }
    let left = changes(base, target, budget);
    let right = changes(base, source, budget);
    let (left, right) = match (left, right) {
        (Ok(left), Ok(right)) => (left, right),
        (Err(Reason::TooLarge), _) | (_, Err(Reason::TooLarge)) => return Err(Reason::TooLarge),
        (Err(Reason::Ambiguous), _) | (_, Err(Reason::Ambiguous)) => {
            let mut full = added(target, source)?;
            full.crlf = text_style(&[base, target, source])?;
            return Ok(Merged::Manual(full));
        }
        (Err(reason), _) | (_, Err(reason)) => return Err(reason),
    };
    const TARGET: u8 = 1;
    const SOURCE: u8 = 2;
    let mut tagged: Vec<_> = left
        .into_iter()
        .map(|edit| (edit, TARGET))
        .chain(right.into_iter().map(|edit| (edit, SOURCE)))
        .collect();
    tagged.sort_unstable_by(|(a, _), (b, _)| {
        (a.start, a.end, &a.data).cmp(&(b.start, b.end, &b.data))
    });
    let mut edits: Vec<(Change, u8)> = Vec::new();
    for (edit, side) in tagged {
        if let Some((previous, mask)) = edits.last_mut() {
            if edit == *previous {
                *mask |= side;
                continue;
            }
        }
        edits.push((edit, side));
    }
    let mut chunks = Vec::new();
    let mut common = Vec::new();
    let mut style = None;
    let mut cursor = 0;
    let mut i = 0;
    while let Some((first, _)) = edits.get(i) {
        let mut j = i + 1;
        let mut end = first.end;
        // Use the same touching-region rule as the ordinary merge.
        while let Some((next, _)) = edits.get(j).filter(|(next, _)| next.start <= end) {
            end = end.max(next.end);
            j += 1;
        }
        common.extend_from_slice(&base[cursor..first.start]);
        if j == i + 1 {
            common.extend_from_slice(&first.data);
        } else {
            if style.is_none() {
                style = Some(text_style(&[base, target, source])?);
            }
            if !common.is_empty() {
                chunks.push(Chunk::Common(normalized(&common)));
                common.clear();
            }
            let group = &edits[i..j];
            chunks.push(Chunk::Conflict {
                source: normalized(&render_side(base, first.start, end, group, SOURCE)),
                target: normalized(&render_side(base, first.start, end, group, TARGET)),
            });
        }
        cursor = end;
        i = j;
    }
    common.extend_from_slice(&base[cursor..]);
    if let Some(crlf) = style {
        if !common.is_empty() {
            chunks.push(Chunk::Common(normalized(&common)));
        }
        Ok(Merged::Manual(Manual { chunks, crlf }))
    } else if common.len() > BLOB_BYTES {
        Err(Reason::TooLarge)
    } else {
        Ok(Merged::Automatic(common))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(a: &[u8], b: &[u8], c: &[u8]) -> Result<Vec<u8>, Reason> {
        combine(a, b, c, &mut 2_000_000)
    }
    #[test]
    fn exact_bytes_insertions_deletions_and_shared_edits() {
        assert_eq!(
            run(b"a\r\nb\r\nc", b"A\r\nb\r\nc", b"a\r\nb\r\nC").unwrap(),
            b"A\r\nb\r\nC"
        );
        assert_eq!(
            run(b"a\nb\nc\n", b"b\nc\n", b"a\nb\nc\nd\n").unwrap(),
            b"b\nc\nd\n"
        );
        assert_eq!(
            run(b"a\nb\nc\nd\ne\n", b"A\nb\nC\nd\ne\n", b"a\nb\nC\nd\nE\n").unwrap(),
            b"A\nb\nC\nd\nE\n"
        );
    }
    #[test]
    fn repeated_context_cannot_double_insert_or_shift_an_edit() {
        assert_eq!(
            run(b"c\nb\na\na\n", b"b\na\na\na\n", b"c\nb\na\na\na\n"),
            Err(Reason::Ambiguous)
        );
        assert_eq!(
            run(b"c\nb\na\n", b"X\nY\nc\nb\na\nb\na\n", b"c\nb\nX\na\n"),
            Err(Reason::Ambiguous)
        );
        assert_eq!(
            run(b"c\n}\n}\na\n", b"C\n}\n}\na\n", b"c\n}\n}\nA\n").unwrap(),
            b"C\n}\n}\nA\n"
        );
    }
    #[test]
    fn never_resolve_ambiguous_edits_or_truncated_diffs() {
        for (a, b, c) in [
            ("a\nb\n", "A\nb\n", "a\nB\n"),
            ("a\n", "A\na\n", "B\na\n"),
            ("a\nb\n", "a\nx\nb\n", "a\nB\n"),
            ("a\nb\n", "a\n", "a\nB\n"),
        ] {
            assert_eq!(
                run(a.as_bytes(), b.as_bytes(), c.as_bytes()),
                Err(Reason::Overlap)
            );
        }
        assert_eq!(run(b"a\0", b"A", b"B"), Err(Reason::Binary));
        assert_eq!(run(b"a", b"\xff", b"B"), Err(Reason::Binary));
        assert_eq!(
            run(b"a", b"version https://git-lfs.github.com/spec/v1\n", b"B"),
            Err(Reason::Binary)
        );
        assert_eq!(combine(b"a", b"A", b"B", &mut 0), Err(Reason::TooLarge));
    }
}
