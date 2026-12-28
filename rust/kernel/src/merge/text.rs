// SPDX-License-Identifier: MIT
//! Use the same exact, bounded Myers diff as review. Offsets refer to
//! untouched base bytes, so CRLF and an absent final LF survive the merge.
use super::{line_diff, Reason};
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
