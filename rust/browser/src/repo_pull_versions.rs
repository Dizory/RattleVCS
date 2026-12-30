// SPDX-License-Identifier: MIT
//! Version links carry an ordinal only. Recover the exact Git pair from
//! the opening row and this repository's own immutable publication history.
use super::*;
use pr_revisions::{Change, Id};
use rv_git::ReadError;
use rv_ui::pr::UpdateKind;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Entry {
    pub number: u32,
    pub source: String,
    pub target: String,
    pub source_changed: bool,
    pub kind: UpdateKind,
}

pub(super) fn updates(entries: &[Entry]) -> Option<Vec<rv_ui::pr::Update<'_>>> {
    entries
        .iter()
        .map(|e| {
            Some(rv_ui::pr::Update {
                tip: rv_ui::code::Oid::from_git(if e.source_changed {
                    &e.source
                } else {
                    &e.target
                })?,
                source: e.source_changed,
                kind: e.kind,
            })
        })
        .collect()
}

pub(super) fn review_pair<'a>(
    row: &'a repo_facts::Pull,
    history: &'a [Entry],
    revision: Option<u32>,
) -> Option<(&'a str, &'a str)> {
    match revision {
        None => Some((&row.src, &row.dst)),
        Some(number) => history
            .iter()
            .find(|entry| entry.number == number)
            .map(|entry| (entry.source.as_str(), entry.target.as_str())),
    }
}

/// A user's most recent submitted review is a stable starting point even
/// after a withdrawal or another request. A reply is not a formal review.
pub(super) fn last_review(
    row: &repo_facts::Pull,
    history: &[Entry],
    actor: &str,
    notes: &[rv_ui::pr::Comment<'_>],
) -> Option<u32> {
    use rv_ui::pr::{review_note, ReviewKind};
    if history.is_empty() || row.count > 128 || row.count as usize != notes.len() {
        return None;
    }
    let (_, pin) = notes
        .iter()
        .filter(|note| note.author == actor)
        .filter_map(|note| {
            let review = review_note(note.body)?;
            if review.kind == ReviewKind::Withdraw
                || (review.kind != ReviewKind::Comment && row.author.eq_ignore_ascii_case(actor))
            {
                return None;
            }
            Some((note.number.get(), review.pin))
        })
        .max_by_key(|(number, _)| *number)?;
    let revision = (pin.version > 0).then_some(pin.version);
    let pair = review_pair(row, history, revision)?;
    (pair == (pin.source, pin.target)).then_some(pin.version)
}

impl Entry {
    pub fn select(&self, row: &mut repo_facts::Pull) {
        // This is a private rendering copy. The SQL pins never move.
        row.src.clone_from(&self.source);
        row.dst.clone_from(&self.target);
    }
}

pub(super) fn number(raw: &str) -> Option<u32> {
    owned_fd::revision_number(raw)
}

fn oid(hex: &str) -> Option<Id> {
    if !rv_git::hex_id(hex.as_bytes()) {
        return None;
    }
    let mut id = [0; 20];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MergeKind {
    FastForward,
    TwoParents,
    Squash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Push,
    Source {
        kind: UpdateKind,
        pr: u32,
        review: Option<u32>,
        base: Id,
    },
    Merge {
        pr: u32,
        review: Option<u32>,
        method: MergeKind,
    },
}

fn movement(raw: &[u8]) -> Option<(Change<'_>, Kind)> {
    if raw.len() != 421 || raw[109] != 2 {
        return None;
    }
    // Fork receipts use the old-ref slot for origin evidence. Neither
    // importing a fork nor opening its inbound branch replaces a ref.
    let before = match &raw[..4] {
        b"RPF1" if raw[88..109].iter().all(|&b| b == 0) => None,
        b"RPF3" if raw[108] == 0 => None,
        b"RPF1" | b"RPF3" => return None,
        _ => match raw[56] {
            0 if raw[57..109].iter().all(|&b| b == 0) => None,
            1 | 2 => Some(raw[57..77].try_into().ok()?),
            _ => return None,
        },
    };
    let after: Id = raw[110..130].try_into().ok()?;
    let len = u16::from_be_bytes(raw[195..197].try_into().ok()?) as usize;
    let actor = raw[162] as usize;
    if !(1..=192).contains(&len)
        || !(1..=32).contains(&actor)
        || raw[197 + len..389].iter().any(|&v| v != 0)
        || raw[163 + actor..195].iter().any(|&v| v != 0)
        || before == Some(after)
        || after == [0; 20]
        || before == Some([0; 20])
    {
        return None;
    }
    let branch = std::str::from_utf8(&raw[197..197 + len]).ok()?;
    let change = Change {
        branch,
        before,
        after,
    };
    let ordinary = match &raw[..4] {
        b"RPB1" => true,
        b"RPB2" => before.is_none() && branch != "main",
        b"RPF1" => branch == "main",
        b"RPF2" => before.is_some() && branch == "main",
        b"RPF3" => {
            let source = raw[browser_fork::SOURCE_FIELD].try_into().ok()?;
            let base: Id = raw[88..108].try_into().ok()?;
            base != [0; 20]
                && base != after
                && branch
                    == browser_fork::receiving_branch(
                        &source,
                        &rv_git::merge_hex(after),
                        &rv_git::merge_hex(base),
                    )
        }
        b"RPE1" => before.is_some() || branch == "main",
        b"RPT1" => before.is_none() && branch == "main",
        _ => false,
    };
    if ordinary {
        return Some((change, Kind::Push));
    }
    let old = before?;
    let pr = u32::from_be_bytes(raw[163..167].try_into().ok()?);
    if !(1..=i32::MAX as u32).contains(&pr) {
        return None;
    }
    let index = || {
        let n = u32::from_be_bytes(raw[159 + actor..163 + actor].try_into().ok()?);
        (1..=32).contains(&n).then_some(n)
    };
    let kind = match (&raw[..4], actor) {
        (b"RPR1" | b"RPU1", 24) | (b"RPR2" | b"RPU2", 28) => {
            let base: Id = raw[167..187].try_into().ok()?;
            if [old, after, [0; 20]].contains(&base) {
                return None;
            }
            Kind::Source {
                kind: if raw.starts_with(b"RPU") {
                    UpdateKind::BranchUpdate
                } else {
                    UpdateKind::Resolution
                },
                pr,
                review: if actor == 28 { Some(index()?) } else { None },
                base,
            }
        }
        (b"RPP1" | b"RPP2" | b"RPP5", 26) | (b"RPP3" | b"RPP4" | b"RPP6", 30) => Kind::Merge {
            pr,
            review: if actor == 30 { Some(index()?) } else { None },
            method: match &raw[..4] {
                b"RPP2" | b"RPP4" => MergeKind::TwoParents,
                b"RPP5" | b"RPP6" => MergeKind::Squash,
                _ => MergeKind::FastForward,
            },
        },
        _ => return None,
    };
    Some((change, kind))
}

pub(super) fn versions(row: &repo_facts::Pull, records: &[Vec<u8>]) -> Option<Vec<Entry>> {
    history_from_records(row, records).map(|(entries, _)| entries)
}

fn archived(raw: &[u8]) -> Option<(&str, rv_git::ArchivedBranch)> {
    if raw.len() != 421 || !raw.starts_with(b"RPD1") || raw[56] != 2 || raw[125..162].iter().any(|&v| v != 0) {
        return None;
    }
    let ordinal = u32::from_be_bytes(raw[4..8].try_into().ok()?);
    let len = u16::from_be_bytes(raw[195..197].try_into().ok()?) as usize;
    let actor = raw[162] as usize;
    if !(1..=rv_git::BRANCH_TRANSACTIONS).contains(&ordinal) || !(1..=192).contains(&len)
        || !(1..=32).contains(&actor) || raw[197 + len..389].iter().any(|&v| v != 0)
        || raw[163 + actor..195].iter().any(|&v| v != 0) {
        return None;
    }
    let branch = std::str::from_utf8(&raw[197..197 + len]).ok()?;
    if !rv_git::valid_branch(branch.as_bytes()) || branch == "main" || branch == "fork-incoming" || branch.starts_with("fork-incoming/") {
        return None;
    }
    let read = |o: usize| Some(u64::from_be_bytes(raw[o..o + 8].try_into().ok()?));
    let directory = (read(109)?, read(117)?);
    let inode = (read(77)?, read(85)?);
    let tip = raw[57..77].try_into().ok()?;
    if tip == [0; 20] || directory.1 == 0 || inode.1 == 0 || directory.0 != inode.0 || directory.0 != read(8)? {
        return None;
    }
    Some((branch, rv_git::ArchivedBranch { ordinal, tip, directory, inode }))
}

fn history_from_records(row: &repo_facts::Pull, records: &[Vec<u8>]) -> Option<(Vec<Entry>, bool)> {
    let mut changes = Vec::new();
    let mut edits = Vec::new();
    let mut merged = None;
    for raw in records {
        if raw.starts_with(b"RPD1") {
            archived(raw)?;
            continue;
        }
        let (change, kind) = movement(raw)?;
        match kind {
            Kind::Merge { pr, review, method } if pr == row.id.get() => {
                if change.branch != row.target || change.after != oid(row.merged.as_ref()?)? {
                    return None;
                }
                // Later pushes must never become part of the merged review.
                merged = Some((review, method, change.before?, change.after));
                break;
            }
            Kind::Source {
                kind,
                pr,
                review,
                base,
            } if pr == row.id.get() => {
                if change.branch != row.source {
                    return None;
                }
                edits.push((
                    review.unwrap_or(0),
                    change.before?,
                    base,
                    change.after,
                    kind,
                ));
            }
            _ => (),
        }
        changes.push(change);
    }
    let from = oid(&row.src)?;
    let base = oid(&row.dst)?;
    let pairs = pr_revisions::history(&row.source, &row.target, from, base, &changes)?;
    let mut entries: Vec<_> = pairs
        .iter()
        .enumerate()
        .map(|(i, item)| Entry {
            number: item.number,
            source: rv_git::merge_hex(item.source),
            target: rv_git::merge_hex(item.target),
            source_changed: item.source != if i == 0 { from } else { pairs[i - 1].source },
            kind: UpdateKind::Push,
        })
        .collect();
    for (previous, source, target, result, kind) in edits {
        let i = previous as usize;
        let before = if i == 0 {
            (from, base)
        } else {
            (pairs.get(i - 1)?.source, pairs[i - 1].target)
        };
        let after = pairs.get(i)?;
        if before != (source, target)
            || (after.source, after.target) != (result, target)
            || entries[i].kind != UpdateKind::Push
        {
            return None;
        }
        entries[i].kind = kind;
    }
    let squash = if let Some((review, method, old, result)) = merged {
        let generated = method != MergeKind::FastForward;
        let (head, target) = pairs.last().map_or((from, base), |p| (p.source, p.target));
        let legacy_resolution = review.is_none()
            && !generated
            && entries.len() == 1
            && entries[0].kind == UpdateKind::Resolution;
        if (!legacy_resolution && review != pairs.last().map(|p| p.number))
            || target != old
            || (head == result) == generated
        {
            return None;
        }
        method == MergeKind::Squash
    } else if row.merged.is_some() {
        // A pre-enrollment merge cannot acquire reviews from subsequent pushes.
        return Some((Vec::new(), false));
    } else {
        false
    };
    Some((entries, squash))
}

/// Caller holds the publication gate acquired with the authorized PR page.
pub(super) fn history(f: &volume::Fence, row: &repo_facts::Pull) -> Result<Vec<Entry>, ReadError> {
    let lease = f.maintenance().ok_or(ReadError::Unavailable)?;
    let records = lease.published_moves(f).ok_or(ReadError::Unavailable)?;
    versions(row, &records).ok_or(ReadError::Stale)
}

/// A retired branch can only witness history under its exact journal receipt.
pub(super) fn historical_witnesses(f: &volume::Fence, row: &repo_facts::Pull)
    -> Result<(Vec<Entry>, bool, [Option<rv_git::ArchivedBranch>; 2]), ReadError> {
    let lease = f.maintenance().ok_or(ReadError::Unavailable)?;
    let records = lease.published_moves(f).ok_or(ReadError::Unavailable)?;
    let (entries, squash) = history_from_records(row, &records).ok_or(ReadError::Stale)?;
    let mut witnesses = [None; 2];
    for raw in records.iter().filter(|row| row.starts_with(b"RPD1")) {
        let (branch, pin) = archived(raw).ok_or(ReadError::Stale)?;
        let slot = if branch == row.source { &mut witnesses[0] }
                   else if branch == row.target { &mut witnesses[1] }
                   else { continue };
        if slot.replace(pin).is_some() || row.state == rv_ui::pr::State::Open { return Err(ReadError::Stale); }
    }
    Ok((entries, squash, witnesses))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rv_ui::pr;

    fn pull() -> repo_facts::Pull {
        repo_facts::Pull {
            reviews: None,
            candidates: Vec::new(),
            id: 7.try_into().unwrap(),
            source: "work".into(),
            target: "main".into(),
            src: rv_git::merge_hex([1; 20]),
            dst: rv_git::merge_hex([2; 20]),
            title: "Changes".into(),
            author: "writer".into(),
            body: String::new(),
            created: 1,
            count: 0,
            merged: None,
            merged_by: None,
            state: pr::State::Open,
            draft: false,
            publication: pr::Publication::None,
        }
    }

    fn record(tag: &[u8; 4], branch: &str, old: u8, new: u8, n: u32) -> Vec<u8> {
        let mut raw = vec![0; 421];
        raw[..4].copy_from_slice(tag);
        raw[56] = 2;
        raw[57..77].fill(old);
        raw[109] = 2;
        raw[110..130].fill(new);
        raw[196] = branch.len() as u8;
        raw[197..197 + branch.len()].copy_from_slice(branch.as_bytes());
        raw[163..167].copy_from_slice(&7u32.to_be_bytes());
        let end = match tag {
            b"RPB1" => {
                raw[163..167].copy_from_slice(b"user");
                167
            }
            b"RPR1" | b"RPR2" | b"RPU1" | b"RPU2" => {
                raw[167..187].fill(2);
                187
            }
            _ => {
                raw[167..189].fill(b'x');
                189
            }
        };
        if n != 0 {
            raw[end..end + 4].copy_from_slice(&n.to_be_bytes());
        }
        raw[162] = (end - 163) as u8 + if n != 0 { 4 } else { 0 };
        raw
    }

    #[test]
    fn fork_origins_web_branches_and_editor_changes_keep_reviews_available() {
        let row = pull();
        let origin = [12; 32];
        let branch = browser_fork::receiving_branch(&origin, &rv_git::merge_hex([6; 20]), &row.dst);
        let mut incoming = record(b"RPB1", &branch, 0, 6, 0);
        incoming[..4].copy_from_slice(b"RPF3");
        incoming[56..88].copy_from_slice(&origin);
        incoming[88..108].fill(2);
        let mut fork = record(b"RPB1", "main", 0, 2, 0);
        fork[..4].copy_from_slice(b"RPF1");
        fork[56..88].copy_from_slice(&origin);
        let mut created = record(b"RPB1", "work", 0, 1, 0);
        created[..4].copy_from_slice(b"RPB2");
        created[56] = 0;
        let mut edit = record(b"RPB1", "work", 1, 3, 0);
        edit[..4].copy_from_slice(b"RPE1");
        let mut sync = record(b"RPB1", "main", 2, 4, 0);
        sync[..4].copy_from_slice(b"RPF2");
        let versions = versions(&row, &[fork, created, incoming.clone(), edit, sync]).unwrap();
        let mut template = record(b"RPB1", "main", 0, 2, 0);
        template[..4].copy_from_slice(b"RPT1");
        assert!(movement(&template).is_none());
        template[56] = 0;
        assert_eq!(movement(&template).unwrap().0.before, None);
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[1].source, rv_git::merge_hex([3; 20]));
        assert_eq!(versions[1].target, rv_git::merge_hex([4; 20]));
        incoming[88] ^= 1;
        assert!(movement(&incoming).is_none());
    }

    #[test]
    fn only_a_verified_review_by_this_actor_anchors_a_personal_comparison() {
        let mut row = pull();
        let history = versions(
            &row,
            &[
                record(b"RPB1", "work", 1, 3, 0),
                record(b"RPB1", "main", 2, 4, 0),
            ],
        )
        .unwrap();
        let first = pr::ReviewPin::new(0, &row.src, &row.dst).unwrap();
        let pushed = pr::ReviewPin::new(1, &history[0].source, &history[0].target).unwrap();
        let approved = pr::review_body(first, pr::ReviewKind::Approve, "").unwrap();
        let response = pr::review_body(pushed, pr::ReviewKind::Comment, "Checked").unwrap();
        let withdrawn = pr::review_body(pushed, pr::ReviewKind::Withdraw, "").unwrap();
        let pending = pr::ReviewRequest::new("other", false).unwrap().body();
        let note = |n: u32, author, body| pr::Comment {
            number: n.try_into().unwrap(),
            author,
            body,
            created: 1,
        };
        let mut notes = [
            note(1, "reader", &approved),
            note(2, "other", &approved),
            note(3, "reader", &response),
            note(4, "reader", &withdrawn),
            note(5, "reader", "A later reply."),
            note(6, "writer", &pending),
        ];
        row.count = notes.len() as u32;
        assert_eq!(last_review(&row, &history, "reader", &notes), Some(1));
        assert_eq!(last_review(&row, &history, "other", &notes), Some(0));
        assert_eq!(last_review(&row, &history, "writer", &notes), None);
        assert_eq!(last_review(&row, &history, "reader", &notes[..5]), None);
        assert_eq!(last_review(&row, &[], "reader", &notes), None);
        let wrong = pr::review_body(
            pr::ReviewPin {
                target: &history[1].target,
                ..pushed
            },
            pr::ReviewKind::Approve,
            "",
        )
        .unwrap();
        notes[2] = note(3, "reader", &wrong);
        assert_eq!(last_review(&row, &history, "reader", &notes), None);
        let wrong = pr::review_body(
            pr::ReviewPin {
                source: first.source,
                ..pushed
            },
            pr::ReviewKind::Approve,
            "",
        )
        .unwrap();
        notes[2] = note(3, "reader", &wrong);
        assert_eq!(last_review(&row, &history, "reader", &notes), None);
    }

    #[test]
    fn squash_freezes_a_review_and_does_not_block_other_pull_history() {
        let mut row = pull();
        row.state = pr::State::Merged;
        row.merged = Some(rv_git::merge_hex([4; 20]));
        let opening = record(b"RPP5", "main", 2, 4, 0);
        assert_eq!(history_from_records(&row, &[opening]), Some((Vec::new(), true)));

        let source = record(b"RPB1", "work", 1, 3, 0);
        let mut revision = record(b"RPP6", "main", 2, 4, 1);
        let later = record(b"RPB1", "work", 3, 5, 0);
        let (frozen, squash) = history_from_records(&row, &[source.clone(), revision.clone(), later]).unwrap();
        assert!(squash);
        assert_eq!(frozen.len(), 1);
        assert_eq!(frozen[0].source, rv_git::merge_hex([3; 20]));

        revision[166] = 8;
        row.state = pr::State::Open;
        row.merged = None;
        let (other_pull, squash) = history_from_records(&row, &[source, revision]).unwrap();
        assert!(!squash);
        assert_eq!(other_pull.len(), 2);
        assert_eq!(other_pull[1].target, rv_git::merge_hex([4; 20]));
    }

    #[test]
    fn exact_resolution_and_merge_reviews_survive_later_pushes() {
        let mut row = pull();
        let mut records = vec![
            record(b"RPB1", "work", 1, 3, 0),
            record(b"RPR2", "work", 3, 4, 1),
        ];
        let entries = versions(&row, &records).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].kind, UpdateKind::Push);
        assert_eq!(entries[1].kind, UpdateKind::Resolution);
        assert_eq!(entries[0].source, rv_git::merge_hex([3; 20]));
        assert_eq!(entries[1].source, rv_git::merge_hex([4; 20]));
        row.state = pr::State::Merged;
        row.merged = Some(rv_git::merge_hex([4; 20]));
        records.push(record(b"RPP3", "main", 2, 4, 2));
        records.push(record(b"RPB1", "main", 4, 5, 0));
        records.push(record(b"RPB1", "work", 4, 6, 0));
        assert_eq!(versions(&row, &records).unwrap(), entries);
        // A resolution for another PR still moved this branch, but must
        // never be displayed as this PR's own resolution.
        records[1][166] = 8;
        assert_eq!(versions(&row, &records).unwrap()[1].kind, UpdateKind::Push);
        records[1][166] = 7;
        for (index, byte) in [
            (1, 174),
            (1, 190),
            (1, 58),
            (2, 57),
            (2, 192),
            (2, 199),
            (2, 110),
        ] {
            records[index][byte] ^= 1;
            assert!(
                versions(&row, &records).is_none(),
                "record {index} byte {byte}"
            );
            records[index][byte] ^= 1;
        }
    }

    #[test]
    fn an_unrelated_resolution_is_only_an_ordinary_branch_update() {
        let mut other = record(b"RPR1", "work", 1, 3, 0);
        other[166] = 8;
        let mut row = pull();
        let published = versions(&row, &[other]).unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].kind, UpdateKind::Push);
        row.state = pr::State::Merged;
        row.merged = Some(rv_git::merge_hex([3; 20]));
        let legacy = [
            record(b"RPR1", "work", 1, 3, 0),
            record(b"RPP1", "main", 2, 3, 0),
        ];
        assert_eq!(
            versions(&row, &legacy).unwrap()[0].kind,
            UpdateKind::Resolution
        );
    }

    #[test]
    fn clean_source_updates_require_a_matching_pair_and_a_separate_versioned_merge() {
        let mut row = pull();
        let initial = record(b"RPU1", "work", 1, 3, 0);
        let mut later = record(b"RPU2", "work", 3, 5, 2);
        later[167..187].fill(4);
        let mut records = vec![initial.clone(), record(b"RPB1", "main", 2, 4, 0), later];
        let entries = versions(&row, &records).unwrap();
        assert_eq!(entries[0].kind, UpdateKind::BranchUpdate);
        assert_eq!(entries[1].kind, UpdateKind::Push);
        assert!(!entries[1].source_changed);
        assert_eq!(entries[2].kind, UpdateKind::BranchUpdate);
        assert_eq!(entries[2].target, rv_git::merge_hex([4; 20]));
        records[2][190] = 1;
        assert!(versions(&row, &records).is_none());
        records[2][190] = 2;
        records[2][167] = 2;
        assert!(versions(&row, &records).is_none());
        row.state = pr::State::Merged;
        row.merged = Some(rv_git::merge_hex([3; 20]));
        assert!(versions(&row, &[initial.clone(), record(b"RPP1", "main", 2, 3, 0)]).is_none());
        assert_eq!(
            versions(&row, &[initial, record(b"RPP3", "main", 2, 3, 1)]).unwrap()[0].kind,
            UpdateKind::BranchUpdate
        );
    }

    #[test]
    fn only_a_canonical_numbered_card_or_tab_can_cross_the_primary_route() {
        let base = "/r/demo/pulls/4/revisions/3";
        for suffix in [
            "",
            "?after=20",
            "/commits",
            "/files",
            "/files?file=1&line=R1",
            "/updates",
            "/updates?file=2",
            "/incoming",
            "/incoming?file=2",
            "/conflicts",
        ] {
            let url = format!("{base}{suffix}");
            assert_eq!(
                owned_fd::lane(&url, "GET"),
                Some((owned_fd::Lane::Nested, Some("demo")))
            );
            assert!(owned_fd::lane(&url, "POST").is_none());
            assert!(!owned_fd::peer_read(&url, "GET", "demo"));
            assert_eq!(frontend::target(&url), url);
        }
        for suffix in [
            "03",
            "0",
            "33",
            "1?file=1",
            "+1",
            "1/other",
            "3/revisions/3",
            "3/conflicts?q=1",
        ] {
            let url = format!("/r/demo/pulls/4/revisions/{suffix}");
            assert!(owned_fd::lane(&url, "GET").is_none());
            assert_eq!(frontend::target(&url), "/");
        }
    }
}
