// SPDX-License-Identifier: MIT
//! Reconstruct a PR's numbered comparisons without changing its opening
//! snapshot or allocating numbers for unrelated activity. The caller supplies
//! the protected journal's published moves in order, before the PR's own
//! final merge. Neither timestamps nor user-authored text are witnesses.

use std::collections::BTreeSet;

pub type Id = [u8; 20];
const MAX_REVISIONS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change<'a> {
    pub branch: &'a str,
    pub before: Option<Id>,
    pub after: Id,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revision {
    pub number: u32,
    pub source: Id,
    pub target: Id,
}

/// Only fast-forward branch histories are admitted by the native publisher.
/// A non-moving branch can predate the journal. Otherwise its first 'before'
/// is the baseline (possibly absent for a newly created branch).
pub fn history(
    source: &str,
    target: &str,
    from: Id,
    base: Id,
    changes: &[Change<'_>],
) -> Option<Vec<Revision>> {
    if source.is_empty()
        || target.is_empty()
        || source == target
        || from == base
        || [from, base].contains(&[0; 20])
        || changes.len() > rv_git::BRANCH_TRANSACTIONS as usize
    {
        return None;
    }
    let start = |name, initial| {
        changes
            .iter()
            .find(|c| c.branch == name)
            .map_or(Some(initial), |c| c.before)
    };
    let mut tips = [start(source, from), start(target, base)];
    let mut seen = [BTreeSet::from([tips[0]]), BTreeSet::from([tips[1]])];
    let opening = [Some(from), Some(base)];
    let mut opened = tips == opening;
    let mut result = Vec::new();
    for change in changes {
        let side = match change.branch {
            s if s == source => 0,
            t if t == target => 1,
            _ => continue,
        };
        if tips[side] != change.before
            || change.before == Some([0; 20])
            || change.after == [0; 20]
            || !seen[side].insert(Some(change.after))
        {
            return None;
        }
        tips[side] = Some(change.after);
        if opened {
            if result.len() >= MAX_REVISIONS {
                return None;
            }
            result.push(Revision {
                number: result.len() as u32 + 1,
                source: tips[0]?,
                target: tips[1]?,
            });
        } else {
            opened = tips == opening;
        }
    }
    opened.then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn movement(branch: &str, old: u8, new: u8) -> Change<'_> {
        Change {
            branch,
            before: (old != 0).then_some([old; 20]),
            after: [new; 20],
        }
    }

    fn revisions(changes: &[Change<'_>]) -> Option<Vec<Revision>> {
        history("work", "main", [2; 20], [1; 20], changes)
    }

    #[test]
    fn numbers_start_after_both_opening_tips_and_ignore_other_pushes() {
        let changes = [
            movement("main", 0, 1),
            movement("work", 0, 6),
            movement("work", 6, 2),
            movement("work", 2, 3),
            movement("other", 0, 8),
            movement("main", 1, 4),
            movement("work", 3, 5),
        ];
        let expected = vec![
            Revision {
                number: 1,
                source: [3; 20],
                target: [1; 20],
            },
            Revision {
                number: 2,
                source: [3; 20],
                target: [4; 20],
            },
            Revision {
                number: 3,
                source: [5; 20],
                target: [4; 20],
            },
        ];
        assert_eq!(revisions(&changes), Some(expected.clone()));
        assert_eq!(revisions(&changes[..5]).as_deref(), Some(&expected[..1]));
        assert_eq!(revisions(&changes[3..]), Some(expected));
        assert_eq!(revisions(&[]), Some(vec![]));
    }

    #[test]
    fn an_unchanged_branch_can_predate_the_journal_and_tips_can_converge() {
        let changes = [movement("main", 1, 2), movement("work", 2, 4)];
        assert_eq!(revisions(&changes[..1]).unwrap()[0].source, [2; 20]);
        assert_eq!(revisions(&changes[..1]).unwrap()[0].target, [2; 20]);
        assert_eq!(revisions(&changes).unwrap()[1].number, 2);
    }

    #[test]
    fn missing_opening_pairs_discontinuities_and_reused_tips_are_not_versions() {
        for changes in [
            [movement("work", 2, 3), movement("main", 4, 1)],
            [movement("work", 2, 3), movement("work", 5, 6)],
            [movement("work", 2, 3), movement("work", 3, 2)],
            [movement("work", 2, 3), movement("work", 3, 0)],
        ] {
            assert!(revisions(&changes).is_none());
        }
    }

    #[test]
    fn repository_journal_and_numbered_reviews_have_independent_limits() {
        let changes = vec![movement("other", 0, 3); rv_git::BRANCH_TRANSACTIONS as usize];
        assert_eq!(revisions(&changes), Some(Vec::new()));
        let mut too_many = changes;
        too_many.push(movement("other", 0, 3));
        assert!(revisions(&too_many).is_none());

        let mut actual: Vec<_> = (2..=33).map(|id| movement("work", id, id + 1)).collect();
        assert_eq!(revisions(&actual).unwrap().len(), MAX_REVISIONS);
        actual.push(movement("work", 34, 35));
        assert!(revisions(&actual).is_none());
    }
}
