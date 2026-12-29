// SPDX-License-Identifier: MIT
use super::*;
use pr::{ReviewKind, ReviewPin};
use rv_git::ReadError;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Decision {
    pub kind: ReviewKind,
    pub version: u32,
    pub source: String,
    pub target: String,
    pub body: String,
}

impl Decision {
    pub(super) fn new(
        kind: ReviewKind,
        version: u32,
        source: String,
        target: String,
        body: &str,
    ) -> Option<Self> {
        let pin = ReviewPin::new(version, &source, &target)?;
        let body = body.replace("\r\n", "\n").replace('\r', "\n");
        let body = pr::review_body(pin, kind, &field(&body, true)?)?;
        Some(Self {
            kind,
            version,
            source,
            target,
            body,
        })
    }

    fn pin(&self) -> ReviewPin<'_> {
        ReviewPin {
            version: self.version,
            source: &self.source,
            target: &self.target,
        }
    }

    pub(super) fn revision(&self) -> Option<u32> {
        (self.version != 0).then_some(self.version)
    }

    pub(super) fn allowed(&self, actor: &str, row: &repo_facts::Pull) -> bool {
        self.kind == ReviewKind::Comment || actor != row.author
    }

    fn is_current(&self, latest: ReviewPin<'_>, live: Option<(&str, &str)>) -> bool {
        latest.source != latest.target
            && self.pin() == latest
            && live == Some((latest.source, latest.target))
    }
}

pub(super) struct Snapshot<'a> {
    // Keep this publication gate owned through the write transaction.
    _repo: git_session::Repository<'a>,
    branches: Vec<(String, String)>,
}

impl<'a> Snapshot<'a> {
    pub(super) fn capture(
        f: &'a volume::Fence,
        session: &'a [u8; 32],
        form: &Form,
        decision: &Decision,
    ) -> Result<Self, ReadError> {
        let id = std::num::NonZeroU32::new(form.number.try_into().map_err(|_| ReadError::Invalid)?)
            .ok_or(ReadError::Invalid)?;
        let selection = repo_facts::Page::Pulls(Some(id), None, Default::default());
        let (repo, data) = git_session::Repository::pull_page(f, &f.slug, session, selection)?;
        let repo_facts::Data::PullDetail(row, _, _) = data else {
            return Err(ReadError::Denied);
        };
        if !repo_pull_open::csrf_matches(&repo.actor, &form.csrf)
            || !decision.allowed(&repo.actor.name, &row)
        {
            return Err(ReadError::Denied);
        }
        if row.state != pr::State::Open || row.publication != pr::Publication::None {
            return Err(ReadError::Stale);
        }
        let branches = repo.branches()?;
        Ok(Self {
            _repo: repo,
            branches,
        })
    }

    pub(super) fn check(
        &self,
        f: &volume::Fence,
        row: &repo_facts::Pull,
        decision: &Decision,
    ) -> Result<(), ReadError> {
        let history = repo_pull_versions::history(f, row)?;
        let (version, source, target) = history
            .last()
            .map_or((0, row.src.as_str(), row.dst.as_str()), |entry| {
                (entry.number, entry.source.as_str(), entry.target.as_str())
            });
        let tip = |branch: &str| {
            self.branches
                .iter()
                .find(|(name, _)| name == branch)
                .map(|(_, tip)| tip.as_str())
        };
        let latest = ReviewPin {
            version,
            source,
            target,
        };
        let live = tip(&row.source).zip(tip(&row.target));
        if !decision.is_current(latest, live) {
            return Err(ReadError::Stale);
        }
        Ok(())
    }
}

pub(super) fn transition(
    notes: &[repo_facts::Comment],
    actor: &str,
    seen: usize,
    decision: &Decision,
) -> Result<Option<i64>, Outcome> {
    let mut own = notes
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, comment)| comment.author == actor)
        .filter_map(|(index, comment)| Some((index, comment, pr::review_note(&comment.body)?)))
        .peekable();
    if let Some((index, comment, _)) = own.peek() {
        if *index >= seen {
            return if comment.body == decision.body {
                Ok(Some(i64::from(comment.id.get())))
            } else {
                Err(Outcome::Resolved)
            };
        }
    }
    if decision.kind == ReviewKind::Withdraw {
        let previous = own
            .map(|(_, _, note)| note)
            .find(|note| note.pin == decision.pin() && note.kind != ReviewKind::Comment);
        if !previous
            .is_some_and(|note| matches!(note.kind, ReviewKind::Approve | ReviewKind::Changes))
        {
            return Err(Outcome::Resolved);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(kind: ReviewKind, version: u32, body: &str) -> Decision {
        Decision::new(kind, version, "1".repeat(40), "2".repeat(40), body).unwrap()
    }

    fn note(number: u32, author: &str, body: &str) -> repo_facts::Comment {
        repo_facts::Comment {
            id: rv_ui::collab_view::Number::new(number).unwrap(),
            author: author.into(),
            body: body.into(),
            created: 0,
        }
    }

    #[test]
    fn a_review_requires_the_latest_distinct_pair_and_both_live_refs() {
        let vote = decision(ReviewKind::Approve, 2, "");
        let pin = vote.pin();
        let live = Some((pin.source, pin.target));
        assert!(vote.is_current(pin, live));
        assert!(!vote.is_current(ReviewPin { version: 3, ..pin }, live));
        assert!(!vote.is_current(
            ReviewPin {
                source: pin.target,
                ..pin
            },
            live
        ));
        assert!(!vote.is_current(pin, Some((pin.target, pin.target))));
        assert!(!vote.is_current(pin, None));

        let same_tips =
            Decision::new(ReviewKind::Approve, 2, "1".repeat(40), "1".repeat(40), "").unwrap();
        let pin = same_tips.pin();
        assert!(!same_tips.is_current(pin, Some((pin.source, pin.target))));
    }

    #[test]
    fn latest_own_review_after_seen_is_the_only_possible_retry() {
        let approve = decision(ReviewKind::Approve, 2, "");
        let changes = decision(ReviewKind::Changes, 2, "Fix it.");
        let mut notes = vec![
            note(3, "alex", "ordinary conversation"),
            note(4, "alex", &approve.body),
            note(5, "jo", &changes.body),
            note(7, "alex", "another ordinary reply"),
        ];
        assert_eq!(transition(&notes, "alex", 1, &approve), Ok(Some(4)));
        assert_eq!(
            transition(&notes, "alex", 1, &changes),
            Err(Outcome::Resolved)
        );
        assert_eq!(transition(&notes, "alex", 2, &changes), Ok(None));
        notes.push(note(8, "alex", &changes.body));
        assert_eq!(transition(&notes, "alex", 1, &changes), Ok(Some(8)));
        assert_eq!(
            transition(&notes, "alex", 1, &approve),
            Err(Outcome::Resolved)
        );
    }

    #[test]
    fn withdrawals_require_an_active_own_decision_on_this_review_pin() {
        let approve = decision(ReviewKind::Approve, 2, "");
        let withdraw = decision(ReviewKind::Withdraw, 2, "");
        let original = decision(ReviewKind::Withdraw, 0, "");
        let comment = decision(ReviewKind::Comment, 2, "I reviewed the tests.");
        let mut notes = vec![
            note(1, "alex", &approve.body),
            note(2, "alex", &comment.body),
        ];
        assert_eq!(transition(&notes, "alex", 2, &withdraw), Ok(None));
        assert_eq!(
            transition(&notes, "alex", 2, &original),
            Err(Outcome::Resolved)
        );
        assert_eq!(
            transition(&notes, "jo", 2, &withdraw),
            Err(Outcome::Resolved)
        );
        notes.push(note(3, "alex", &withdraw.body));
        assert_eq!(transition(&notes, "alex", 2, &withdraw), Ok(Some(3)));
        assert_eq!(
            transition(&notes, "alex", 3, &withdraw),
            Err(Outcome::Resolved)
        );
    }
}
