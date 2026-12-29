// SPDX-License-Identifier: MIT
//! Advisory reviews use the same bounded, append-only stream as line threads.
//! A decision belongs to an exact source AND target at a witnessed revision.
//! It never grants access or authorizes a merge.
use super::{Comment, Oid, reserved_reply};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ReviewKind {
    Comment,
    Approve,
    Changes,
    Withdraw,
}

impl ReviewKind {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "comment" => Some(Self::Comment),
            "approve" => Some(Self::Approve),
            "changes" => Some(Self::Changes),
            "withdraw" => Some(Self::Withdraw),
            _ => None,
        }
    }

    pub fn value(self) -> &'static str {
        match self {
            Self::Comment => "comment",
            Self::Approve => "approve",
            Self::Changes => "changes",
            Self::Withdraw => "withdraw",
        }
    }

    // Plain-text fallback for older clients that only understand PR replies.
    fn fallback(self) -> &'static str {
        match self {
            Self::Comment => "Reviewed.",
            Self::Approve => "Approved.",
            Self::Changes => "Requested changes.",
            Self::Withdraw => "Withdrew review.",
        }
    }

    fn accepts(self, text: &str) -> bool {
        if text.is_empty() {
            return matches!(self, Self::Approve | Self::Withdraw);
        }
        self != Self::Withdraw
            && text.len() <= 1800
            && text.chars().count() <= 800
            && !text.trim().is_empty()
            && !reserved_reply(text)
            && !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewPin<'a> {
    pub version: u32,
    pub source: &'a str,
    pub target: &'a str,
}

impl<'a> ReviewPin<'a> {
    pub fn new(version: u32, source: &'a str, target: &'a str) -> Option<Self> {
        Oid::from_git(source)?;
        Oid::from_git(target)?;
        (version <= 32).then_some(Self {
            version,
            source,
            target,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewNote<'a> {
    pub pin: ReviewPin<'a>,
    pub kind: ReviewKind,
    pub text: &'a str,
}

// Already reserved by both native PR writers before the first review rollout.
pub const REVIEW_PREFIX: &str = "<!-- rv-thread:review-v1 ";

pub fn review_body(pin: ReviewPin<'_>, kind: ReviewKind, text: &str) -> Option<String> {
    ReviewPin::new(pin.version, pin.source, pin.target)?;
    if !kind.accepts(text) {
        return None;
    }
    let body = format!(
        "{REVIEW_PREFIX}{} {} {} {} -->\n{}{}{}",
        kind.value(),
        pin.version,
        pin.source,
        pin.target,
        kind.fallback(),
        if text.is_empty() { "" } else { "\n\n" },
        text,
    );
    (body.len() <= 2048 && body.chars().count() <= 1000).then_some(body)
}

pub fn review_note(body: &str) -> Option<ReviewNote<'_>> {
    let (meta, rendered) = body.strip_prefix(REVIEW_PREFIX)?.split_once(" -->\n")?;
    let mut fields = meta.split(' ');
    let kind = ReviewKind::parse(fields.next()?)?;
    let number = fields.next()?;
    let version = number.parse::<u32>().ok()?;
    let pin = ReviewPin::new(version, fields.next()?, fields.next()?)?;
    if number != version.to_string() || fields.next().is_some() {
        return None;
    }
    let text = match rendered.strip_prefix(kind.fallback())? {
        "" => "",
        more => more.strip_prefix("\n\n").filter(|s| !s.is_empty())?,
    };
    kind.accepts(text).then_some(ReviewNote { pin, kind, text })
}

/// Assignments follow the PR rather than a particular commit. They are
/// cleared by an explicit cancellation or the requested person's next review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewRequest<'a> {
    pub reviewer: &'a str,
    pub cancel: bool,
}

impl<'a> ReviewRequest<'a> {
    pub fn new(reviewer: &'a str, cancel: bool) -> Option<Self> {
        let bytes = reviewer.as_bytes();
        (bytes.len() <= 32
            && bytes.first().is_some_and(u8::is_ascii_lowercase)
            && bytes.iter().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            }))
        .then_some(Self { reviewer, cancel })
    }

    pub fn body(self) -> String {
        let (op, title) = if self.cancel {
            ("cancel", "Review request removed for")
        } else {
            ("ask", "Review requested from")
        };
        format!(
            "{REVIEW_PREFIX}{op} {} -->\n{title} @{}.",
            self.reviewer, self.reviewer
        )
    }
}

pub fn review_request(body: &str) -> Option<ReviewRequest<'_>> {
    let (meta, _) = body.strip_prefix(REVIEW_PREFIX)?.split_once(" -->\n")?;
    let (op, name) = meta.split_once(' ')?;
    let cancel = match op {
        "ask" => false,
        "cancel" => true,
        _ => return None,
    };
    let request = ReviewRequest::new(name, cancel)?;
    (request.body() == body).then_some(request)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewStatus {
    None,
    Commented,
    Approved,
    Changes,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReviewFacts {
    /// A positive revision, if the selected comparison follows the opening pair.
    pub version: Option<u32>,
    pub reviewed_by: BTreeSet<String>,
    pub pending: BTreeSet<String>,
    /// None means that the latest pair could not be verified.
    pub status: Option<ReviewStatus>,
}

#[derive(Debug)]
pub(super) struct Reviewer {
    pub kind: ReviewKind,
    pub number: u32,
    pub created: i64,
}

#[derive(Debug, Default)]
pub struct ReviewSummary {
    pub facts: ReviewFacts,
    pub(super) reviewers: BTreeMap<String, Reviewer>,
    pub(super) other_versions: usize,
}

impl ReviewSummary {
    /// Replay the ordered snapshot before pagination. A comment never cancels
    /// a decision. A withdrawal affects only its author on this exact pair.
    pub fn new(author: &str, pin: Option<ReviewPin<'_>>, notes: &[Comment<'_>]) -> Self {
        let mut out = Self::default();
        for comment in notes.iter().take(128) {
            if let Some(request) = review_request(comment.body) {
                if request.cancel {
                    out.facts.pending.remove(request.reviewer);
                } else if request.reviewer != comment.author && request.reviewer != author {
                    out.facts.pending.insert(request.reviewer.to_owned());
                }
                continue;
            }
            let Some(note) = review_note(comment.body) else {
                continue;
            };
            if comment.author.is_empty()
                || (note.kind != ReviewKind::Comment && comment.author.eq_ignore_ascii_case(author))
            {
                continue;
            }
            if note.kind != ReviewKind::Withdraw {
                out.facts.reviewed_by.insert(comment.author.to_owned());
                out.facts.pending.remove(comment.author);
            }
            if pin != Some(note.pin) {
                out.other_versions += 1;
                continue;
            }
            let old = out.reviewers.get(comment.author);
            if old.is_some_and(|s| s.number >= comment.number.get()) {
                continue;
            }
            let decided =
                old.is_some_and(|s| matches!(s.kind, ReviewKind::Approve | ReviewKind::Changes));
            match note.kind {
                ReviewKind::Comment if decided => continue,
                ReviewKind::Withdraw => {
                    if decided {
                        out.reviewers.remove(comment.author);
                    }
                }
                kind => {
                    out.reviewers.insert(
                        comment.author.to_owned(),
                        Reviewer {
                            kind,
                            number: comment.number.get(),
                            created: comment.created,
                        },
                    );
                }
            }
        }
        out.facts.version = pin.map(|p| p.version).filter(|&n| n > 0);
        out.facts.status = pin.map(|_| {
            if out
                .reviewers
                .values()
                .any(|r| r.kind == ReviewKind::Changes)
            {
                ReviewStatus::Changes
            } else if out
                .reviewers
                .values()
                .any(|r| r.kind == ReviewKind::Approve)
            {
                ReviewStatus::Approved
            } else if !out.reviewers.is_empty() {
                ReviewStatus::Commented
            } else {
                ReviewStatus::None
            }
        });
        out
    }
}
