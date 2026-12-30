// SPDX-License-Identifier: MIT
//! Canonical, server-authored review notes for the browser and PR publisher.

fn valid_oid(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        && value.bytes().any(|b| b != b'0')
}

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
    pub(super) fn fallback(self) -> &'static str {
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
            && !text.starts_with("<!-- rv-thread:")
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
        (version <= 32 && valid_oid(source) && valid_oid(target)).then_some(Self {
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
