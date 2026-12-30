// SPDX-License-Identifier: MIT
//! Bounded request on the private owner/browser channel. The owner selects
//! an admitted repository and rechecks the session and source pin.
use crate::browser_pr::{valid_username, Session};

pub const LIMIT: usize = 608;

pub(crate) fn valid_slug(slug: &str) -> bool {
    !slug.is_empty() && slug.len() <= 63 && !slug.starts_with('-') && !slug.ends_with('-')
        && slug.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub struct Create<'a> {
    pub session: Session<'a>,
    pub slug: &'a str,
    pub source: &'a str,
    pub target: &'a str,
    pub expected: &'a str,
}

pub struct Delete<'a> {
    pub session: Session<'a>,
    pub slug: &'a str,
    pub branch: &'a str,
    pub expected: &'a str,
}

impl<'a> Delete<'a> {
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !valid_slug(self.slug) || !valid_username(self.session.username)
            || self.session.csrf.len() != 43 || !self.session.csrf.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            || !rv_git::valid_branch(self.branch.as_bytes()) || self.expected.len() != 40
            || !self.expected.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
            || !self.expected.bytes().any(|c| c != b'0')
        { return None; }
        let mut bytes = b"RVBD1".to_vec();
        bytes.extend_from_slice(self.session.digest);
        for field in [self.session.username, self.session.csrf, self.slug, self.branch, self.expected] {
            bytes.extend_from_slice(field.as_bytes());
            bytes.push(0);
        }
        (bytes.len() <= LIMIT).then_some(bytes)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > LIMIT { return None; }
        let (digest, fields) = bytes.strip_prefix(b"RVBD1")?.split_first_chunk::<32>()?;
        let mut fields = std::str::from_utf8(fields.strip_suffix(&[0])?).ok()?.split('\0');
        let value = Self {
            session: Session { digest, username: fields.next()?, csrf: fields.next()? },
            slug: fields.next()?, branch: fields.next()?, expected: fields.next()?,
        };
        (fields.next().is_none() && value.encode()?.as_slice() == bytes).then_some(value)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DeleteOutcome { Deleted = 1, Denied, Stale, Protected, Dependencies, Packed, Unavailable, Uncertain }

impl DeleteOutcome {
    pub fn encode(self) -> [u8; 5] {
        [b'R', b'V', b'B', b'D', self as u8]
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Some(match bytes.strip_prefix(b"RVBD")? {
            [1] => Self::Deleted, [2] => Self::Denied, [3] => Self::Stale,
            [4] => Self::Protected, [5] => Self::Dependencies, [6] => Self::Packed,
            [7] => Self::Unavailable, [8] => Self::Uncertain, _ => return None,
        })
    }
}

impl<'a> Create<'a> {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let valid_csrf = self.session.csrf.len() == 43
            && self.session.csrf.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'));
        let branch = |s: &str| !s.is_empty() && s.len() <= 192 && !s.as_bytes().contains(&0);
        let valid_oid = self.expected.len() == 40
            && self.expected.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
            && self.expected.bytes().any(|c| c != b'0');
        if !valid_slug(self.slug) || !valid_username(self.session.username) || !valid_csrf || !valid_oid
            || !branch(self.source) || !branch(self.target) || self.source == self.target {
            return None;
        }
        let mut bytes = b"RVBC1".to_vec();
        bytes.extend_from_slice(self.session.digest);
        for field in [self.session.username, self.session.csrf, self.slug, self.source, self.target, self.expected] {
            bytes.extend_from_slice(field.as_bytes());
            bytes.push(0);
        }
        (bytes.len() <= LIMIT).then_some(bytes)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > LIMIT { return None; }
        let raw = bytes.strip_prefix(b"RVBC1")?;
        let (digest, fields) = raw.split_first_chunk::<32>()?;
        let mut fields = std::str::from_utf8(fields.strip_suffix(&[0])?).ok()?.split('\0');
        let value = Self {
            session: Session { digest, username: fields.next()?, csrf: fields.next()? },
            slug: fields.next()?, source: fields.next()?, target: fields.next()?, expected: fields.next()?,
        };
        if fields.next().is_some() { return None; }
        (value.encode()?.as_slice() == bytes).then_some(value)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome { Created, Denied, Conflict, Unavailable, Uncertain }

impl Outcome {
    pub fn encode(self) -> [u8; 5] {
        let code = match self {
            Self::Created => 1, Self::Denied => 2, Self::Conflict => 3,
            Self::Unavailable => 4, Self::Uncertain => 5,
        };
        [b'R', b'V', b'B', b'C', code]
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Some(match bytes.strip_prefix(b"RVBC")? {
            [1] => Self::Created, [2] => Self::Denied, [3] => Self::Conflict,
            [4] => Self::Unavailable, [5] => Self::Uncertain, _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_names_pin_and_actor_round_trip() {
        let session = Session { digest: &[2; 32], username: "owner", csrf: "___________________________________________" };
        let mut request = Create { session, slug: "local-repo", source: "main", target: "feature/browser",
            expected: "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd" };
        let bytes = request.encode().unwrap();
        let decoded = Create::decode(&bytes).unwrap();
        assert_eq!((decoded.slug, decoded.source, decoded.target, decoded.expected),
                   (request.slug, request.source, request.target, request.expected));
        assert!(Create::decode(&[bytes.as_slice(), b"\x00"].concat()).is_none());
        request.slug = "../foreign";
        assert!(request.encode().is_none());
    }
}
