// SPDX-License-Identifier: MIT
//! One authenticated private copy of a published branch into an unborn main.
use crate::{browser_branch, browser_pr::{valid_username, Session}};

pub const LIMIT: usize = 480;
pub const RECEIPT_BYTES: usize = 421;
pub const SOURCE_FIELD: std::ops::Range<usize> = 56..88;

pub struct Copy<'a> {
    pub session: Session<'a>,
    pub source: &'a str,
    pub branch: &'a str,
    pub target: &'a str,
    pub expected: &'a str,
}

impl<'a> Copy<'a> {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let valid_csrf = self.session.csrf.len() == 43
            && self.session.csrf.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'));
        let valid_oid = self.expected.len() == 40
            && self.expected.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
            && self.expected.bytes().any(|c| c != b'0');
        if !browser_branch::valid_slug(self.source) || !browser_branch::valid_slug(self.target)
            || self.source == self.target || !valid_username(self.session.username) || !valid_csrf || !valid_oid
            || self.branch.is_empty() || self.branch.len() > 192 || self.branch.as_bytes().contains(&0) {
            return None;
        }
        let mut bytes = b"RVFK1".to_vec();
        bytes.extend_from_slice(self.session.digest);
        for field in [self.session.username, self.session.csrf, self.source, self.target, self.branch, self.expected] {
            bytes.extend_from_slice(field.as_bytes());
            bytes.push(0);
        }
        (bytes.len() <= LIMIT).then_some(bytes)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > LIMIT { return None; }
        let raw = bytes.strip_prefix(b"RVFK1")?;
        let (digest, fields) = raw.split_first_chunk::<32>()?;
        let mut fields = std::str::from_utf8(fields.strip_suffix(&[0])?).ok()?.split('\0');
        let value = Self {
            session: Session { digest, username: fields.next()?, csrf: fields.next()? },
            source: fields.next()?, target: fields.next()?, branch: fields.next()?, expected: fields.next()?,
        };
        (fields.next().is_none() && value.encode()?.as_slice() == bytes).then_some(value)
    }
}

pub fn source_witness(intent: &[u8], published: &[u8]) -> Option<[u8; 32]> {
    if intent.len() != RECEIPT_BYTES || !intent.starts_with(b"RPF1")
        || published.strip_prefix(b"p")? != intent || intent[88..109].iter().any(|&v| v != 0) {
        return None;
    }
    intent[SOURCE_FIELD].try_into().ok()
}
