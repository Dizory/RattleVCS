// SPDX-License-Identifier: MIT
//! An authenticated copy of a published branch or tree into an unborn main.
use crate::{browser_branch, browser_pr::{valid_username, Session}};

pub const LIMIT: usize = 480;
pub const TRANSFER_LIMIT: usize = 896;
pub const RECEIPT_BYTES: usize = 421;
pub const SOURCE_FIELD: std::ops::Range<usize> = 56..88;

fn valid_csrf(csrf: &str) -> bool {
    csrf.len() == 43 && csrf.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}
fn valid_oid(oid: &str) -> bool {
    oid.len() == 40 && oid.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        && oid.bytes().any(|c| c != b'0')
}
fn valid_branch(branch: &str) -> bool {
    !branch.is_empty() && branch.len() <= 192 && !branch.as_bytes().contains(&0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CopyKind { Fork, Template }

impl CopyKind {
    fn tag(self) -> &'static [u8] {
        match self { Self::Fork => b"RVFK1", Self::Template => b"RVTM1" }
    }
    pub fn path(self) -> &'static str {
        match self { Self::Fork => "fork", Self::Template => "template" }
    }
}

pub struct Copy<'a> {
    pub kind: CopyKind,
    pub session: Session<'a>,
    pub source: &'a str,
    pub branch: &'a str,
    pub target: &'a str,
    pub expected: &'a str,
}

impl<'a> Copy<'a> {
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !browser_branch::valid_slug(self.source) || !browser_branch::valid_slug(self.target)
            || self.source == self.target || !valid_username(self.session.username) || !valid_csrf(self.session.csrf)
            || !valid_oid(self.expected) || !valid_branch(self.branch) {
            return None;
        }
        let mut bytes = self.kind.tag().to_vec();
        bytes.extend_from_slice(self.session.digest);
        for field in [self.session.username, self.session.csrf, self.source, self.target, self.branch, self.expected] {
            bytes.extend_from_slice(field.as_bytes());
            bytes.push(0);
        }
        (bytes.len() <= LIMIT).then_some(bytes)
    }

    pub fn decode(kind: CopyKind, bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > LIMIT { return None; }
        let raw = bytes.strip_prefix(kind.tag())?;
        let (digest, fields) = raw.split_first_chunk::<32>()?;
        let mut fields = std::str::from_utf8(fields.strip_suffix(&[0])?).ok()?.split('\0');
        let value = Self {
            kind, session: Session { digest, username: fields.next()?, csrf: fields.next()? },
            source: fields.next()?, target: fields.next()?, branch: fields.next()?, expected: fields.next()?,
        };
        (fields.next().is_none() && value.encode()?.as_slice() == bytes).then_some(value)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action { Sync, Review }

pub struct Transfer<'a> {
    pub action: Action,
    pub session: Session<'a>,
    pub fork: &'a str,
    pub parent: &'a str,
    pub fork_branch: &'a str,
    pub parent_branch: &'a str,
    pub fork_pin: &'a str,
    pub parent_pin: &'a str,
}

impl<'a> Transfer<'a> {
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !browser_branch::valid_slug(self.fork) || !browser_branch::valid_slug(self.parent)
            || self.fork == self.parent || !valid_username(self.session.username) || !valid_csrf(self.session.csrf)
            || !valid_oid(self.fork_pin) || !valid_oid(self.parent_pin) || self.fork_pin == self.parent_pin
            || !valid_branch(self.fork_branch) || !valid_branch(self.parent_branch)
            || self.action == Action::Sync && self.fork_branch != "main" {
            return None;
        }
        let tag = match self.action { Action::Sync => b"RVFS1", Action::Review => b"RVFR1" };
        let mut bytes = tag.to_vec();
        bytes.extend_from_slice(self.session.digest);
        for field in [self.session.username, self.session.csrf, self.fork, self.parent, self.fork_branch,
            self.parent_branch, self.fork_pin, self.parent_pin] {
            bytes.extend_from_slice(field.as_bytes());
            bytes.push(0);
        }
        (bytes.len() <= TRANSFER_LIMIT).then_some(bytes)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > TRANSFER_LIMIT { return None; }
        let (tag, raw) = bytes.split_first_chunk::<5>()?;
        let action = match tag { b"RVFS1" => Action::Sync, b"RVFR1" => Action::Review, _ => return None };
        let (digest, fields) = raw.split_first_chunk::<32>()?;
        let mut fields = std::str::from_utf8(fields.strip_suffix(&[0])?).ok()?.split('\0');
        let request = Self {
            action, session: Session { digest, username: fields.next()?, csrf: fields.next()? },
            fork: fields.next()?, parent: fields.next()?, fork_branch: fields.next()?, parent_branch: fields.next()?,
            fork_pin: fields.next()?, parent_pin: fields.next()?,
        };
        (fields.next().is_none() && request.encode()?.as_slice() == bytes).then_some(request)
    }

    pub fn review_branch(&self, witness: &[u8; 32]) -> String {
        receiving_branch(witness, self.fork_pin, self.parent_pin)
    }
}

pub fn receiving_branch(witness: &[u8; 32], head: &str, base: &str) -> String {
    let short = witness[..8].iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!("fork-incoming/{short}/{head}/{base}")
}

pub fn source_witness(intent: &[u8], published: &[u8]) -> Option<[u8; 32]> {
    if intent.len() != RECEIPT_BYTES || !intent.starts_with(b"RPF1")
        || published.strip_prefix(b"p")? != intent || intent[88..109].iter().any(|&v| v != 0) {
        return None;
    }
    intent[SOURCE_FIELD].try_into().ok()
}

pub fn review_witness(intent: &[u8], published: &[u8], branch: &str) -> Option<[u8; 32]> {
    if intent.len() != RECEIPT_BYTES || !intent.starts_with(b"RPF3") || published.strip_prefix(b"p")? != intent {
        return None;
    }
    let len = u16::from_be_bytes(intent[195..197].try_into().ok()?) as usize;
    if intent.get(197..197 + len)? != branch.as_bytes() { return None; }
    intent[SOURCE_FIELD].try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_wire_binds_both_branches_and_distinguishes_sync_from_review() {
        let session = Session { digest: &[3;32], username: "owner", csrf: "___________________________________________" };
        let mut transfer = Transfer {
            action: Action::Review, session, fork: "fork", parent: "upstream", fork_branch: "feature/marker",
            parent_branch: "main", fork_pin: "1111111111111111111111111111111111111111", parent_pin: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        };
        let raw = transfer.encode().unwrap();
        let decoded = Transfer::decode(&raw).unwrap();
        assert_eq!((decoded.action,decoded.fork_branch,decoded.parent_branch,decoded.fork_pin,decoded.parent_pin),
            (transfer.action,transfer.fork_branch,transfer.parent_branch,transfer.fork_pin,transfer.parent_pin));
        assert!(Transfer::decode(&[raw.as_slice(), b"\x00extra"].concat()).is_none());
        transfer.action = Action::Sync;
        assert!(transfer.encode().is_none());
        transfer.fork_branch = "main";
        assert_eq!(Transfer::decode(&transfer.encode().unwrap()).unwrap().action,Action::Sync);
    }
}
