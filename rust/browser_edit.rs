// SPDX-License-Identifier: MIT
//! Bounded browser file-edit request on the private owner channel.
use crate::{
    browser_branch,
    browser_pr::{valid_username, Session},
};

pub const LIMIT: usize = 10 * 1024;
pub const TEXT_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Add,
    Modify,
    Delete,
}
impl Operation {
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "add" => Self::Add,
            "edit" => Self::Modify,
            "delete" => Self::Delete,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "edit",
            Self::Delete => "delete",
        }
    }
}

pub struct Edit<'a> {
    pub session: Session<'a>,
    pub slug: &'a str,
    pub branch: &'a str,
    pub expected: &'a str,
    pub operation: Operation,
    pub path: &'a str,
    pub subject: &'a str,
    pub text: &'a str,
}

impl<'a> Edit<'a> {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let fields = [
            self.session.username,
            self.session.csrf,
            self.slug,
            self.branch,
            self.expected,
            self.operation.name(),
            self.path,
            self.subject,
            self.text,
        ];
        if !valid_username(self.session.username)
            || self.session.csrf.len() != 43
            || !self
                .session
                .csrf
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            || !browser_branch::valid_slug(self.slug)
            || self.branch.is_empty()
            || self.branch.len() > 192
            || self.expected.len() != 40
            || !self
                .expected
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
            || self.path.is_empty()
            || self.path.len() > 1024
            || self.subject.is_empty()
            || self.subject.len() > 512
            || self.text.len() > TEXT_BYTES
            || fields.iter().any(|field| field.as_bytes().contains(&0))
        {
            return None;
        }
        let mut bytes = b"RVED1".to_vec();
        bytes.extend_from_slice(self.session.digest);
        for field in fields {
            bytes.extend_from_slice(field.as_bytes());
            bytes.push(0);
        }
        (bytes.len() <= LIMIT).then_some(bytes)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > LIMIT {
            return None;
        }
        let raw = bytes.strip_prefix(b"RVED1")?;
        let (digest, fields) = raw.split_first_chunk::<32>()?;
        let mut fields = std::str::from_utf8(fields.strip_suffix(&[0])?)
            .ok()?
            .split('\0');
        let edit = Self {
            session: Session {
                digest,
                username: fields.next()?,
                csrf: fields.next()?,
            },
            slug: fields.next()?,
            branch: fields.next()?,
            expected: fields.next()?,
            operation: Operation::parse(fields.next()?)?,
            path: fields.next()?,
            subject: fields.next()?,
            text: fields.next()?,
        };
        (fields.next().is_none() && edit.encode()?.as_slice() == bytes).then_some(edit)
    }
}
