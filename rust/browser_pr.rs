// SPDX-License-Identifier: MIT
//! One optional, bounded exchange on the private owner/browser descriptor
//! channel. Opening, merging and resolving have disjoint frames. Neither can specify
//! a repository, agent bearer, arbitrary ref update or general SQL.
//! The admitted owner supplies the repository and checks the session again.

pub const LIMIT: usize = 5120;
const OPEN: &[u8] = b"RVPO1";
const OPEN_DRAFT: &[u8] = b"RVPO2";
const MERGE: &[u8] = b"RVPM1";
const MERGE_COMMIT: &[u8] = b"RVPM2";
const SQUASH: &[u8] = b"RVPS1";
const REVIEWED_PAIR: &[u8] = b"RVPM3";
#[path = "merge_message.rs"]
mod message;

pub fn valid_username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| matches!(b,b'a'..=b'z'|b'0'..=b'9'|b'-'|b'.'|b'_'))
}

fn oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9'|b'a'..=b'f'))
}

#[derive(Clone, Copy)]
pub struct Session<'a> {
    pub digest: &'a [u8; 32],
    pub username: &'a str,
    pub csrf: &'a str,
}

impl Session<'_> {
    fn valid(&self) -> bool {
        valid_username(self.username)
            && self.csrf.len() == 43
            && self
                .csrf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }
}

pub struct Open<'a> {
    pub digest: &'a [u8; 32],
    pub username: &'a str,
    pub csrf: &'a str,
    pub source: &'a str,
    pub target: &'a str,
    pub expected_source: &'a str,
    pub expected_target: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub draft: bool,
}

impl<'a> Open<'a> {
    pub fn session(&self) -> Session<'a> {
        Session {
            digest: self.digest,
            username: self.username,
            csrf: self.csrf,
        }
    }

    fn valid(&self) -> bool {
        self.session().valid()
            && !self.source.is_empty()
            && self.source.len() <= 192
            && !self.target.is_empty()
            && self.target.len() <= 192
            && self.source != self.target
            && oid(self.expected_source)
            && oid(self.expected_target)
            && self.expected_source != self.expected_target
            && !self.title.trim().is_empty()
            && self.title.len() <= 240
            && self.title.chars().count() <= 120
            && !self.title.chars().any(char::is_control)
            && self.body.len() <= 4096
            && self.body.chars().count() <= 1000
            && !self
                .body
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut buf = if self.draft { OPEN_DRAFT } else { OPEN }.to_vec();
        buf.extend_from_slice(self.digest);
        for value in [
            self.username,
            self.csrf,
            self.source,
            self.target,
            self.expected_source,
            self.expected_target,
            self.title,
            self.body,
        ] {
            if value.as_bytes().contains(&0) {
                return None;
            }
            buf.extend_from_slice(value.as_bytes());
            buf.push(0);
        }
        (buf.len() <= LIMIT).then_some(buf)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > LIMIT {
            return None;
        }
        let (data, draft) = match bytes.strip_prefix(OPEN_DRAFT) {
            Some(data) => (data, true),
            None => (bytes.strip_prefix(OPEN)?, false),
        };
        let digest = data.get(..32)?.try_into().ok()?;
        let mut parts = std::str::from_utf8(data.get(32..)?.strip_suffix(&[0])?)
            .ok()?
            .split('\0');
        let value = Self {
            digest,
            username: parts.next()?,
            csrf: parts.next()?,
            source: parts.next()?,
            target: parts.next()?,
            expected_source: parts.next()?,
            expected_target: parts.next()?,
            title: parts.next()?,
            body: parts.next()?,
            draft,
        };
        (parts.next().is_none() && value.valid()).then_some(value)
    }
}

/// Only an existing PR and its two reviewed tips can cross this channel.
/// The owner reads both branch names from the registered repository's row.
pub struct Merge<'a> {
    pub session: Session<'a>,
    pub number: u32,
    /// Omitted for the original pair. New reviews always name both exact
    /// commit IDs as well as a positive, PR-local journal revision.
    pub revision: Option<u32>,
    pub expected_source: &'a str,
    pub expected_target: &'a str,
}

impl<'a> Merge<'a> {
    fn valid(&self) -> bool {
        self.session.valid()
            && (1..=2147483647).contains(&self.number)
            && self.revision.is_none_or(|n| (1..=32).contains(&n))
            && [self.expected_source, self.expected_target]
                .iter()
                .all(|id| oid(id) && id.as_bytes().iter().any(|b| *b != b'0'))
            && self.expected_source != self.expected_target
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut buf = if let Some(revision) = self.revision {
            let mut raw = REVIEWED_PAIR.to_vec();
            raw.extend_from_slice(&revision.to_be_bytes());
            raw
        } else {
            MERGE.to_vec()
        };
        buf.extend_from_slice(self.session.digest);
        buf.extend_from_slice(&self.number.to_be_bytes());
        buf.extend_from_slice(self.expected_source.as_bytes());
        buf.extend_from_slice(self.expected_target.as_bytes());
        buf.extend_from_slice(self.session.csrf.as_bytes());
        buf.push(self.session.username.len() as u8);
        buf.extend_from_slice(self.session.username.as_bytes());
        Some(buf)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let (revision, data) = if let Some(raw) = bytes.strip_prefix(REVIEWED_PAIR) {
            let (n, data) = raw.split_first_chunk::<4>()?;
            (Some(u32::from_be_bytes(*n)), data)
        } else {
            (None, bytes.strip_prefix(MERGE)?)
        };
        let (digest, data) = data.split_first_chunk::<32>()?;
        let (number, data) = data.split_first_chunk::<4>()?;
        let (source, data) = data.split_first_chunk::<40>()?;
        let (target, data) = data.split_first_chunk::<40>()?;
        let (csrf, data) = data.split_first_chunk::<43>()?;
        let (&len, username) = data.split_first()?;
        if username.len() != usize::from(len) {
            return None;
        }
        let value = Self {
            session: Session {
                digest,
                username: std::str::from_utf8(username).ok()?,
                csrf: std::str::from_utf8(csrf).ok()?,
            },
            number: u32::from_be_bytes(*number),
            revision,
            expected_source: std::str::from_utf8(source).ok()?,
            expected_target: std::str::from_utf8(target).ok()?,
        };
        value.valid().then_some(value)
    }
}

/// A two-parent merge requires its own operation and a complete reviewed
/// plan. No legacy frame can accidentally opt into creating a commit.
#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub ancestor: &'a str,
    pub tree: &'a str,
    pub subject: &'a str,
    pub description: &'a str,
}

impl Approval<'_> {
    pub fn valid(&self, pair: &Merge<'_>) -> bool {
        self.valid_for(pair, false)
    }
    fn valid_for(&self, pair: &Merge<'_>, squash: bool) -> bool {
        [self.ancestor, self.tree].iter().all(|id| {
            oid(id) && id.as_bytes().iter().any(|b| *b != b'0') && *id != pair.expected_source
        }) && self.tree != pair.expected_target
            && (squash || self.ancestor != pair.expected_target)
            && self.ancestor != self.tree
            && message::valid_message(self.subject, self.description)
    }
}

pub struct MergeCommit<'a> {
    pub pair: Merge<'a>,
    pub approval: Approval<'a>,
}

impl<'a> MergeCommit<'a> {
    pub fn encode(&self) -> Option<Vec<u8>> {
        self.encode_for(false)
    }

    pub fn encode_squash(&self) -> Option<Vec<u8>> {
        self.encode_for(true)
    }

    fn encode_for(&self, squash: bool) -> Option<Vec<u8>> {
        let a = self.approval;
        if !a.valid_for(&self.pair, squash) {
            return None;
        }
        let pair = self.pair.encode()?;
        let mut buf = if squash { SQUASH } else { MERGE_COMMIT }.to_vec();
        buf.extend_from_slice(&(pair.len() as u16).to_be_bytes());
        buf.extend_from_slice(&pair);
        buf.extend_from_slice(a.ancestor.as_bytes());
        buf.extend_from_slice(a.tree.as_bytes());
        for s in [a.subject, a.description] {
            buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        (buf.len() <= LIMIT).then_some(buf)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        Self::decode_for(bytes, false)
    }

    pub fn decode_squash(bytes: &'a [u8]) -> Option<Self> {
        Self::decode_for(bytes, true)
    }

    fn decode_for(bytes: &'a [u8], squash: bool) -> Option<Self> {
        fn part(input: &[u8]) -> Option<(&[u8], &[u8])> {
            let (n, raw) = input.split_first_chunk::<2>()?;
            raw.split_at_checked(u16::from_be_bytes(*n) as usize)
        }
        if bytes.len() > LIMIT {
            return None;
        }
        let (pair, raw) = part(bytes.strip_prefix(if squash { SQUASH } else { MERGE_COMMIT })?)?;
        let pair = Merge::decode(pair)?;
        let (ancestor, raw) = raw.split_first_chunk::<40>()?;
        let (tree, raw) = raw.split_first_chunk::<40>()?;
        let (subject, raw) = part(raw)?;
        let (description, rest) = part(raw)?;
        let approval = Approval {
            ancestor: std::str::from_utf8(ancestor).ok()?,
            tree: std::str::from_utf8(tree).ok()?,
            subject: std::str::from_utf8(subject).ok()?,
            description: std::str::from_utf8(description).ok()?,
        };
        (rest.is_empty() && approval.valid_for(&pair, squash)).then_some(Self { pair, approval })
    }
}

/// A resolution updates the PR's source only. The client cannot choose a path,
/// mode, ref name, parent order, author, message or an arbitrary blob for
/// publication. The owner derives all of those from its original snapshot.
pub const RESOLVE_LIMIT: usize = 9 * 1024;
const RESOLVE: &[u8] = b"RVPR1";

/// Clean updates and manual resolutions both advance the PR's source.
/// A different wire tag and a fixed subject keep the operations distinct.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SourceAction {
    Resolve,
    Update,
}

impl SourceAction {
    pub fn subject(self, number: u32) -> String {
        match self {
            Self::Resolve => format!("Resolve conflicts in pull request #{number}"),
            Self::Update => format!("Update branch for pull request #{number}"),
        }
    }
}

const UPDATE_BRANCH: &[u8] = b"RVPU1";

pub struct UpdateBranch<'a> {
    pub pair: Merge<'a>,
    pub ancestor: &'a str,
    pub tree: &'a str,
}

impl<'a> UpdateBranch<'a> {
    fn valid(&self) -> bool {
        Approval {
            ancestor: self.ancestor,
            tree: self.tree,
            subject: &SourceAction::Update.subject(self.pair.number),
            description: "",
        }.valid(&self.pair)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let mut bytes = UPDATE_BRANCH.to_vec();
        bytes.extend_from_slice(&self.pair.encode()?);
        bytes.extend_from_slice(self.ancestor.as_bytes());
        bytes.extend_from_slice(self.tree.as_bytes());
        (bytes.len() <= LIMIT).then_some(bytes)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > LIMIT {
            return None;
        }
        let (raw, tree) = bytes.strip_prefix(UPDATE_BRANCH)?.split_last_chunk::<40>()?;
        let (raw, ancestor) = raw.split_last_chunk::<40>()?;
        let request = Self {
            pair: Merge::decode(raw)?,
            ancestor: std::str::from_utf8(ancestor).ok()?,
            tree: std::str::from_utf8(tree).ok()?,
        };
        request.valid().then_some(request)
    }
}

pub struct Resolve<'a> {
    pub pair: Merge<'a>,
    pub ancestor: &'a str,
    pub tree: &'a str,
    pub replacements: Vec<&'a str>,
}

impl<'a> Resolve<'a> {
    fn valid(&self) -> bool {
        let header = Approval {
            ancestor: self.ancestor,
            tree: self.tree,
            subject: &SourceAction::Resolve.subject(self.pair.number),
            description: "",
        };
        self.pair.valid()
            && header.valid(&self.pair)
            && (1..=24).contains(&self.replacements.len())
            && self.replacements.iter().map(|s| s.len()).sum::<usize>() <= 8192
            && self.replacements.iter().all(|s| {
                !s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
            })
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let pair = self.pair.encode()?;
        let mut bytes = RESOLVE.to_vec();
        bytes.extend_from_slice(&(pair.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&pair);
        bytes.extend_from_slice(self.ancestor.as_bytes());
        bytes.extend_from_slice(self.tree.as_bytes());
        bytes.push(self.replacements.len() as u8);
        for text in &self.replacements {
            bytes.extend_from_slice(&(text.len() as u16).to_be_bytes());
            bytes.extend_from_slice(text.as_bytes());
        }
        (bytes.len() <= RESOLVE_LIMIT).then_some(bytes)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        fn part(input: &[u8]) -> Option<(&[u8], &[u8])> {
            let (n, raw) = input.split_first_chunk::<2>()?;
            raw.split_at_checked(u16::from_be_bytes(*n) as usize)
        }
        if bytes.len() > RESOLVE_LIMIT {
            return None;
        }
        let (pair, raw) = part(bytes.strip_prefix(RESOLVE)?)?;
        let pair = Merge::decode(pair)?;
        let (ancestor, raw) = raw.split_first_chunk::<40>()?;
        let (tree, raw) = raw.split_first_chunk::<40>()?;
        let (&count, mut rest) = raw.split_first()?;
        if !(1..=24).contains(&count) {
            return None;
        }
        let mut replacements = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (value, tail) = part(rest)?;
            replacements.push(std::str::from_utf8(value).ok()?);
            rest = tail;
        }
        let request = Self {
            pair,
            ancestor: std::str::from_utf8(ancestor).ok()?,
            tree: std::str::from_utf8(tree).ok()?,
            replacements,
        };
        (rest.is_empty() && request.valid()).then_some(request)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Opened(u32),
    Existing(u32),
    Merged(u32),
    Resolved(u32),
    Updated(u32),
    Stale,
    Denied,
    Busy,
    Unavailable,
    Uncertain,
    Limit,
}
impl Outcome {
    pub fn encode(self) -> [u8; 5] {
        let (kind, n) = match self {
            Self::Opened(n) => (1, n),
            Self::Existing(n) => (2, n),
            Self::Stale => (3, 0),
            Self::Denied => (4, 0),
            Self::Busy => (5, 0),
            Self::Unavailable => (6, 0),
            Self::Uncertain => (7, 0),
            Self::Limit => (8, 0),
            Self::Merged(n) => (9, n),
            Self::Resolved(n) => (10, n),
            Self::Updated(n) => (11, n),
        };
        let [a, b, c, d] = n.to_be_bytes();
        [kind, a, b, c, d]
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&kind, bytes) = bytes.split_first()?;
        let n = u32::from_be_bytes(bytes.try_into().ok()?);
        Some(match (kind, n) {
            (1, 1..=2147483647) => Self::Opened(n),
            (2, 1..=2147483647) => Self::Existing(n),
            (3, 0) => Self::Stale,
            (4, 0) => Self::Denied,
            (5, 0) => Self::Busy,
            (6, 0) => Self::Unavailable,
            (7, 0) => Self::Uncertain,
            (8, 0) => Self::Limit,
            (9, 1..=2147483647) => Self::Merged(n),
            (10, 1..=2147483647) => Self::Resolved(n),
            (11, 1..=2147483647) => Self::Updated(n),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_complete_bounded_open_frames_are_accepted() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let csrf = "t".repeat(43);
        let mut frame = Open {
            digest: &[0; 32],
            username: "test",
            csrf: &csrf,
            source: "work/feature",
            target: "main",
            expected_source: &a,
            expected_target: &b,
            title: "Текст <&>",
            body: "Line 1\nLine 2",
            draft: false,
        };
        let mut buf = frame.encode().unwrap();
        let recovered = Open::decode(&buf).unwrap();
        assert_eq!(recovered.encode().unwrap(), buf);
        assert_eq!(recovered.body, frame.body);
        for n in 0..buf.len() {
            assert!(Open::decode(&buf[..n]).is_none());
        }
        buf.push(0);
        assert!(Open::decode(&buf).is_none());
        buf[0] = 0;
        assert!(Open::decode(&buf[..buf.len() - 1]).is_none());
        frame.body = "";
        assert!(Open::decode(&frame.encode().unwrap()).is_some());
        frame.title = "x\0y";
        assert!(frame.encode().is_none());
        frame.title = "x";
        frame.expected_target = &a;
        assert!(frame.encode().is_none());
    }
    #[test]
    fn merge_frames_are_exact_and_cannot_select_an_arbitrary_branch() {
        let csrf = "t".repeat(43);
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let mut message = Merge {
            session: Session {
                digest: &[3; 32],
                username: "reviewer_1",
                csrf: &csrf,
            },
            number: 73,
            revision: None,
            expected_source: &a,
            expected_target: &b,
        };
        let mut buf = message.encode().unwrap();
        assert!(Open::decode(&buf).is_none());
        let decoded = Merge::decode(&buf).unwrap();
        assert_eq!(decoded.number, 73);
        assert_eq!(decoded.revision, None);
        assert!(buf.starts_with(MERGE));
        assert_eq!(decoded.expected_source, a);
        assert_eq!(decoded.expected_target, b);
        assert_eq!(decoded.session.username, "reviewer_1");
        assert_eq!(decoded.encode().unwrap(), buf);
        for i in 0..buf.len() {
            assert!(Merge::decode(&buf[..i]).is_none());
        }
        buf.push(b'a');
        assert!(Merge::decode(&buf).is_none());
        for index in [1, 32] {
            message.revision = Some(index);
            let current = message.encode().unwrap();
            assert!(current.starts_with(REVIEWED_PAIR));
            let decoded = Merge::decode(&current).unwrap();
            assert_eq!(decoded.revision, Some(index));
            assert_eq!(decoded.encode().unwrap(), current);
            for n in 0..current.len() {
                assert!(Merge::decode(&current[..n]).is_none());
            }
            for invalid in [0u32, 33, u32::MAX] {
                let mut broken = current.clone();
                broken[5..9].copy_from_slice(&invalid.to_be_bytes());
                assert!(Merge::decode(&broken).is_none());
                message.revision = Some(invalid);
                assert!(message.encode().is_none());
            }
        }
        message.revision = None;
        message.number = 0;
        assert!(message.encode().is_none());
        message.number = 1;
        message.expected_source = &b;
        assert!(message.encode().is_none());
        message.expected_source = &a;
        message.session.username = "agent:test";
        assert!(message.encode().is_none());
    }
    #[test]
    fn commit_frames_bind_both_heads_the_plan_and_bounded_utf8_message() {
        let (csrf, a, b, c, d) = (
            "a".repeat(43),
            "1".repeat(40),
            "2".repeat(40),
            "3".repeat(40),
            "4".repeat(40),
        );
        let pair = Merge {
            session: Session {
                digest: &[4; 32],
                username: "reviewer",
                csrf: &csrf,
            },
            number: 17,
            revision: None,
            expected_source: &a,
            expected_target: &b,
        };
        assert!(MergeCommit::decode(&pair.encode().unwrap()).is_none());
        let mut frame = MergeCommit {
            pair,
            approval: Approval {
                ancestor: &c,
                tree: &d,
                subject: "Объединить ветки",
                description: "one\n\ntwo",
            },
        };
        let mut raw = frame.encode().unwrap();
        assert_eq!(MergeCommit::decode(&raw).unwrap().encode().unwrap(), raw);
        assert!(Merge::decode(&raw).is_none() && Open::decode(&raw).is_none());
        for n in 0..raw.len() {
            assert!(MergeCommit::decode(&raw[..n]).is_none());
        }
        raw.push(0);
        assert!(MergeCommit::decode(&raw).is_none());
        frame.pair.revision = Some(3);
        assert_eq!(MergeCommit::decode(&frame.encode().unwrap()).unwrap().pair.revision, Some(3));
        assert!(MergeCommit::decode_squash(&frame.encode().unwrap()).is_none());
        frame.approval.ancestor = &b;
        let squash = frame.encode_squash().unwrap();
        assert!(frame.encode().is_none());
        assert!(MergeCommit::decode(&squash).is_none());
        let squash = MergeCommit::decode_squash(&squash).unwrap();
        assert_eq!(squash.approval.ancestor, frame.pair.expected_target);
        assert_eq!(squash.pair.revision, Some(3));
        frame.approval.ancestor = &a;
        assert!(frame.encode().is_none());
        frame.approval.ancestor = &c;
        for value in ["", "a\nb", " leading", "a\0b", &"x".repeat(257)] {
            frame.approval.subject = value;
            assert!(frame.encode().is_none());
        }
    }

    #[test]
    fn resolution_frames_are_distinct_exact_and_byte_bounded() {
        let (csrf, source, target, ancestor, tree) = (
            "x".repeat(43), "1".repeat(40), "2".repeat(40), "3".repeat(40), "4".repeat(40),
        );
        let mut request = Resolve {
            pair: Merge {
                session: Session { digest: &[0;32], username: "user", csrf: &csrf },
                number: 2,
                revision: None,
                expected_source: &source,
                expected_target: &target,
            },
            ancestor: &ancestor,
            tree: &tree,
            replacements: vec!["\tПривет\n", "", "  sum();  "],
        };
        let mut bytes = request.encode().unwrap();
        request.pair.revision = Some(2);
        assert_eq!(Resolve::decode(&request.encode().unwrap()).unwrap().pair.revision, Some(2));
        request.pair.revision = None;
        assert_eq!(Resolve::decode(&bytes).unwrap().replacements, request.replacements);
        assert!(Open::decode(&bytes).is_none());
        assert!(Merge::decode(&bytes).is_none());
        assert!(MergeCommit::decode(&bytes).is_none());
        assert!(Resolve::decode(&request.pair.encode().unwrap()).is_none());
        for len in 0..bytes.len() {
            assert!(Resolve::decode(&bytes[..len]).is_none());
        }
        bytes.push(0);
        assert!(Resolve::decode(&bytes).is_none());
        let long = "я".repeat(4096);
        request.replacements = vec![&long];
        assert_eq!(Resolve::decode(&request.encode().unwrap()).unwrap().replacements, [&long]);
        for bad in [vec![], vec![""; 25], vec![&long, "x"], vec!["\r\n"], vec!["a\0b"]] {
            request.replacements = bad;
            assert!(request.encode().is_none());
        }
        request.replacements = vec![""; 24];
        assert!(request.encode().is_some());
        request.tree = &ancestor;
        assert!(request.encode().is_none());
    }

    #[test]
    fn updating_a_branch_requires_its_own_exact_reviewed_plan() {
        let (csrf, source, target, ancestor, tree) = (
            "x".repeat(43), "1".repeat(40), "2".repeat(40), "3".repeat(40), "4".repeat(40),
        );
        let mut op = UpdateBranch {
            pair: Merge {
                session: Session { digest: &[0;32], username: "user", csrf: &csrf },
                number: 17,
                revision: None,
                expected_source: &source,
                expected_target: &target,
            },
            ancestor: &ancestor,
            tree: &tree,
        };
        for revision in [None, Some(1), Some(31)] {
            op.pair.revision = revision;
            let mut raw = op.encode().unwrap();
            let decoded = UpdateBranch::decode(&raw).unwrap();
            assert_eq!(decoded.pair.revision,revision);
            assert_eq!(decoded.pair.expected_source,source);
            assert_eq!(decoded.pair.expected_target,target);
            assert_eq!(decoded.ancestor,ancestor);
            assert_eq!(decoded.tree,tree);
            assert!(Open::decode(&raw).is_none());
            assert!(Merge::decode(&raw).is_none());
            assert!(MergeCommit::decode(&raw).is_none());
            assert!(Resolve::decode(&raw).is_none());
            assert!(UpdateBranch::decode(&op.pair.encode().unwrap()).is_none());
            for n in 0..raw.len(){
                assert!(UpdateBranch::decode(&raw[..n]).is_none());
            }
            raw.push(b'a');
            assert!(UpdateBranch::decode(&raw).is_none());
        }
        for invalid in [&source, &target, &ancestor, &"0".repeat(40)] {
            op.tree = invalid;
            assert!(op.encode().is_none());
        }
    }

    #[test]
    fn only_numbered_success_frames_can_redirect() {
        use Outcome::*;
        for out in [
            Opened(1),
            Existing(2147483647),
            Merged(7),
            Resolved(7),
            Updated(17),
            Stale,
            Denied,
            Busy,
            Unavailable,
            Uncertain,
            Limit,
        ] {
            assert_eq!(Outcome::decode(&out.encode()), Some(out));
        }
        for bad in [
            &[1, 0, 0, 0, 0][..],
            &[2, 128, 0, 0, 0],
            &[4, 0, 0, 0, 1],
            &[9, 0, 0, 0, 0],
            &[10, 0, 0, 0, 0],
            &[10, 128, 0, 0, 0],
            &[11, 0, 0, 0, 0],
            &[11, 128, 0, 0, 0],
            b"D",
            b"RVB1",
            &[0; 6],
        ] {
            assert!(Outcome::decode(bad).is_none());
        }
    }
}
