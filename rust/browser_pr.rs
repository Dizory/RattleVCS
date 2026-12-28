// SPDX-License-Identifier: MIT
//! One optional, bounded exchange on the private owner/browser descriptor
//! channel. No general SQL, repository selector, agent bearer or merge verb.
//! The admitted owner supplies the repository and checks the session again.

pub const LIMIT: usize = 5120;
const OPEN: &[u8] = b"RVPO1";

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
}

impl<'a> Open<'a> {
    fn valid(&self) -> bool {
        let oid =
            |s: &str| s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9'|b'a'..=b'f'));
        !self.username.is_empty()
            && self.username.len() <= 32
            && self.username.as_bytes()[0].is_ascii_lowercase()
            && self
                .username
                .bytes()
                .all(|b| matches!(b,b'a'..=b'z'|b'0'..=b'9'|b'-'|b'.'|b'_'))
            && self.csrf.len() == 43
            && self
                .csrf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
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
        let mut buf = OPEN.to_vec();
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
        let data = bytes.strip_prefix(OPEN)?;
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
        };
        (parts.next().is_none() && value.valid()).then_some(value)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Opened(u32),
    Existing(u32),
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
    fn only_numbered_success_frames_can_redirect() {
        use Outcome::*;
        for out in [
            Opened(1),
            Existing(2147483647),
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
            b"D",
            b"RVB1",
            &[0; 6],
        ] {
            assert!(Outcome::decode(bad).is_none());
        }
    }
}
