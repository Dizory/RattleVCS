// SPDX-License-Identifier: MIT
//! A private browser preference, never a review decision or an access grant.
//! Each full PR revision has a stable /files path. Line and file selection
//! are deliberately excluded from its key. Only the last eight edited lists
//! are kept, to leave room for other cookies in the HTTP header.
use super::sha;

const LIMIT: usize = 8;
const NAME: &str = "__Host-rvreview";
type Key = [u8; 16];
type Bits = [u8; 32];

#[derive(Default)]
struct Lists(Vec<(Key, Bits)>);

pub struct Cookie(String);

impl Cookie {
    pub fn bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

fn key(actor: &str, path: &str) -> Option<Key> {
    let path = path.split_once('?').map_or(path, |(base, _)| base);
    let id = sha(format!("viewed-files-v1\0{actor}\0{path}").as_bytes())?;
    id[..16].try_into().ok()
}

fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut bytes = [0; N];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

impl Lists {
    fn read(cookies: &[&str]) -> Option<Self> {
        let mut values = cookies
            .iter()
            .flat_map(|row| row.split(';'))
            .filter_map(|s| {
                let item = s.trim_matches(' ');
                let (name, value) = item.split_once('=').unwrap_or((item, ""));
                (name == NAME).then_some(value)
            });
        let value = values.next()?;
        if values.next().is_some() || !value.is_ascii() || value.len() > 1 + LIMIT * 97 {
            return None;
        }
        let mut rows = value.split('.');
        if rows.next()? != "1" {
            return None;
        }
        let mut data = Self::default();
        for row in rows {
            let id = decode::<16>(row.get(..32)?)?;
            let bits = decode::<32>(row.get(32..)?)?;
            if data.0.iter().any(|(k, _)| k == &id) || bits == [0; 32] {
                return None;
            }
            data.0.push((id, bits));
        }
        Some(data)
    }

    fn bits(&self, id: Key) -> Bits {
        self.0
            .iter()
            .find(|(k, _)| *k == id)
            .map_or([0; 32], |(_, bits)| *bits)
    }

    fn save(mut self, id: Key, index: usize, viewed: bool) -> Option<Cookie> {
        use std::fmt::Write as _;
        let mut bits = self.bits(id);
        let byte = bits.get_mut(index / 8)?;
        let bit = 1 << (index % 8);
        if viewed {
            *byte |= bit;
        } else {
            *byte &= !bit;
        }
        self.0.retain(|(k, _)| *k != id);
        if bits != [0; 32] {
            self.0.insert(0, (id, bits));
        }
        let mut out = String::from("1");
        for (id, bits) in self.0.into_iter().take(LIMIT) {
            out.push('.');
            for b in id.into_iter().chain(bits) {
                write!(out, "{b:02x}").ok()?;
            }
        }
        Some(Cookie(out))
    }
}

pub(super) fn for_page(cookies: &[&str], actor: &str, path: &str) -> Bits {
    key(actor, path)
        .and_then(|id| Some(Lists::read(cookies)?.bits(id)))
        .unwrap_or_default()
}

pub(super) fn update(
    cookies: &[&str],
    actor: &str,
    path: &str,
    index: usize,
    viewed: bool,
) -> Option<Cookie> {
    Lists::read(cookies)
        .unwrap_or_default()
        .save(key(actor, path)?, index, viewed)
}

#[cfg(test)]
mod tests {
    use super::*;
    const PAGE: &str = "/r/demo/pulls/42/files";
    fn apply(previous: &str, actor: &str, path: &str, index: usize, checked: bool) -> String {
        let cookie = update(&[previous], actor, path, index, checked).unwrap();
        format!(
            "__Host-rvlocale=ru; {NAME}={}; __Host-rvdiff=split",
            cookie.0
        )
    }

    #[test]
    fn survives_file_and_line_changes_only_in_the_same_review_and_account() {
        let first = apply("", "owner", &format!("{PAGE}?file=1&line=R2"), 0, true);
        let second = apply(&first, "owner", PAGE, 255, true);
        let marks = for_page(&[&second], "owner", &format!("{PAGE}?file=100"));
        assert_eq!((marks[0], marks[31]), (1, 128));
        for path in [
            "/r/demo/pulls/43/files",
            "/r/other/pulls/42/files",
            "/r/demo/pulls/42/revisions/1/files",
            "/r/demo/pulls/42/revisions/1/updates",
        ] {
            assert_eq!(for_page(&[&second], "owner", path), [0; 32]);
        }
        assert_eq!(for_page(&[&second], "reader", PAGE), [0; 32]);
        assert!(!second.contains("owner") && !second.contains("demo"));
        assert_eq!(apply(&second, "owner", PAGE, 255, false), first);
        assert!(update(&[], "owner", PAGE, 256, true).is_none());
    }

    #[test]
    fn bounded_lists_retain_recent_edits_and_reject_malformed_cookies() {
        let mut header = String::new();
        for n in 1..=12 {
            header = apply(
                &header,
                "owner",
                &format!("/r/demo/pulls/{n}/files"),
                n,
                true,
            );
        }
        assert!(header.len() < 850);
        assert_eq!(Lists::read(&[&header]).unwrap().0.len(), LIMIT);
        for n in 1..=12 {
            let bits = for_page(&[&header], "owner", &format!("/r/demo/pulls/{n}/files"));
            assert_eq!(bits != [0; 32], n > 4);
        }
        assert!(Lists::read(&[&header, &header]).is_none());
        for v in [
            "",
            "2",
            "1.é",
            "1.bad",
            "1.00",
            &format!("1.{}", "0".repeat(96)),
        ] {
            assert!(Lists::read(&[&format!("{NAME}={v}")]).is_none());
        }
    }
}
