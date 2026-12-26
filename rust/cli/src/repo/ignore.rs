// SPDX-License-Identifier: MIT
// Case-sensitive, byte-oriented Git ignore rules for repository-local sources.
use std::{io, sync::Arc};

pub(super) const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_ACTIVE_BYTES: usize = 2 * MAX_FILE_BYTES;
const MAX_RULES: usize = 16_384;
const MAX_PATTERN_BYTES: usize = 4_096;
const MAX_PATH_BYTES: usize = 4_094;
const MAX_MATCH_STEPS: usize = 8_000_000;

#[derive(Default)]
pub(super) struct Rules {
    rules: Vec<Rule>,
}

struct Rule {
    base: Arc<[u8]>,
    pattern: Pattern,
    basename: bool,
    dirs_only: bool,
    negated: bool,
    active_bytes: usize,
}

#[derive(Default)]
struct Pattern {
    prefix: Vec<u8>,
    tokens: Vec<Token>,
    suffix: Vec<u8>,
}

enum Token {
    Byte(u8),
    One,
    Star,
    Globstar,
    GlobstarSlash,
    Class(Box<[u64; 4]>),
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn path_ok(path: &[u8]) -> bool {
    path.len() <= MAX_PATH_BYTES
        && !path.contains(&0)
        && path
            .split(|&b| b == b'/')
            .all(|p| !matches!(p, b"" | b"." | b".."))
}

impl Rules {
    /// Append sources from lowest to highest priority. `base` is the directory
    /// containing these rules, relative to the root. An empty base means root.
    pub(super) fn extend(&mut self, base: &[u8], contents: &[u8]) -> io::Result<()> {
        if !base.is_empty() && !path_ok(base) {
            return Err(invalid("Invalid ignore rule directory"));
        }
        if contents.len() > MAX_FILE_BYTES || contents.contains(&0) {
            return Err(invalid("Ignore file is too large or contains NUL"));
        }
        let contents = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(contents);
        let base: Arc<[u8]> = Arc::from(base);
        let mut pending = Vec::new();
        let mut active_bytes = self.rules.last().map_or(0, |rule| rule.active_bytes);

        for raw in contents.split(|&b| b == b'\n') {
            if raw.starts_with(b"#") {
                continue;
            }
            let line = trim_spaces(raw.strip_suffix(b"\r").unwrap_or(raw));
            let negated = line.starts_with(b"!");
            let rule = line.strip_prefix(b"!").unwrap_or(line);
            let dirs_only = rule.ends_with(b"/");
            let rule = rule.strip_suffix(b"/").unwrap_or(rule);
            let basename = !rule.contains(&b'/');
            let rule = rule.strip_prefix(b"/").unwrap_or(rule);
            if rule.len() > MAX_PATTERN_BYTES {
                return Err(invalid("Ignore pattern exceeds size limit"));
            }
            if rule.is_empty() {
                continue;
            }
            let Some(pattern) = Pattern::parse(rule) else {
                // As in Git wildmatch, a missing closing bracket, a trailing
                // escape, or an invalid POSIX character class matches nothing.
                continue;
            };
            if pending.is_empty() {
                active_bytes += base.len();
            }
            active_bytes += rule.len();
            if active_bytes > MAX_ACTIVE_BYTES || self.rules.len() + pending.len() >= MAX_RULES {
                return Err(invalid("Too many active ignore rules"));
            }
            pending.push(Rule {
                base: Arc::clone(&base),
                pattern,
                basename,
                dirs_only,
                negated,
                active_bytes,
            });
        }
        self.rules.append(&mut pending);
        Ok(())
    }

    pub(super) fn mark(&self) -> usize {
        self.rules.len()
    }

    pub(super) fn truncate(&mut self, mark: usize) {
        self.rules.truncate(mark);
    }

    /// Match one reached entry against the current scope. The caller decides
    /// whether to descend into ignored directories and handles tracked paths.
    pub(super) fn ignored(&self, path: &[u8], dir: bool) -> io::Result<bool> {
        if !path_ok(path) {
            return Err(invalid("Invalid path for ignore matching"));
        }
        let basename = path.rsplit(|&b| b == b'/').next().expect("nonempty path");
        let mut steps = MAX_MATCH_STEPS;
        for rule in self.rules.iter().rev() {
            if rule.dirs_only && !dir {
                continue;
            }
            let relative = if rule.base.is_empty() {
                path
            } else {
                let Some(relative) = path
                    .strip_prefix(rule.base.as_ref())
                    .and_then(|p| p.strip_prefix(b"/"))
                else {
                    continue;
                };
                relative
            };
            let candidate = if rule.basename { basename } else { relative };
            if rule.pattern.matches(candidate, &mut steps)? {
                return Ok(!rule.negated);
            }
        }
        Ok(false)
    }
}

fn trim_spaces(line: &[u8]) -> &[u8] {
    let mut end = 0;
    let mut at = 0;
    while at < line.len() {
        match line[at] {
            b' ' => at += 1,
            b'\\' if at + 1 < line.len() => {
                at += 2;
                end = at;
            }
            _ => {
                at += 1;
                end = at;
            }
        }
    }
    &line[..end]
}

impl Pattern {
    fn parse(rule: &[u8]) -> Option<Self> {
        let mut pattern = Self::default();
        let mut at = 0;
        while let Some(&byte) = rule.get(at) {
            let start = at;
            at += 1;
            let token = match byte {
                b'\\' => {
                    let byte = *rule.get(at)?;
                    at += 1;
                    Token::Byte(byte)
                }
                b'?' => Token::One,
                b'[' => Token::Class(Box::new(parse_class(rule, &mut at)?)),
                b'*' => {
                    while rule.get(at) == Some(&b'*') {
                        at += 1;
                    }
                    let rest = &rule[at..];
                    if at - start > 1 && (start == 0 || rule[start - 1] == b'/') {
                        if rest.starts_with(b"/") {
                            at += 1;
                            Token::GlobstarSlash
                        } else if rest.is_empty() || rest.starts_with(b"\\/") {
                            Token::Globstar
                        } else {
                            Token::Star
                        }
                    } else {
                        Token::Star
                    }
                }
                _ => Token::Byte(byte),
            };
            match token {
                Token::Byte(byte) if pattern.tokens.is_empty() => pattern.prefix.push(byte),
                token => pattern.tokens.push(token),
            }
        }
        while let Some(Token::Byte(b)) = pattern.tokens.last() {
            pattern.suffix.push(*b);
            pattern.tokens.pop();
        }
        pattern.suffix.reverse();
        Some(pattern)
    }

    fn matches(&self, path: &[u8], steps: &mut usize) -> io::Result<bool> {
        let Some(path) = path
            .strip_prefix(self.prefix.as_slice())
            .and_then(|p| p.strip_suffix(self.suffix.as_slice()))
        else {
            return Ok(false);
        };
        if self.tokens.is_empty() {
            return Ok(path.is_empty());
        }
        let width = path.len() + 1;
        *steps = steps
            .checked_sub(width * self.tokens.len())
            .ok_or_else(|| invalid("Ignore matching exceeds work limit"))?;
        let mut previous = vec![false; width];
        let mut next = vec![false; width];
        previous[0] = true;

        // Indices denote consumed input bytes. Each row advances one token,
        // retaining every viable endpoint without backtracking or recursion.
        for token in &self.tokens {
            match token {
                Token::Star | Token::Globstar => {
                    let match_slash = matches!(token, Token::Globstar);
                    next[0] = previous[0];
                    for (i, &b) in path.iter().enumerate() {
                        next[i + 1] = previous[i + 1] || (next[i] && (b != b'/' || match_slash));
                    }
                }
                Token::GlobstarSlash => {
                    let mut seen = previous[0];
                    next[0] = seen;
                    for (i, &b) in path.iter().enumerate() {
                        next[i + 1] = previous[i + 1] || (seen && b == b'/');
                        seen |= previous[i + 1];
                    }
                }
                _ => {
                    next[0] = false;
                    for (i, &b) in path.iter().enumerate() {
                        next[i + 1] = previous[i]
                            && match token {
                                Token::Byte(expected) => b == *expected,
                                Token::One => b != b'/',
                                Token::Class(set) => b != b'/' && has_byte(set, b),
                                _ => unreachable!(),
                            };
                    }
                }
            }
            std::mem::swap(&mut previous, &mut next);
        }
        Ok(previous[path.len()])
    }
}

fn add_byte(set: &mut [u64; 4], b: u8) {
    set[(b / 64) as usize] |= 1 << (b % 64);
}

fn has_byte(set: &[u64; 4], b: u8) -> bool {
    set[(b / 64) as usize] & (1 << (b % 64)) != 0
}

fn add_named_class(set: &mut [u64; 4], name: &[u8]) -> Option<()> {
    let member: fn(&u8) -> bool = match name {
        b"alnum" => u8::is_ascii_alphanumeric,
        b"alpha" => u8::is_ascii_alphabetic,
        b"blank" => |b| matches!(b, b' ' | b'\t'),
        b"cntrl" => u8::is_ascii_control,
        b"digit" => u8::is_ascii_digit,
        b"graph" => u8::is_ascii_graphic,
        b"lower" => u8::is_ascii_lowercase,
        b"print" => |b| matches!(b, b' '..=b'~'),
        b"punct" => u8::is_ascii_punctuation,
        b"space" => |b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'),
        b"upper" => u8::is_ascii_uppercase,
        b"xdigit" => u8::is_ascii_hexdigit,
        _ => return None,
    };
    for b in (0..=127).filter(member) {
        add_byte(set, b);
    }
    Some(())
}

fn parse_class(rule: &[u8], at: &mut usize) -> Option<[u64; 4]> {
    let negated = matches!(rule.get(*at), Some(b'!' | b'^'));
    *at += usize::from(negated);
    let mut set = [0; 4];
    let mut previous = None;
    let mut close = None;
    loop {
        let b = *rule.get(*at)?;
        *at += 1;
        previous = match b {
            b'\\' => {
                let b = *rule.get(*at)?;
                *at += 1;
                add_byte(&mut set, b);
                Some(b)
            }
            b'-' if previous.is_some() && rule.get(*at).is_some_and(|&b| b != b']') => {
                if rule.get(*at) == Some(&b'\\') {
                    *at += 1;
                }
                let end = *rule.get(*at)?;
                *at += 1;
                for b in previous?..=end {
                    add_byte(&mut set, b);
                }
                None
            }
            b'[' if rule.get(*at) == Some(&b':') => {
                let start = *at + 1;
                // A malformed nested class may share this closing bracket
                // with another opener. Reuse its position rather than rescan.
                let end = match close.filter(|&end| end >= start) {
                    Some(end) => end,
                    None => start + rule[start..].iter().position(|&b| b == b']')?,
                };
                close = Some(end);
                if end > start && rule[end - 1] == b':' {
                    add_named_class(&mut set, &rule[start..end - 1])?;
                    *at = end + 1;
                    None
                } else {
                    add_byte(&mut set, b);
                    Some(b)
                }
            }
            _ => {
                add_byte(&mut set, b);
                Some(b)
            }
        };
        if rule.get(*at) == Some(&b']') {
            *at += 1;
            if negated {
                set.iter_mut().for_each(|word| *word = !*word);
            }
            return Some(set);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::OsStr,
        fs,
        os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
        path::PathBuf,
        process::{Command, Output},
        time::{SystemTime, UNIX_EPOCH},
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("rv-ignore-{}-{nonce}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let repo = Self(path);
            let out = repo.git(&[
                OsStr::new("init"),
                OsStr::new("-q"),
                OsStr::new("--template="),
            ]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            repo
        }

        fn git(&self, args: &[&OsStr]) -> Output {
            Command::new("git")
                .current_dir(&self.0)
                .args([
                    "-c",
                    "core.excludesFile=/dev/null",
                    "-c",
                    "core.ignorecase=false",
                ])
                .args(args)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("LC_ALL", "C")
                .output()
                .unwrap()
        }

        fn ignored(&self, path: &[u8], dir: bool) -> bool {
            // The prefix keeps a path beginning with ':' out of Git's pathspec parser.
            let path = [b"./", path].concat();
            let path = OsStr::from_bytes(&path);
            if dir {
                fs::create_dir_all(self.0.join(path)).unwrap();
            }
            let out = self.git(&[
                OsStr::new("check-ignore"),
                OsStr::new("--quiet"),
                OsStr::new("--no-index"),
                OsStr::new("--"),
                path,
            ]);
            match out.status.code() {
                Some(0) => true,
                Some(1) => false,
                _ => panic!(
                    "git check-ignore {path:?}: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn reached(rules: &Rules, path: &[u8], dir: bool) -> bool {
        for (at, _) in path.iter().enumerate().filter(|(_, &b)| b == b'/') {
            if rules.ignored(&path[..at], true).unwrap() {
                return true;
            }
        }
        rules.ignored(path, dir).unwrap()
    }

    #[test]
    fn exclusion_sources_and_directory_scope_match_git() {
        let repo = Scratch::new();
        let mut rules = Rules::default();
        let exclude = b"*.local\nchoice\n";
        fs::create_dir_all(repo.0.join(".git/info")).unwrap();
        fs::write(repo.0.join(".git/info/exclude"), exclude).unwrap();
        rules.extend(b"", exclude).unwrap();

        let root = b"\xef\xbb\xbf!root.local\r\n# generated\r\n!choice\r\n/only-root\r\n*.tmp\r\nblocked/\r\n!blocked/keep.tmp\r\nlast\r";
        fs::write(repo.0.join(".gitignore"), root).unwrap();
        rules.extend(b"", root).unwrap();
        let nested = b"/only-here\nchoice\n!keep.tmp\nkeep.tmp\n!keep.tmp\n";
        fs::create_dir_all(repo.0.join("scope/deep")).unwrap();
        fs::write(repo.0.join("scope/.gitignore"), nested).unwrap();
        let root_mark = rules.mark();
        rules.extend(b"scope", nested).unwrap();
        let deep = b"keep.tmp\n!choice\n";
        fs::write(repo.0.join("scope/deep/.gitignore"), deep).unwrap();
        let scope_mark = rules.mark();
        rules.extend(b"scope/deep", deep).unwrap();

        for (path, dir) in [
            (&b"root.local"[..], false),
            (b"only-root", false),
            (b"last", false),
            (b"other/only-root", false),
            (b"other/private.local", false),
            (b"other/keep.tmp", false),
            (b"scope/keep.tmp", false),
            (b"scope/deep/keep.tmp", false),
            (b"scope/choice", false),
            (b"scope/deep/choice", false),
            (b"scope/only-here", false),
            (b"scope/deep/only-here", false),
            (b"scope2/only-here", false),
            (b"blocked", true),
            (b"blocked/keep.tmp", false),
            (b"elsewhere/blocked", false),
        ] {
            assert_eq!(
                reached(&rules, path, dir),
                repo.ignored(path, dir),
                "{path:?}"
            );
        }
        assert!(!rules.ignored(b"blocked/keep.tmp", false).unwrap());
        assert!(rules.ignored(b"scope/deep/keep.tmp", false).unwrap());
        rules.truncate(scope_mark);
        assert!(!rules.ignored(b"scope/deep/keep.tmp", false).unwrap());
        rules.truncate(root_mark);
        assert!(rules.ignored(b"scope/deep/keep.tmp", false).unwrap());
    }

    #[test]
    fn wildmatch_fixtures_match_git_byte_for_byte() {
        let repo = Scratch::new();
        for (pattern, paths) in [
            (
                &b"a/**/b"[..],
                &[&b"a/b"[..], b"a/x/b", b"a/x/y/b", b"x/a/b", b"a/nb"][..],
            ),
            (b"a/***/b", &[&b"a/b"[..], b"a/x/y/b", b"a/nb"]),
            (b"**/b", &[&b"b"[..], b"a/b", b"a/x/b", b"a/y"]),
            (b"a/**", &[&b"a"[..], b"a/b", b"a/b/c", b"x/a/b"]),
            (b"a/**b", &[&b"a/b"[..], b"a/xb", b"a/x/b"]),
            (b"a/**\\/b", &[&b"a/b"[..], b"a/x/b", b"a/x/y/b", b"a/nb"]),
            (b"a/*/b", &[&b"a/b"[..], b"a/x/b", b"a/x/y/b"]),
            (b"a/?/b", &[&b"a/b"[..], b"a/x/b", b"a/xx/b", b"a/\xff/b"]),
            (b"a\\/b", &[&b"a/b"[..], b"x/a/b", b"a/z"]),
            (b"\\/a", &[&b"a"[..], b"x/a"]),
            (
                b"[!a-c].o",
                &[&b"a.o"[..], b"c.o", b"d.o", b"\xff.o", b"x/d.o"],
            ),
            (b"[^a-c].o", &[&b"b.o"[..], b"d.o", b"x/d.o"]),
            (b"[]-].o", &[&b"].o"[..], b"-.o", b"x.o"]),
            (b"[z-a].o", &[&b"z.o"[..], b"a.o", b"x.o"]),
            (b"[a\\-b].o", &[&b"a.o"[..], b"b.o", b"-.o", b"c.o"]),
            (b"a[a/b]", &[&b"aa"[..], b"ab", b"x/ab", b"a/b"]),
            (
                b"[[:digit:]A-C].o",
                &[&b"1.o"[..], b"B.o", b"b.o", b"x/9.o", b"\xff.o"],
            ),
            (
                b"[[:space:]].o",
                &[
                    &b" .o"[..],
                    b"\t.o",
                    b"\x0b.o",
                    b"\x0c.o",
                    b"\r.o",
                    b"\n.o",
                    b"1.o",
                ],
            ),
            (b"[[:alpha:]]", &[&b"x"[..], b"\xff", "é".as_bytes()]),
            (b"[[:bogus:]].o", &[&b"1.o"[..], b"a.o", b"[[:bogus:]].o"]),
            (b"[[:x].o", &[&b"x.o"[..], b"[:x].o", b"[.o", b":.o"]),
            (b"a[bc", &[&b"ab"[..], b"ac", b"a[bc"]),
            (b"ending\\", &[&b"ending"[..], b"ending\\"]),
            (b"\\!keep", &[&b"!keep"[..], b"keep", b"x/!keep"]),
            (b"\\#keep", &[&b"#keep"[..], b"keep"]),
            (b"foo   ", &[&b"foo"[..], b"foo ", b" foo"]),
            (b" foo\t", &[&b" foo\t"[..], b" foo", b"foo\t"]),
            (b"foo\\    ", &[&b"foo"[..], b"foo ", b"foo  "]),
            (b"foo\\\\ ", &[&b"foo\\"[..], b"foo", b"foo\\ "]),
            (
                b"literal\\*?",
                &[&b"literal*x"[..], b"literal*xx", b"literalx"],
            ),
            (
                b"byte-\xff",
                &[&b"byte-\xff"[..], b"byte-\xfe", b"byte-\xc3\xbf"],
            ),
        ] {
            let mut contents = pattern.to_vec();
            contents.push(b'\n');
            fs::write(repo.0.join(".gitignore"), &contents).unwrap();
            let mut rules = Rules::default();
            rules.extend(b"", &contents).unwrap();
            for &path in paths {
                assert_eq!(
                    reached(&rules, path, false),
                    repo.ignored(path, false),
                    "pattern={:?} path={:?}",
                    OsStr::from_bytes(pattern),
                    OsStr::from_bytes(path)
                );
            }
        }
    }

    #[test]
    fn limit_errors_are_atomic_and_matching_work_is_bounded() {
        let mut rules = Rules::default();
        rules.extend(b"", b"keep\n").unwrap();
        let mark = rules.mark();
        let mut too_long = b"!keep\n".to_vec();
        too_long.extend(std::iter::repeat(b'a').take(MAX_PATTERN_BYTES + 1));
        assert!(rules.extend(b"", &too_long).is_err());
        assert!(rules.extend(b"", b"!keep\n\0").is_err());
        assert!(rules.extend(b"a/../b", b"!keep").is_err());
        assert!(rules.extend(b"", &vec![b'a'; MAX_FILE_BYTES + 1]).is_err());
        assert!(rules.extend(b"", &b"x\n".repeat(MAX_RULES)).is_err());
        assert_eq!(rules.mark(), mark);
        assert!(rules.ignored(b"keep", false).unwrap());
        assert!(!rules.ignored(b"x", false).unwrap());
        assert!(rules.ignored(b"a//b", false).is_err());

        let mut hard = b"/a/**/".to_vec();
        hard.extend(b"a*".repeat(1_900));
        rules.extend(b"", &hard).unwrap();
        let mut path = b"a".to_vec();
        for _ in 0..15 {
            path.push(b'/');
            path.extend(std::iter::repeat(b'a').take(240));
        }
        assert!(rules.ignored(&path, false).is_err());
        rules.truncate(mark);
        assert!(!rules.ignored(&path, false).unwrap());

        let mut large_rule = vec![b'a'; MAX_PATTERN_BYTES];
        large_rule.push(b'\n');
        let large_source = large_rule.repeat(255);
        rules.extend(b"", &large_source).unwrap();
        rules.extend(b"", &large_source).unwrap();
        let large_mark = rules.mark();
        assert!(rules.extend(b"", &large_rule.repeat(3)).is_err());
        assert_eq!(rules.mark(), large_mark);
        rules.truncate(mark);
        rules.extend(b"", &large_rule.repeat(3)).unwrap();
    }
}
