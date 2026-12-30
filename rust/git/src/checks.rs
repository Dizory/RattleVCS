// SPDX-License-Identifier: MIT
//! A small declarative check runner. No shell, network, OS paths, process
//! environment or credentials. All inputs are immutable snapshots. A report
//! can name a failing file and line but never copies repository file contents.
use crate::{SourceFile, SourceSnapshot};
use std::fmt::Write;
use std::time::Instant;

#[derive(Debug)]
enum Step<'a> {
    Require(&'a str),
    Absent(&'a str),
    Text(&'a str),
    Json(&'a str),
    Executable(&'a str),
    Contains(&'a str, &'a str, bool),
    Fits(usize),
    ConflictFree,
    Trimmed(&'a str),
}
#[derive(Debug)]
pub struct Workflow<'a>(Vec<(&'a str, Step<'a>)>);
#[derive(Debug)]
pub struct Report {
    pub status: &'static str,
    pub log: String,
}
fn path(raw: &str) -> Option<&str> {
    (raw.len() <= 384
        && raw.split('/').all(|s| {
            !s.is_empty()
                && !matches!(s, "." | "..")
                && !s.eq_ignore_ascii_case(".git")
                && !s.contains(['\\', ':', '*', '?'])
        }))
    .then_some(raw)
}
pub fn parse(script: &str) -> Option<Workflow<'_>> {
    if script.len() > 2048 || script.chars().any(|c| c.is_control() && c != '\n') {
        return None;
    }
    let mut steps = Vec::new();
    for line in script
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        if steps.len() >= 16 || line.len() > 512 {
            return None;
        }
        let (op, rest) = line.split_once(' ').unwrap_or((line, ""));
        let arg = rest.trim();
        let step = match op {
            "require" => Step::Require(path(arg)?),
            "absent" => Step::Absent(path(arg)?),
            "text" => Step::Text(path(arg)?),
            "json-object" => Step::Json(path(arg)?),
            "executable" => Step::Executable(path(arg)?),
            "contains" | "excludes" => {
                let (name, needle) = arg.split_once(" :: ")?;
                if needle.is_empty() || needle.len() > 200 {
                    return None;
                }
                Step::Contains(path(name)?, needle, op == "contains")
            }
            "max-bytes" => {
                let n = arg.parse::<usize>().ok()?;
                if !(1..=64 * 1024 * 1024).contains(&n) {
                    return None;
                }
                Step::Fits(n)
            }
            "no-conflicts" if arg.is_empty() => Step::ConflictFree,
            "trimmed" => Step::Trimmed(path(arg)?),
            _ => return None,
        };
        steps.push((line, step));
    }
    (!steps.is_empty()).then_some(Workflow(steps))
}
fn text(file: &SourceFile) -> Option<&str> {
    if file.bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(&file.bytes).ok()
}
fn clean_line(s: &str) -> bool {
    !(s.starts_with("<<<<<<< ") || s.starts_with(">>>>>>> ") || s.starts_with("||||||| "))
}
impl Step<'_> {
    fn check(&self, tree: &SourceSnapshot, until: Instant) -> Result<(), String> {
        let file = |name: &str| {
            tree.files
                .iter()
                .find(|f| f.name == name)
                .ok_or_else(|| "file is missing".to_string())
        };
        let fail = |ok: bool, msg: &str| if ok { Ok(()) } else { Err(msg.to_string()) };
        let read =
            |name: &str| text(file(name)?).ok_or_else(|| "expected a UTF-8 text file".to_string());
        match self {
            Step::Require(name) => file(name).map(|_| ()),
            Step::Absent(name) => fail(file(name).is_err(), "unexpected file"),
            Step::Text(name) => read(name).map(|_| ()),
            Step::Json(name) => fail(
                crate::json::params(&file(name)?.bytes).is_some(),
                "expected a small JSON object",
            ),
            Step::Executable(name) => fail(file(name)?.executable, "executable bit not set"),
            Step::Contains(name, needle, included) => fail(
                read(name)?.contains(needle) == *included,
                "text assertion failed",
            ),
            Step::Trimmed(name) => {
                if let Some((i, _)) = read(name)?
                    .lines()
                    .enumerate()
                    .find(|(_, s)| s.ends_with([' ', '\t']))
                {
                    return Err(format!("trailing whitespace on line {}", i + 1));
                }
                Ok(())
            }
            Step::Fits(_) | Step::ConflictFree => {
                for f in &tree.files {
                    if Instant::now() >= until {
                        return Err("deadline".into());
                    }
                    let name = f.name.chars().take(128).collect::<String>();
                    match self {
                        Step::Fits(n) if f.bytes.len() > *n => {
                            return Err(format!("{name}: {} bytes", f.bytes.len()))
                        }
                        Step::ConflictFree => {
                            if let Some((i, _)) = text(f)
                                .and_then(|s| s.lines().enumerate().find(|(_, s)| !clean_line(s)))
                            {
                                return Err(format!("{name}:{}: conflict marker", i + 1));
                            }
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
        }
    }
}
impl Workflow<'_> {
    pub fn run(&self, tree: &SourceSnapshot, until: Instant) -> Report {
        let mut ok = true;
        let mut log = format!(
            "{} · {} files · {} bytes\n",
            tree.oid,
            tree.files.len(),
            tree.files.iter().map(|f| f.bytes.len()).sum::<usize>()
        );
        for (i, (line, check)) in self.0.iter().enumerate() {
            let result = check.check(tree, until);
            if Instant::now() >= until {
                return Report {
                    status: "error",
                    log: "The check exceeded its time budget.".into(),
                };
            }
            match result {
                Ok(()) => {
                    let _ = writeln!(log, "{:02}  PASS  {line}", i + 1);
                }
                Err(reason) => {
                    ok = false;
                    let _ = writeln!(log, "{:02}  FAIL  {line}\n          {reason}", i + 1);
                }
            }
        }
        Report {
            status: if ok { "success" } else { "failure" },
            log,
        }
    }
}
pub fn execute(script: &str, tree: Option<&SourceSnapshot>, until: Instant) -> Report {
    match (parse(script), tree) {
        (Some(w), Some(tree)) => w.run(tree, until),
        (None, _) => Report {
            status: "error",
            log: "Invalid workflow.".into(),
        },
        _ => Report {
            status: "error",
            log: "A verified source snapshot could not be opened.".into(),
        },
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn run(script: &str, bytes: &[u8]) -> Report {
        let snap = SourceSnapshot {
            oid: "abc".into(),
            files: vec![SourceFile {
                name: "a".into(),
                bytes: bytes.to_vec(),
                executable: true,
            }],
        };
        execute(script, Some(&snap), Instant::now() + Duration::from_secs(2))
    }
    #[test]
    fn check_outcomes() {
        let checks="require a\nabsent b\nexecutable a\ntext a\njson-object a\nno-conflicts\ncontains a :: ok\nexcludes a :: nope\ntrimmed a\nmax-bytes 128";
        assert_eq!(run(checks, br#"{"ok":1}"#).status, "success");
        let r = run(checks, b"<<<<<<< main\nprivate data  \n");
        assert_eq!(r.status, "failure");
        assert!(r.log.contains("line 2"));
        assert!(!r.log.contains("private data"));
        assert_eq!(run("contains a :: ok", b"ok\0").status, "failure");
        assert_eq!(run("absent a", b"").status, "failure");
    }
    #[test]
    fn input_is_only_a_bounded_description() {
        for s in [
            "",
            "no-conflicts x",
            "shell pwd",
            "require ../other",
            "text /etc/passwd",
            "require a\\.git",
            "contains a :: ",
            "# only comments",
            &"require a\n".repeat(17),
        ] {
            assert!(parse(s).is_none(), "{s:?}")
        }
    }
}
