// SPDX-License-Identifier: MIT
mod common;

use std::{
    ffi::OsStr,
    fs,
    path::PathBuf,
    process::{Command, Output},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let repo = Self(common::scratch("blame"));
        repo.ok(RV, &["init"]);
        repo
    }

    fn run(&self, tool: &str, args: &[&str]) -> Output {
        let path = if tool == RV {
            OsStr::new("/dev/null").to_os_string()
        } else {
            std::env::var_os("PATH").unwrap()
        };
        Command::new(tool)
            .current_dir(&self.0)
            .args(args)
            .env_clear()
            .env("PATH", path)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Юлия Андреева")
            .env("GIT_AUTHOR_EMAIL", "author@example.invalid")
            .env("GIT_AUTHOR_DATE", "2001-02-03T04:05:06+03:30")
            .env("GIT_COMMITTER_NAME", "Maintainer")
            .env("GIT_COMMITTER_EMAIL", "maintainer@example.invalid")
            .env("GIT_COMMITTER_DATE", "2002-03-04T05:06:07-05:00")
            .output()
            .unwrap()
    }

    fn ok(&self, tool: &str, args: &[&str]) -> Vec<u8> {
        let out = self.run(tool, args);
        assert!(
            out.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn reject(&self, args: &[&str]) -> String {
        let out = self.run(RV, args);
        let reason = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {reason}");
        assert!(out.stdout.is_empty(), "{args:?}");
        reason
    }

    fn put(&self, path: &str, data: impl AsRef<[u8]>) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn commit(&self, message: &str, author: &str) -> String {
        self.ok("git", &["add", "-A"]);
        self.ok("git", &["commit", "-m", message, "--author", author]);
        String::from_utf8(self.ok("git", &["rev-parse", "HEAD"]))
            .unwrap()
            .trim_end()
            .to_owned()
    }

    fn compare(&self, args: &[&str]) -> Vec<u8> {
        let mut rv_args = vec!["blame", "--line-porcelain"];
        rv_args.extend(args);
        let mut git_args = vec!["blame", "--first-parent", "--line-porcelain"];
        git_args.extend(args);
        let actual = self.ok(RV, &rv_args);
        let expected = self.ok("git", &git_args);
        assert!(
            actual == expected,
            "{args:?}\nrv:\n{}\ngit:\n{}",
            String::from_utf8_lossy(&actual),
            String::from_utf8_lossy(&expected),
        );
        actual
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn porcelain_matches_git_for_committed_unicode_lines_and_ranges() {
    let repo = Scratch::new();
    let path = "документы/схема \"узел\".txt";
    repo.put(path, "первая\nпоменяется\nтретья\nбез LF");
    let base = repo.commit(
        "Начало\n\nПодробности",
        "Юлия Андреева <author@example.invalid>",
    );
    repo.put(path, "вставка\nпервая\nновая\nтретья\nбез LF");
    let tip = repo.commit("Изменения", "Андрей Петров <editor@example.invalid>");

    // Committed content must be selected even when the index and worktree differ.
    repo.put(path, "staged replacement\n");
    repo.ok("git", &["add", "--", path]);
    repo.put(path, "dirty replacement\n");

    let out = repo.compare(&["HEAD", "--", path]);
    assert_eq!(repo.ok(RV, &["blame", "--line-porcelain", "--", path]), out);
    let out = String::from_utf8(out).unwrap();
    assert!(out.starts_with(&format!("{tip} 1 1 1\nauthor Андрей Петров\n")));
    assert!(out.contains(&format!("\n{base} 3 4 2\nauthor Юлия Андреева\n")));
    assert!(out.contains("\nauthor-tz +0330\n"));
    assert!(out.contains("\ncommitter-tz -0500\n"));
    assert!(out.ends_with("\tбез LF\n"));
    for args in [
        &["-L", "2,4", "HEAD", "--", path][..],
        &["-L", "4,20", &tip, "--", path],
        &["HEAD~1", "--", path],
        &["refs/heads/main~1", "--", path],
        &["-L", "4,4", "main~", "--", path],
    ] {
        repo.compare(args);
    }

    let plain = String::from_utf8(repo.ok(RV, &["blame", path])).unwrap();
    assert!(plain.starts_with(&format!("{} (Андрей Петров 1) вставка\n", &tip[..8])));
    assert!(plain.contains(&format!("^{} (Юлия Андреева 2) первая\n", &base[..7])));
    assert!(plain.ends_with("5) без LF\n"));
    assert_eq!(
        repo.ok("git", &["rev-parse", "refs/heads/main"]),
        format!("{tip}\n").as_bytes(),
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn recreation_stops_at_missing_path_and_never_uses_older_incarnation() {
    let repo = Scratch::new();
    let path = "-tracked";
    repo.put(path, b"same\nlast");
    let base = repo.commit("original", "First <first@example.invalid>");
    fs::remove_file(repo.0.join(path)).unwrap();
    let deleted = repo.commit("delete", "Second <second@example.invalid>");
    repo.put(path, b"same\nlast");
    let created = repo.commit("recreated", "Third <third@example.invalid>");
    let out = String::from_utf8(repo.compare(&["--", path])).unwrap();
    assert!(out.starts_with(&format!("{created} 1 1 2\n")));
    assert!(!out.contains(&base));
    assert!(!out.contains(&deleted));
    assert!(!out.contains("\nboundary\n"));
    assert!(!out.contains("\nprevious "));
    repo.reject(&["blame", &deleted, "--", path]);
    repo.reject(&["blame", path]);
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn a_merge_uses_the_first_parent_and_works_in_a_packed_bare_repository() {
    let repo = Scratch::new();
    repo.put("nested/file", b"root\n");
    let base = repo.commit("base", "Base <base@example.invalid>");
    repo.ok("git", &["branch", "side"]);
    repo.ok("git", &["switch", "side"]);
    repo.put("nested/file", b"root\nside contribution\n");
    let side = repo.commit("side", "Side <side@example.invalid>");
    repo.ok("git", &["switch", "main"]);
    repo.put("other", b"main\n");
    let main = repo.commit("main", "Main <main@example.invalid>");
    repo.ok("git", &["merge", "--no-ff", "-m", "merge side", "side"]);
    let merge = String::from_utf8(repo.ok("git", &["rev-parse", "HEAD"])).unwrap();
    let expected = repo.compare(&["--", "nested/file"]);
    let csv = String::from_utf8_lossy(&expected);
    assert!(csv.starts_with(&format!("{base} 1 1 1\n")));
    assert!(csv.contains(&format!("\n{} 2 2 1\n", merge.trim())));
    assert!(csv.contains(&format!("\nprevious {main} nested/file\n")));
    assert!(!csv.contains(&side));

    repo.ok("git", &["clone", "--bare", "--no-local", ".", "packed.git"]);
    repo.ok("git", &["-C", "packed.git", "pack-refs", "--all"]);
    assert!(!repo.0.join("packed.git/refs/heads/main").exists());
    let archive_root = &repo.0.join("packed.git/objects");
    assert!(fs::read_dir(archive_root.join("pack"))
        .unwrap()
        .any(|entry| { entry.unwrap().path().extension() == Some(OsStr::new("pack")) }));
    assert_eq!(
        repo.ok(
            RV,
            &[
                "-C",
                "packed.git",
                "--bare",
                "blame",
                "--line-porcelain",
                "refs/heads/main",
                "--",
                "nested/file",
            ],
        ),
        expected,
    );
    assert_eq!(
        repo.ok("git", &["-C", "packed.git", "rev-parse", "refs/heads/main"]),
        merge.as_bytes(),
    );
    repo.ok("git", &["-C", "packed.git", "fsck", "--strict"]);
}

#[test]
fn malformed_binary_and_over_budget_input_fail_without_partial_output() {
    let repo = Scratch::new();
    repo.reject(&["blame", "file"]);
    repo.put("file", b"base\n");
    repo.put("binary", b"text\0binary\n");
    repo.put("history-binary", b"before\0marker\n");
    repo.put("empty", b"");
    repo.put("too-many", "\n".repeat(100_001));
    repo.put("large-output", "line\n".repeat(90_000));
    let make_text = |prefix| {
        (0..3_000)
            .map(|i| {
                if i == 1_500 {
                    "shared inner line\n".to_owned()
                } else {
                    format!("{prefix} {i}\n")
                }
            })
            .collect::<String>()
    };
    repo.put("costly", make_text("before"));
    repo.commit("base", "Test <test@example.invalid>");
    repo.put("costly", make_text("after"));
    repo.put("history-binary", b"now text\n");
    repo.commit("changed", "Test <test@example.invalid>");
    for args in [
        &["blame"][..],
        &["blame", "HEAD", "file"],
        &["blame", "--"],
        &["blame", "--unknown", "file"],
        &["blame", "-L", "word,2", "file"],
        &["blame", "-L", "0,1", "file"],
        &["blame", "-L", "2,1", "file"],
        &["blame", "-L", "2,3", "file"],
        &["blame", "-L", "1,1", "empty"],
        &["blame", "--", "../file"],
        &["blame", "--", ".git/config"],
        &["blame", "--", "missing"],
        &["blame", "unknown", "--", "file"],
    ] {
        repo.reject(args);
    }
    assert!(repo.ok(RV, &["blame", "empty"]).is_empty());
    assert!(repo.reject(&["blame", "too-many"]).contains("100000 lines"));
    assert!(repo.reject(&["blame", "binary"]).contains("binary"));
    assert!(repo
        .reject(&["blame", "--line-porcelain", "large-output"])
        .contains("output exceeds 16 MiB"));
    repo.compare(&["-L", "1,1", "HEAD", "--", "large-output"]);
    assert!(repo.reject(&["blame", "history-binary"]).contains("binary"));
    assert!(repo
        .reject(&["blame", "-L", "1,1", "--", "costly"])
        .contains("comparison budget"));
    repo.ok("git", &["fsck", "--strict"]);
}
