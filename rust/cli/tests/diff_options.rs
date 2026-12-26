// SPDX-License-Identifier: MIT
use std::{
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, DirBuilderExt, PermissionsExt},
    },
    path::PathBuf,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rv-diff-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let repo = Self(dir);
        repo.ok(RV, &["init"]);
        repo
    }

    fn run(&self, tool: &str, args: &[impl AsRef<OsStr>]) -> Output {
        let path = if tool == RV {
            // Integrations run Git independently. rv never has it in PATH.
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
            .env("GIT_AUTHOR_NAME", "Diff Test")
            .env("GIT_AUTHOR_EMAIL", "diff@example.invalid")
            .env("GIT_COMMITTER_NAME", "Diff Test")
            .env("GIT_COMMITTER_EMAIL", "diff@example.invalid")
            .output()
            .unwrap()
    }

    fn ok(&self, tool: &str, args: &[impl AsRef<OsStr> + std::fmt::Debug]) -> Vec<u8> {
        let out = self.run(tool, args);
        assert!(
            out.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn write(&self, path: impl AsRef<OsStr>, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(path.as_ref()), data).unwrap();
    }

    fn compare_with_git(&self, args: &[&str]) -> Vec<u8> {
        let rv_args: Vec<_> = ["diff"].into_iter().chain(args.iter().copied()).collect();
        let git_args: Vec<_> = ["diff", "--full-index", "--no-renames"]
            .into_iter()
            .chain(args.iter().copied())
            .collect();
        let a = self.ok(RV, &rv_args);
        let b = self.ok("git", &git_args);
        assert_eq!(
            a,
            b,
            "{args:?}\nrv: {}\ngit: {}",
            String::from_utf8_lossy(&a),
            String::from_utf8_lossy(&b)
        );
        a
    }

    fn error(&self, args: &[&str]) -> String {
        let out = self.run(RV, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(!out.stderr.is_empty(), "{args:?}");
        String::from_utf8(out.stderr).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn stock_git_matches_all_comparison_sources() {
    let repo = Scratch::new();
    for file in [
        "crlf",
        "delete-recreated",
        "reverted",
        "rename-before",
        "mode",
        "binary-mode",
        "work-deleted",
    ] {
        repo.write(file, b"base\r\nlast\r\n");
    }
    repo.write("binary-mode", b"base\0data\n");
    repo.write("binary-data", b"base\0data\n");
    repo.ok("git", &["add", "-A"]);
    repo.ok(RV, &["commit", "-m", "base"]);
    let tip = repo.ok("git", &["rev-parse", "refs/heads/main"]);

    repo.ok("git", &["mv", "rename-before", "renamed"]);
    repo.ok("git", &["rm", "delete-recreated"]);
    repo.write("delete-recreated", b"base\r\nlast\r\n");
    for file in ["crlf", "reverted", "added", "added-then-deleted"] {
        repo.write(file, b"staged\r\nlast\r\n");
    }
    repo.ok(
        "git",
        &["add", "crlf", "reverted", "added", "added-then-deleted"],
    );
    repo.write("crlf", b"work\r\nlast\r\nappend");
    repo.write("reverted", b"base\r\nlast\r\n");
    repo.write("added", b"staged then edited\r\nsecond\r\n");
    for file in ["added-then-deleted", "work-deleted"] {
        fs::remove_file(repo.0.join(file)).unwrap();
    }
    for file in ["mode", "binary-mode"] {
        fs::set_permissions(repo.0.join(file), fs::Permissions::from_mode(0o755)).unwrap();
    }
    repo.write("binary-data", b"new\0data\n");
    repo.write("untracked", b"not diffed\n");

    let index = repo.0.join(".git/index");
    let before = fs::read(&index).unwrap();
    repo.ok(RV, &["diff", "HEAD", "--numstat"]);
    assert_eq!(fs::read(&index).unwrap(), before);
    for base in [&[][..], &["--cached"], &["HEAD"], &["--cached", "HEAD"]] {
        for format in [
            &[][..],
            &["--name-only"],
            &["--name-status"],
            &["--numstat"],
            &["--name-only", "-z"],
            &["--name-status", "-z"],
            &["--numstat", "-z"],
        ] {
            let args: Vec<_> = format.iter().chain(base).copied().chain(["--"]).collect();
            repo.compare_with_git(&args);
        }
    }
    let staged = repo.ok(RV, &["diff", "--staged", "--name-status"]);
    assert_eq!(staged, repo.ok(RV, &["diff", "--cached", "--name-status"]));
    assert!(!staged.contains(&b'R'));
    assert!(repo
        .ok("git", &["diff", "--cached", "-M", "--name-status"])
        .windows(4)
        .any(|part| part == b"R100"));
    assert_eq!(
        repo.ok(RV, &["diff", "HEAD", "--name-status", "--no-renames"]),
        b"A\tadded\nM\tbinary-data\nM\tbinary-mode\nM\tcrlf\nD\tdelete-recreated\nM\tmode\nD\trename-before\nA\trenamed\nD\twork-deleted\n",
    );
    assert_eq!(repo.ok("git", &["rev-parse", "refs/heads/main"]), tip);
    assert_eq!(
        fs::read(repo.0.join("crlf")).unwrap(),
        b"work\r\nlast\r\nappend"
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn summaries_quote_paths_and_nul_mode_returns_raw_bytes() {
    let repo = Scratch::new();
    let raw = OsStr::from_bytes(b"non-utf8-\xff");
    let unusual = "деталь \"B\".txt";
    for path in [
        raw,
        OsStr::new(unusual),
        OsStr::new("-"),
        OsStr::new("HEAD"),
        OsStr::new("spaced path"),
        OsStr::new("glob*"),
        OsStr::new("glob-prefix"),
    ] {
        repo.write(path, b"first\n");
    }
    repo.ok("git", &["add", "-A"]);
    repo.ok(RV, &["commit", "-m", "paths"]);
    for path in [
        raw,
        OsStr::new(unusual),
        OsStr::new("-"),
        OsStr::new("HEAD"),
        OsStr::new("spaced path"),
        OsStr::new("glob*"),
        OsStr::new("glob-prefix"),
    ] {
        repo.write(path, b"second\nthird\n");
    }
    let expected_names: &[u8] = b"-\0HEAD\0glob*\0glob-prefix\0non-utf8-\xff\0spaced path\0";
    let all = repo.compare_with_git(&["HEAD", "--name-only", "-z", "--"]);
    assert_eq!(all, [expected_names, unusual.as_bytes(), b"\0"].concat());
    for format in ["--name-only", "--name-status", "--numstat"] {
        repo.compare_with_git(&[format, "HEAD", "--"]);
        repo.compare_with_git(&[format, "-z", "HEAD", "--"]);
    }
    assert_eq!(
        repo.compare_with_git(&["--name-only", "--", "-", "HEAD"]),
        b"-\nHEAD\n"
    );
    assert_eq!(repo.ok(RV, &["diff", "--name-only", "glob*"]), b"glob*\n");
    let prefix = ["diff", "--name-status", "-z", "--"].map(OsStr::new);
    assert_eq!(
        repo.ok(RV, &[prefix.as_slice(), &[raw, raw]].concat()),
        b"M\0non-utf8-\xff\0"
    );
    assert_eq!(
        repo.ok(RV, &["diff", "--numstat", "-z", "--", "-"]),
        b"2\t1\t-\0"
    );
    repo.ok("git", &["config", "core.quotePath", "false"]);
    for format in ["--name-only", "--name-status", "--numstat"] {
        repo.compare_with_git(&[format, "HEAD", "--"]);
    }
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn head_handles_file_and_directory_replacements() {
    let repo = Scratch::new();
    repo.write("first", b"old\n");
    fs::create_dir(repo.0.join("last")).unwrap();
    repo.write("last/child", b"old child\n");
    repo.write("last.ext", b"old ext\n");
    repo.ok("git", &["add", "-A"]);
    repo.ok(RV, &["commit", "-m", "base"]);

    fs::remove_file(repo.0.join("first")).unwrap();
    fs::create_dir(repo.0.join("first")).unwrap();
    repo.write("first/child", b"new child\n");
    fs::remove_file(repo.0.join("last/child")).unwrap();
    fs::remove_dir(repo.0.join("last")).unwrap();
    repo.write("last", b"new\n");
    repo.write("last.ext", b"new ext\n");
    assert_eq!(
        repo.compare_with_git(&["--name-status", "HEAD"]),
        b"D\tfirst\nM\tlast.ext\nD\tlast/child\n"
    );
    repo.ok("git", &["add", "-A"]);
    assert_eq!(
        repo.compare_with_git(&["--name-status", "HEAD"]),
        b"D\tfirst\nA\tfirst/child\nA\tlast\nM\tlast.ext\nD\tlast/child\n"
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn exit_codes_distinguish_changes_from_read_and_usage_errors() {
    let repo = Scratch::new();
    repo.error(&["diff", "HEAD"]);
    repo.error(&["diff", "--cached", "HEAD"]);
    repo.write("a", b"base\n");
    repo.write("z", b"base\n");
    repo.ok(RV, &["add", "a", "z"]);
    assert_eq!(
        repo.compare_with_git(&["--name-status", "--cached"]),
        b"A\ta\nA\tz\n"
    );
    repo.ok(RV, &["commit", "-m", "base"]);
    assert!(repo.ok(RV, &["diff", "--quiet", "HEAD"]).is_empty());
    assert!(repo.ok(RV, &["diff", "--exit-code"]).is_empty());
    repo.write("a", b"changed\n");
    let differences = repo.run(RV, &["diff", "--exit-code", "--name-only"]);
    assert_eq!(differences.status.code(), Some(1));
    assert_eq!(differences.stdout, b"a\n");
    assert!(differences.stderr.is_empty());
    let quiet = repo.run(RV, &["diff", "HEAD", "--quiet"]);
    assert_eq!(quiet.status.code(), Some(1));
    assert!(quiet.stdout.is_empty() && quiet.stderr.is_empty());
    assert_eq!(repo.ok(RV, &["diff", "--name-only"]), b"a\n");

    for args in [
        &["diff", "--wrong"][..],
        &["diff", "-"],
        &["diff", "-z"],
        &["diff", "--staged", "HEAD", "HEAD"],
        &["diff", "--name-status", "--name-only"],
        &["diff", "a", "--quiet"],
        &["diff", "--", "a", "../bad"],
        &["diff", "--", ".git/config"],
    ] {
        repo.error(args);
    }
    assert_eq!(repo.run(RV, &["unknown-command"]).status.code(), Some(1));
    fs::remove_file(repo.0.join("z")).unwrap();
    symlink("a", repo.0.join("z")).unwrap();
    for args in [
        &["diff", "HEAD"][..],
        &["diff", "--name-only"],
        &["diff", "--name-status", "-z"],
        &["diff", "--numstat"],
        &["diff", "--quiet"],
    ] {
        repo.error(args);
    }
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn text_and_input_limits_do_not_leave_partial_summaries() {
    let repo = Scratch::new();
    repo.write("a", b"first\n");
    repo.write(
        "z",
        format!("{}shared\n{}", "left\n".repeat(1500), "old\n".repeat(1500)),
    );
    repo.ok(RV, &["add", "a", "z"]);
    repo.ok(RV, &["commit", "-m", "base"]);
    repo.write("a", b"second\n");
    repo.write(
        "z",
        format!("{}shared\n{}", "right\n".repeat(1500), "new\n".repeat(1500)),
    );
    assert!(repo
        .error(&["diff", "--numstat"])
        .contains("comparison budget"));
    assert!(repo.ok(RV, &["diff", "HEAD"]).ends_with(b"+new\n"));
    repo.write("z", "\n".repeat(100_001));
    assert!(repo.error(&["diff", "--numstat"]).contains("100000 lines"));
    assert_eq!(repo.ok(RV, &["diff", "--name-only"]), b"a\nz\n");
    let oversized = fs::OpenOptions::new()
        .write(true)
        .open(repo.0.join("z"))
        .unwrap();
    oversized.set_len(16 * 1024 * 1024 + 1).unwrap();
    assert!(repo
        .error(&["diff", "--name-only"])
        .contains("supported bounds"));
}

#[test]
fn revisions_compare_commits_index_and_worktree_like_stock_git() {
    let repo = Scratch::new();
    let raw = OsStr::from_bytes(b"-raw-\xff");
    repo.write("first", b"base\r\n");
    repo.write("removed", b"old file\n");
    repo.write("binary", b"old\0binary\n");
    repo.write("mode", b"unchanged\n");
    repo.write(raw, b"raw base\n");
    repo.ok("git", &["add", "-A"]);
    let base = String::from_utf8(repo.ok(RV, &["commit", "-m", "base"])).unwrap();
    let base = base.trim_end();
    repo.ok(RV, &["branch", "baseline"]);

    repo.ok("git", &["rm", "removed"]);
    repo.write("first", b"committed\r\n");
    repo.write("new", b"new file\n");
    repo.write("binary", b"new\0binary\n");
    repo.write(raw, b"raw committed\n");
    fs::set_permissions(repo.0.join("mode"), fs::Permissions::from_mode(0o755)).unwrap();
    repo.ok("git", &["add", "-A"]);
    repo.ok(RV, &["commit", "-m", "tip"]);

    repo.write("first", b"staged\r\n");
    repo.write("added-in-index", b"index\n");
    repo.ok(RV, &["add", "first", "added-in-index"]);
    repo.write("first", b"worktree\r\n");
    repo.write("added-in-index", b"worktree after add\n");
    repo.write("removed", b"recreated as untracked\n");

    for format in [
        &["--name-only"][..],
        &["--name-status"],
        &["--numstat"],
        &["--name-only", "-z"],
        &["--name-status", "-z"],
        &["--numstat", "-z"],
    ] {
        for source in [
            &["HEAD~1", "HEAD"][..],
            &["HEAD", base, "--"],
            &["--staged", "baseline"],
            &["--cached", "refs/heads/baseline~0", "--"],
            &["baseline", "--"],
        ] {
            let args: Vec<_> = format.iter().chain(source).copied().collect();
            repo.compare_with_git(&args);
        }
    }
    repo.compare_with_git(&[
        "HEAD~", "HEAD", "--", "first", "new", "removed", "binary", "mode",
    ]);
    for (args, line) in [
        (&["baseline", "--", "first"][..], &b"+worktree\r\n"[..]),
        (
            &["--staged", "baseline", "--", "first"],
            &b"+staged\r\n"[..],
        ),
        (&["HEAD~1", "HEAD", "--", "first"], &b"+committed\r\n"[..]),
    ] {
        assert!(repo.compare_with_git(args).ends_with(line));
    }

    let args: Vec<_> = ["diff", "-z", "--numstat", "HEAD~1", "HEAD", "--"]
        .map(OsStr::new)
        .into_iter()
        .chain([raw])
        .collect();
    assert_eq!(repo.ok(RV, &args), b"1\t1\t-raw-\xff\0");
    assert_eq!(repo.ok(RV, &args), repo.ok("git", &args));
    assert_eq!(
        repo.ok(RV, &["rev-parse", "--verify", "HEAD"]),
        repo.ok("git", &["rev-parse", "refs/heads/main"])
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn names_shared_by_revisions_and_paths_require_a_separator() {
    let repo = Scratch::new();
    repo.write("other", b"base\n");
    repo.ok(RV, &["add", "other"]);
    repo.ok(RV, &["commit", "-m", "base"]);
    repo.ok(RV, &["branch", "same"]);
    repo.write("same", b"tip\n");
    repo.ok(RV, &["add", "same"]);
    repo.ok(RV, &["commit", "-m", "tip"]);
    repo.write("same", b"work\n");
    repo.write("HEAD~bad", b"literal suffix\n");
    repo.ok(RV, &["add", "HEAD~bad"]);
    for args in [
        &["diff", "same"][..],
        &["diff", "--staged", "same"],
        &["diff", "same", "HEAD"],
        &["diff", "HEAD~bad"],
    ] {
        assert!(repo.error(args).contains("Ambiguous"));
    }
    assert_eq!(
        repo.compare_with_git(&["--name-status", "--", "same"]),
        b"M\tsame\n"
    );
    assert_eq!(
        repo.compare_with_git(&["--name-status", "same", "--", "same"]),
        b"A\tsame\n"
    );
    assert_eq!(
        repo.compare_with_git(&["--name-only", "same", "HEAD", "--"]),
        b"same\n"
    );
    assert_eq!(
        repo.compare_with_git(&["--staged", "--name-only", "--", "HEAD~bad"]),
        b"HEAD~bad\n"
    );

    repo.ok("git", &["rm", "-f", "same"]);
    assert!(repo
        .error(&["diff", "--staged", "same"])
        .contains("Ambiguous"));
    assert_eq!(
        repo.compare_with_git(&["--staged", "--name-status", "--", "same"]),
        b"D\tsame\n"
    );
    symlink("does-not-exist", repo.0.join("same")).unwrap();
    assert!(repo.error(&["diff", "same"]).contains("Ambiguous"));
    assert!(repo.compare_with_git(&["same", "--", "same"]).is_empty());
    assert_eq!(
        fs::read_link(repo.0.join("same")).unwrap(),
        PathBuf::from("does-not-exist")
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn commit_comparisons_ignore_index_and_worktree_file_contents() {
    let repo = Scratch::new();
    repo.write("tracked", b"before\n");
    repo.ok(RV, &["add", "tracked"]);
    repo.ok(RV, &["commit", "-m", "base"]);
    repo.ok(RV, &["branch", "base"]);
    repo.write("tracked", b"after\n");
    repo.ok(RV, &["add", "tracked"]);
    repo.ok(RV, &["commit", "-m", "tip"]);
    let patch = repo.compare_with_git(&["HEAD~1", "HEAD"]);
    repo.ok(
        "git",
        &["clone", "--bare", "--no-local", ".", "archive.git"],
    );
    repo.ok("git", &["-C", "archive.git", "pack-refs", "--all"]);
    assert!(!repo.0.join("archive.git/refs/heads/base").exists());
    assert_eq!(
        repo.ok(
            "git",
            &[
                "-C",
                "archive.git",
                "diff",
                "--full-index",
                "refs/heads/base",
                "HEAD"
            ]
        ),
        patch
    );
    repo.ok("git", &["-C", "archive.git", "fsck", "--strict"]);

    repo.write("archive.git/index", b"invalid index");
    assert_eq!(
        repo.ok(
            RV,
            &[
                "-C",
                "archive.git",
                "--bare",
                "diff",
                "refs/heads/base",
                "HEAD"
            ]
        ),
        patch
    );
    assert_eq!(
        repo.ok(
            RV,
            &[
                "-C",
                "archive.git",
                "--bare",
                "diff",
                "--name-status",
                "HEAD~",
                "HEAD",
                "--",
                "tracked"
            ]
        ),
        b"M\ttracked\n"
    );
    repo.error(&["-C", "archive.git", "--bare", "diff", "HEAD"]);
    repo.error(&["-C", "archive.git", "--bare", "diff", "--staged"]);

    let index = repo.0.join(".git/index");
    let valid_index = fs::read(&index).unwrap();
    repo.write(".git/index", b"invalid index");
    fs::remove_file(repo.0.join("tracked")).unwrap();
    symlink("missing", repo.0.join("tracked")).unwrap();
    assert_eq!(repo.ok(RV, &["diff", "HEAD~1", "HEAD"]), patch);
    assert!(repo.ok(RV, &["diff", "--quiet", "HEAD", "HEAD"]).is_empty());
    let changed = repo.run(RV, &["diff", "--quiet", "HEAD~1", "HEAD"]);
    assert_eq!(changed.status.code(), Some(1));
    assert!(changed.stdout.is_empty() && changed.stderr.is_empty());
    repo.error(&["diff", "HEAD"]);
    assert_eq!(fs::read(&index).unwrap(), b"invalid index");
    fs::write(index, valid_index).unwrap();
    repo.error(&["diff", "HEAD~1", "--", "tracked"]);
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn invalid_revisions_and_missing_objects_fail_without_output() {
    let repo = Scratch::new();
    for (body, message) in [(b"base\n".as_slice(), "base"), (b"tip\n", "tip")] {
        repo.write("tracked", body);
        repo.ok(RV, &["add", "tracked"]);
        repo.ok(RV, &["commit", "-m", message]);
    }
    for args in [
        &["diff", "typo"][..],
        &["diff", "typo", "--"],
        &["diff", "HEAD~1", "missing"],
        &["diff", "HEAD~10001"],
        &["diff", "HEAD~3"],
        &["diff", "HEAD^"],
        &["diff", "HEAD~1..HEAD", "--"],
        &["diff", "HEAD~1", "HEAD", "HEAD", "--"],
        &["diff", "--staged", "HEAD~1", "HEAD", "--"],
        &["diff", "HEAD~1", "HEAD", "--", "../outside"],
    ] {
        repo.error(args);
    }
    assert!(repo
        .ok(RV, &["diff", "HEAD~1", "HEAD", "--", "missing"])
        .is_empty());
    let malformed = repo.run(
        RV,
        &[
            OsStr::new("diff"),
            OsStr::from_bytes(b"\xff"),
            OsStr::new("--"),
        ],
    );
    assert_eq!(malformed.status.code(), Some(2));
    assert!(malformed.stdout.is_empty());

    let blob = String::from_utf8(repo.ok("git", &["rev-parse", "HEAD:tracked"])).unwrap();
    let blob = blob.trim_end();
    repo.error(&["diff", "HEAD~1", blob, "--"]);
    let object = repo
        .0
        .join(".git/objects")
        .join(&blob[..2])
        .join(&blob[2..]);
    let bytes = fs::read(&object).unwrap();
    fs::remove_file(&object).unwrap();
    repo.error(&["diff", "--name-status", "HEAD~1", "HEAD"]);
    repo.error(&["diff", "--quiet", "HEAD~1", "HEAD"]);
    fs::write(object, bytes).unwrap();
    repo.ok("git", &["fsck", "--strict"]);
}
