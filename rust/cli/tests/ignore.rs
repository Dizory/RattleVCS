// SPDX-License-Identifier: MIT
use std::{
    ffi::OsStr,
    fs,
    io::Write,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, DirBuilderExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("rv-ignore-cli-{}-{time}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let repo = Self(path);
        repo.ok(RV, &["init"]);
        repo
    }

    fn command(&self, tool: &str, args: &[impl AsRef<OsStr>]) -> Command {
        let mut command = Command::new(tool);
        command
            .current_dir(&self.0)
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Ignore Test")
            .env("GIT_AUTHOR_EMAIL", "ignore@example.invalid")
            .env("GIT_COMMITTER_NAME", "Ignore Test")
            .env("GIT_COMMITTER_EMAIL", "ignore@example.invalid");
        command
    }

    fn run(&self, tool: &str, args: &[impl AsRef<OsStr>]) -> Output {
        self.command(tool, args).output().unwrap()
    }

    fn ok(&self, tool: &str, args: &[impl AsRef<OsStr>]) -> Vec<u8> {
        let out = self.run(tool, args);
        assert!(
            out.status.success(),
            "{tool} {:?}: {}",
            args.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn rejects(&self, args: &[&str]) -> Output {
        let out = self.run(RV, args);
        assert!(!out.status.success(), "rv {args:?} succeeded");
        assert!(out.stdout.is_empty(), "rv {args:?} emitted partial output");
        assert!(
            out.stderr.starts_with(b"rv: "),
            "rv {args:?} gave no diagnostic"
        );
        out
    }

    fn put(&self, path: impl AsRef<Path>, contents: impl AsRef<[u8]>) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn index(&self) -> Vec<u8> {
        fs::read(self.0.join(".git/index")).unwrap()
    }

    fn assert_no_blob(&self, path: &str) {
        let id = String::from_utf8(self.ok("git", &["hash-object", path])).unwrap();
        let id = id.trim_end();
        assert!(!self
            .0
            .join(".git/objects")
            .join(&id[..2])
            .join(&id[2..])
            .exists());
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn status_prunes_excluded_directories_but_keeps_tracked_changes() {
    let repo = Scratch::new();
    repo.put("bins/tracked", b"before");
    repo.put("nested/tracked", b"before");
    repo.put("remove.tmp", b"before");
    repo.ok(RV, &["add", "bins/tracked", "nested/tracked", "remove.tmp"]);
    repo.ok(RV, &["commit", "-m", "before ignores"]);
    repo.put(".git/info/exclude", b"*.local\n");
    repo.put(".gitignore", b"\xef\xbb\xbf*.tmp\r\n!/root.local\r\n/anchor.txt\r\nbins/\r\n!bins/keep.txt\r\n**/generated/**\r\n");
    repo.put(
        "nested/.gitignore",
        b"!/keep.tmp\n/nested-only\n*.dat\n!keep.dat\n",
    );
    repo.put("bins/tracked", b"modified inside ignored directory");
    fs::remove_file(repo.0.join("remove.tmp")).unwrap();
    for path in [
        "cache.tmp",
        "root.local",
        "secret.local",
        "anchor.txt",
        "nested/anchor.txt",
        "bins/keep.txt",
        "bins/invalid\tname",
        "nested/keep.tmp",
        "nested/not-keep.tmp",
        "nested/nested-only",
        "nested/sub/nested-only",
        "nested/cache.dat",
        "nested/keep.dat",
        "other/visible",
        "other/generated/leaf",
    ] {
        repo.put(path, b"fixture");
    }
    symlink("../.gitignore", repo.0.join("bins/.gitignore")).unwrap();

    for args in [
        &["status", "--porcelain"][..],
        &["status", "--porcelain", "-uall", "-z"],
        &["status", "--porcelain", "-uno"],
    ] {
        assert_eq!(repo.ok(RV, args), repo.ok("git", args), "{args:?}");
    }
    let rows = repo.ok(RV, &["status"]);
    let rows = String::from_utf8(rows).unwrap();
    assert!(rows.contains(" M bins/tracked\n"));
    assert!(rows.contains("?? nested/keep.tmp\n"));
    assert!(!rows.contains("bins/keep.txt"));
    repo.ok(RV, &["add", "-u"]);
    assert_eq!(
        repo.ok("git", &["show", ":bins/tracked"]),
        b"modified inside ignored directory"
    );
    assert_eq!(
        repo.ok(RV, &["ls-files", "-z"]),
        b"bins/tracked\0nested/tracked\0"
    );
    repo.ok(RV, &["commit", "-m", "tracked update"]);
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn explicit_add_checks_the_whole_batch_before_writing_and_accepts_force() {
    let repo = Scratch::new();
    repo.put("tracked.tmp", b"baseline");
    repo.ok(RV, &["add", "tracked.tmp"]);
    repo.ok(RV, &["commit", "-m", "tracked file"]);
    repo.put(".gitignore", b"*.tmp\nprivate/\n!private/keep.txt\n");
    repo.put("tracked.tmp", b"modified tracked data");
    repo.put("a-visible", b"unique visible content");
    repo.put("z-ignored.tmp", b"unique ignored content");
    repo.put("private/keep.txt", b"parent is ignored");
    repo.put("-dash.tmp", b"argument starts with dash");
    let before = repo.index();

    let rejected = repo.rejects(&["add", "a-visible", "tracked.tmp", "z-ignored.tmp"]);
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("z-ignored.tmp"));
    repo.rejects(&["add", "a-visible", "private/keep.txt"]);
    repo.rejects(&["add", "--force"]);
    repo.rejects(&["add", "-u", "-f", "tracked.tmp"]);
    repo.rejects(&["add", "-f", "--update", "tracked.tmp"]);
    assert_eq!(repo.index(), before);
    assert!(!repo.0.join(".git/index.lock").exists());
    for file in ["a-visible", "tracked.tmp", "z-ignored.tmp"] {
        repo.assert_no_blob(file);
    }
    assert!(!repo.run("git", &["add", "z-ignored.tmp"]).status.success());
    assert_eq!(repo.index(), before);

    repo.ok(RV, &["add", "tracked.tmp"]);
    repo.ok(
        RV,
        &[
            "add",
            "--force",
            "a-visible",
            "z-ignored.tmp",
            "private/keep.txt",
        ],
    );
    repo.ok(RV, &["add", "-f", "--", "-dash.tmp"]);
    assert_eq!(
        repo.ok("git", &["ls-files", "-z"]),
        b"-dash.tmp\0a-visible\0private/keep.txt\0tracked.tmp\0z-ignored.tmp\0"
    );
    assert_eq!(
        repo.ok("git", &["show", ":tracked.tmp"]),
        b"modified tracked data"
    );
    assert_eq!(
        repo.ok("git", &["show", ":private/keep.txt"]),
        b"parent is ignored"
    );
    repo.ok(RV, &["commit", "-m", "force exact paths"]);
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn check_ignore_reports_exact_matches_in_order_with_stock_git_exit_semantics() {
    let repo = Scratch::new();
    repo.put("kept.tmp", b"indexed");
    repo.put("nested/tracked", b"indexed");
    repo.ok(RV, &["add", "kept.tmp", "nested/tracked"]);
    repo.put(".gitignore", b"*.tmp\nnested/\nmissing/\n");
    let index = repo.index();

    for args in [
        &[
            "check-ignore",
            "--",
            "outer.tmp",
            "kept.tmp",
            "nested/",
            "nested/new",
            "missing/",
            "outer.tmp",
            "-dash.tmp",
        ][..],
        &[
            "check-ignore",
            "--no-index",
            "--",
            "kept.tmp",
            "nested",
            "missing/child",
            "./outer.tmp",
        ],
        &["check-ignore", "-q", "nested/new"],
        &["check-ignore", "--quiet", "kept.tmp"],
        &["check-ignore", "-q", "--no-index", "kept.tmp"],
        &["check-ignore", "missing"],
        &["check-ignore", "ordinary"],
    ] {
        let rv = repo.run(RV, args);
        let git = repo.run("git", args);
        assert_eq!(rv.status.code(), git.status.code(), "{args:?}");
        assert_eq!(rv.stdout, git.stdout, "{args:?}");
        assert!(rv.stderr.is_empty(), "{args:?}");
    }
    let argv = ["check-ignore", "-z", "--no-index", "--"].map(OsStr::new);
    let raw = [
        OsStr::from_bytes(b"raw-\xff.tmp"),
        OsStr::new("ordinary"),
        OsStr::new("kept.tmp"),
    ];
    let args: Vec<_> = argv.into_iter().chain(raw).collect();
    let rv = repo.ok(RV, &args);
    let mut git = repo
        .command("git", &["check-ignore", "--stdin", "-z", "--no-index"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    git.stdin
        .take()
        .unwrap()
        .write_all(b"raw-\xff.tmp\0ordinary\0kept.tmp\0")
        .unwrap();
    let git = git.wait_with_output().unwrap();
    assert!(git.status.success());
    assert_eq!(rv, git.stdout);
    assert_eq!(rv, b"raw-\xff.tmp\0kept.tmp\0");
    assert_eq!(repo.index(), index);

    for args in [
        &["check-ignore"][..],
        &["check-ignore", "-q", "outer.tmp", "kept.tmp"],
        &["check-ignore", "outer.tmp", "../escape"],
        &["check-ignore", "--stdin"],
    ] {
        assert_eq!(repo.rejects(args).status.code(), Some(2));
    }
}

#[test]
fn ignore_sources_and_query_ancestors_use_descriptor_relative_no_follow() {
    let repo = Scratch::new();
    repo.put("tracked", b"initial");
    repo.ok(RV, &["add", "tracked"]);
    repo.ok(RV, &["commit", "-m", "tracked"]);
    let index = repo.index();
    repo.put("candidate", b"candidate object");
    repo.put("target/patterns", b"*\n");
    repo.put("target/file", b"target object");
    symlink("target/patterns", repo.0.join(".gitignore")).unwrap();
    repo.rejects(&["status", "--porcelain"]);
    repo.rejects(&["check-ignore", "candidate"]);
    repo.rejects(&["add", "candidate"]);
    repo.assert_no_blob("candidate");
    assert_eq!(repo.index(), index);
    assert!(repo.ok(RV, &["status", "--porcelain", "-uno"]).is_empty());
    repo.ok(RV, &["add", "-u"]);
    fs::remove_file(repo.0.join(".gitignore")).unwrap();

    fs::create_dir(repo.0.join(".git/info")).unwrap();
    symlink("../../target/patterns", repo.0.join(".git/info/exclude")).unwrap();
    repo.rejects(&["status", "--porcelain"]);
    repo.rejects(&["add", "candidate"]);
    fs::remove_file(repo.0.join(".git/info/exclude")).unwrap();
    symlink("target", repo.0.join("link")).unwrap();
    repo.put(".gitignore", b"ignored\nlink\n");
    let err = repo.rejects(&["check-ignore", "ignored", "link/file"]);
    assert_eq!(err.status.code(), Some(2));
    repo.rejects(&["add", "-f", "link/file"]);
    repo.rejects(&["add", "-f", "link"]);
    assert_eq!(repo.index(), index);
    assert_eq!(
        fs::read(repo.0.join("target/file")).unwrap(),
        b"target object"
    );
    assert_eq!(repo.ok(RV, &["check-ignore", "link"]), b"link\n");

    repo.put(".gitignore", vec![b'#'; 1024 * 1024 + 1]);
    repo.rejects(&["status", "--porcelain"]);
    repo.rejects(&["add", "candidate"]);
    repo.put("tracked", b"still stageable");
    repo.ok(RV, &["add", "tracked"]);
    repo.ok(RV, &["add", "-f", "candidate"]);
    assert_eq!(repo.ok("git", &["show", ":tracked"]), b"still stageable");
    assert_eq!(repo.ok("git", &["show", ":candidate"]), b"candidate object");
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn only_repository_local_files_supply_ignore_rules() {
    let repo = Scratch::new();
    repo.put(".git/configured-exclude", b"candidate\n");
    let configured = repo.0.join(".git/configured-exclude");
    repo.ok(
        "git",
        &[
            OsStr::new("config"),
            OsStr::new("core.excludesFile"),
            configured.as_os_str(),
        ],
    );
    repo.put("candidate", b"visible to rv");
    repo.put(".gitignore/ordinary", b"a directory cannot supply rules");
    assert_eq!(
        repo.ok("git", &["check-ignore", "candidate"]),
        b"candidate\n"
    );
    let rv = repo.run(RV, &["check-ignore", "candidate"]);
    assert_eq!(rv.status.code(), Some(1));
    assert!(rv.stdout.is_empty());
    assert!(rv.stderr.is_empty());
    assert_eq!(
        repo.ok(RV, &["status", "--porcelain", "-uall"]),
        b"?? .gitignore/ordinary\n?? candidate\n"
    );
    repo.ok(RV, &["add", "candidate"]);
    repo.ok("git", &["fsck", "--strict"]);
}
