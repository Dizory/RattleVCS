// SPDX-License-Identifier: MIT
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt},
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("rv-refs-{}-{at}-{id}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn init(branch: &str) -> Self {
        let repo = Self::new();
        repo.ok(RV, &["init", "-b", branch]);
        repo
    }

    fn run(&self, tool: &str, args: &[&str]) -> Output {
        Command::new(tool)
            .current_dir(&self.0)
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "CLI Test")
            .env("GIT_AUTHOR_EMAIL", "cli@example.invalid")
            .env("GIT_COMMITTER_NAME", "CLI Test")
            .env("GIT_COMMITTER_EMAIL", "cli@example.invalid")
            .output()
            .unwrap()
    }

    fn ok(&self, tool: &str, args: &[&str]) -> Vec<u8> {
        let result = self.run(tool, args);
        assert!(
            result.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    }

    fn deny(&self, args: &[&str]) {
        let result = self.run(RV, args);
        assert!(!result.status.success(), "rv {args:?}");
        assert!(
            result.stdout.is_empty(),
            "rv {args:?}: printed partial output"
        );
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn stage(&self, contents: &str) {
        self.write("file", contents);
        self.ok(RV, &["add", "file"]);
    }

    fn snapshot(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        (
            fs::read(self.0.join(".git/HEAD")).unwrap(),
            fs::read(self.0.join(".git/index")).unwrap(),
            fs::read(self.0.join("file")).unwrap(),
        )
    }

    fn assert_no_locks(&self) {
        for name in ["HEAD.lock", "index.lock", "packed-refs.lock"] {
            assert!(!self.0.join(".git").join(name).exists(), "left {name}");
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn nested_loose_refs_round_trip_with_stock_git() {
    let initial = format!("{}/{}/{}", "x".repeat(64), "y".repeat(64), "z".repeat(62));
    let repo = Scratch::init(&initial);
    let initial_ref = format!("refs/heads/{initial}");
    assert_eq!(
        repo.ok("git", &["symbolic-ref", "HEAD"]),
        format!("{initial_ref}\n").as_bytes()
    );
    assert!(!repo.0.join(".git").join(&initial_ref).exists());

    repo.stage("before\n");
    let before = repo.ok(RV, &["commit", "-m", "initial"]);
    assert_eq!(repo.ok("git", &["rev-parse", &initial_ref]), before);
    repo.ok(RV, &["branch", "feature/work"]);
    assert_eq!(
        repo.ok(RV, &["branch"]),
        format!("  feature/work\n* {initial}\n").as_bytes()
    );

    repo.ok("git", &["switch", "feature/work"]);
    repo.stage("after\n");
    repo.ok(RV, &["restore", "--staged", "file"]);
    assert_eq!(repo.ok("git", &["show", ":file"]), b"before\n");
    assert_eq!(fs::read(repo.0.join("file")).unwrap(), b"after\n");
    repo.ok(RV, &["add", "file"]);
    let after = repo.ok(RV, &["commit", "-m", "on feature"]);
    assert_eq!(
        repo.ok("git", &["rev-parse", "refs/heads/feature/work"]),
        after
    );
    assert_eq!(
        repo.ok(RV, &["rev-parse", "--verify", "feature/work"]),
        after
    );
    assert_eq!(
        repo.ok(RV, &["show", "refs/heads/feature/work~1:file"]),
        b"before\n"
    );
    assert!(repo
        .ok(RV, &["log", "-n", "1", "feature/work"])
        .ends_with(b"on feature\n"));

    repo.ok(RV, &["checkout", &initial]);
    assert_eq!(
        repo.ok("git", &["symbolic-ref", "HEAD"]),
        format!("{initial_ref}\n").as_bytes()
    );
    assert_eq!(fs::read(repo.0.join("file")).unwrap(), b"before\n");
    repo.ok(RV, &["merge", "--ff-only", "feature/work"]);
    assert_eq!(repo.ok("git", &["rev-parse", &initial_ref]), after);
    assert_eq!(fs::read(repo.0.join("file")).unwrap(), b"after\n");

    repo.write(
        "export.pack",
        repo.ok(RV, &["pack-objects", "feature/work"]),
    );
    repo.ok("git", &["index-pack", "--strict", "export.pack"]);
    let destination = Scratch::new();
    let bare_path = destination.0.join("seed.git");
    let bare = bare_path.to_str().unwrap();
    repo.ok(RV, &["seed-bare", ".", "feature/work", bare]);
    assert_eq!(
        repo.ok("git", &["-C", bare, "rev-parse", "refs/heads/feature/work"]),
        after
    );
    repo.ok("git", &["-C", bare, "fsck", "--strict"]);
    repo.ok("git", &["fsck", "--strict"]);
    repo.assert_no_locks();
}

#[test]
fn packed_nested_branches_are_read_and_advanced_by_loose_refs() {
    let repo = Scratch::init("team/main");
    repo.stage("before\n");
    let base = repo.ok(RV, &["commit", "-m", "initial"]);
    repo.ok("git", &["branch", "team/feature/topic"]);
    repo.ok("git", &["pack-refs", "--all", "--prune"]);
    let packed = repo.0.join(".git/packed-refs");
    let original = fs::read(&packed).unwrap();
    let heads = repo.0.join(".git/refs/heads");
    assert!(!heads.join("team/main").exists());
    assert!(!heads.join("team/feature/topic").exists());
    for dir in ["team/feature", "team"] {
        if heads.join(dir).exists() {
            fs::remove_dir(heads.join(dir)).unwrap();
        }
    }

    assert_eq!(
        repo.ok(RV, &["branch"]),
        b"  team/feature/topic\n* team/main\n"
    );
    assert_eq!(
        repo.ok(RV, &["rev-parse", "--verify", "team/feature/topic"]),
        base
    );
    repo.ok(RV, &["switch", "team/feature/topic"]);
    assert_eq!(
        repo.ok("git", &["symbolic-ref", "HEAD"]),
        b"refs/heads/team/feature/topic\n"
    );
    assert!(!heads.join("team").exists());
    let before = repo.snapshot();
    repo.deny(&["commit", "-m", "nothing staged"]);
    assert_eq!(repo.snapshot(), before);
    assert!(!heads.join("team").exists());
    repo.assert_no_locks();
    repo.stage("after\n");
    repo.ok(RV, &["restore", "--staged", "file"]);
    assert!(!heads.join("team").exists());
    repo.ok(RV, &["add", "file"]);
    let tip = repo.ok(RV, &["commit", "-m", "write loose override"]);
    assert_eq!(fs::read(heads.join("team/feature/topic")).unwrap(), tip);
    assert_eq!(repo.ok("git", &["rev-parse", "team/feature/topic"]), tip);
    assert_eq!(
        repo.ok(RV, &["branch"]),
        b"* team/feature/topic\n  team/main\n"
    );
    assert_eq!(fs::read(&packed).unwrap(), original);

    repo.ok(RV, &["switch", "team/main"]);
    repo.ok(RV, &["merge", "--ff-only", "team/feature/topic"]);
    assert_eq!(fs::read(heads.join("team/main")).unwrap(), tip);
    assert_eq!(fs::read(&packed).unwrap(), original);
    assert_eq!(repo.ok("git", &["rev-parse", "team/main"]), tip);
    repo.ok("git", &["fsck", "--strict"]);
    repo.assert_no_locks();
}

#[test]
fn invalid_names_and_ref_namespace_conflicts_preserve_state() {
    let repo = Scratch::init("main");
    repo.stage("initial");
    repo.ok(RV, &["commit", "-m", "initial"]);
    repo.ok("git", &["branch", "loose"]);
    repo.ok("git", &["branch", "namespace/child"]);
    let before = repo.snapshot();
    let refs = repo.ok(
        "git",
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/heads",
        ],
    );
    for invalid in [
        "HEAD",
        "a/.",
        "a/../escape",
        "a//b",
        "a/.dot",
        "a/-b",
        "a/b.lock",
        "/a",
        "a/",
        "a/b/c/d/e/f/g/h/i",
        &"k".repeat(65),
        &format!("{}/{}/{}", "k".repeat(64), "l".repeat(64), "m".repeat(63)),
    ] {
        repo.deny(&["branch", invalid]);
    }
    for packed in [false, true] {
        if packed {
            repo.ok("git", &["pack-refs", "--all", "--prune"]);
        }
        for conflict in [
            "loose/child",
            "namespace",
            "namespace/child",
            "namespace/child/deeper",
        ] {
            repo.deny(&["branch", conflict]);
        }
        assert_eq!(repo.snapshot(), before);
        assert_eq!(
            repo.ok(
                "git",
                &[
                    "for-each-ref",
                    "--format=%(refname) %(objectname)",
                    "refs/heads"
                ]
            ),
            refs
        );
        repo.assert_no_locks();
    }
    let malformed = Scratch::new();
    malformed.deny(&["init", "-b", "a/../escape"]);
    assert!(!malformed.0.join(".git").exists());
}

#[test]
fn ref_locks_and_symlinks_abort_without_writing_refs_or_worktree() {
    let repo = Scratch::init("main");
    repo.stage("before");
    let tip = repo.ok(RV, &["commit", "-m", "initial"]);
    repo.ok(RV, &["branch", "feature/other"]);
    let before = repo.snapshot();
    let lock = ".git/refs/heads/feature/other.lock";
    repo.write(lock, b"another client");
    repo.deny(&["switch", "feature/other"]);
    assert_eq!(fs::read(repo.0.join(lock)).unwrap(), b"another client");
    fs::remove_file(repo.0.join(lock)).unwrap();

    repo.write(".git/packed-refs.lock", b"another client");
    repo.deny(&["branch", "new/topic"]);
    assert_eq!(
        fs::read(repo.0.join(".git/packed-refs.lock")).unwrap(),
        b"another client"
    );
    assert!(!repo.0.join(".git/refs/heads/new").exists());
    fs::remove_file(repo.0.join(".git/packed-refs.lock")).unwrap();

    let external = Scratch::new();
    external.write("leaf", &tip);
    symlink(&external.0, repo.0.join(".git/refs/heads/symlink")).unwrap();
    symlink(
        external.0.join("leaf"),
        repo.0.join(".git/refs/heads/feature/leaf"),
    )
    .unwrap();
    repo.deny(&["rev-parse", "--verify", "symlink/leaf"]);
    repo.deny(&["rev-parse", "--verify", "feature/leaf"]);
    repo.deny(&["branch", "symlink/new"]);
    repo.deny(&["branch", "feature/leaf"]);
    repo.deny(&["branch"]);
    assert!(!external.0.join("new").exists());
    assert_eq!(fs::read(external.0.join("leaf")).unwrap(), tip);
    assert_eq!(repo.snapshot(), before);
    repo.assert_no_locks();
}

#[test]
fn unsupported_and_corrupt_refs_fail_without_legacy_policy_changes() {
    let repo = Scratch::init("main");
    repo.stage("initial");
    let tip = repo.ok(RV, &["commit", "-m", "initial"]);
    let oid = std::str::from_utf8(&tip).unwrap().trim_end();
    let packed_child = format!("{oid} refs/heads/folder/child\n");
    assert!(rv_kernel::dispatch(format!("F{packed_child}").as_bytes()).is_none());
    assert!(rv_kernel::dispatch(b"Rfolder/child").is_none());
    repo.write(".git/packed-refs", &packed_child);
    assert_eq!(repo.ok(RV, &["rev-parse", "--verify", "folder/child"]), tip);

    repo.write(".git/refs/heads/folder/child", b"damaged\n");
    repo.deny(&["rev-parse", "--verify", "folder/child"]);
    repo.deny(&["branch"]);
    fs::remove_dir_all(repo.0.join(".git/refs/heads/folder")).unwrap();
    repo.write(".git/refs/heads/folder", &tip);
    repo.deny(&["rev-parse", "--verify", "folder/child"]);
    repo.deny(&["branch"]);
    fs::remove_file(repo.0.join(".git/refs/heads/folder")).unwrap();

    for bad in [
        format!("{packed_child}{oid} refs/heads/folder\n"),
        format!("{packed_child}{packed_child}"),
        format!("{oid} refs/heads/folder/bad.name\n"),
        format!("{oid} refs/heads/folder/child"),
    ] {
        repo.write(".git/packed-refs", &bad);
        repo.deny(&["branch", "new/topic"]);
        assert_eq!(
            fs::read(repo.0.join(".git/packed-refs")).unwrap(),
            bad.as_bytes()
        );
        assert!(!repo.0.join(".git/refs/heads/new").exists());
        repo.assert_no_locks();
    }
}
