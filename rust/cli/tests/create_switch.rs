// SPDX-License-Identifier: MIT
#[allow(dead_code)]
#[path = "../src/fs.rs"]
mod cli_fs;

use std::{
    ffi::OsStr,
    fs,
    os::unix::fs::{symlink, DirBuilderExt, MetadataExt},
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn init(branch: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rv-switch-new-{}-{stamp}-{id}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let repo = Self(path);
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
        assert!(
            !result.status.success(),
            "rv {args:?}: unexpectedly succeeded"
        );
        assert!(result.stdout.is_empty(), "rv {args:?}: printed success");
    }

    fn put(&self, name: &str, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn get(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    fn initial_commit(&self) -> Vec<u8> {
        self.put("file", "original\n");
        self.ok(RV, &["add", "file"]);
        self.ok(RV, &["commit", "-m", "initial"])
    }

    fn dirty_index_and_worktree(&self) {
        self.put("file", "staged\n");
        self.ok(RV, &["add", "file"]);
        self.put("file", "unstaged\n");
        self.put("untracked", "keep\n");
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
fn switch_create_keeps_the_index_and_worktree_at_the_same_tip() {
    let repo = Scratch::init("main/topic");
    let stock = Scratch::init("main/topic");
    let old = repo.initial_commit();
    let stock_old = stock.initial_commit();
    for repo in [&repo, &stock] {
        repo.ok("git", &["pack-refs", "--all", "--prune"]);
        repo.dirty_index_and_worktree();
    }
    let index = repo.get(".git/index");
    let index_ino = fs::metadata(repo.0.join(".git/index")).unwrap().ino();
    let file_ino = fs::metadata(repo.0.join("file")).unwrap().ino();
    repo.ok(RV, &["switch", "-c", "feature/work"]);
    stock.ok("git", &["switch", "-c", "feature/work"]);
    assert_eq!(repo.get(".git/index"), index);
    assert_eq!(
        fs::metadata(repo.0.join(".git/index")).unwrap().ino(),
        index_ino
    );
    assert_eq!(fs::metadata(repo.0.join("file")).unwrap().ino(), file_ino);
    assert_eq!(repo.get("file"), b"unstaged\n");
    assert_eq!(repo.get("untracked"), b"keep\n");
    assert_eq!(
        repo.ok(RV, &["branch", "--show-current"]),
        b"feature/work\n"
    );
    assert_eq!(
        repo.ok(RV, &["branch", "--show-current"]),
        stock.ok("git", &["branch", "--show-current"]),
    );
    assert_eq!(
        repo.ok("git", &["rev-parse", "refs/heads/feature/work"]),
        old
    );
    assert_eq!(
        stock.ok("git", &["rev-parse", "refs/heads/feature/work"]),
        stock_old
    );
    assert_eq!(
        repo.ok(RV, &["status", "--porcelain", "-z"]),
        stock.ok("git", &["status", "--porcelain", "-z"]),
    );
    repo.assert_no_locks();

    let new = repo.ok(RV, &["commit", "-m", "commit on feature"]);
    assert_eq!(repo.ok("git", &["rev-parse", "refs/heads/main/topic"]), old);
    assert_eq!(
        repo.ok("git", &["rev-parse", "refs/heads/feature/work"]),
        new
    );
    assert_eq!(repo.ok("git", &["show", "HEAD:file"]), b"staged\n");
    assert_eq!(repo.get("file"), b"unstaged\n");
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn checkout_create_from_detached_head_holds_its_current_tip() {
    let repo = Scratch::init("main");
    let tip = repo.initial_commit();
    repo.ok("git", &["pack-refs", "--all", "--prune"]);
    repo.ok("git", &["checkout", "--detach", "HEAD"]);
    let old_packed = repo.get(".git/packed-refs");
    assert_eq!(
        repo.ok(RV, &["branch", "--show-current"]),
        repo.ok("git", &["branch", "--show-current"]),
    );
    assert!(repo.ok(RV, &["branch", "--show-current"]).is_empty());
    repo.dirty_index_and_worktree();
    symlink("file", repo.0.join("untracked-link")).unwrap();
    let index = repo.get(".git/index");
    repo.ok(RV, &["checkout", "-b", "from/detached"]);
    assert_eq!(repo.get(".git/index"), index);
    assert_eq!(repo.get(".git/packed-refs"), old_packed);
    assert_eq!(repo.get("file"), b"unstaged\n");
    assert_eq!(
        fs::read_link(repo.0.join("untracked-link")).unwrap(),
        PathBuf::from("file")
    );
    assert_eq!(
        repo.ok("git", &["rev-parse", "refs/heads/from/detached"]),
        tip
    );
    assert_eq!(
        repo.ok(RV, &["branch", "--show-current"]),
        b"from/detached\n"
    );
    repo.assert_no_locks();
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn unborn_create_updates_only_symbolic_head_including_related_names() {
    for (old, new, command, option) in [
        ("topic", "topic/child", "switch", "-c"),
        ("topic/child", "topic", "checkout", "-b"),
        ("topic/child", "topic/child", "switch", "-c"),
        ("topic/child", "topic/other", "checkout", "-b"),
    ] {
        let repo = Scratch::init(old);
        let stock = Scratch::init(old);
        assert_eq!(
            repo.ok(RV, &["branch", "--show-current"]),
            format!("{old}\n").as_bytes()
        );
        for repo in [&repo, &stock] {
            repo.dirty_index_and_worktree();
        }
        let index = repo.get(".git/index");
        repo.ok(RV, &[command, option, new]);
        stock.ok("git", &[command, option, new]);
        assert_eq!(repo.get(".git/index"), index);
        assert_eq!(repo.get(".git/HEAD"), stock.get(".git/HEAD"));
        assert_eq!(repo.get("file"), b"unstaged\n");
        assert_eq!(
            repo.ok(RV, &["branch", "--show-current"]),
            stock.ok("git", &["branch", "--show-current"]),
        );
        assert!(fs::read_dir(repo.0.join(".git/refs/heads"))
            .unwrap()
            .next()
            .is_none());
        repo.assert_no_locks();
        let tip = repo.ok(RV, &["commit", "-m", "first commit"]);
        assert_eq!(
            repo.ok("git", &["rev-parse", &format!("refs/heads/{new}")]),
            tip
        );
        repo.ok("git", &["fsck", "--strict"]);
    }
}

#[test]
fn create_switch_ref_conflicts_symlinks_and_locks_leave_no_changes() {
    let repo = Scratch::init("main");
    let tip = repo.initial_commit();
    repo.ok(RV, &["branch", "packed/topic"]);
    repo.ok("git", &["pack-refs", "--all", "--prune"]);
    repo.ok(RV, &["branch", "loose/topic"]);
    repo.dirty_index_and_worktree();
    let head = repo.get(".git/HEAD");
    let index = repo.get(".git/index");
    let packed = repo.get(".git/packed-refs");

    for name in [
        "packed",
        "packed/topic",
        "packed/topic/new",
        "loose",
        "loose/topic",
        "loose/topic/new",
        "bad/../next",
    ] {
        repo.deny(&["switch", "-c", name]);
    }
    repo.deny(&["switch", "-c", "valid", "main"]);
    repo.deny(&["checkout", "-b", "valid", "main"]);
    repo.deny(&["checkout", "-c", "valid"]);
    repo.deny(&["switch", "-b", "valid"]);
    for lock in [
        ".git/HEAD.lock",
        ".git/index.lock",
        ".git/packed-refs.lock",
        ".git/refs/heads/main.lock",
        ".git/refs/heads/next/branch.lock",
    ] {
        repo.put(lock, "another writer");
        repo.deny(&["checkout", "-b", "next/branch"]);
        assert_eq!(repo.get(lock), b"another writer");
        fs::remove_file(repo.0.join(lock)).unwrap();
    }
    assert!(!repo.0.join(".git/refs/heads/next/branch").exists());
    for marker in [".git/MERGE_HEAD", ".git/CHERRY_PICK_HEAD"] {
        repo.put(marker, &tip);
        repo.deny(&["switch", "-c", "next/branch"]);
        assert_eq!(repo.get(marker), tip);
        fs::remove_file(repo.0.join(marker)).unwrap();
    }

    let outside = Scratch::init("main");
    outside.put("existing", &tip);
    symlink(&outside.0, repo.0.join(".git/refs/heads/link")).unwrap();
    symlink(
        outside.0.join("existing"),
        repo.0.join(".git/refs/heads/loose/link"),
    )
    .unwrap();
    repo.deny(&["switch", "-c", "link/new"]);
    repo.deny(&["checkout", "-b", "loose/link"]);
    assert_eq!(outside.get("existing"), tip);
    assert!(!outside.0.join("new").exists());
    assert_eq!(repo.get(".git/HEAD"), head);
    assert_eq!(repo.get(".git/index"), index);
    assert_eq!(repo.get(".git/packed-refs"), packed);
    assert_eq!(repo.get("file"), b"unstaged\n");
    assert_eq!(repo.get("untracked"), b"keep\n");
    repo.assert_no_locks();
}

#[test]
fn linked_ref_can_rollback_without_removing_another_writers_lock() {
    let repo = Scratch::init("main");
    let old_head = repo.get(".git/HEAD");
    let git = cli_fs::Dir::from_path(&repo.0.join(".git")).unwrap();
    let head = cli_fs::Lock::new(&git, OsStr::new("HEAD"))
        .unwrap()
        .prepare(b"ref: refs/heads/new\n")
        .unwrap();
    let staged_ref = cli_fs::Lock::new(&git, OsStr::new("new"))
        .unwrap()
        .prepare(b"test branch content\n")
        .unwrap();
    let branch = staged_ref.link_absent().unwrap();
    branch.sync().unwrap();
    assert_eq!(repo.get(".git/new"), b"test branch content\n");
    assert!(cli_fs::Lock::new(&git, OsStr::new("new")).is_err());

    fs::remove_file(repo.0.join(".git/HEAD.lock")).unwrap();
    repo.put(".git/HEAD.lock", "another writer");
    assert!(head.replace().is_err());
    branch.rollback().unwrap();
    assert!(!repo.0.join(".git/new").exists());
    assert!(!repo.0.join(".git/new.lock").exists());
    assert_eq!(repo.get(".git/HEAD"), old_head);
    assert_eq!(repo.get(".git/HEAD.lock"), b"another writer");

    let branch = cli_fs::Lock::new(&git, OsStr::new("new"))
        .unwrap()
        .prepare(b"candidate\n")
        .unwrap();
    repo.put(".git/new", "concurrent publication");
    assert!(branch.link_absent().is_err());
    assert_eq!(repo.get(".git/new"), b"concurrent publication");
    assert!(!repo.0.join(".git/new.lock").exists());
}
