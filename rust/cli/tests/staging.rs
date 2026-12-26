// SPDX-License-Identifier: MIT
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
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
        let dir = std::env::temp_dir().join(format!("rv-stage-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let repo = Self(dir);
        repo.ok(RV, &["init"]);
        repo
    }

    fn run(&self, tool: &str, args: &[&str]) -> Output {
        Command::new(tool)
            .current_dir(&self.0)
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "CLI Test")
            .env("GIT_AUTHOR_EMAIL", "cli@example.invalid")
            .env("GIT_COMMITTER_NAME", "CLI Test")
            .env("GIT_COMMITTER_EMAIL", "cli@example.invalid")
            .output()
            .unwrap()
    }

    fn ok(&self, tool: &str, args: &[&str]) -> String {
        let out = self.run(tool, args);
        assert!(
            out.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn stage_exact_deletions_and_edits_in_one_commit() {
    let repo = Scratch::new();
    let gone = "docs/чертёж.txt";
    fs::create_dir(repo.0.join("docs")).unwrap();
    fs::write(repo.0.join(gone), "old").unwrap();
    fs::write(repo.0.join("keep"), "v1").unwrap();
    repo.ok(RV, &["add", gone, "keep"]);
    repo.ok(RV, &["commit", "-m", "initial"]);

    fs::remove_file(repo.0.join(gone)).unwrap();
    fs::remove_dir(repo.0.join("docs")).unwrap();
    fs::write(repo.0.join("keep"), "v2").unwrap();
    assert_eq!(repo.ok(RV, &["status"]), format!(" D {gone}\n M keep\n"));
    repo.ok(RV, &["add", gone, "keep", gone]);
    let staged = format!("D  {gone}\nM  keep\n");
    assert_eq!(repo.ok(RV, &["status"]), staged);
    assert_eq!(
        repo.ok(
            "git",
            &["-c", "core.quotePath=false", "status", "--porcelain"]
        ),
        staged
    );
    let tip = repo.ok(RV, &["commit", "-m", "remove drawing"]);
    assert_eq!(repo.ok("git", &["rev-parse", "refs/heads/main"]), tip);
    assert_eq!(
        repo.ok("git", &["ls-tree", "--name-only", "HEAD"]),
        "keep\n"
    );
    assert_eq!(repo.ok("git", &["show", "HEAD:keep"]), "v2");
    assert_eq!(repo.ok("git", &["show", &format!("HEAD^:{gone}")]), "old");
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn invalid_batch_preserves_index_then_last_file_can_be_deleted() {
    let repo = Scratch::new();
    let file = repo.0.join("-file");
    fs::write(&file, "content").unwrap();
    repo.ok(RV, &["add", "--", "-file"]);
    repo.ok(RV, &["commit", "-m", "initial"]);
    let index = repo.0.join(".git/index");
    let before = fs::read(&index).unwrap();
    fs::remove_file(&file).unwrap();
    assert!(!repo
        .run(RV, &["add", "--", "-file", "typo"])
        .status
        .success());
    assert_eq!(fs::read(&index).unwrap(), before);
    symlink("missing", &file).unwrap();
    assert!(!repo.run(RV, &["add", "--", "-file"]).status.success());
    assert_eq!(fs::read(&index).unwrap(), before);
    fs::remove_file(&file).unwrap();
    repo.ok(RV, &["add", "--", "-file"]);
    repo.ok(RV, &["commit", "-m", "empty tree"]);
    assert_eq!(repo.ok(RV, &["status"]), "clean\n");
    assert_eq!(repo.ok("git", &["ls-tree", "HEAD"]), "");
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn restore_is_index_only_and_keeps_other_staged_changes() {
    let repo = Scratch::new();
    let exe = repo.0.join("script");
    let gone = "docs/чертёж.txt";
    fs::create_dir(repo.0.join("docs")).unwrap();
    fs::write(repo.0.join(gone), "drawing").unwrap();
    fs::write(&exe, "original").unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    repo.ok("git", &["add", "script", gone]);
    repo.ok("git", &["commit", "-m", "from git"]);

    fs::remove_dir_all(repo.0.join("docs")).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&exe, "staged").unwrap();
    fs::write(repo.0.join("other"), "keep staged").unwrap();
    fs::write(repo.0.join("new"), "keep untracked").unwrap();
    repo.ok(RV, &["add", "other", "script", "new", gone]);
    fs::write(&exe, "worktree only").unwrap();
    repo.ok(RV, &["restore", "--staged", "script", gone, "new", gone]);
    assert!(!repo.0.join("docs").exists());
    assert_eq!(fs::read(&exe).unwrap(), b"worktree only");
    assert_eq!(
        fs::metadata(&exe).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(fs::read(repo.0.join("new")).unwrap(), b"keep untracked");
    assert_eq!(repo.ok("git", &["show", ":script"]), "original");
    assert!(repo
        .ok("git", &["ls-files", "-s", "script"])
        .starts_with("100755 "));
    let status = format!(" D {gone}\nA  other\n M script\n?? new\n");
    assert_eq!(repo.ok(RV, &["status"]), status);
    assert_eq!(
        repo.ok(
            "git",
            &["-c", "core.quotePath=false", "status", "--porcelain"]
        ),
        status
    );
    repo.ok(RV, &["commit", "-m", "only other"]);
    assert_eq!(
        repo.ok("git", &["diff", "--name-only", "HEAD^", "HEAD"]),
        "other\n"
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn restore_on_unborn_branch_does_not_follow_worktree_links() {
    let repo = Scratch::new();
    let path = repo.0.join("-file");
    fs::write(&path, "first").unwrap();
    repo.ok(RV, &["add", "--", "-file"]);
    fs::remove_file(&path).unwrap();
    symlink("missing", &path).unwrap();
    repo.ok(RV, &["restore", "--staged", "--", "-file", "-file"]);
    assert_eq!(fs::read_link(path).unwrap(), PathBuf::from("missing"));
    assert_eq!(repo.ok("git", &["ls-files"]), "");
    assert!(!repo.0.join(".git/refs/heads/main").exists());
}

#[test]
fn restore_rejects_bad_batches_and_contended_locks_atomically() {
    let repo = Scratch::new();
    fs::write(repo.0.join("file"), "first").unwrap();
    repo.ok(RV, &["add", "file"]);
    repo.ok(RV, &["commit", "-m", "initial"]);
    fs::write(repo.0.join("file"), "second").unwrap();
    repo.ok("git", &["add", "file"]);
    let index = repo.0.join(".git/index");
    let before = fs::read(&index).unwrap();
    for args in [
        &["restore", "file"][..],
        &["restore", "--staged"],
        &["restore", "--staged", "file", "--worktree"],
        &["restore", "--staged", "file", "typo"],
        &["restore", "--staged", "file", "../outside"],
        &["restore", "--staged", "file", ".git/config"],
    ] {
        assert!(!repo.run(RV, args).status.success());
        assert_eq!(fs::read(&index).unwrap(), before);
        assert!(!repo.0.join(".git/index.lock").exists());
    }
    for name in ["index.lock", "HEAD.lock", "refs/heads/main.lock"] {
        let lock = repo.0.join(".git").join(name);
        fs::write(&lock, "busy").unwrap();
        assert!(!repo
            .run(RV, &["restore", "--staged", "file"])
            .status
            .success());
        assert_eq!(fs::read(&index).unwrap(), before);
        assert_eq!(fs::read(&lock).unwrap(), b"busy");
        fs::remove_file(lock).unwrap();
    }
    repo.ok(RV, &["restore", "--staged", "file"]);
    assert_eq!(repo.ok(RV, &["status"]), " M file\n");
}

#[test]
fn restore_checks_file_directory_conflicts_on_the_final_index() {
    let repo = Scratch::new();
    let file = repo.0.join("a");
    fs::write(&file, "first").unwrap();
    repo.ok(RV, &["add", "a"]);
    repo.ok(RV, &["commit", "-m", "initial"]);
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    fs::write(file.join("b"), "second").unwrap();
    repo.ok("git", &["add", "-A"]);
    let index = repo.0.join(".git/index");
    let before = fs::read(&index).unwrap();
    assert!(!repo.run(RV, &["restore", "--staged", "a"]).status.success());
    assert_eq!(fs::read(&index).unwrap(), before);
    repo.ok(RV, &["restore", "--staged", "a", "a/b"]);
    assert_eq!(repo.ok("git", &["ls-files"]), "a\n");
    assert_eq!(repo.ok("git", &["diff", "--cached"]), "");
    assert_eq!(fs::read(file.join("b")).unwrap(), b"second");
}

#[test]
fn file_directory_replacements_need_explicit_paths_in_both_directions() {
    let repo = Scratch::new();
    let file = repo.0.join("a");
    fs::write(&file, "first").unwrap();
    repo.ok(RV, &["add", "a"]);
    repo.ok(RV, &["commit", "-m", "file"]);
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    fs::write(file.join("b"), "second").unwrap();
    assert_eq!(repo.ok(RV, &["status"]), " D a\n?? a/b\n");
    assert!(!repo.run(RV, &["add", "a/b"]).status.success());
    repo.ok(RV, &["add", "a/b", "a"]);
    assert_eq!(repo.ok(RV, &["status"]), "D  a\nA  a/b\n");
    repo.ok(RV, &["commit", "-m", "nested file"]);
    fs::remove_dir_all(&file).unwrap();
    symlink("does-not-exist", &file).unwrap();
    assert!(!repo.run(RV, &["add", "a/b"]).status.success());
    assert_eq!(repo.ok("git", &["ls-files"]), "a/b\n");
    fs::remove_file(&file).unwrap();
    fs::write(&file, "third").unwrap();
    assert_eq!(repo.ok(RV, &["status"]), " D a/b\n?? a\n");
    assert!(!repo.run(RV, &["add", "a"]).status.success());
    repo.ok(RV, &["add", "a", "a/b"]);
    assert_eq!(repo.ok(RV, &["status"]), "A  a\nD  a/b\n");
    repo.ok(RV, &["commit", "-m", "file again"]);
    assert_eq!(repo.ok("git", &["show", "HEAD:a"]), "third");
    assert_eq!(repo.ok("git", &["show", "HEAD^:a/b"]), "second");
    repo.ok("git", &["fsck", "--strict"]);
}
