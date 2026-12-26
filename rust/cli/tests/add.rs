// SPDX-License-Identifier: MIT
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt},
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
        let dir = std::env::temp_dir().join(format!("rv-add-{}-{nonce}", std::process::id()));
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
