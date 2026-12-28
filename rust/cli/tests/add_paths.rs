// SPDX-License-Identifier: MIT
mod common;

use std::{
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let repo = Self(common::scratch("add-paths"));
        repo.ok(RV, &["init"]);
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
            String::from_utf8_lossy(&result.stderr),
        );
        result.stdout
    }

    fn put(&self, name: impl AsRef<Path>, data: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn index(&self) -> Vec<u8> {
        fs::read(self.0.join(".git/index")).unwrap()
    }

    fn compare_staged(&self, git: &Self) {
        let args = ["ls-files", "--stage", "-z"];
        assert_eq!(self.ok(RV, &args), git.ok("git", &args));
        assert_eq!(self.ok("git", &args), git.ok("git", &args));
    }

    fn verify_commit(&self, git: &Self) {
        let tip = self.ok(RV, &["commit", "-m", "staged paths"]);
        assert_eq!(self.ok("git", &["rev-parse", "refs/heads/main"]), tip);
        assert_eq!(
            self.ok("git", &["rev-parse", "HEAD^{tree}"]),
            git.ok("git", &["write-tree"]),
        );
        self.ok("git", &["fsck", "--strict"]);
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn directory_selection_matches_git_with_nested_rules_and_tracked_deletions() {
    let rv = Scratch::new();
    let git = Scratch::new();
    for repo in [&rv, &git] {
        repo.put("scope/tracked.tmp", "base");
        repo.put("scope/missing/deleted", "base");
        repo.put("scope/gone", "base");
        repo.put("scope-peer/other", "base");
        repo.ok("git", &["add", "."]);
        repo.ok("git", &["commit", "-m", "baseline"]);
        repo.put(".gitignore", "*.tmp\nblocked/\n");
        repo.put(".git/info/exclude", "local-only\n");
        repo.put("scope/.gitignore", "!keep.tmp\n/anchored\n");
        repo.put("scope/tracked.tmp", "edited despite ignore");
        repo.put("scope/new.tmp", "ignored at root");
        repo.put("scope/deep/.gitignore", "!local-only\n*.log\n");
        repo.put("scope/deep/keep.tmp", "allowed by parent negation");
        repo.put("scope/deep/anchored", "parent rule is anchored");
        repo.put("scope/anchored", "ignored by local rule");
        repo.put("scope/deep/local-only", "allowed by higher priority");
        repo.put("scope/deep/ignored.log", "ignored in child scope");
        repo.put("scope/deep/blocked/.gitignore", "!visible\n");
        repo.put("scope/deep/blocked/visible", "parent exclusion wins");
        repo.put("scope/local-only", "ignored by info/exclude");
        repo.put("scope-peer/other", "outside path selection");
        repo.put("elsewhere", "new elsewhere");
        repo.put(OsStr::from_bytes(b"scope/deep/raw-\xff"), "byte path");
        fs::create_dir(repo.0.join("scope/empty")).unwrap();
        fs::remove_dir_all(repo.0.join("scope/missing")).unwrap();
        fs::remove_file(repo.0.join("scope/gone")).unwrap();
    }
    let args = ["add", "--", "./scope/", "scope/deep", "scope/empty"];
    rv.ok(RV, &args);
    git.ok("git", &args);
    rv.compare_staged(&git);
    assert_eq!(
        rv.ok(RV, &["ls-files", "-z"]),
        b"scope-peer/other\0scope/.gitignore\0scope/deep/.gitignore\0scope/deep/anchored\0scope/deep/keep.tmp\0scope/deep/local-only\0scope/deep/raw-\xff\0scope/tracked.tmp\0"
    );
    rv.verify_commit(&git);
}

#[test]
fn root_and_all_match_git_across_both_file_directory_replacements() {
    let rv = Scratch::new();
    let git = Scratch::new();
    for (repo, tool) in [(&rv, RV), (&git, "git")] {
        repo.put(".gitignore", "ignored/\n*.tmp\n");
        repo.put("file-to-dir", "old file");
        repo.put("dir-to-file/child", "old child");
        repo.put("root-file-to-dir", "old file");
        repo.put("root-dir-to-file/child", "old child");
        repo.put("deleted", "old data");
        repo.put("kept", "first version");
        repo.put("ignored/private", "not staged");
        repo.ok(tool, &["add", "."]);
        repo.ok(tool, &["commit", "-m", "baseline"]);
        fs::remove_file(repo.0.join("file-to-dir")).unwrap();
        fs::remove_dir_all(repo.0.join("dir-to-file")).unwrap();
        fs::remove_file(repo.0.join("root-file-to-dir")).unwrap();
        fs::remove_dir_all(repo.0.join("root-dir-to-file")).unwrap();
        fs::remove_file(repo.0.join("deleted")).unwrap();
        repo.put("dir-to-file", "new file");
        repo.put("file-to-dir/child", "new child");
        repo.put("root-dir-to-file", "new file");
        repo.put("root-file-to-dir/child", "new child");
        repo.put("new/nested/run", "#!/bin/sh\n");
        fs::set_permissions(
            repo.0.join("new/nested/run"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        repo.put("kept", "updated version");
        repo.put("new/local.tmp", "also ignored");
    }
    let args = ["add", "-A", "--", "file-to-dir/child", "dir-to-file"];
    rv.ok(RV, &args);
    git.ok("git", &args);
    rv.compare_staged(&git);
    assert_eq!(rv.ok("git", &["show", ":deleted"]), b"old data");
    rv.ok(RV, &["add", "-A"]);
    git.ok("git", &["add", "--all", "--"]);
    rv.compare_staged(&git);
    assert_eq!(
        rv.ok(RV, &["ls-files", "-z"]),
        b".gitignore\0dir-to-file\0file-to-dir/child\0kept\0new/nested/run\0root-dir-to-file\0root-file-to-dir/child\0",
    );
    rv.verify_commit(&git);
}

#[test]
fn update_accepts_directories_and_force_all_is_scoped() {
    let rv = Scratch::new();
    let git = Scratch::new();
    for repo in [&rv, &git] {
        repo.put("-scope/old", "first version");
        repo.put("-scope/gone/file", "before removal");
        repo.put("old-dir/child", "before replacement");
        repo.put("outside", "outside selection");
        repo.ok("git", &["add", "."]);
        repo.ok("git", &["commit", "-m", "baseline"]);
        repo.put(".gitignore", "-scope/\n*.tmp\n");
        repo.put("-scope/old", "edit under ignored directory");
        repo.put("-scope/sub/new.tmp", "needs force");
        repo.put("new.tmp", "outside force selection");
        repo.put("new-dir/child", "untracked directory");
        repo.put("outside", "outside edit");
        fs::remove_dir_all(repo.0.join("-scope/gone")).unwrap();
        fs::remove_dir_all(repo.0.join("old-dir")).unwrap();
        repo.put("old-dir", "replacement is untracked");
    }
    let args = [
        "add",
        "-u",
        "--",
        "-scope/gone/",
        "-scope",
        "old-dir",
        "new-dir",
    ];
    rv.ok(RV, &args);
    // Git versions differ on an explicit pathspec with no tracked entries.
    // Compare the tracked update with Git's portable subset. The extra RV
    // path must succeed without adding anything from the untracked tree.
    assert_eq!(args.last(), Some(&"new-dir"));
    git.ok("git", &args[..args.len() - 1]);
    rv.compare_staged(&git);
    assert_eq!(rv.ok(RV, &["ls-files", "-z"]), b"-scope/old\0outside\0");

    let args = ["add", "-f", "--all", "--", "-scope/"];
    rv.ok(RV, &args);
    git.ok("git", &args);
    rv.compare_staged(&git);
    assert_eq!(
        rv.ok(RV, &["ls-files", "-z"]),
        b"-scope/old\0-scope/sub/new.tmp\0outside\0",
    );
    rv.verify_commit(&git);
}

#[test]
fn invalid_recursive_batches_preserve_the_old_index_and_lock() {
    let repo = Scratch::new();
    repo.put("a/tracked", "first");
    repo.ok(RV, &["add", "a"]);
    repo.ok(RV, &["commit", "-m", "baseline"]);
    repo.put("a/tracked", "edited");
    repo.put("a/new", "pending");
    repo.put("blocked/sub/ignored", "ignored");
    repo.put(".gitignore", "blocked/\n");
    let before = repo.index();
    let lock = repo.0.join(".git/index.lock");

    for args in [
        &["add", "a", "blocked/"][..],
        &["add", "--all", ".", "blocked/sub/ignored"],
        &["add", "--all", "a", "absent/"],
        &["add", "-u", "a", "absent/"],
        &["add", "-A", "a", "../outside"],
        &["add", "-A", "a", "./.git/config"],
        &["add", "-A", "a", "./a/../outside"],
        &["add", "-A", "a", "/absolute"],
    ] {
        assert!(!repo.run(RV, args).status.success(), "{args:?}");
        assert_eq!(repo.index(), before);
        assert!(!lock.exists());
    }
    fs::write(&lock, "busy").unwrap();
    assert!(!repo.run(RV, &["add", "-A"]).status.success());
    assert_eq!(repo.index(), before);
    assert_eq!(fs::read(&lock).unwrap(), b"busy");
    fs::remove_file(&lock).unwrap();

    let link = repo.0.join("a/link");
    symlink("../blocked", &link).unwrap();
    assert!(!repo.run(RV, &["add", "-A"]).status.success());
    assert!(!repo
        .run(RV, &["add", "-A", "a/tracked", "a/link/sub"])
        .status
        .success());
    assert_eq!(repo.index(), before);
    assert!(!lock.exists());
    fs::remove_file(&link).unwrap();

    repo.put("a/nested/.git/config", "nested repository metadata");
    assert!(!repo.run(RV, &["add", "."]).status.success());
    assert_eq!(repo.index(), before);
    assert!(!lock.exists());
    fs::remove_dir_all(repo.0.join("a/nested")).unwrap();

    let huge = repo.0.join("a/huge");
    fs::File::create(&huge)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert!(!repo.run(RV, &["add", "-A"]).status.success());
    assert_eq!(repo.index(), before);
    assert!(!lock.exists());
    fs::remove_file(&huge).unwrap();

    repo.ok(RV, &["add", "--all", "--"]);
    assert_eq!(repo.ok("git", &["show", ":a/tracked"]), b"edited");
    assert_eq!(repo.ok("git", &["show", ":a/new"]), b"pending");
    repo.ok(RV, &["commit", "-m", "recovered"]);
    repo.ok("git", &["fsck", "--strict"]);
}
