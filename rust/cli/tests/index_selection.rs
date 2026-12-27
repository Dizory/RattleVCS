// SPDX-License-Identifier: MIT
mod common;

use std::{
    collections::BTreeMap,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, MetadataExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let repo = Self(common::scratch("index-selection"));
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
            .env("GIT_LITERAL_PATHSPECS", "1")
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

    fn worktree(&self) -> Worktree {
        let mut entries = BTreeMap::new();
        snapshot(&self.0, Path::new(""), &mut entries);
        entries
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Worktree = BTreeMap<PathBuf, (u32, u64, Vec<u8>)>;

fn snapshot(root: &Path, base: &Path, entries: &mut Worktree) {
    for entry in fs::read_dir(root.join(base)).unwrap() {
        let name = entry.unwrap().file_name();
        if base.as_os_str().is_empty() && name == ".git" {
            continue;
        }
        let relative = base.join(name);
        let full = root.join(&relative);
        let meta = fs::symlink_metadata(&full).unwrap();
        let data = if meta.is_dir() {
            snapshot(root, &relative, entries);
            Vec::new()
        } else if meta.is_symlink() {
            fs::read_link(&full)
                .unwrap()
                .as_os_str()
                .as_bytes()
                .to_vec()
        } else {
            fs::read(&full).unwrap()
        };
        entries.insert(relative, (meta.mode(), meta.ino(), data));
    }
}

#[test]
fn ls_files_directory_filters_match_git_as_literal_paths() {
    let repo = Scratch::new();
    for path in [
        "-dash/child",
        "scope/a",
        "scope/deep/b",
        "scope-peer/c",
        "scope[*]/literal",
        "scope-x/d",
    ] {
        repo.put(path, "content");
    }
    let raw = std::ffi::OsStr::from_bytes(b"scope/deep/name-\xff");
    repo.put(raw, "raw path");
    repo.ok(RV, &["add", "."]);

    for args in [
        &["ls-files", "scope"][..],
        &["ls-files", "-s", "./scope/"],
        &["ls-files", "-z", "--", "-dash/", "scope/deep/", "scope[*]"],
        &["ls-files", "-z", "scope/deep", "scope", "scope/"],
        &["ls-files", "--stage", "-z", "."],
        &["ls-files", "-z", "./"],
        &["ls-files", "scope/a/"],
        &["ls-files", "typo"],
    ] {
        assert_eq!(repo.ok(RV, args), repo.ok("git", args), "{args:?}");
    }
    assert_eq!(
        repo.ok(RV, &["ls-files", "-z", "scope/deep/"]),
        b"scope/deep/b\0scope/deep/name-\xff\0",
    );
    for path in ["../outside", "./.git/config", "/absolute", "scope//"] {
        let result = repo.run(RV, &["ls-files", "-z", "--", ".", path]);
        assert!(!result.status.success(), "{path:?}");
        assert!(result.stdout.is_empty(), "{path:?}");
    }
}

#[test]
fn restore_directories_matches_git_and_preserves_every_worktree_path() {
    let rv = Scratch::new();
    let git = Scratch::new();
    for repo in [&rv, &git] {
        repo.put("scope/edited", "base content");
        repo.put("scope/gone/deleted", "base removed later");
        repo.put("scope-peer/edit", "outside scope");
        repo.put("scope[*]/literal", "literal directory");
        repo.put("-dash/file", "dash directory");
        repo.put("file-to-dir", "old file");
        repo.put("dir-to-file/child", "old child");
        repo.put("dir-to-file/sibling", "other old child");
        repo.ok("git", &["add", "."]);
        repo.ok("git", &["commit", "-m", "baseline"]);
        fs::remove_dir_all(repo.0.join("scope/gone")).unwrap();
        fs::remove_file(repo.0.join("file-to-dir")).unwrap();
        fs::remove_dir_all(repo.0.join("dir-to-file")).unwrap();
        repo.put("scope/edited", "staged edit");
        repo.put("scope/added", "staged addition");
        repo.put("scope-peer/edit", "staged outside scope");
        repo.put("scope[*]/literal", "literal edit");
        repo.put("-dash/file", "dash edit");
        repo.put("dir-to-file", "new file");
        repo.put("file-to-dir/child", "new child");
        repo.ok("git", &["add", "-A"]);
        repo.put("scope/edited", "worktree-only edit");
        symlink("scope/edited", repo.0.join("untracked-link")).unwrap();
    }

    let before = rv.index();
    let worktree = rv.worktree();
    let git_worktree = git.worktree();
    let head = rv.ok("git", &["rev-parse", "HEAD"]);
    let bad = rv.run(RV, &["restore", "--staged", "--", "./scope/", "scope/typo"]);
    assert!(!bad.status.success());
    assert_eq!(rv.index(), before);
    assert!(!rv.0.join(".git/index.lock").exists());
    assert_eq!(rv.worktree(), worktree);

    for args in [
        &[
            "restore",
            "--staged",
            "--",
            "-dash/",
            "scope[*]",
            "./scope/",
            "scope/gone",
        ][..],
        &["restore", "--staged", "--", "./file-to-dir/"],
        &["restore", "--staged", "--", "file-to-dir"],
        &["restore", "--staged", "--", "dir-to-file/"],
    ] {
        rv.ok(RV, args);
        git.ok("git", args);
        rv.compare_staged(&git);
        assert_eq!(rv.worktree(), worktree);
        assert_eq!(git.worktree(), git_worktree);
    }
    assert_eq!(
        rv.ok(RV, &["ls-files", "-z", "./dir-to-file"]),
        b"dir-to-file/child\0dir-to-file/sibling\0",
    );
    assert_eq!(rv.ok("git", &["show", ":file-to-dir"]), b"old file");
    assert_eq!(
        rv.ok("git", &["diff", "--cached", "--name-only", "-z"]),
        b"scope-peer/edit\0",
    );

    let args = ["restore", "--staged", "."];
    rv.ok(RV, &args);
    git.ok("git", &args);
    rv.compare_staged(&git);
    assert_eq!(rv.worktree(), worktree);
    assert_eq!(git.worktree(), git_worktree);
    assert_eq!(rv.ok("git", &["rev-parse", "refs/heads/main"]), head);
    assert_eq!(
        rv.ok("git", &["write-tree"]),
        rv.ok("git", &["rev-parse", "HEAD^{tree}"]),
    );
    rv.ok("git", &["fsck", "--strict"]);
}

#[test]
fn restore_directory_and_root_on_unborn_branch_preserve_worktree() {
    let rv = Scratch::new();
    let git = Scratch::new();
    for repo in [&rv, &git] {
        repo.put("-scope/sub/new", "staged addition");
        repo.put("-scope/new", "staged sibling");
        repo.put("outside", "staged outside");
        repo.ok(RV, &["add", "."]);
        fs::remove_file(repo.0.join("-scope/new")).unwrap();
        symlink("../outside", repo.0.join("-scope/new")).unwrap();
    }
    let worktree = rv.worktree();
    let git_worktree = git.worktree();
    let head = fs::read(rv.0.join(".git/HEAD")).unwrap();

    rv.ok(RV, &["restore", "--staged", "--", "-scope/"]);
    // Stock Git cannot restore from an unborn HEAD. Removing these cached
    // paths gives the equivalent index without writing to the worktree.
    git.ok(
        "git",
        &[
            "update-index",
            "--force-remove",
            "--",
            "-scope/sub/new",
            "-scope/new",
        ],
    );
    rv.compare_staged(&git);
    assert_eq!(rv.ok(RV, &["ls-files", "-z"]), b"outside\0");
    assert_eq!(rv.worktree(), worktree);

    rv.ok(RV, &["restore", "--staged", "./"]);
    git.ok("git", &["read-tree", "--empty"]);
    rv.compare_staged(&git);
    assert_eq!(rv.worktree(), worktree);
    assert_eq!(git.worktree(), git_worktree);
    assert_eq!(fs::read(rv.0.join(".git/HEAD")).unwrap(), head);
    assert!(!rv.0.join(".git/refs/heads/main").exists());
    rv.ok("git", &["fsck", "--strict"]);
}
