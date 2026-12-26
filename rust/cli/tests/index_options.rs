// SPDX-License-Identifier: MIT
use std::{
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");
static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rv-index-{}-{time}-{id}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let repo = Self(path);
        repo.ok(RV, &["init"]);
        repo
    }

    fn run(&self, tool: &str, args: &[impl AsRef<OsStr>]) -> Output {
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

    fn ok(&self, tool: &str, args: &[impl AsRef<OsStr>]) -> Vec<u8> {
        let result = self.run(tool, args);
        assert!(
            result.status.success(),
            "{tool} {:?}: {}",
            args.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
            String::from_utf8_lossy(&result.stderr),
        );
        result.stdout
    }

    fn put(&self, name: impl AsRef<Path>, contents: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn index(&self) -> PathBuf {
        self.0.join(".git/index")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn update_matches_git_for_edits_deletions_and_replacements() {
    let rv = Scratch::new();
    let git = Scratch::new();
    for repo in [&rv, &git] {
        repo.put(".gitignore", "ignored*\n");
        repo.put("edited", "before\n");
        repo.put("becomes-dir", "old file\n");
        repo.put("becomes-file/child", "old child\n");
        repo.put("gone", "previous contents\n");
        repo.put("mode", "script\n");
        repo.ok("git", &["add", "."]);
        repo.ok("git", &["commit", "-m", "initial"]);

        repo.put("newly-staged", "index version\n");
        repo.ok("git", &["add", "newly-staged"]);
        repo.put("newly-staged", "worktree version\n");
        repo.put("edited", "after\n");
        repo.put("ignored-local", "ignored data\n");
        repo.put("new", "untracked data\n");
        fs::remove_file(repo.0.join("gone")).unwrap();
        fs::remove_file(repo.0.join("becomes-dir")).unwrap();
        repo.put("becomes-dir/child", "new child\n");
        fs::remove_dir_all(repo.0.join("becomes-file")).unwrap();
        repo.put("becomes-file", "new file\n");
        fs::set_permissions(repo.0.join("mode"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    rv.ok(RV, &["add", "-u"]);
    git.ok("git", &["add", "-u"]);
    assert_eq!(
        rv.ok(RV, &["ls-files", "--stage", "-z"]),
        git.ok("git", &["ls-files", "--stage", "-z"]),
    );
    assert_eq!(
        rv.ok(RV, &["ls-files"]),
        b".gitignore\nedited\nmode\nnewly-staged\n",
    );
    assert_eq!(
        rv.ok(RV, &["status", "--porcelain", "-uno", "-z"]),
        git.ok("git", &["status", "--porcelain", "-uno", "-z"]),
    );
    let tip = rv.ok(RV, &["commit", "-m", "updated tracked files"]);
    assert_eq!(rv.ok("git", &["rev-parse", "refs/heads/main"]), tip);
    assert_eq!(
        rv.ok("git", &["show", "HEAD:newly-staged"]),
        b"worktree version\n"
    );
    assert_eq!(
        rv.ok("git", &["ls-tree", "--name-only", "HEAD"]),
        b".gitignore\nedited\nmode\nnewly-staged\n"
    );
    rv.ok("git", &["fsck", "--strict"]);
}

#[test]
fn update_only_touches_selected_index_paths_and_leaves_unchanged_index_in_place() {
    let repo = Scratch::new();
    repo.put("-dash", "original");
    repo.put("files[*]", "initial");
    repo.put("other", "original");
    repo.ok(RV, &["add", "--", "-dash", "files[*]", "other"]);
    let path = repo.index();
    let before = fs::read(&path).unwrap();
    let inode = fs::metadata(&path).unwrap().ino();
    repo.ok(RV, &["add", "--update", "--"]);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);

    let worktree = repo.0.join("-dash");
    let mtime = fs::metadata(&worktree).unwrap().modified().unwrap();
    repo.put("-dash", "modified");
    fs::File::open(&worktree)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(mtime))
        .unwrap();
    fs::remove_file(repo.0.join("files[*]")).unwrap();
    repo.put("filesx", "literal glob must not select this");
    repo.put("other", "edited");
    let denied = repo.run(RV, &["add", "-u", "--", "-dash", "filesx"]);
    assert!(!denied.status.success());
    assert_eq!(fs::read(&path).unwrap(), before);
    repo.ok(RV, &["add", "--update", "--", "files[*]", "-dash", "-dash"]);
    assert_eq!(repo.ok("git", &["show", ":-dash"]), b"modified");
    assert_eq!(repo.ok("git", &["show", ":other"]), b"original");
    assert_eq!(repo.ok(RV, &["ls-files", "-z"]), b"-dash\0other\0");
    assert!(!repo.0.join(".git/index.lock").exists());
}

#[test]
fn update_rejects_unsafe_files_and_contended_index_without_publishing() {
    let repo = Scratch::new();
    repo.put("a", "original");
    repo.put("z/child", "original");
    repo.ok(RV, &["add", "a", "z/child"]);
    repo.ok(RV, &["commit", "-m", "initial"]);
    repo.put("a", "changed");
    repo.put("target/child", "outside selected files");
    let before = fs::read(repo.index()).unwrap();
    let lock = repo.0.join(".git/index.lock");
    fs::write(&lock, "busy").unwrap();
    assert!(!repo.run(RV, &["add", "-u"]).status.success());
    assert_eq!(fs::read(&lock).unwrap(), b"busy");
    fs::remove_file(&lock).unwrap();

    fs::remove_file(repo.0.join("z/child")).unwrap();
    symlink("../target/child", repo.0.join("z/child")).unwrap();
    assert!(!repo.run(RV, &["add", "-u"]).status.success());
    assert_eq!(fs::read(repo.index()).unwrap(), before);
    assert!(!lock.exists());

    fs::remove_dir_all(repo.0.join("z")).unwrap();
    symlink("target", repo.0.join("z")).unwrap();
    assert!(!repo.run(RV, &["add", "-u"]).status.success());
    assert_eq!(fs::read(repo.index()).unwrap(), before);
    assert!(!lock.exists());

    fs::remove_file(repo.0.join("z")).unwrap();
    repo.put("z/child", "");
    fs::File::create(repo.0.join("z/child"))
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert!(!repo.run(RV, &["add", "-u"]).status.success());
    assert_eq!(fs::read(repo.index()).unwrap(), before);
    assert!(!lock.exists());

    fs::remove_file(repo.0.join("z/child")).unwrap();
    symlink("target", repo.0.join("untracked-link")).unwrap();
    repo.ok(RV, &["add", "-u"]);
    assert_eq!(repo.ok(RV, &["ls-files"]), b"a\n");
    assert_eq!(repo.ok("git", &["show", ":a"]), b"changed");
    let tip = repo.ok(RV, &["commit", "-m", "staged update"]);
    assert_eq!(repo.ok("git", &["rev-parse", "refs/heads/main"]), tip);
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn ls_files_and_porcelain_match_stock_git_path_formatting() {
    let repo = Scratch::new();
    let filenames = [
        OsStr::new("-dash"),
        OsStr::new("café"),
        OsStr::new("has space"),
        OsStr::new("nest/tracked"),
        OsStr::new("q\"q"),
        OsStr::from_bytes(b"raw-\xff"),
    ];
    for name in filenames {
        repo.put(name, "start");
    }
    fs::set_permissions(repo.0.join("-dash"), fs::Permissions::from_mode(0o755)).unwrap();
    repo.ok("git", &["add", "."]);
    repo.ok("git", &["commit", "-m", "initial"]);
    assert_eq!(repo.ok(RV, &["status"]), b"clean\n");
    assert!(repo.ok(RV, &["status", "--porcelain"]).is_empty());
    assert!(repo.ok(RV, &["status", "--short", "-z"]).is_empty());

    repo.put("-dash", "modified");
    repo.put("café", "staged");
    repo.put("has space", "modified");
    repo.put("q\"q", "modified");
    repo.put(OsStr::from_bytes(b"raw-\xff"), "modified");
    repo.ok(RV, &["add", "café"]);
    repo.put("café", "modified again");
    repo.put("loose dir/child", "untracked");
    repo.put("loose dir.txt", "untracked");
    repo.put("nest/untracked", "untracked");
    fs::remove_file(repo.0.join("nest/tracked")).unwrap();
    repo.put("nest/tracked/child", "new child");
    for args in [
        &["ls-files"][..],
        &["ls-files", "-s"],
        &["ls-files", "--stage", "-z"],
        &["ls-files", "-z", "--", "-dash", "absent", "has space"],
        &["status", "--short"],
        &["status", "-s"],
        &["status", "--porcelain=v1", "-uno"],
        &["status", "--porcelain", "--untracked-files=all"],
        &["status", "--porcelain=v1", "-z"],
        &["status", "-z", "--untracked-files=no"],
    ] {
        assert_eq!(repo.ok(RV, args), repo.ok("git", args), "{args:?}");
    }
    let selected = [
        OsStr::new("ls-files"),
        OsStr::new("-z"),
        OsStr::new("--"),
        filenames[5],
    ];
    assert_eq!(repo.ok(RV, &selected), b"raw-\xff\0");
    assert_eq!(repo.ok(RV, &["ls-files", "--", "nest"]), b"");
    for value in ["true", "false"] {
        repo.ok("git", &["config", "core.quotePath", value]);
        assert_eq!(
            repo.ok(RV, &["ls-files", "-s"]),
            repo.ok("git", &["ls-files", "-s"])
        );
        assert_eq!(
            repo.ok(RV, &["status", "--porcelain"]),
            repo.ok("git", &["status", "--porcelain"])
        );
    }
}

#[test]
fn tracked_only_status_needs_no_untracked_directory_scan() {
    let repo = Scratch::new();
    repo.put("tracked", "old");
    repo.ok(RV, &["add", "tracked"]);
    repo.ok(RV, &["commit", "-m", "initial"]);
    repo.put("tracked", "new");
    // Regular repository paths exclude tab characters. Reaching this name
    // during a worktree walk would cause path validation to fail.
    repo.put("untracked\tdir/child", "untracked");
    assert_eq!(
        repo.ok(RV, &["status", "--porcelain", "-uno"]),
        b" M tracked\n"
    );
    assert_eq!(
        repo.ok(RV, &["status", "-z", "--untracked-files=no"]),
        b" M tracked\0"
    );
    for args in [
        &["status", "--porcelain=v2"][..],
        &["ls-files", "--others"],
        &["ls-files", "--", "../outside"],
        &["add", "-A"],
        &["add", "."],
    ] {
        let out = repo.run(RV, args);
        assert!(!out.status.success(), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
}
