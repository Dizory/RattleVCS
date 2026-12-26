// SPDX-License-Identifier: MIT
use std::{
    fmt::Write,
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

#[test]
fn diff_separates_worktree_and_index_and_does_not_modify_either() {
    let repo = Scratch::new();
    let path = repo.0.join("-file");
    fs::write(&path, "start\nv1\nend\n").unwrap();
    repo.ok(RV, &["add", "--", "-file"]);
    repo.ok(RV, &["commit", "-m", "base"]);
    fs::write(&path, "start\nv2\nend\n").unwrap();
    fs::write(repo.0.join("other"), "other\n").unwrap();
    repo.ok(RV, &["add", "--", "-file", "other"]);
    fs::write(&path, "start\nv3\nend\n").unwrap();
    fs::write(repo.0.join("untracked"), "not included").unwrap();
    let index = repo.0.join(".git/index");
    let before = fs::read(&index).unwrap();
    let staged = repo.ok(RV, &["diff", "--staged", "--", "-file"]);
    assert!(staged.contains(" start\n-v1\n+v2\n end\n"));
    assert!(!staged.contains("other"));
    assert_eq!(repo.ok(RV, &["diff", "--cached", "--", "-file"]), staged);
    let unstaged = repo.ok(RV, &["diff"]);
    assert!(unstaged.contains(" start\n-v2\n+v3\n end\n"));
    assert!(!unstaged.contains("untracked"));
    assert_eq!(fs::read(&index).unwrap(), before);
    assert_eq!(fs::read(&path).unwrap(), b"start\nv3\nend\n");
    assert_eq!(unstaged, repo.ok("git", &["diff", "--full-index"]));
    assert_eq!(
        staged,
        repo.ok("git", &["diff", "--cached", "--full-index", "--", "-file"])
    );
    for args in [
        &["diff", "-file"][..],
        &["diff", "--staged", "--worktree"],
        &["diff", "--", "../outside"],
        &["diff", ".git/config"],
    ] {
        assert!(!repo.run(RV, args).status.success());
    }
}

fn assert_git_can_apply(repo: &Scratch, from: &str) -> String {
    let tree = repo.ok("git", &["write-tree"]);
    let patch = repo.ok(RV, &["diff", "--staged"]);
    fs::write(repo.0.join(".git/test.patch"), &patch).unwrap();
    repo.ok("git", &["read-tree", from]);
    repo.ok("git", &["apply", "--cached", "--check", ".git/test.patch"]);
    repo.ok("git", &["apply", "--cached", ".git/test.patch"]);
    assert_eq!(repo.ok("git", &["write-tree"]), tree);
    patch
}

#[test]
fn git_applies_full_patch_with_modes_quoted_paths_empty_files_and_split_hunks() {
    let repo = Scratch::new();
    let unusual = "деталь \"Б\".txt";
    let mut text = String::new();
    for i in 0..35 {
        writeln!(text, "line {i}").unwrap();
    }
    for (name, body) in [
        (unusual, text.as_str()),
        ("gone", "no newline"),
        ("empty", ""),
        ("executable", "run\n"),
        ("crlf", "before\r\nlast"),
    ] {
        fs::write(repo.0.join(name), body).unwrap();
    }
    repo.ok(RV, &["add", unusual, "gone", "empty", "executable", "crlf"]);
    let initial = assert_git_can_apply(&repo, "--empty");
    assert!(initial.contains("@@ -0,0 +1 @@"));
    repo.ok(RV, &["commit", "-m", "initial"]);
    let changed = text
        .replace("line 1\n", "a\nb\n")
        .replace("line 15\n", "")
        .replace("line 34\n", "new last");
    fs::write(repo.0.join(unusual), changed).unwrap();
    fs::write(repo.0.join("crlf"), "after\r\nlast\n").unwrap();
    fs::set_permissions(repo.0.join("executable"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_file(repo.0.join("gone")).unwrap();
    fs::remove_file(repo.0.join("empty")).unwrap();
    fs::write(repo.0.join("new name"), "\nadded\n").unwrap();
    fs::write(repo.0.join("blank"), "").unwrap();
    repo.ok(
        RV,
        &[
            "add",
            unusual,
            "gone",
            "empty",
            "new name",
            "blank",
            "executable",
            "crlf",
        ],
    );
    let selected = repo.ok(RV, &["diff", "--cached", unusual]);
    assert_eq!(selected.matches("@@ -").count(), 3);
    assert!(selected.contains(r#""a/деталь \"Б\".txt""#));
    let patch = assert_git_can_apply(&repo, "HEAD");
    assert!(patch.contains("old mode 100644\nnew mode 100755\n"));
    assert!(patch.contains("\\ No newline at end of file\n"));
    assert!(patch.contains("@@ -1 +0,0 @@\n-no newline"));
    assert_eq!(repo.ok(RV, &["diff"]), "");
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn diff_reports_binary_content_and_rejects_unsafe_worktree_without_partial_output() {
    let repo = Scratch::new();
    fs::write(repo.0.join("b"), b"secret\0data").unwrap();
    fs::write(repo.0.join("a"), b"a").unwrap();
    repo.ok(RV, &["add", "a", "b"]);
    let patch = repo.ok(RV, &["diff", "--staged", "b"]);
    assert!(patch.contains("Binary files /dev/null and b/b differ"));
    assert!(!patch.contains("secret"));
    repo.ok(RV, &["commit", "-m", "base"]);
    fs::write(repo.0.join("a"), b"modified").unwrap();
    fs::remove_file(repo.0.join("b")).unwrap();
    assert!(repo
        .ok(RV, &["diff"])
        .contains("Binary files a/b and /dev/null differ"));
    symlink("a", repo.0.join("b")).unwrap();
    let failed = repo.run(RV, &["diff"]);
    assert!(!failed.status.success() && failed.stdout.is_empty());
    assert_eq!(repo.ok(RV, &["diff", "--staged"]), "");
}

#[test]
fn large_changed_span_remains_an_applicable_patch() {
    let repo = Scratch::new();
    let file = repo.0.join("wide");
    let middle = "common\n".repeat(1600);
    fs::write(&file, format!("one\n{middle}two\n")).unwrap();
    repo.ok(RV, &["add", "wide"]);
    repo.ok(RV, &["commit", "-m", "base"]);
    fs::write(&file, format!("three\n{middle}four\n")).unwrap();
    repo.ok(RV, &["add", "wide"]);
    let patch = assert_git_can_apply(&repo, "HEAD");
    assert_eq!(patch.matches("@@ -").count(), 2);
    assert!(patch.len() < 500);
}

#[test]
fn diff_handles_non_utf8_paths_and_rejects_excessive_text_atomically() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let repo = Scratch::new();
    let unusual = OsStr::from_bytes(b"dir-\xff");
    fs::write(repo.0.join(unusual), "original\n").unwrap();
    fs::write(repo.0.join("a"), "first\n").unwrap();
    repo.ok("git", &["add", "-A"]);
    let patch = assert_git_can_apply(&repo, "--empty");
    assert!(patch.contains(r#""b/dir-\377""#));
    repo.ok(RV, &["commit", "-m", "unusual path"]);
    fs::write(repo.0.join("a"), "second\n").unwrap();
    fs::write(repo.0.join(unusual), "\n".repeat(100_001)).unwrap();
    let failed = repo.run(RV, &["diff"]);
    assert!(!failed.status.success() && failed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("100000 lines"));
    assert!(repo.ok(RV, &["diff", "a"]).contains("+second\n"));
}

#[test]
fn applying_mixed_hunks_reconstructs_the_exact_git_tree() {
    let repo = Scratch::new();
    // Repeated lines, inserts at hunk boundaries and differing final newlines.
    for pass in 0..2 {
        for variant in 0..54 {
            let mut text = String::new();
            for i in 0..47 {
                let phase = (i * 13 + variant * 7) % (variant + 3);
                if pass == 1 && phase == 1 {
                    continue;
                }
                if pass == 1 && phase == 2 {
                    text.push_str("added\n");
                }
                writeln!(text, "{}", i % (variant % 6 + 1)).unwrap();
            }
            if (variant + pass) % 3 == 0 {
                text.pop();
            }
            fs::write(repo.0.join(format!("версия-{variant}")), text).unwrap();
        }
        repo.ok("git", &["add", "-A"]);
        if pass == 0 {
            repo.ok(RV, &["commit", "-m", "base"]);
        }
    }
    assert_git_can_apply(&repo, "HEAD");
}

#[test]
fn filemode_false_preserves_indexed_executables_and_defaults_new_files_to_regular() {
    let repo = Scratch::new();
    let old = repo.0.join("old");
    let new = repo.0.join("new");
    fs::write(&old, "base").unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
    repo.ok(RV, &["add", "old"]);
    repo.ok(RV, &["commit", "-m", "base"]);
    repo.ok(RV, &["branch", "base"]);
    repo.ok("git", &["config", "core.filemode", "false"]);
    fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(repo.ok(RV, &["diff"]), "");
    assert_eq!(repo.ok(RV, &["status"]), "clean\n");
    fs::write(&old, "new content").unwrap();
    fs::write(&new, "untouched").unwrap();
    fs::set_permissions(&new, fs::Permissions::from_mode(0o755)).unwrap();
    repo.ok(RV, &["add", "new", "old"]);
    assert!(repo
        .ok("git", &["ls-files", "-s", "old"])
        .starts_with("100755 "));
    assert!(repo
        .ok("git", &["ls-files", "-s", "new"])
        .starts_with("100644 "));
    repo.ok(RV, &["commit", "-m", "changed"]);
    assert_eq!(repo.ok("git", &["status", "--porcelain"]), "");
    repo.ok(RV, &["switch", "base"]);
    assert_eq!(fs::read(old).unwrap(), b"base");
    assert!(!new.exists());
    assert_eq!(repo.ok(RV, &["status"]), "clean\n");
}
