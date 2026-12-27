// SPDX-License-Identifier: MIT
mod common;

use std::{
    ffi::OsStr,
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let repo = Self(common::scratch("ls-tree"));
        repo.ok(RV, &["init"]);
        repo
    }

    fn run(&self, tool: &str, args: &[impl AsRef<OsStr>]) -> Output {
        let path = if tool == RV {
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
            .env("GIT_AUTHOR_NAME", "Tree Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.invalid")
            .env("GIT_COMMITTER_NAME", "Tree Committer")
            .env("GIT_COMMITTER_EMAIL", "committer@example.invalid")
            .output()
            .unwrap()
    }

    fn ok(&self, tool: &str, args: &[impl AsRef<OsStr> + std::fmt::Debug]) -> Vec<u8> {
        let result = self.run(tool, args);
        assert!(
            result.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    }

    fn compare(&self, args: &[impl AsRef<OsStr> + std::fmt::Debug]) -> Vec<u8> {
        let actual = self.ok(RV, args);
        let expected = self.ok("git", args);
        assert_eq!(
            actual,
            expected,
            "{args:?}\nrv:\n{}\ngit:\n{}",
            String::from_utf8_lossy(&actual),
            String::from_utf8_lossy(&expected),
        );
        actual
    }

    fn rejects(&self, args: &[impl AsRef<OsStr> + std::fmt::Debug]) {
        let result = self.run(RV, args);
        assert_eq!(result.status.code(), Some(1), "{args:?}");
        assert!(result.stdout.is_empty(), "{args:?}");
        assert!(result.stderr.starts_with(b"rv: "), "{args:?}");
    }

    fn write(&self, path: impl AsRef<OsStr>, data: &[u8]) {
        let path = self.0.join(path.as_ref());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn commit(&self, message: &str) {
        self.ok("git", &["add", "-A"]);
        self.ok(RV, &["commit", "-m", message]);
    }

    fn oid(&self, revision: &str) -> String {
        String::from_utf8(self.ok("git", &["rev-parse", revision]))
            .unwrap()
            .trim_end()
            .to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn lists_trees_and_blobs_in_git_order_with_literal_path_filters() {
    let repo = Scratch::new();
    repo.write("a-blob", b"before directory\n");
    repo.write("a.txt", b"also before directory\n");
    repo.write("a/b/c/deep", b"deep\n");
    repo.write("a/b/empty", b"");
    repo.write("a/executable", b"executable\n");
    repo.write("after", b"after directory\n");
    repo.write("d/file", b"another\0blob");
    repo.write("literal*", b"star\n");
    repo.write("literal-match", b"would match a glob\n");
    repo.write("--name-only", b"leading dashes\n");
    fs::set_permissions(
        repo.0.join("a/executable"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    repo.commit("initial tree");
    let ancestor = repo.oid("HEAD");
    repo.write("added", b"second revision\n");
    repo.commit("second tree");

    let tree = repo.oid("HEAD^{tree}");
    for args in [
        &["ls-tree", "HEAD"][..],
        &["ls-tree", "HEAD", "."],
        &["ls-tree", "-r", "HEAD", "./"],
        &["ls-tree", "HEAD", "--", "./a/"],
        &["ls-tree", "HEAD", "--", "./a/b"],
        &["ls-tree", "refs/heads/main"],
        &["ls-tree", "HEAD~1"],
        &["ls-tree", &ancestor],
        &["ls-tree", &tree],
        &["ls-tree", "HEAD^{tree}"],
        &["ls-tree", "-r", "HEAD:a"],
        &["ls-tree", "-r", "HEAD:"],
        &["ls-tree", "-rt", "HEAD"],
        &["ls-tree", "-r", "HEAD", "a"],
        &["ls-tree", "-t", "HEAD", "--", "a/"],
        &["ls-tree", "-rt", "HEAD", "a/b/empty"],
        &["ls-tree", "-t", "HEAD", "a/missing"],
        &["ls-tree", "-t", "HEAD", "a", "a/b/c"],
        &["ls-tree", "HEAD", "a/", "a/b/missing"],
        &["ls-tree", "-d", "HEAD", "a/"],
        &["ls-tree", "-rd", "HEAD", "a/b/empty"],
        &["ls-tree", "-d", "HEAD", "a/b/empty"],
        &["ls-tree", "-d", "-t", "HEAD", "a/b/empty"],
        &["ls-tree", "HEAD", "a/b/empty/"],
        &["ls-tree", "HEAD", "d/file", "a/b/empty", "a/b/empty"],
        &["ls-tree", "HEAD", "d", "-r"],
        &["ls-tree", "HEAD", "--", "missing", "a-prefix"],
        &["ls-tree", "HEAD", "--", "literal*"],
        &["ls-tree", "-l", "HEAD"],
        &["ls-tree", "-r", "--long", "HEAD"],
        &["ls-tree", "-rltz", "HEAD"],
    ] {
        repo.compare(args);
    }

    assert_eq!(
        repo.compare(&[
            "ls-tree",
            "--name-only",
            "HEAD",
            "--",
            "literal*",
            "--name-only"
        ]),
        b"--name-only\nliteral*\n",
    );
    assert_eq!(
        repo.compare(&["ls-tree", "-r", "--name-status", "HEAD", "a/b"]),
        b"a/b/c/deep\na/b/empty\n",
    );
    let listing = repo.compare(&["ls-tree", "-r", "HEAD", "a/executable"]);
    assert!(listing.starts_with(b"100755 blob "));
    assert_eq!(repo.oid("refs/heads/main"), repo.oid("HEAD"));
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn uses_git_path_quoting_and_nul_terminated_raw_names() {
    let repo = Scratch::new();
    let raw = OsStr::from_bytes(b"folder/raw-\xff");
    repo.write(raw, b"raw name\n");
    repo.write("folder/каталог", b"UTF-8 name\n");
    repo.write("folder/has space", b"space\n");
    repo.write("folder/has\"quote", b"quote\n");
    repo.commit("byte paths");

    let formats = [
        &["ls-tree", "-r", "HEAD"][..],
        &["ls-tree", "-r", "--long", "HEAD", "folder"],
        &["ls-tree", "-rz", "HEAD"],
        &["ls-tree", "-rz", "--name-only", "HEAD"],
        &["ls-tree", "-rt", "--name-status", "HEAD"],
    ];
    for args in formats {
        repo.compare(args);
    }
    let raw_filter = ["ls-tree", "HEAD", "--"]
        .map(OsStr::new)
        .into_iter()
        .chain([raw])
        .collect::<Vec<_>>();
    let quoted = repo.compare(&raw_filter);
    assert!(quoted.ends_with(b"\t\"folder/raw-\\377\"\n"));

    repo.ok("git", &["config", "core.quotePath", "false"]);
    for args in formats {
        repo.compare(args);
    }
    let unquoted = repo.compare(&raw_filter);
    assert!(unquoted.ends_with(b"\tfolder/raw-\xff\n"));
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn lists_packed_bare_trees_without_a_worktree_or_index() {
    let repo = Scratch::new();
    repo.write("file", b"pack contents\n");
    repo.write("nested/path", b"nested contents\n");
    repo.commit("packed tree fixture");
    repo.ok(
        "git",
        &["clone", "--bare", "--no-local", ".", "archive.git"],
    );
    repo.ok("git", &["-C", "archive.git", "pack-refs", "--all"]);
    repo.ok("git", &["-C", "archive.git", "fsck", "--strict"]);
    assert!(!repo.0.join("archive.git/refs/heads/main").exists());
    let root_tree = repo.oid("HEAD^{tree}");
    assert!(!repo
        .0
        .join("archive.git/objects")
        .join(&root_tree[..2])
        .exists());
    repo.write("archive.git/index", b"malformed index");

    for args in [
        &["ls-tree", "HEAD"][..],
        &["ls-tree", "-rl", "refs/heads/main"],
        &["ls-tree", "-rtdz", "HEAD", "nested/path"],
        &["ls-tree", "--name-only", "HEAD:nested"],
        &["ls-tree", &root_tree],
    ] {
        let rv_args = ["-C", "archive.git", "--bare"]
            .into_iter()
            .chain(args.iter().copied())
            .collect::<Vec<_>>();
        let git_args = ["-C", "archive.git"]
            .into_iter()
            .chain(args.iter().copied())
            .collect::<Vec<_>>();
        assert_eq!(repo.ok(RV, &rv_args), repo.ok("git", &git_args), "{args:?}");
    }
    assert_eq!(
        fs::read(repo.0.join("archive.git/index")).unwrap(),
        b"malformed index"
    );
}

#[test]
fn rejects_bad_revisions_options_paths_and_trees_without_partial_output() {
    let repo = Scratch::new();
    repo.rejects(&["ls-tree", "HEAD"]);
    repo.write("before", b"root blob\n");
    repo.write("z-tree/file", b"nested blob\n");
    repo.commit("validation fixture");
    let blob = repo.oid("HEAD:before");
    for args in [
        &["ls-tree"][..],
        &["ls-tree", "--unknown", "HEAD"],
        &["ls-tree", "-rx", "HEAD"],
        &["ls-tree", "-l", "--name-status", "HEAD"],
        &["ls-tree", "missing"],
        &["ls-tree", "HEAD~10001"],
        &["ls-tree", "HEAD:before"],
        &["ls-tree", "HEAD:../z-tree"],
        &["ls-tree", &blob],
        &["ls-tree", "HEAD", "--", "../outside"],
        &["ls-tree", "HEAD", "--", "/absolute"],
        &["ls-tree", "HEAD", "--", "z-tree//file"],
        &["ls-tree", "HEAD", "--", ".GIT/config"],
        &["ls-tree", "HEAD", "--", ""],
    ] {
        repo.rejects(args);
    }
    repo.rejects(&[OsStr::new("ls-tree"), OsStr::from_bytes(b"\xff")]);
    let missing_tree = repo.oid("HEAD:z-tree");
    let tree_file = repo
        .0
        .join(".git/objects")
        .join(&missing_tree[..2])
        .join(&missing_tree[2..]);
    let saved = fs::read(&tree_file).unwrap();
    fs::remove_file(&tree_file).unwrap();
    // A nonrecursive listing reads the root's rows without opening its subtrees.
    repo.compare(&["ls-tree", "HEAD"]);
    repo.rejects(&["ls-tree", "-rt", "HEAD"]);
    fs::write(tree_file, saved).unwrap();
    repo.ok("git", &["fsck", "--strict"]);
}
