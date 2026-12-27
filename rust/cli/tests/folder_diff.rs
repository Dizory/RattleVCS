// SPDX-License-Identifier: MIT
mod common;

use std::{
    ffi::OsStr,
    fs,
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    process::{Command, Output},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let repo = Self(common::scratch("folder-diff"));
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
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("GIT_AUTHOR_NAME", "Folder Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.invalid")
            .env("GIT_COMMITTER_NAME", "Folder Committer")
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

    fn write(&self, path: impl AsRef<OsStr>, body: &[u8]) {
        let path = self.0.join(path.as_ref());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn commit(&self, message: &str) {
        self.ok("git", &["add", "-A"]);
        self.ok(RV, &["commit", "-m", message]);
    }

    fn compare_diff(&self, args: &[&OsStr]) -> Vec<u8> {
        let rv_args = [OsStr::new("diff")]
            .into_iter()
            .chain(args.iter().copied())
            .collect::<Vec<_>>();
        let git_args = ["diff", "--full-index", "--no-renames"]
            .map(OsStr::new)
            .into_iter()
            .chain(args.iter().copied())
            .collect::<Vec<_>>();
        let actual = self.ok(RV, &rv_args);
        let expected = self.ok("git", &git_args);
        assert_eq!(actual, expected, "{args:?}");
        actual
    }

    fn compare_show(&self, args: &[&OsStr]) -> Vec<u8> {
        let rv_args = [OsStr::new("show")]
            .into_iter()
            .chain(args.iter().copied())
            .collect::<Vec<_>>();
        let git_args = ["show", "--format=", "--full-index", "--no-renames"]
            .map(OsStr::new)
            .into_iter()
            .chain(args.iter().copied())
            .collect::<Vec<_>>();
        let header = self.ok(RV, &["show", "--no-patch", "HEAD"]);
        let actual = self.ok(RV, &rv_args);
        let changes = actual.strip_prefix(header.as_slice()).unwrap();
        let changes = changes.strip_prefix(b"\n").unwrap_or(changes);
        let expected = self.ok("git", &git_args);
        assert_eq!(changes, expected, "{args:?}");
        changes.to_vec()
    }

    fn rejects(&self, args: &[&str], code: i32) -> String {
        let result = self.run(RV, args);
        assert_eq!(result.status.code(), Some(code), "{args:?}");
        assert!(result.stdout.is_empty(), "{args:?}");
        String::from_utf8(result.stderr).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn selects_matching_components_in_worktree_index_and_commits() {
    let repo = Scratch::new();
    for path in [
        "dir/a",
        "dir/deep/old",
        "dir.txt",
        "dir-other/file",
        "extra",
        "--literal/file",
    ] {
        repo.write(path, b"base\n");
    }
    repo.commit("initial folders");

    for path in [
        "dir/a",
        "dir/deep/new",
        "dir.txt",
        "dir-other/file",
        "extra",
        "--literal/file",
    ] {
        repo.write(path, b"tip\n");
    }
    fs::remove_file(repo.0.join("dir/deep/old")).unwrap();
    repo.commit("update folders");

    for path in [
        "dir/a",
        "dir/deep/new",
        "dir.txt",
        "dir-other/file",
        "extra",
        "--literal/file",
    ] {
        repo.write(path, b"stage\n");
    }
    repo.ok("git", &["add", "-A"]);
    for path in [
        "dir/a",
        "dir/deep/new",
        "dir.txt",
        "dir-other/file",
        "extra",
        "--literal/file",
    ] {
        repo.write(path, b"worktree\n");
    }
    repo.write("dir/untracked", b"untracked\n");

    for source in [&[][..], &["--cached"], &["HEAD"], &["HEAD~1", "HEAD"]] {
        for format in [
            &[][..],
            &["--name-only", "-z"],
            &["--name-status"],
            &["--numstat"],
        ] {
            for paths in [
                &["dir"][..],
                &["./dir/"],
                &["dir/deep/.", "dir/a", "extra", "dir/deep/"],
                &["./dir/./deep//", "--literal/"],
                &["."],
                &["./", "dir/"],
            ] {
                let args = source
                    .iter()
                    .copied()
                    .chain(format.iter().copied())
                    .chain(["--"])
                    .chain(paths.iter().copied())
                    .map(OsStr::new)
                    .collect::<Vec<_>>();
                repo.compare_diff(&args);
            }
        }
    }

    assert_eq!(
        repo.compare_diff(&["--name-only", "./dir/"].map(OsStr::new)),
        b"dir/a\ndir/deep/new\n",
    );
    for format in [
        &[][..],
        &["--name-only"],
        &["--name-status"],
        &["--numstat"],
    ] {
        for paths in [
            &["dir"][..],
            &["./dir/"],
            &["dir/deep", "dir/a", "extra"],
            &["."],
        ] {
            let args = format
                .iter()
                .copied()
                .chain(["HEAD", "--"])
                .chain(paths.iter().copied())
                .map(OsStr::new)
                .collect::<Vec<_>>();
            repo.compare_show(&args);
        }
    }
    assert_eq!(
        repo.compare_show(&["--name-status", "HEAD", "--", "dir"].map(OsStr::new)),
        b"M\tdir/a\nA\tdir/deep/new\nD\tdir/deep/old\n",
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn trailing_slash_excludes_an_exact_file_during_type_replacement() {
    let repo = Scratch::new();
    repo.write("swap", b"file\n");
    repo.commit("file");
    fs::remove_file(repo.0.join("swap")).unwrap();
    repo.write("swap/child", b"folder\n");
    repo.commit("folder");

    for (selector, expected) in [
        ("./swap", &b"D\tswap\nA\tswap/child\n"[..]),
        ("swap/", &b"A\tswap/child\n"[..]),
        ("swap/.", &b"A\tswap/child\n"[..]),
    ] {
        assert_eq!(
            repo.compare_diff(&["--name-status", "HEAD~1", "HEAD", "--", selector].map(OsStr::new)),
            expected,
        );
        assert_eq!(
            repo.compare_show(&["--name-status", "HEAD", "--", selector].map(OsStr::new)),
            expected,
        );
    }
    assert_eq!(
        repo.compare_diff(
            &["--name-status", "HEAD~1", "HEAD", "--", "swap/", "swap"].map(OsStr::new)
        ),
        b"D\tswap\nA\tswap/child\n",
    );

    fs::remove_dir_all(repo.0.join("swap")).unwrap();
    repo.write("swap", b"file again\n");
    repo.ok("git", &["add", "-A"]);
    assert_eq!(
        repo.compare_diff(&["--cached", "--name-status", "--", "swap/"].map(OsStr::new)),
        b"D\tswap/child\n",
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn directory_filters_are_literal_and_support_non_utf8_bytes() {
    let repo = Scratch::new();
    for path in [
        b"raw-\xff/a".as_slice(),
        b"raw-\xff-more/b",
        b"literal*/x",
        b"literal-match/y",
    ] {
        repo.write(OsStr::from_bytes(path), b"base\n");
    }
    repo.commit("literal names");
    for path in [
        b"raw-\xff/a".as_slice(),
        b"raw-\xff-more/b",
        b"literal*/x",
        b"literal-match/y",
    ] {
        repo.write(OsStr::from_bytes(path), b"tip\n");
    }
    repo.commit("modify literal names");
    let raw = OsStr::from_bytes(b"./raw-\xff/");
    let literal = OsStr::new("literal*/");
    let mut args = ["--name-only", "-z", "HEAD~1", "HEAD", "--"]
        .map(OsStr::new)
        .to_vec();
    args.extend([raw, literal]);
    assert_eq!(repo.compare_diff(&args), b"literal*/x\0raw-\xff/a\0");
    let mut args = ["--name-status", "HEAD", "--"].map(OsStr::new).to_vec();
    args.extend([raw, literal]);
    assert_eq!(
        repo.compare_show(&args),
        b"M\tliteral*/x\nM\t\"raw-\\377/a\"\n"
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn keeps_explicit_separator_and_path_validation_rules() {
    let repo = Scratch::new();
    repo.write("same/nested/file", b"base\n");
    repo.write("file", b"base\n");
    repo.commit("base");
    repo.ok(RV, &["branch", "same"]);
    repo.write("same/nested/file", b"changed\n");
    assert!(repo.rejects(&["diff", "same"], 2).contains("Ambiguous"));
    assert_eq!(
        repo.compare_diff(&["--name-only", "--", "same/"].map(OsStr::new)),
        b"same/nested/file\n",
    );
    assert_eq!(
        repo.compare_diff(&["--name-only", "same", "--", "same/"].map(OsStr::new)),
        b"same/nested/file\n",
    );
    for missing in ["missing/", "./typo"] {
        assert!(repo
            .rejects(&["diff", "--name-only", missing], 2)
            .contains("Unknown"));
        assert!(repo
            .compare_diff(&["--name-only", "--", missing].map(OsStr::new))
            .is_empty());
        assert!(repo
            .compare_show(&["--name-only", "HEAD", "--", missing].map(OsStr::new))
            .is_empty());
    }
    assert!(repo
        .rejects(&["diff", "--name-only", ".", "typo"], 2)
        .contains("Unknown"));
    assert!(repo
        .rejects(&["diff", "file", "file/"], 2)
        .contains("Unknown"));

    repo.write("same/nested/file", b"base\n");
    repo.ok("git", &["rm", "-r", "same"]);
    assert!(!repo.0.join("same").exists());
    assert!(repo
        .rejects(&["diff", "--staged", "same"], 2)
        .contains("Ambiguous"));
    assert_eq!(
        repo.compare_diff(&["--cached", "--name-status", "same", "--", "same/"].map(OsStr::new)),
        b"D\tsame/nested/file\n",
    );
    for path in [
        "../outside",
        "./same/../file",
        "./.GiT/config",
        "/outside",
        "",
    ] {
        repo.rejects(&["diff", "--", ".", path], 2);
        repo.rejects(&["show", "--", ".", path], 1);
    }
    repo.ok("git", &["fsck", "--strict"]);
}
