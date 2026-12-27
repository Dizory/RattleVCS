// SPDX-License-Identifier: MIT
mod common;

use std::{
    ffi::OsStr,
    fs,
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::PathBuf,
    process::{Command, Output},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let repo = Self(common::scratch("grep"));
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
            .env("GIT_AUTHOR_NAME", "Grep Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.invalid")
            .env("GIT_COMMITTER_NAME", "Grep Committer")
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

    fn compare(&self, args: &[&OsStr], bare: bool) -> (i32, Vec<u8>) {
        let rv_base = if bare {
            &["-C", "archive.git", "--bare"][..]
        } else {
            &[][..]
        };
        let git_base = if bare {
            &["-C", "archive.git"][..]
        } else {
            &[][..]
        };
        let actual = self.run(
            RV,
            &rv_base
                .iter()
                .copied()
                .chain(["grep", "-F"])
                .map(OsStr::new)
                .chain(args.iter().copied())
                .collect::<Vec<_>>(),
        );
        let expected = self.run(
            "git",
            &git_base
                .iter()
                .copied()
                .chain(["grep", "-F", "-I"])
                .map(OsStr::new)
                .chain(args.iter().copied())
                .collect::<Vec<_>>(),
        );
        let code = expected.status.code().unwrap();
        assert!(
            matches!(code, 0 | 1),
            "{args:?}: {}",
            String::from_utf8_lossy(&expected.stderr)
        );
        assert_eq!(
            actual.status.code(),
            Some(code),
            "{args:?}: {}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert!(actual.stderr.is_empty(), "{args:?}");
        assert_eq!(actual.stdout, expected.stdout, "{args:?}");
        (code, actual.stdout)
    }

    fn rejects(&self, args: &[&str]) -> String {
        let actual = self.run(RV, args);
        assert_eq!(actual.status.code(), Some(2), "{args:?}");
        assert!(actual.stdout.is_empty(), "{args:?}");
        assert!(actual.stderr.starts_with(b"rv: "), "{args:?}");
        String::from_utf8(actual.stderr).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn formats_match_git_across_worktree_index_and_revisions() {
    let repo = Scratch::new();
    repo.write("sub dir/plain", b"needle base\r\nNEEDLE\nlast needle");
    repo.write("sub dir/деталь", "needle и Кириллица\n".as_bytes());
    repo.write("sub dir/quoted\"name", b"needle\n");
    repo.write("sub dir/binary", b"needle\0binary text\n");
    repo.write("sub dir/empty", b"");
    repo.write("sub dir/no-hit", b"completely different\n");
    repo.write("sub dir/missing-in-worktree", b"needle committed\n");
    repo.write("sub directory/other", b"needle not in sub dir\n");
    repo.commit("initial files");
    repo.write("sub dir/plain", b"needle tip\r\nNEEDLE\nlast needle");
    repo.commit("second revision");
    repo.write("sub dir/plain", b"needle index\r\nNEEDLE\nlast needle");
    repo.ok("git", &["add", "--", "sub dir/plain"]);
    repo.write("sub dir/plain", b"needle worktree\r\nNEEDLE\nlast needle");
    repo.write("sub dir/untracked", b"needle untracked\n");
    fs::remove_file(repo.0.join("sub dir/missing-in-worktree")).unwrap();

    for (before, after) in [
        (&[][..], &[][..]),
        (&["--cached"][..], &[][..]),
        (&[][..], &["HEAD"][..]),
        (&[][..], &["refs/heads/main~1"][..]),
    ] {
        for options in [
            &[][..],
            &["-n"],
            &["-z"],
            &["-nz"],
            &["-l"],
            &["-lz"],
            &["-c"],
            &["-ncz"],
            &["-q"],
        ] {
            let args = before
                .iter()
                .copied()
                .chain(options.iter().copied())
                .chain(["-e", "needle"])
                .chain(after.iter().copied())
                .chain(["--", "./sub dir/"])
                .map(OsStr::new)
                .collect::<Vec<_>>();
            assert_eq!(repo.compare(&args, false).0, 0);
        }
    }

    let args = ["-nz", "needle", "--", "./sub dir/plain"].map(OsStr::new);
    assert_eq!(
        repo.compare(&args, false).1,
        b"sub dir/plain\x001\x00needle worktree\r\nsub dir/plain\x003\x00last needle\n"
    );
    let args = ["-n", "--cached", "needle", "--", "sub dir/plain"].map(OsStr::new);
    assert!(repo
        .compare(&args, false)
        .1
        .starts_with(b"sub dir/plain:1:needle index"));
    let args = ["-n", "needle", "HEAD", "--", "sub dir/plain"].map(OsStr::new);
    assert!(repo
        .compare(&args, false)
        .1
        .starts_with(b"HEAD:sub dir/plain:1:needle tip"));

    repo.ok("git", &["config", "core.quotePath", "false"]);
    let args = ["-n", "Кириллица", "HEAD", "--", ".", "sub dir/деталь"].map(OsStr::new);
    assert_eq!(
        repo.compare(&args, false).1,
        "HEAD:sub dir/деталь:1:needle и Кириллица\n".as_bytes()
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn finds_literal_byte_patterns_and_selects_exact_paths_or_directories() {
    let repo = Scratch::new();
    let raw = OsStr::from_bytes(b"folder/raw-\xff");
    repo.write(raw, b"skip\nraw-\xff\n");
    repo.write(
        "folder/nested/a",
        b"\n-needle [a.*] aababababac\n-needle twice -needle\n",
    );
    repo.write("folder-extra/a", b"-needle\n");
    repo.write("separate", b"-needle\n");
    repo.write("empty", b"");
    repo.commit("literal text");

    let args = [
        "-n",
        "-e",
        "-needle",
        "--",
        "./folder/nested/",
        "separate",
        "folder/nested/a",
    ]
    .map(OsStr::new);
    assert_eq!(
        repo.compare(&args, false).1,
        b"folder/nested/a:2:-needle [a.*] aababababac\nfolder/nested/a:3:-needle twice -needle\nseparate:1:-needle\n"
    );
    assert_eq!(
        repo.compare(&["-c", "-I", "[a.*]", "HEAD"].map(OsStr::new), false)
            .1,
        b"HEAD:folder/nested/a:1\n",
    );
    for pattern in ["abababac", "", "needle.*", "not present"] {
        let args = ["-n", "-e", pattern, "--", "folder", "empty"].map(OsStr::new);
        repo.compare(&args, false);
    }
    let pattern = OsStr::from_bytes(b"raw-\xff");
    let args = [
        OsStr::new("-nz"),
        pattern,
        OsStr::new("HEAD"),
        OsStr::new("--"),
        raw,
    ];
    assert_eq!(
        repo.compare(&args, false).1,
        b"HEAD:folder/raw-\xff\x002\x00raw-\xff\n"
    );
    for options in [&[][..], &["-q"][..], &["-c"][..], &["-l"][..]] {
        let args = options
            .iter()
            .copied()
            .chain(["-e", "-needle", "--", "missing/"])
            .map(OsStr::new)
            .collect::<Vec<_>>();
        assert_eq!(repo.compare(&args, false), (1, Vec::new()));
    }
    assert_eq!(
        repo.ok(RV, &["grep", "-n", "-e", "[a.*]", "--", "folder/"]),
        b"folder/nested/a:2:-needle [a.*] aababababac\n"
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn searches_packed_objects_in_working_and_bare_repositories() {
    let repo = Scratch::new();
    repo.write("sub/one", b"needle initial\n");
    repo.write("sub/two", b"needle unchanged\n");
    repo.write("other", b"needle outside\n");
    repo.commit("base");
    repo.write("sub/one", b"needle packed\n");
    repo.commit("tip");
    repo.ok("git", &["repack", "-adq"]);
    repo.ok("git", &["prune-packed"]);
    let blob = String::from_utf8(repo.ok("git", &["rev-parse", "HEAD:sub/one"])).unwrap();
    let path = repo
        .0
        .join(".git/objects")
        .join(&blob[..2])
        .join(blob[2..].trim_end());
    assert!(!path.exists());
    repo.ok(
        "git",
        &["clone", "--bare", "--no-local", ".", "archive.git"],
    );
    repo.ok("git", &["-C", "archive.git", "pack-refs", "--all"]);
    repo.ok("git", &["-C", "archive.git", "fsck", "--strict"]);

    for bare in [false, true] {
        for rev in ["HEAD", "refs/heads/main~1"] {
            for mode in ["-nz", "-l", "-c", "-q"] {
                let args = [mode, "needle", rev, "--", "sub", "other"].map(OsStr::new);
                assert_eq!(repo.compare(&args, bare).0, 0);
            }
        }
    }
    let index_args = ["--cached", "-n", "needle", "--", "sub/"].map(OsStr::new);
    assert_eq!(repo.compare(&index_args, false).0, 0);
    assert_eq!(repo.compare(&index_args, true).0, 1);
    repo.ok("git", &["-C", "archive.git", "read-tree", "HEAD"]);
    assert_eq!(
        repo.compare(&index_args, true).1,
        repo.compare(&index_args, false).1
    );

    repo.write("archive.git/index", b"malformed");
    let args = ["-n", "needle", "HEAD", "--", "sub/"].map(OsStr::new);
    assert_eq!(repo.compare(&args, true).1, repo.compare(&args, false).1);
    repo.rejects(&["-C", "archive.git", "--bare", "grep", "-F", "needle"]);
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn rejects_bad_arguments_unsafe_paths_and_corrupt_blobs_without_partial_output() {
    let repo = Scratch::new();
    repo.write("a-first", b"needle first\n");
    repo.write("z-folder/file", b"needle last\n");
    repo.commit("original");
    for args in [
        &["grep"][..],
        &["grep", "-e"],
        &["grep", "-E", "needle"],
        &["grep", "-e", "one", "-e", "two"],
        &["grep", "-F", "-lq", "needle"],
        &["grep", "-F", "first\nsecond"],
        &["grep", "--cached", "-F", "needle", "HEAD"],
        &["grep", "-F", "needle", "HEAD", "HEAD"],
        &["grep", "-F", "needle", "missing"],
        &["grep", "-F", "needle", "--", "a-first", "../outside"],
        &["grep", "-F", "needle", "--", ".Git/config"],
        &["grep", "-F", "needle", "--", "/absolute"],
    ] {
        repo.rejects(args);
    }

    let file = repo.0.join("z-folder/file");
    fs::remove_file(&file).unwrap();
    symlink("../a-first", &file).unwrap();
    repo.rejects(&["grep", "-F", "needle"]);
    let args = ["needle", "--", "a-first"].map(OsStr::new);
    assert_eq!(repo.compare(&args, false).1, b"a-first:needle first\n");

    let oid = String::from_utf8(repo.ok("git", &["rev-parse", "HEAD:z-folder/file"])).unwrap();
    let object = repo
        .0
        .join(".git/objects")
        .join(&oid[..2])
        .join(oid[2..].trim_end());
    let saved = fs::read(&object).unwrap();
    fs::remove_file(&object).unwrap();
    repo.rejects(&["grep", "-F", "needle", "HEAD"]);
    repo.rejects(&["grep", "--cached", "-F", "needle"]);
    let args = ["needle", "HEAD", "--", "a-first"].map(OsStr::new);
    assert_eq!(repo.compare(&args, false).1, b"HEAD:a-first:needle first\n");
    fs::write(object, saved).unwrap();
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn enforces_aggregate_input_and_output_budgets() {
    let repo = Scratch::new();
    let long_path = "a".repeat(72);
    repo.write(&long_path, b"needle\n");
    for index in 0..5 {
        repo.write(format!("large-{index}"), b"small tracked file\n");
    }
    repo.commit("bounded inputs");
    for index in 0..5 {
        fs::OpenOptions::new()
            .write(true)
            .open(repo.0.join(format!("large-{index}")))
            .unwrap()
            .set_len(13 * 1024 * 1024)
            .unwrap();
    }
    assert!(repo.rejects(&["grep", "-F", "needle"]).contains("64 MiB"));

    repo.write(&long_path, &b"x\n".repeat(250_000));
    assert!(repo
        .rejects(&["grep", "-F", "x", "--", &long_path])
        .contains("16 MiB"));
    assert_eq!(
        repo.ok(RV, &["grep", "-Fc", "x", "--", &long_path]),
        format!("{long_path}:250000\n").as_bytes(),
    );
    repo.ok("git", &["fsck", "--strict"]);
}
