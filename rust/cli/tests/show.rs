// SPDX-License-Identifier: MIT
use std::{
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, DirBuilderExt, PermissionsExt},
    },
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");
static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("rv-show-{}-{nonce}-{sequence}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let repo = Self(dir);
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
            .env("GIT_AUTHOR_NAME", "Show Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.invalid")
            .env("GIT_COMMITTER_NAME", "Show Committer")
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

    fn rejects(&self, args: &[impl AsRef<OsStr> + std::fmt::Debug]) -> String {
        let result = self.run(RV, args);
        assert_eq!(result.status.code(), Some(1), "{args:?}");
        assert!(result.stdout.is_empty(), "{args:?}");
        assert!(result.stderr.starts_with(b"rv: "), "{args:?}");
        String::from_utf8(result.stderr).unwrap()
    }

    fn write(&self, path: impl AsRef<OsStr>, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(path.as_ref()), data).unwrap();
    }

    fn commit(&self, message: &str) -> String {
        self.ok("git", &["add", "-A"]);
        String::from_utf8(self.ok(RV, &["commit", "-m", message]))
            .unwrap()
            .trim_end()
            .to_owned()
    }

    fn compare_changes_with_git(&self, revision: &str, options: &[&str]) -> Vec<u8> {
        let header = self.ok(RV, &["show", "-s", revision]);
        let rv_args: Vec<_> = ["show", revision]
            .into_iter()
            .chain(options.iter().copied())
            .collect();
        let git_args: Vec<_> = [
            "show",
            "--format=",
            "--full-index",
            "--no-renames",
            revision,
        ]
        .into_iter()
        .chain(options.iter().copied())
        .collect();
        let actual = self.ok(RV, &rv_args);
        let changes = actual.strip_prefix(header.as_slice()).unwrap();
        let changes = changes.strip_prefix(b"\n").unwrap_or(changes);
        let expected = self.ok("git", &git_args);
        assert_eq!(changes, expected, "{rv_args:?}");
        changes.to_vec()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn root_and_later_commits_match_stock_git_patches_and_summaries() {
    let repo = Scratch::new();
    repo.write("file", b"before\r\nlast\n");
    repo.write("binary", b"before\0bytes\n");
    repo.write("executable", b"unchanged\n");
    let initial = repo.commit("Корневой коммит\n\nТекст сообщения");
    let initial_header = format!(
        "commit {initial}\nAuthor: Show Author <author@example.invalid>\n\n    Корневой коммит\n\n    Текст сообщения\n"
    );
    assert_eq!(
        repo.ok(RV, &["show", "--no-patch"]),
        initial_header.as_bytes()
    );
    assert_eq!(repo.ok(RV, &["show"]), repo.ok(RV, &["show", &initial]));
    assert_eq!(
        repo.compare_changes_with_git(&initial, &["--name-status"]),
        b"A\tbinary\nA\texecutable\nA\tfile\n",
    );
    repo.compare_changes_with_git(&initial, &[]);

    repo.write("file", b"after\r\nlast\n");
    repo.write("binary", b"after\0bytes\n");
    fs::set_permissions(repo.0.join("executable"), fs::Permissions::from_mode(0o755)).unwrap();
    let tip = repo.commit("Update bytes and mode");
    assert_eq!(
        repo.ok("git", &["rev-parse", "refs/heads/main"]),
        format!("{tip}\n").as_bytes()
    );
    assert_eq!(
        repo.ok(RV, &["show", "HEAD~1", "-s"]),
        initial_header.as_bytes()
    );
    for options in [
        &[][..],
        &["--name-only"],
        &["--name-status"],
        &["--numstat"],
    ] {
        repo.compare_changes_with_git("refs/heads/main", options);
    }
    assert_eq!(
        repo.compare_changes_with_git("HEAD", &["--numstat"]),
        b"-\t-\tbinary\n0\t0\texecutable\n1\t1\tfile\n",
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn path_filters_are_exact_and_blob_reads_preserve_bytes() {
    let repo = Scratch::new();
    let raw = OsStr::from_bytes(b"-raw-\xff");
    let raw_spec = OsStr::from_bytes(b"HEAD:-raw-\xff");
    let body = b"\0\xff\r\n";
    repo.write(raw, body);
    repo.write("деталь:копия", b"text\r\n");
    repo.write("pattern*", b"literal\n");
    repo.write("pattern-other", b"other\n");
    repo.write("--name-only", b"leading dashes\n");
    repo.commit("path forms");

    let raw_args = [OsStr::new("show"), raw_spec];
    assert_eq!(repo.ok(RV, &raw_args), body);
    assert_eq!(repo.ok(RV, &raw_args), repo.ok("git", &raw_args));
    assert_eq!(repo.ok(RV, &["show", "HEAD:деталь:копия"]), b"text\r\n");
    let header = repo.ok(RV, &["show", "-s"]);
    assert_eq!(repo.ok(RV, &["show", "--", "missing"]), header);
    let exact = repo.ok(RV, &["show", "--name-only", "--", "pattern*"]);
    assert_eq!(
        exact.strip_prefix(header.as_slice()).unwrap(),
        b"\npattern*\n"
    );
    assert_eq!(
        repo.compare_changes_with_git("HEAD", &["--name-status", "--", "--name-only"]),
        b"A\t--name-only\n",
    );
    let raw_args = ["show", "--numstat", "--"]
        .map(OsStr::new)
        .into_iter()
        .chain([raw])
        .collect::<Vec<_>>();
    assert_eq!(
        repo.ok(RV, &raw_args)
            .strip_prefix(header.as_slice())
            .unwrap(),
        b"\n-\t-\t\"-raw-\\377\"\n",
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn merge_compares_the_first_parent_in_working_and_packed_bare_repositories() {
    let repo = Scratch::new();
    repo.write("main-file", b"base\n");
    repo.commit("base");
    repo.ok(RV, &["branch", "side"]);
    repo.ok("git", &["switch", "side"]);
    repo.write("side-file", b"side\n");
    repo.commit("side");
    repo.ok("git", &["switch", "main"]);
    repo.write("main-file", b"main\n");
    let first = repo.commit("main");
    repo.ok("git", &["merge", "--no-ff", "-m", "merge side", "side"]);

    let header = repo.ok(RV, &["show", "-s"]);
    assert!(String::from_utf8_lossy(&header)
        .contains(&format!("\nDiff against first parent: {first}\n")));
    let actual = repo.ok(RV, &["show"]);
    let expected = repo.ok(
        "git",
        &["diff", "--full-index", "--no-renames", "HEAD~1", "HEAD"],
    );
    assert_eq!(
        actual.strip_prefix(header.as_slice()).unwrap(),
        [b"\n", expected.as_slice()].concat()
    );
    assert_eq!(
        repo.ok(RV, &["show", "--name-only", "--", "main-file"]),
        header
    );
    assert!(repo
        .ok(RV, &["show", "--name-status"])
        .ends_with(b"\nA\tside-file\n"));

    repo.ok(
        "git",
        &["clone", "--bare", "--no-local", ".", "archive.git"],
    );
    repo.ok("git", &["-C", "archive.git", "pack-refs", "--all"]);
    assert!(!repo.0.join("archive.git/refs/heads/main").exists());
    repo.ok("git", &["-C", "archive.git", "fsck", "--strict"]);
    repo.write("archive.git/index", b"malformed index");
    let index = repo.0.join(".git/index");
    let saved_index = fs::read(&index).unwrap();
    repo.write(".git/index", b"malformed index");
    fs::remove_file(repo.0.join("side-file")).unwrap();
    symlink("missing", repo.0.join("side-file")).unwrap();
    assert_eq!(repo.ok(RV, &["show"]), actual);
    assert_eq!(
        repo.ok(
            RV,
            &["-C", "archive.git", "--bare", "show", "refs/heads/main"]
        ),
        actual
    );
    assert_eq!(fs::read(&index).unwrap(), b"malformed index");
    fs::write(index, saved_index).unwrap();
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn show_validates_inputs_and_buffers_failures_before_writing_a_header() {
    let repo = Scratch::new();
    repo.rejects(&["show"]);
    repo.rejects(&["show", "--no-patch"]);
    repo.write("a", b"base\n");
    let root = repo.commit("base");
    repo.write("a", b"changed\n");
    repo.write("z", "\n".repeat(100_001));
    repo.commit("oversized text");
    for args in [
        &["show", "HEAD~10001"][..],
        &["show", "missing"],
        &["show", "--unknown"],
        &["show", "HEAD", "HEAD"],
        &["show", "--name-only", "--numstat"],
        &["show", "--", "../outside"],
        &["show", "--no-patch", "--", ".git/config"],
    ] {
        repo.rejects(args);
    }
    repo.rejects(&[OsStr::new("show"), OsStr::from_bytes(b"\xff")]);
    assert!(repo.rejects(&["show"]).contains("100000 lines"));
    assert!(repo
        .rejects(&["show", "--numstat"])
        .contains("100000 lines"));
    assert!(repo
        .ok(RV, &["show", "--name-status"])
        .ends_with(b"M\ta\nA\tz\n"));
    let metadata = repo.ok(RV, &["show", "--no-patch"]);
    let parent_object = repo
        .0
        .join(".git/objects")
        .join(&root[..2])
        .join(&root[2..]);
    let saved_parent = fs::read(&parent_object).unwrap();
    fs::remove_file(&parent_object).unwrap();
    repo.rejects(&["show", "--name-status"]);
    assert_eq!(repo.ok(RV, &["show", "-s"]), metadata);
    fs::write(parent_object, saved_parent).unwrap();
    repo.ok("git", &["fsck", "--strict"]);
}
