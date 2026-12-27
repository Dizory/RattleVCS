// SPDX-License-Identifier: MIT
mod common;

use std::{
    ffi::OsStr,
    fs,
    io::Write,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const RV: &str = env!("CARGO_BIN_EXE_rv");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let repo = Self(common::scratch("path-history"));
        repo.ok(RV, &["init"]);
        repo
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "History Test")
            .env("GIT_AUTHOR_EMAIL", "history@example.invalid")
            .env("GIT_COMMITTER_NAME", "History Test")
            .env("GIT_COMMITTER_EMAIL", "history@example.invalid");
        command
    }

    fn ok(&self, program: &str, args: &[impl AsRef<OsStr> + std::fmt::Debug]) -> Vec<u8> {
        let output = self.command(program).args(args).output().unwrap();
        succeeded(output, &format!("{program} {args:?}"))
    }

    fn reject(&self, args: &[&str]) {
        let output = self.command(RV).args(args).output().unwrap();
        assert!(!output.status.success(), "rv {args:?} succeeded");
        assert!(
            output.stdout.is_empty(),
            "rv {args:?} emitted partial output"
        );
        assert!(
            output.stderr.starts_with(b"rv: "),
            "rv {args:?} omitted the error"
        );
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        self.ok("git", args)
    }

    fn write(&self, path: impl AsRef<OsStr>, body: &[u8]) {
        let path = self.0.join(path.as_ref());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn commit_all(&self, subject: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-m", subject]);
    }

    fn compare_log(&self, bare_path: Option<&str>, options: &[&str], paths: &[&OsStr]) -> Vec<u8> {
        let mut actual = Vec::new();
        let mut expected = Vec::new();
        if let Some(bare_path) = bare_path {
            actual.extend(["-C", bare_path, "--bare"].map(OsStr::new));
            expected.extend(["-C", bare_path].map(OsStr::new));
        }
        actual.extend(["log", "--oneline"].map(OsStr::new));
        expected.extend(
            [
                "--literal-pathspecs",
                "-c",
                "core.abbrev=7",
                "log",
                "--first-parent",
                "--no-renames",
                "--oneline",
            ]
            .map(OsStr::new),
        );
        for args in [&mut actual, &mut expected] {
            args.extend(options.iter().map(OsStr::new));
            args.push(OsStr::new("--"));
            args.extend(paths);
        }
        let output = self.ok(RV, &actual);
        assert_eq!(output, self.ok("git", &expected), "{actual:?}");
        output
    }

    fn mktree(&self, rows: &str) -> String {
        let mut child = self
            .command("git")
            .arg("mktree")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(rows.as_bytes())
            .unwrap();
        let output = succeeded(child.wait_with_output().unwrap(), "git mktree");
        String::from_utf8(output).unwrap().trim_end().to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn succeeded(output: Output, command: &str) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn subjects(output: &[u8]) -> Vec<&str> {
    std::str::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| line.split_once(' ').unwrap().1)
        .collect()
}

#[test]
fn literal_path_history_matches_stock_git_in_loose_and_packed_repositories() {
    let repo = Scratch::new();
    let raw = OsStr::from_bytes(b"-raw-\xff");
    repo.write(raw, b"raw path");
    repo.write("literal*.txt", b"literal wildcard");
    repo.write("docs/nested/part", b"part");
    repo.write("shape", b"file");
    repo.write("mode", b"unchanged content");
    repo.git(&["add", "-A"]);
    repo.ok(RV, &["commit", "-m", "root"]);

    repo.git(&["switch", "-c", "side"]);
    repo.write("docs/nested/part", b"side change");
    repo.commit_all("second parent change");
    repo.git(&["switch", "main"]);
    repo.write("shapeish/child", b"outside shape");
    repo.write("docs-copy/nested/part", b"outside docs");
    repo.write("literal1.txt", b"outside literal path");
    repo.commit_all("similar names");
    fs::set_permissions(repo.0.join("mode"), fs::Permissions::from_mode(0o755)).unwrap();
    repo.commit_all("executable bit");
    let mode_commit = String::from_utf8(repo.git(&["rev-parse", "HEAD"])).unwrap();
    fs::remove_file(repo.0.join("shape")).unwrap();
    repo.write("shape/child", b"child");
    repo.commit_all("file to directory");
    repo.git(&["rm", "shape/child"]);
    repo.write("shape", b"file again");
    repo.commit_all("directory to file");
    repo.git(&["merge", "--no-ff", "-m", "merge side", "side"]);
    repo.git(&["mv", "docs/nested/part", "docs/nested/renamed"]);
    repo.git(&["commit", "-m", "rename part"]);
    repo.write("unrelated", b"skip this commit");
    repo.commit_all("unrelated tip");
    repo.write("docs/nested/part", b"uncommitted file");

    repo.git(&["clone", "--bare", "--no-local", ".", "archive.git"]);
    repo.git(&["-C", "archive.git", "pack-refs", "--all"]);
    let archive = repo.0.join("archive.git");
    assert!(archive.join("packed-refs").is_file());
    assert!(fs::read_dir(archive.join("objects/pack"))
        .unwrap()
        .any(|file| file.unwrap().path().extension() == Some(OsStr::new("pack"))));
    assert!(!archive.join("refs/heads/main").exists());

    for bare in [None, Some("archive.git")] {
        for (paths, wanted) in [
            (
                &["docs/nested/part"][..],
                &["rename part", "merge side", "root"][..],
            ),
            (&["docs/nested/renamed"], &["rename part"]),
            (
                &["shape"],
                &["directory to file", "file to directory", "root"],
            ),
            (
                &["shape/child"],
                &["directory to file", "file to directory"],
            ),
            (&["mode"], &["executable bit", "root"]),
            (&["./mode"], &["executable bit", "root"]),
            (&["./docs/"], &["rename part", "merge side", "root"]),
            (&["shape/"], &["directory to file", "file to directory"]),
            (
                &["shape/", "shape"],
                &["directory to file", "file to directory", "root"],
            ),
            (&["literal*.txt"], &["root"]),
            (&["missing"], &[]),
            (
                &["docs", "shape/child", "docs/nested/part", "docs"],
                &[
                    "rename part",
                    "merge side",
                    "directory to file",
                    "file to directory",
                    "root",
                ],
            ),
        ] {
            let paths: Vec<_> = paths.iter().map(OsStr::new).collect();
            assert_eq!(subjects(&repo.compare_log(bare, &[], &paths)), wanted);
        }
        assert_eq!(subjects(&repo.compare_log(bare, &[], &[raw])), ["root"]);
        assert_eq!(
            repo.compare_log(bare, &[], &[OsStr::new(".")]),
            repo.compare_log(bare, &[], &[OsStr::new("./")])
        );
        assert_eq!(
            subjects(&repo.compare_log(
                bare,
                &["--max-count=1", "refs/heads/main"],
                &[OsStr::new("mode")]
            )),
            ["executable bit"]
        );
        assert_eq!(
            subjects(&repo.compare_log(bare, &["-n", "1", "HEAD~2"], &[OsStr::new("docs")])),
            ["merge side"]
        );
        assert!(repo
            .compare_log(bare, &["-n", "0"], &[OsStr::new("docs")])
            .is_empty());
    }
    assert_eq!(
        repo.ok(RV, &["log", "-n", "1", "--", "mode"]),
        format!("commit {}\nexecutable bit\n", mode_commit.trim_end()).as_bytes()
    );
    repo.git(&["fsck", "--strict"]);
    repo.git(&["-C", "archive.git", "fsck", "--strict"]);
}

#[test]
fn path_log_validates_literal_paths_and_handles_empty_directories() {
    let repo = Scratch::new();
    assert!(repo.ok(RV, &["log", "--", "missing"]).is_empty());
    repo.reject(&["log", "HEAD", "--", "missing"]);
    repo.reject(&["log", "missing-revision", "--", "missing"]);
    for path in [
        "",
        "/docs",
        ".//docs",
        "docs//file",
        "docs//",
        "docs/../file",
        "docs/.GiT/config",
        "docs\\file",
        "docs/\tfile",
        &"x".repeat(256),
        &format!("{}x", "x/".repeat(64)),
    ] {
        repo.reject(&["log", "-n", "0", "--", path]);
    }

    let empty = repo.mktree("");
    let tree = repo.mktree(&format!("040000 tree {empty}\tdocs\n"));
    let root =
        String::from_utf8(repo.git(&["commit-tree", &tree, "-m", "empty directory"])).unwrap();
    repo.git(&["update-ref", "refs/heads/main", root.trim_end()]);
    assert!(repo
        .compare_log(None, &[], &[OsStr::new("docs")])
        .is_empty());
    assert_eq!(repo.ok(RV, &["log", "--"]), repo.ok(RV, &["log"]));

    repo.write("docs/file", b"added content");
    repo.commit_all("nonempty directory");
    assert_eq!(
        subjects(&repo.compare_log(None, &[], &[OsStr::new("docs")])),
        ["nonempty directory"]
    );
    repo.reject(&["log", "--oneline", "HEAD", "docs"]);
    repo.reject(&["log", "--oneline", "--all", "--", "docs"]);
    repo.reject(&["log", "-n", "--", "docs"]);
    repo.reject(&["log", "--max-count=10001", "--", "docs"]);
    repo.reject(&["log", "--", "docs", "../bad"]);
    repo.git(&["fsck", "--strict"]);
}

#[test]
fn path_log_prunes_unchanged_trees_and_never_opens_blobs() {
    let repo = Scratch::new();
    repo.git(&["commit", "--allow-empty", "-m", "unread older commit"]);
    repo.write("other/file", b"ignored tree");
    repo.write("docs/a-unchanged/file", b"unchanged subtree");
    repo.write("docs/wanted", b"first version");
    repo.commit_all("add files");
    repo.write("docs/wanted", b"second version");
    repo.commit_all("update selected file");
    repo.write("unrelated", b"outside selection");
    repo.commit_all("unrelated tip");

    let objects: Vec<_> = [
        "HEAD~3",
        "HEAD:other",
        "HEAD:docs/a-unchanged",
        "HEAD:docs/wanted",
        "HEAD~2:docs/wanted",
    ]
    .map(|spec| {
        let id = String::from_utf8(repo.git(&["rev-parse", spec])).unwrap();
        let id = id.trim_end();
        let path = repo.0.join(".git/objects").join(&id[..2]).join(&id[2..]);
        let saved = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        (path, saved)
    })
    .into();
    for path in ["docs", "docs/wanted"] {
        assert_eq!(
            subjects(&repo.ok(RV, &["log", "--oneline", "-n", "1", "--", path])),
            ["update selected file"]
        );
    }
    assert!(repo.ok(RV, &["log", "-n", "0", "--", "other"]).is_empty());
    repo.reject(&["log", "--", "docs/wanted"]);
    repo.reject(&["log", "--", "other/file"]);

    for (path, saved) in objects {
        fs::write(path, saved).unwrap();
    }
    repo.git(&["fsck", "--strict"]);
}
