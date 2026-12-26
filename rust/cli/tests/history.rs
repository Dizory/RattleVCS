// SPDX-License-Identifier: MIT
use std::{
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, DirBuilderExt},
    },
    path::{Path, PathBuf},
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
        let dir = std::env::temp_dir().join(format!("rv-history-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let repo = Self(dir);
        repo.ok(RV, &["init"]);
        repo
    }

    fn run(&self, tool: &str, args: &[impl AsRef<OsStr>]) -> Output {
        Command::new(tool)
            .current_dir(&self.0)
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "History Test")
            .env("GIT_AUTHOR_EMAIL", "history@example.invalid")
            .env("GIT_COMMITTER_NAME", "History Test")
            .env("GIT_COMMITTER_EMAIL", "history@example.invalid")
            .output()
            .unwrap()
    }

    fn ok(&self, tool: &str, args: &[impl AsRef<OsStr> + std::fmt::Debug]) -> Vec<u8> {
        let out = self.run(tool, args);
        assert!(
            out.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn rejects(&self, args: &[&str]) {
        let out = self.run(RV, args);
        assert!(!out.status.success(), "rv {args:?} succeeded");
        assert!(
            out.stdout.is_empty(),
            "rv {args:?} printed output on failure"
        );
        assert!(
            out.stderr.starts_with(b"rv: "),
            "rv {args:?} did not report an error"
        );
    }

    fn commit(&self, path: &str, body: &[u8], message: &str) -> String {
        fs::write(self.0.join(path), body).unwrap();
        self.ok(RV, &["add", path]);
        String::from_utf8(self.ok(RV, &["commit", "-m", message]))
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

fn loose_object(dir: &Path, id: &str) -> PathBuf {
    dir.join("objects").join(&id[..2]).join(&id[2..])
}

#[test]
fn log_and_revision_selectors_match_first_parent_git_history() {
    let repo = Scratch::new();
    let root = repo.commit("first", b"root", "initial");
    repo.ok(RV, &["branch", "side"]);
    repo.ok("git", &["switch", "side"]);
    let side = repo.commit("side", b"second parent", "side commit");
    repo.ok("git", &["switch", "main"]);
    let heading = "Заголовок\nпродолжение\n\nОписание";
    let main = repo.commit("first", b"updated", heading);
    repo.ok("git", &["merge", "--no-ff", "-m", "merge side", "side"]);
    let tip = String::from_utf8(repo.ok("git", &["rev-parse", "HEAD"])).unwrap();
    let tip = tip.trim_end();

    assert_eq!(
        repo.ok(RV, &["log"]),
        format!("commit {tip}\nmerge side\ncommit {main}\n{heading}\ncommit {root}\ninitial\n")
            .as_bytes()
    );
    for args in [
        &["--oneline"][..],
        &["--oneline", "-n", "2"],
        &["--oneline", "side", "--max-count=2"],
        &["--oneline", "--max-count", "1", "refs/heads/main~"],
        &["--oneline", "--max-count=0"],
        &["--oneline", "--max-count=10000"],
        &["--oneline", &side],
    ] {
        let mut rv = vec!["log"];
        rv.extend(args);
        let mut git = vec!["-c", "core.abbrev=7", "log", "--first-parent"];
        git.extend(args);
        git.push("--");
        assert_eq!(repo.ok(RV, &rv), repo.ok("git", &git), "{args:?}");
    }
    let side_parent = format!("{side}~1");
    for rev in [
        "HEAD",
        "main",
        "refs/heads/main",
        &root,
        "HEAD~",
        "HEAD~2",
        "HEAD~0",
        &side_parent,
    ] {
        assert_eq!(
            repo.ok(RV, &["rev-parse", "--verify", rev]),
            repo.ok("git", &["rev-parse", "--verify", rev])
        );
    }

    repo.ok("git", &["switch", "--detach", &root]);
    assert_eq!(
        repo.ok(RV, &["log", "-n", "1"]),
        format!("commit {root}\ninitial\n").as_bytes()
    );
    assert_eq!(
        repo.ok(RV, &["rev-parse", "--verify", "HEAD"]),
        format!("{root}\n").as_bytes()
    );
    assert_eq!(
        repo.ok(RV, &["rev-parse", "--verify", "main"]),
        format!("{tip}\n").as_bytes()
    );
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn show_preserves_bytes_in_worktree_and_packed_bare_repositories() {
    let repo = Scratch::new();
    let path = "docs/чертёж:копия.bin";
    let old = b"\0\xff\r\noriginal\x01";
    let new = b"\0\xfe\x01";
    fs::create_dir(repo.0.join("docs")).unwrap();
    let first = repo.commit(path, old, "original");
    let raw = OsStr::from_bytes(b"-raw-\xff");
    fs::write(repo.0.join(raw), b"raw name").unwrap();
    repo.ok(RV, &[OsStr::new("add"), OsStr::new("--"), raw]);
    fs::write(repo.0.join("empty"), b"").unwrap();
    repo.ok(RV, &["add", "empty"]);
    repo.commit(path, new, "updated");
    fs::remove_file(repo.0.join(path)).unwrap();
    symlink("../missing", repo.0.join(path)).unwrap();
    let head = repo.0.join(".git/HEAD");
    let index = repo.0.join(".git/index");
    let head_before = fs::read(&head).unwrap();
    let index_before = fs::read(&index).unwrap();

    let tip_spec = format!("HEAD:{path}");
    let prior_spec = format!("HEAD~:{path}");
    let id_spec = format!("{first}:{path}");
    for (spec, expected) in [
        (&tip_spec, &new[..]),
        (&prior_spec, &old[..]),
        (&id_spec, &old[..]),
    ] {
        assert_eq!(repo.ok(RV, &["show", spec]), expected);
        assert_eq!(
            repo.ok(RV, &["show", spec]),
            repo.ok("git", &["show", spec])
        );
    }
    assert!(repo.ok(RV, &["show", "HEAD:empty"]).is_empty());
    assert_eq!(
        repo.ok(
            RV,
            &[OsStr::new("show"), OsStr::from_bytes(b"HEAD:-raw-\xff")]
        ),
        b"raw name"
    );
    assert_eq!(fs::read(head).unwrap(), head_before);
    assert_eq!(fs::read(index).unwrap(), index_before);
    assert_eq!(
        fs::read_link(repo.0.join(path)).unwrap(),
        PathBuf::from("../missing")
    );

    repo.ok(
        "git",
        &["clone", "--bare", "--no-local", ".", "archive.git"],
    );
    repo.ok("git", &["-C", "archive.git", "pack-refs", "--all"]);
    let bare_dir = repo.0.join("archive.git");
    assert!(bare_dir.join("packed-refs").is_file());
    assert!(!bare_dir.join("refs/heads/main").exists());
    assert!(!loose_object(&bare_dir, &first).exists());
    assert_eq!(
        repo.ok(RV, &["-C", "archive.git", "--bare", "log"]),
        repo.ok(RV, &["log"])
    );
    for spec in [&tip_spec, &prior_spec, &id_spec] {
        assert_eq!(
            repo.ok(RV, &["-C", "archive.git", "--bare", "show", spec]),
            repo.ok("git", &["-C", "archive.git", "show", spec])
        );
    }
    assert_eq!(
        repo.ok(
            RV,
            &["-C", "archive.git", "--bare", "log", "--oneline", "main"]
        ),
        repo.ok(
            "git",
            &[
                "-C",
                "archive.git",
                "-c",
                "core.abbrev=7",
                "log",
                "--first-parent",
                "--oneline",
                "main"
            ]
        )
    );
    assert_eq!(
        repo.ok(
            RV,
            &[
                "-C",
                "archive.git",
                "--bare",
                "rev-parse",
                "--verify",
                "refs/heads/main~"
            ]
        ),
        format!("{first}\n").as_bytes()
    );
    repo.ok("git", &["fsck", "--strict"]);
    repo.ok("git", &["-C", "archive.git", "fsck", "--strict"]);
}

#[test]
fn unborn_and_invalid_inputs_do_not_emit_partial_output() {
    let repo = Scratch::new();
    assert!(repo.ok(RV, &["log"]).is_empty());
    assert!(repo.ok(RV, &["log", "--oneline", "-n", "1"]).is_empty());
    repo.rejects(&["log", "HEAD"]);
    repo.rejects(&["rev-parse", "--verify", "HEAD"]);
    repo.rejects(&["show", "HEAD:file"]);

    fs::create_dir(repo.0.join("docs")).unwrap();
    let tip = repo.commit("docs/file", b"present", "valid");
    repo.ok("git", &["tag", "bookmark"]);
    let blob = String::from_utf8(repo.ok("git", &["rev-parse", "HEAD:docs/file"])).unwrap();
    let blob = blob.trim_end();
    for rev in [
        "",
        "HEAD^",
        "HEAD~1",
        "HEAD~1~0",
        "HEAD~+1",
        "HEAD~10001",
        "HEAD~18446744073709551616",
        "bookmark",
        "missing",
        "refs/tags/bookmark",
        "main..HEAD",
        &tip[..7],
        blob,
    ] {
        repo.rejects(&["log", rev]);
        repo.rejects(&["rev-parse", "--verify", rev]);
        repo.rejects(&["show", &format!("{rev}:docs/file")]);
    }
    for count in ["", "-1", "+1", "1.5", "10001", "18446744073709551616"] {
        repo.rejects(&["log", "-n", count]);
        repo.rejects(&["log", &format!("--max-count={count}")]);
    }
    repo.rejects(&["log", "-n"]);
    repo.rejects(&["log", "--all"]);
    repo.rejects(&["log", "HEAD", "main"]);
    repo.rejects(&["log", "-n", "0", "missing"]);
    repo.rejects(&["show", "HEAD"]);
    for path in [
        "",
        "docs",
        "docs/file/missing",
        "docs/missing",
        "/docs/file",
        "./docs/file",
        "docs//file",
        "docs/file/",
        "docs/../file",
        "docs/.GiT/config",
        "docs\\file",
        "docs/\tfile",
        &"x/".repeat(64),
        &"x".repeat(256),
    ] {
        repo.rejects(&["show", &format!("HEAD:{path}")]);
    }

    symlink("docs/file", repo.0.join("link")).unwrap();
    repo.ok("git", &["add", "link"]);
    repo.ok("git", &["commit", "-m", "unsupported tree mode"]);
    assert_eq!(repo.ok("git", &["show", "HEAD:link"]), b"docs/file");
    repo.rejects(&["show", "HEAD:link"]);
    assert_eq!(repo.ok(RV, &["show", "HEAD~:docs/file"]), b"present");
    repo.ok("git", &["fsck", "--strict"]);
}

#[test]
fn limits_avoid_reading_parent_and_show_avoids_reading_unrelated_objects() {
    let repo = Scratch::new();
    let root = repo.commit("unrelated", b"unrelated content", "root");
    let tip = repo.commit("wanted", b"wanted content", "tip");
    let git = repo.0.join(".git");
    let unrelated = String::from_utf8(repo.ok("git", &["rev-parse", "HEAD:unrelated"])).unwrap();
    let objects = [
        loose_object(&git, &root),
        loose_object(&git, unrelated.trim_end()),
    ];
    let saved = objects.each_ref().map(|path| fs::read(path).unwrap());
    for path in &objects {
        fs::remove_file(path).unwrap();
    }

    assert!(repo.ok(RV, &["log", "-n", "0"]).is_empty());
    assert_eq!(
        repo.ok(RV, &["log", "-n", "1"]),
        format!("commit {tip}\ntip\n").as_bytes()
    );
    assert_eq!(
        repo.ok(RV, &["log", "--max-count=1", "HEAD"]),
        format!("commit {tip}\ntip\n").as_bytes()
    );
    assert_eq!(repo.ok(RV, &["show", "HEAD:wanted"]), b"wanted content");
    repo.rejects(&["log"]);
    repo.rejects(&["log", "-n", "2"]);
    repo.rejects(&["show", "HEAD~:wanted"]);
    repo.rejects(&["show", "HEAD:unrelated"]);

    for (path, data) in objects.into_iter().zip(saved) {
        fs::write(path, data).unwrap();
    }
    repo.ok("git", &["fsck", "--strict"]);
}
