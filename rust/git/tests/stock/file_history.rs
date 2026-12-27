// SPDX-License-Identifier: MIT
//! File history against stock Git in private disposable repositories.
use super::*;
use rv_git::{
    prepare_commit_for_path, prepare_file_history, FileContent, FileHistory, FilePatch,
    PreparedFileHistory,
};
use std::os::unix::fs::DirBuilderExt;
use std::sync::atomic::{AtomicUsize, Ordering};

const TRACKED: &str = "док x/фреза *.txt";
const REGULAR: u32 = 0o100644;
const EXECUTABLE: u32 = 0o100755;

struct Fixture {
    root: PathBuf,
    work: PathBuf,
    bare: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir();
        let root = loop {
            let index = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("rv-file-history-{}-{index}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("Cannot create fixture: {error}"),
            }
        };
        let work = root.join("source");
        let bare = root.join("repo.git");
        fs::create_dir(&work).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&bare).unwrap();
        git(
            &bare,
            &[
                "init",
                "--bare",
                "--initial-branch=main",
                "--object-format=sha1",
            ],
        );
        fs::write(bare.join("config"), CFG).unwrap();
        fs::write(bare.join(".rv-forge-registration"), MARKER).unwrap();
        git(
            &work,
            &["init", "--initial-branch=main", "--object-format=sha1"],
        );
        git(&work, &["config", "user.name", "File History QA"]);
        git(&work, &["config", "user.email", "fixture@example.invalid"]);
        Self { root, work, bare }
    }

    fn write(&self, path: &str, data: impl AsRef<[u8]>) {
        let path = self.work.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn commit(&self, message: &str) -> String {
        git(&self.work, &["add", "-A"]);
        git(&self.work, &["commit", "-qm", message]);
        self.revision("HEAD")
    }

    fn revision(&self, revision: &str) -> String {
        git(&self.work, &["rev-parse", revision])
            .trim_end()
            .to_owned()
    }

    fn publish(&self, branches: &[&str]) {
        let mut args = vec!["push", "-q", self.bare.to_str().unwrap()];
        args.extend_from_slice(branches);
        git(&self.work, &args);
    }

    fn fsck(&self) {
        git(&self.bare, &["fsck", "--strict", "--full"]);
    }

    fn open(&self) -> File {
        File::open(&self.bare).unwrap()
    }

    fn prepare(
        &self,
        tip: &str,
        path: &str,
        revision: Option<&str>,
    ) -> Result<PreparedFileHistory, ReadError> {
        prepare_file_history(self.open(), MARKER, "main", tip, path, revision, until())
    }

    fn history(&self, tip: &str, path: &str, revision: Option<&str>) -> FileHistory {
        self.prepare(tip, path, revision)
            .unwrap()
            .finish(self.open(), MARKER, until(), || true)
            .unwrap()
    }

    fn loose_object(&self, id: &str) -> PathBuf {
        self.bare.join("objects").join(&id[..2]).join(&id[2..])
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn until() -> Instant {
    Instant::now() + Duration::from_secs(4)
}

#[test]
fn file_history_matches_stock_git_in_loose_and_packed_repositories() {
    let repo = Fixture::new();
    repo.write("a-first.txt", "first path, different content\n");
    repo.write(TRACKED, "first version\n");
    let root = repo.commit("Корневой коммит");
    repo.write("док x/фреза 1.txt", "glob would match this file\n");
    let unchanged = repo.commit("Unrelated edit");
    fs::set_permissions(repo.work.join(TRACKED), Permissions::from_mode(0o755)).unwrap();
    let mode = repo.commit("Become executable");
    fs::remove_file(repo.work.join(TRACKED)).unwrap();
    repo.write(&format!("{TRACKED}/nested"), "file became a directory\n");
    let removed = repo.commit("Delete the file");
    fs::remove_dir_all(repo.work.join(TRACKED)).unwrap();
    repo.write(
        TRACKED,
        format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 100\n",
            "a".repeat(64),
        ),
    );
    let lfs = repo.commit("Restore an LFS pointer");
    repo.write(TRACKED, [0, 1, 2, 255]);
    let binary = repo.commit("Binary replacement");
    git(&repo.work, &["mv", "--", TRACKED, "renamed.txt"]);
    let tip = repo.commit("Rename outside the selected path");
    repo.publish(&["main"]);
    let loose_tip = repo.loose_object(&tip);
    assert!(loose_tip.is_file());

    for packed in [false, true] {
        if packed {
            let prepared = repo.prepare(&tip, TRACKED, Some(&mode)).unwrap();
            git(&repo.bare, &["gc", "--prune=now"]);
            assert!(!loose_tip.exists() && repo.bare.join("packed-refs").is_file());
            assert_eq!(
                prepared.finish(repo.open(), MARKER, until(), || true),
                Err(ReadError::Stale)
            );
        }

        let actual = repo.history(&tip, TRACKED, None);
        assert!(!actual.at_tip);
        assert!(repo.history(&tip, "renamed.txt", None).at_tip);
        assert!(!actual.limited && actual.snapshot.is_none());
        let oracle = git(
            &repo.bare,
            &[
                "--literal-pathspecs",
                "log",
                "--first-parent",
                "--no-renames",
                "--format=%H",
                "main",
                "--",
                TRACKED,
            ],
        );
        let actual_oids: Vec<_> = actual
            .entries
            .iter()
            .map(|entry| entry.oid.as_str())
            .collect();
        assert_eq!(actual_oids, oracle.lines().collect::<Vec<_>>());
        assert_eq!(actual_oids, [&tip, &binary, &lfs, &removed, &mode, &root]);
        let modes: Vec<_> = actual
            .entries
            .iter()
            .map(|entry| (entry.before, entry.after))
            .collect();
        assert_eq!(
            modes,
            [
                (Some(REGULAR), None),
                (Some(REGULAR), Some(REGULAR)),
                (None, Some(REGULAR)),
                (Some(EXECUTABLE), None),
                (Some(REGULAR), Some(EXECUTABLE)),
                (None, Some(REGULAR)),
            ],
        );
        assert_eq!(actual.entries.last().unwrap().subject, "Корневой коммит");
        for absent in [&removed, &tip] {
            assert!(repo.history(&tip, TRACKED, Some(absent)).snapshot.is_none());
        }
        let renamed = repo.history(&tip, "renamed.txt", None);
        assert_eq!(renamed.entries.len(), 1);
        assert_eq!(renamed.entries[0].oid, tip);
        assert_eq!(
            (renamed.entries[0].before, renamed.entries[0].after),
            (None, Some(REGULAR))
        );
        assert_eq!(
            repo.history(&tip, TRACKED, Some(&lfs))
                .snapshot
                .unwrap()
                .content,
            FileContent::Lfs
        );
        assert_eq!(
            repo.history(&tip, TRACKED, Some(&binary))
                .snapshot
                .unwrap()
                .content,
            FileContent::Binary
        );
        for (oid, mode) in [(&unchanged, REGULAR), (&mode, EXECUTABLE)] {
            let snapshot = repo.history(&tip, TRACKED, Some(oid)).snapshot.unwrap();
            assert_eq!((&snapshot.oid, snapshot.mode), (oid, mode));
            assert_eq!(
                snapshot.content,
                FileContent::Text(git(&repo.bare, &["show", &format!("{oid}:{TRACKED}")])),
            );
        }
        assert!(repo.history(&tip, "missing.txt", None).entries.is_empty());
        repo.fsck();
    }

    let selection =
        prepare_commit_for_path(repo.open(), MARKER, "main", &tip, &root, TRACKED, until())
            .unwrap()
            .finish(repo.open(), MARKER, until(), || true)
            .unwrap();
    assert_eq!(
        selection
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>(),
        ["a-first.txt", TRACKED]
    );
    assert!(
        matches!(selection.patch, Some(FilePatch::Text { before, after })
        if before.is_empty() && after == "first version\n")
    );
    for path in ["missing.txt", "док x/фреза 1.txt", "../invalid"] {
        assert!(matches!(
            prepare_commit_for_path(repo.open(), MARKER, "main", &tip, &root, path, until()),
            Err(ReadError::Invalid)
        ));
    }
}

#[test]
fn file_history_enforces_the_window_branch_pin_and_final_authorization() {
    let repo = Fixture::new();
    repo.write(TRACKED, "outside window\n");
    let older = repo.commit("Older");
    git(&repo.work, &["switch", "-qc", "feature/foreign"]);
    repo.write("second-parent.txt", "only the second parent added this\n");
    let foreign = repo.commit("Second parent");
    git(&repo.work, &["switch", "-q", "main"]);
    repo.write(TRACKED, "oldest visible version\n");
    let oldest = repo.commit("Oldest visible change");
    git(
        &repo.work,
        &[
            "merge",
            "-q",
            "--no-ff",
            "-m",
            "Merge side branch",
            "feature/foreign",
        ],
    );
    for _ in 0..18 {
        git(&repo.work, &["commit", "--allow-empty", "-qm", "Unchanged"]);
    }
    let tip = repo.revision("HEAD");
    assert_eq!(oldest, repo.revision("HEAD~19"));
    repo.publish(&["main", "feature/foreign"]);

    let actual = repo.history(&tip, TRACKED, Some(&oldest));
    assert!(actual.at_tip);
    assert!(actual.limited);
    assert_eq!(actual.entries.len(), 1);
    assert_eq!(actual.entries[0].oid, oldest);
    assert_eq!(
        (actual.entries[0].before, actual.entries[0].after),
        (Some(REGULAR), Some(REGULAR))
    );
    assert_eq!(
        actual.snapshot.unwrap().content,
        FileContent::Text("oldest visible version\n".into())
    );
    let side = repo.history(&tip, "second-parent.txt", None);
    assert_eq!(side.entries.len(), 1);
    assert_eq!(side.entries[0].subject, "Merge side branch");
    let alternate = prepare_file_history(
        repo.open(),
        MARKER,
        "feature/foreign",
        &foreign,
        TRACKED,
        Some(&older),
        until(),
    )
    .unwrap()
    .finish(repo.open(), MARKER, until(), || true)
    .unwrap();
    assert!(!alternate.limited);
    assert_eq!(
        alternate.snapshot.unwrap().content,
        FileContent::Text("outside window\n".into())
    );

    for invalid in [&older, &foreign, &"f".repeat(40), &"0".repeat(40), "HEAD"] {
        assert!(matches!(
            repo.prepare(&tip, TRACKED, Some(invalid)),
            Err(ReadError::Invalid)
        ));
    }
    for invalid in [
        "",
        "/root",
        "dir//x",
        "dir/x/",
        "../x",
        ".git/x",
        "dir\\x",
        "bad\u{202e}name",
    ] {
        assert!(matches!(
            repo.prepare(&tip, invalid, None),
            Err(ReadError::Invalid)
        ));
    }
    assert!(matches!(
        repo.prepare(&oldest, TRACKED, None),
        Err(ReadError::Stale)
    ));
    assert!(matches!(
        prepare_file_history(repo.open(), MARKER, "missing", &tip, TRACKED, None, until()),
        Err(ReadError::Stale)
    ));

    let prepare = || repo.prepare(&tip, TRACKED, Some(&oldest)).unwrap();
    assert_eq!(
        prepare().finish(repo.open(), MARKER, until(), || false),
        Err(ReadError::Denied)
    );
    assert_eq!(
        prepare().finish(repo.open(), b"another", until(), || true),
        Err(ReadError::Denied)
    );
    assert_eq!(
        prepare().finish(repo.open(), MARKER, Instant::now(), || true),
        Err(ReadError::Unavailable)
    );
    let other = Fixture::new();
    assert_eq!(
        prepare().finish(other.open(), MARKER, until(), || true),
        Err(ReadError::Denied)
    );
    let pending = prepare();
    git(
        &repo.bare,
        &["update-ref", "refs/heads/main", &oldest, &tip],
    );
    assert_eq!(
        pending.finish(repo.open(), MARKER, until(), || true),
        Err(ReadError::Stale)
    );
    repo.fsck();
}

#[test]
fn file_history_listing_reads_no_blobs_or_unselected_subtrees() {
    let repo = Fixture::new();
    repo.write(TRACKED, vec![b'x'; 128 * 1024 + 1]);
    repo.write("unrelated/doc", "not part of the file history\n");
    let tip = repo.commit("Preview exceeds limit");
    repo.publish(&["main"]);
    assert_eq!(
        repo.history(&tip, TRACKED, Some(&tip))
            .snapshot
            .unwrap()
            .content,
        FileContent::Limited
    );

    let deleted = [format!("main:{TRACKED}"), "main:unrelated".to_owned()].map(|spec| {
        let oid = git(&repo.bare, &["rev-parse", &spec]);
        let path = repo.loose_object(oid.trim_end());
        let contents = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        (path, contents)
    });
    let report = repo.history(&tip, TRACKED, None);
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].oid, tip);
    assert!(matches!(
        repo.prepare(&tip, TRACKED, Some(&tip)),
        Err(ReadError::Unavailable)
    ));
    assert!(matches!(
        repo.prepare(&tip, "unrelated/doc", None),
        Err(ReadError::Unavailable)
    ));
    for (path, contents) in deleted {
        fs::write(path, contents).unwrap();
    }
    repo.fsck();
}
