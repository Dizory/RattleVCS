// SPDX-License-Identifier: MIT
//! Real Git fixtures with loose and packed objects, never a user's repo.
use super::*;
use rv_git::{prepare_commit, CommitReport, FilePatch, PreparedCommit};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rv-commit-review.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn read(
    root: &Path,
    branch: &str,
    tip: &str,
    oid: &str,
    file: Option<usize>,
) -> Result<PreparedCommit, ReadError> {
    prepare_commit(
        File::open(root).unwrap(),
        MARKER,
        branch,
        tip,
        oid,
        file,
        Instant::now() + Duration::from_secs(4),
    )
}
fn finish(repo: &Path, p: PreparedCommit) -> CommitReport {
    p.finish(
        File::open(repo).unwrap(),
        MARKER,
        Instant::now() + Duration::from_secs(4),
        || true,
    )
    .unwrap()
}

#[test]
fn pinned_first_parent_review() {
    let dir = Scratch::new();
    let (repo, tip, root) = ordinary_fixture(&dir.0);
    let middle = git(&repo, &["rev-parse", "main~1"]).trim().to_owned();
    for oid in [&tip, &middle, &root] {
        let data = finish(&repo, read(&repo, "main", &tip, oid, None).unwrap());
        let oracle = git(
            &repo,
            &[
                "diff-tree",
                "--root",
                "--no-renames",
                "-r",
                "--no-commit-id",
                "-z",
                "--name-only",
                oid,
            ],
        );
        let actual: Vec<_> = data.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(actual, oracle.split_terminator('\0').collect::<Vec<_>>());
        assert_eq!(
            data.subject,
            git(&repo, &["log", "-1", "--format=%s", oid]).trim()
        );
        assert!(!data.merge);
        assert_eq!(data.parent_visible, oid != &root);
        assert!(matches!(
            read(&repo, "main", &tip, oid, Some(actual.len())),
            Err(ReadError::Invalid)
        ));
    }
    let middle = finish(&repo, read(&repo, "main", &tip, &middle, Some(0)).unwrap());
    assert_eq!(middle.parent.as_deref(), Some(root.as_str()));
    assert_eq!(middle.files[0].path, "док/фреза.txt");
    let Some(FilePatch::Text { before, after }) = middle.patch else {
        panic!()
    };
    assert_eq!(before, git(&repo, &["show", "main~2:док/фреза.txt"]));
    assert_eq!(after, git(&repo, &["show", "main~1:док/фреза.txt"]));
    let initial = finish(
        &repo,
        read(&repo, "feature/cam", &root, &root, None).unwrap(),
    );
    assert!(initial.parent.is_none());
    assert!(initial.files.iter().all(|f| f.before.is_none()));
    assert!(matches!(initial.patch, Some(FilePatch::Binary)));
    let data = finish(&repo, read(&repo, "main", &tip, &tip, None).unwrap());
    assert!(
        matches!(data.patch,Some(FilePatch::Text{before,after}) if before.is_empty() && after==edge_file('l'))
    );
    assert!(matches!(
        read(&repo, "archive", &root, &tip, None),
        Err(ReadError::Invalid)
    ));
    assert!(matches!(
        read(&repo, "main", &root, &root, None),
        Err(ReadError::Stale)
    ));
    assert!(matches!(
        read(&repo, "missing", &tip, &tip, None),
        Err(ReadError::Stale)
    ));
    assert!(matches!(
        read(&repo, "main", &tip, "HEAD", None),
        Err(ReadError::Invalid)
    ));
    let prepare = || read(&repo, "main", &tip, &tip, None).unwrap();
    let until = Instant::now() + Duration::from_secs(4);
    assert!(matches!(
        prepare().finish(File::open(&repo).unwrap(), MARKER, until, || false),
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        prepare().finish(File::open(&repo).unwrap(), b"different", until, || true),
        Err(ReadError::Denied)
    ));
    let prepared = prepare();
    git(&repo, &["update-ref", "refs/heads/main", &root, &tip]);
    assert!(matches!(
        prepared.finish(File::open(&repo).unwrap(), MARKER, until, || true),
        Err(ReadError::Stale)
    ));
    git(&repo, &["fsck", "--strict", "--full"]);
}

#[test]
fn mode_deletion_lfs_merge_and_history_boundary() {
    let dir = Scratch::new();
    let (repo, old, _) = ordinary_fixture(&dir.0);
    let work = dir.0.join("source");
    git(&work, &["switch", "-qc", "feature/file"]);
    fs::write(
        work.join("a.dat"),
        format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 100\n",
            "a".repeat(64)
        ),
    )
    .unwrap();
    fs::remove_file(work.join("bin")).unwrap();
    fs::set_permissions(work.join("loose.txt"), Permissions::from_mode(0o755)).unwrap();
    git(&work, &["add", "-A"]);
    git(&work, &["commit", "-qm", "Feature"]);
    let second = git(&work, &["rev-parse", "HEAD"]).trim().to_owned();
    git(&work, &["switch", "-q", "main"]);
    git(
        &work,
        &[
            "merge",
            "-q",
            "--no-ff",
            "-m",
            "Merge <test>",
            "feature/file",
        ],
    );
    let merge = git(&work, &["rev-parse", "HEAD"]).trim().to_owned();
    let push = || {
        git(&work, &["push", "-q", repo.to_str().unwrap(), "main"]);
    };
    push();
    let compare = |n| finish(&repo, read(&repo, "main", &merge, &merge, Some(n)).unwrap());
    let data = compare(0);
    assert!(data.merge);
    assert_eq!(data.subject, "Merge <test>");
    assert_eq!(data.parent, Some(old));
    assert!(matches!(data.patch, Some(FilePatch::Lfs)));
    assert_eq!(data.files.len(), 3);
    assert_eq!(data.files[1].after, None);
    assert!(matches!(compare(1).patch, Some(FilePatch::Binary)));
    assert_eq!(data.files[2].before, Some(0o100644));
    assert_eq!(data.files[2].after, Some(0o100755));
    assert!(matches!(compare(2).patch, Some(FilePatch::ModeOnly)));
    assert!(matches!(
        read(&repo, "main", &merge, &second, None),
        Err(ReadError::Invalid)
    ));
    for _ in 0..20 {
        git(&work, &["commit", "--allow-empty", "-qm", "Empty"]);
    }
    push();
    let tip = git(&repo, &["rev-parse", "main"]).trim().to_owned();
    let last = git(&repo, &["rev-parse", "main~19"]).trim().to_owned();
    let data = finish(&repo, read(&repo, "main", &tip, &last, None).unwrap());
    assert!(data.files.is_empty() && data.patch.is_none() && !data.parent_visible);
    assert!(matches!(
        read(&repo, "main", &tip, &merge, None),
        Err(ReadError::Invalid)
    ));
    assert!(matches!(
        read(&repo, "main", &tip, &tip, Some(0)),
        Err(ReadError::Invalid)
    ));
    git(&repo, &["fsck", "--strict", "--full"]);
}
