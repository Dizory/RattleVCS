// SPDX-License-Identifier: MIT
//! Compare pinned, advertised branches against stock Git in synthetic repos.
use super::*;
use rv_git::{
    BranchComparison, BranchPin,
    CompareMode::{self, Changes, Tips},
    FilePatch, MergeBase, PreparedComparison, prepare_comparison,
};

struct Fixture {
    dir: PathBuf,
    repo: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let dir = dirs::scratch("branch-compare");
        let (repo, _, _) = ordinary_fixture(&dir);
        Self { dir, repo }
    }
    fn work(&self, args: &[&str]) -> String {
        git(&self.dir.join("source"), args).trim().to_owned()
    }
    fn push(&self, revision: &str, branch: &str) {
        self.work(&[
            "push",
            "-q",
            self.repo.to_str().unwrap(),
            &format!("{revision}:refs/heads/{branch}"),
        ]);
    }
    fn id(&self, name: &str) -> String {
        git(&self.repo, &["rev-parse", name]).trim().to_owned()
    }
    fn prepare(
        &self,
        base: &str,
        head: &str,
        mode: CompareMode,
        file: Option<usize>,
    ) -> Result<PreparedComparison, ReadError> {
        prepare_comparison(
            File::open(&self.repo).unwrap(),
            MARKER,
            BranchPin {
                name: base,
                tip: &self.id(base),
            },
            BranchPin {
                name: head,
                tip: &self.id(head),
            },
            mode,
            file,
            Instant::now() + Duration::from_secs(5),
        )
    }
    fn finish(&self, p: PreparedComparison, allowed: bool) -> Result<BranchComparison, ReadError> {
        p.finish(
            File::open(&self.repo).unwrap(),
            MARKER,
            Instant::now() + Duration::from_secs(5),
            || allowed,
        )
    }
    fn compare(&self, base: &str, head: &str, mode: CompareMode) -> BranchComparison {
        let data = self
            .finish(self.prepare(base, head, mode, None).unwrap(), true)
            .unwrap();
        let range = format!("{base}...{head}");
        let counts = git(&self.repo, &["rev-list", "--left-right", "--count", &range]);
        assert_eq!(counts.trim(), format!("{}\t{}", data.behind, data.ahead));
        if let MergeBase::Unique(id) = &data.merge_base {
            assert_eq!(
                git(&self.repo, &["merge-base", "--all", base, head]).trim(),
                id
            );
        }
        if let Some(files) = &data.files {
            let range = if mode == Changes {
                range
            } else {
                format!("{base}..{head}")
            };
            let raw = git(
                &self.repo,
                &["diff", "--name-only", "--no-renames", "-z", &range],
            );
            let mut paths: Vec<_> = raw.split_terminator('\0').collect();
            paths.sort_unstable();
            assert_eq!(
                files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
                paths
            );
        }
        data
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[test]
fn reviewed_pair_survives_fast_forward_and_later_commits_but_not_lost_reachability() {
    let f = Fixture::new();
    let base = f.id("archive");
    let reviewed = f.id("main~1");
    let later = f.id("main");
    let prepare = |target, source, mode, file| {
        rv_git::prepare_pull_review(
            File::open(&f.repo).unwrap(),
            MARKER,
            BranchPin {
                name: target,
                tip: &base,
            },
            BranchPin {
                name: source,
                tip: &reviewed,
            },
            mode,
            file,
            Instant::now() + Duration::from_secs(5),
        )
    };
    // Both sides of a merged request remain visible on the target alone.
    let report = || prepare("main", "main", Changes, None).unwrap();
    let data = f.finish(report(), true).unwrap();
    assert!(!data.head_current);
    assert_eq!((data.ahead, data.behind), (1, 0));
    assert_eq!(data.commits[0].oid, reviewed);
    assert!(!data.commits[0].linkable);
    let files = data.files.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "док/фреза.txt");
    assert!(
        matches!(data.patch,Some(FilePatch::Text{before,after}) if before.starts_with("первая") && after.starts_with("вторая"))
    );
    assert!(matches!(f.finish(report(), false), Err(ReadError::Denied)));
    assert!(matches!(
        prepare("main", "main", Changes, Some(1)),
        Err(ReadError::Invalid)
    ));
    assert!(matches!(
        prepare("main", "main", Tips, None),
        Err(ReadError::Invalid)
    ));
    // 'main' loaded this object already, but it does not belong to 'archive'.
    assert!(matches!(
        prepare("main", "archive", Changes, None),
        Err(ReadError::Stale)
    ));
    assert!(matches!(
        prepare("missing", "main", Changes, None),
        Err(ReadError::Stale)
    ));
    let prepared = report();
    git(
        &f.repo,
        &["update-ref", "refs/heads/main", &reviewed, &later],
    );
    assert!(matches!(f.finish(prepared, true), Err(ReadError::Stale)));
    let history = f
        .finish(
            prepare("archive", "main", CompareMode::History, None).unwrap(),
            true,
        )
        .unwrap();
    assert!(
        history.head_current
            && history.commits[0].linkable
            && history.files.is_none()
            && history.patch.is_none()
    );
    git(
        &f.repo,
        &["update-ref", "refs/heads/main", &base, &reviewed],
    );
    assert!(matches!(
        prepare("main", "main", Changes, None),
        Err(ReadError::Stale)
    ));
}

#[test]
fn branch_review_uses_the_fork_point_and_only_the_selected_blobs() {
    let f = Fixture::new();
    let dir = f.dir.join("source");
    f.work(&["switch", "-qc", "review/cam", "main~1"]);
    fs::write(dir.join("a.txt"), "head only\n").unwrap();
    fs::remove_file(dir.join("bin")).unwrap();
    fs::write(dir.join("док/фреза.txt"), "третья\n").unwrap();
    f.work(&["add", "-A"]);
    f.work(&["commit", "-qm", "Review <only>"]);
    f.push("HEAD", "review/cam");
    let change = f.compare("main", "review/cam", Changes);
    assert_eq!((change.ahead, change.behind), (1, 1));
    assert_eq!(change.commits[0].subject, "Review <only>");
    assert!(change.commits[0].linkable);
    let files = change.files.unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].before, None);
    assert_eq!(files[1].after, None);
    assert!(
        matches!(change.patch, Some(FilePatch::Text{before,after}) if before.is_empty() && after=="head only\n")
    );
    let deleted = f
        .finish(
            f.prepare("main", "review/cam", Changes, Some(1)).unwrap(),
            true,
        )
        .unwrap();
    assert!(matches!(deleted.patch, Some(FilePatch::Binary)));
    let changed = f
        .finish(
            f.prepare("main", "review/cam", Changes, Some(2)).unwrap(),
            true,
        )
        .unwrap();
    assert!(
        matches!(changed.patch, Some(FilePatch::Text {before,after}) if before.starts_with("вторая") && after=="третья\n")
    );
    assert!(matches!(
        f.prepare("main", "review/cam", Changes, Some(3)),
        Err(ReadError::Invalid)
    ));
    assert_eq!(
        f.compare("main", "review/cam", Tips).files.unwrap().len(),
        5
    );
    assert_eq!(
        f.compare("review/cam", "main", Changes)
            .files
            .unwrap()
            .len(),
        2
    );
    // A missing unselected loose blob must not affect other patches.
    let oid = f.id("review/cam:док/фреза.txt");
    let blob = f.repo.join("objects").join(&oid[..2]).join(&oid[2..]);
    fs::remove_file(blob).unwrap();
    assert!(f.prepare("main", "review/cam", Changes, Some(0)).is_ok());
    assert!(matches!(
        f.prepare("main", "review/cam", Changes, Some(2)),
        Err(ReadError::Unavailable)
    ));
    // The PR status reads commit ancestry even if a changed tree is unavailable.
    let tree = f.id("review/cam^{tree}");
    fs::remove_file(f.repo.join("objects").join(&tree[..2]).join(&tree[2..])).unwrap();
    let p = f
        .prepare("main", "review/cam", CompareMode::History, None)
        .unwrap();
    let summary = f.finish(p, true).unwrap();
    assert!(summary.ahead > 0 && summary.behind > 0);
    assert!(summary.files.is_none() && summary.patch.is_none());
    assert!(matches!(
        f.prepare("main", "review/cam", CompareMode::History, Some(0)),
        Err(ReadError::Invalid)
    ));
}

#[test]
fn all_parents_and_multiple_best_bases_match_git() {
    let f = Fixture::new();
    let make = |parents: &[&str], label: &str| {
        let mut args = vec!["commit-tree", "HEAD^{tree}", "-m", label];
        for &p in parents {
            args.extend(["-p", p]);
        }
        f.work(&args)
    };
    let a = make(&["HEAD~1"], "left");
    let b = make(&["HEAD~1"], "right");
    let x = make(&[&a, &b], "join");
    let y = make(&[&b, &a], "other join");
    let orphan = make(&[], "root");
    for (id, name) in [
        (&a, "left"),
        (&b, "right"),
        (&x, "one"),
        (&y, "two"),
        (&orphan, "orphan"),
    ] {
        f.push(id, name);
    }
    let second = f.compare("right", "one", Changes);
    assert_eq!(second.merge_base, MergeBase::Unique(b));
    assert_eq!((second.ahead, second.behind), (2, 0));
    assert_eq!(second.commits.len(), 2);
    let first = f.compare("left", "one", Changes);
    assert_eq!(first.commits[0].oid, x);
    assert!(first.commits[0].linkable && !first.commits[1].linkable);
    let ambiguous = f.compare("one", "two", Changes);
    assert_eq!(
        git(&f.repo, &["merge-base", "--all", "one", "two"])
            .lines()
            .count(),
        2
    );
    assert_eq!(ambiguous.merge_base, MergeBase::Ambiguous);
    assert!(ambiguous.files.is_none() && ambiguous.patch.is_none());
    assert!(f.compare("one", "two", Tips).files.unwrap().is_empty());
    let unrelated = f.compare("orphan", "archive", Changes);
    assert_eq!(unrelated.merge_base, MergeBase::Unrelated);
    assert!(unrelated.files.is_none());
    assert!(matches!(
        f.prepare("orphan", "archive", Changes, Some(0)),
        Err(ReadError::Invalid)
    ));
    assert!(
        !f.compare("orphan", "archive", Tips)
            .files
            .unwrap()
            .is_empty()
    );
}

#[test]
fn branch_comparison_distinguishes_empty_behind_and_stale() {
    let f = Fixture::new();
    for (base, head) in [("main", "main"), ("archive", "feature/cam")] {
        let r = f.compare(base, head, Changes);
        assert!(r.files.unwrap().is_empty() && r.ahead == 0 && r.behind == 0);
        assert!(matches!(
            f.prepare(base, head, Changes, Some(0)),
            Err(ReadError::Invalid)
        ));
    }
    let behind = f.compare("main", "archive", Changes);
    assert_eq!((behind.ahead, behind.behind), (0, 2));
    assert!(behind.files.unwrap().is_empty());
    assert!(!f.compare("main", "archive", Tips).files.unwrap().is_empty());
    let prepare = || f.prepare("archive", "main", Changes, None).unwrap();
    assert!(matches!(f.finish(prepare(), false), Err(ReadError::Denied)));
    let base = f.id("archive");
    let head = f.id("main");
    let middle = f.id("main~1");
    for (name, old) in [("archive", &base), ("main", &head)] {
        let p = prepare();
        let branch = format!("refs/heads/{name}");
        git(&f.repo, &["update-ref", &branch, &middle, old]);
        assert!(matches!(f.finish(p, true), Err(ReadError::Stale)));
        assert!(matches!(
            prepare_comparison(
                File::open(&f.repo).unwrap(),
                MARKER,
                BranchPin {
                    name: "archive",
                    tip: &base
                },
                BranchPin {
                    name: "main",
                    tip: &head
                },
                Changes,
                None,
                Instant::now() + Duration::from_secs(4)
            ),
            Err(ReadError::Stale)
        ));
        git(&f.repo, &["update-ref", &branch, old, &middle]);
    }
}
