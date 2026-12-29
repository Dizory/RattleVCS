// SPDX-License-Identifier: MIT
//! Compare pinned, advertised branches against stock Git in synthetic repos.
use super::*;
use rv_git::{
    prepare_comparison, BranchComparison, BranchPin,
    CompareMode::{self, Changes, Tips},
    FilePatch, MergeBase, PreparedComparison,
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
            let range = if matches!(mode, Changes | CompareMode::ChangesWithMerge) {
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
fn converged_review_has_no_changes_and_still_needs_both_witnesses() {
    let f = Fixture::new();
    let reviewed = f.id("main~1");
    f.push(&reviewed, "topic");
    let prepare = |target, source| {
        rv_git::prepare_pull_review(
            File::open(&f.repo).unwrap(),
            MARKER,
            BranchPin {
                name: target,
                tip: &reviewed,
            },
            BranchPin {
                name: source,
                tip: &reviewed,
            },
            Changes,
            None,
            Instant::now() + Duration::from_secs(5),
        )
    };
    let data = f.finish(prepare("main", "topic").unwrap(), true).unwrap();
    assert_eq!((data.ahead, data.behind), (0, 0));
    assert!(data.files.unwrap().is_empty());
    assert!(matches!(prepare("archive", "topic"), Err(ReadError::Stale)));
    assert!(matches!(prepare("main", "archive"), Err(ReadError::Stale)));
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
    assert!(!f
        .compare("orphan", "archive", Tips)
        .files
        .unwrap()
        .is_empty());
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

#[test]
fn three_way_preview_matches_git_for_loose_and_packed_tips_without_writing() {
    use rv_git::MergePreview;
    let f = Fixture::new();
    let w = f.dir.join("source");
    fs::create_dir(w.join("foo")).unwrap();
    fs::write(w.join("foo/f"), "a\r\nb\r\nc").unwrap();
    fs::write(w.join("foo.ext"), "base\n").unwrap();
    fs::write(w.join("script"), "echo start\n").unwrap();
    fs::write(w.join("before"), "moved\n").unwrap();
    f.work(&["add", "-A"]);
    f.work(&["commit", "-qm", "Common"]);
    f.work(&["branch", "topic"]);
    fs::write(w.join("foo/f"), "A\r\nb\r\nc").unwrap();
    fs::rename(w.join("before"), w.join("after")).unwrap();
    f.work(&["add", "-A"]);
    fs::set_permissions(w.join("script"), Permissions::from_mode(0o755)).unwrap();
    f.work(&["add", "script"]);
    f.work(&["commit", "-qm", "Base"]);
    f.push("main", "main");
    f.work(&["switch", "-q", "topic"]);
    fs::write(w.join("foo/f"), "a\r\nb\r\nC").unwrap();
    fs::write(w.join("before"), "edited after move\n").unwrap();
    fs::write(w.join("script"), "echo changed\n").unwrap();
    fs::write(w.join("док/ещё"), "добавлено\n").unwrap();
    f.work(&["add", "-A"]);
    f.work(&["commit", "-qm", "Topic"]);
    f.push("topic", "review/topic");
    let oracle = f.work(&["merge-tree", "--write-tree", "main", "topic"]);
    assert_eq!(
        f.work(&["show", &format!("{oracle}:after")]),
        "edited after move"
    );
    for packed in [false, true] {
        // The ordinary owner allows flat packed refs and nested loose refs.
        if packed {
            git(&f.repo, &["-c", "gc.packRefs=false", "gc", "--prune=now"]);
        }
        let count = git(&f.repo, &["count-objects", "-v"]);
        let refs = git(&f.repo, &["show-ref"]);
        for (a, b) in [("main", "review/topic"), ("review/topic", "main")] {
            let comparison = f.compare(a, b, CompareMode::MergePreview);
            assert_eq!(
                comparison.merge,
                Some(MergePreview::Clean {
                    tree: oracle.clone()
                })
            );
            let stale = f.prepare(a, b, CompareMode::MergePreview, None).unwrap();
            assert!(matches!(f.finish(stale, false), Err(ReadError::Denied)));
        }
        assert_eq!(git(&f.repo, &["count-objects", "-v"]), count);
        assert_eq!(git(&f.repo, &["show-ref"]), refs);
    }
    // An override outside the reviewed trees must never be silently ignored.
    let info = f.repo.join("info");
    fs::create_dir_all(&info).unwrap();
    let attrs = info.join("attributes");
    assert!(!attrs.exists());
    fs::write(&attrs, b"* -merge\n").unwrap();
    assert!(
        matches!(f.compare("main","review/topic",CompareMode::ChangesWithMerge).merge,
        Some(MergePreview::Limited(c)) if c.reason == rv_git::MergeReason::Attributes)
    );
    fs::remove_file(attrs).unwrap();
    // A corrupt loose shadow of a packed blob must never pick the pack.
    let oid = f.id("main:foo/f");
    let path = f.repo.join("objects").join(&oid[..2]);
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join(&oid[2..]), b"not an object").unwrap();
    assert_eq!(
        f.compare("main", "review/topic", CompareMode::MergePreview)
            .merge,
        Some(MergePreview::Unsupported)
    );
}

#[test]
fn three_way_conflicts_have_paths_and_never_promote_history_only_reads() {
    use rv_git::{MergePreview, MergeReason};
    let f = Fixture::new();
    let w = f.dir.join("source");
    f.work(&["branch", "topic"]);
    for side in ["main", "topic"] {
        f.work(&["switch", "-q", side]);
        fs::write(w.join("bin"), [0, side.as_bytes()[0]]).unwrap();
        fs::write(w.join("both"), side).unwrap();
        fs::write(w.join("док/фреза.txt"), side).unwrap();
        if side == "main" {
            fs::remove_file(w.join("loose.txt")).unwrap();
            fs::write(w.join("collision"), "file").unwrap();
        } else {
            fs::write(w.join("loose.txt"), "edited").unwrap();
            fs::create_dir(w.join("collision")).unwrap();
            fs::write(w.join("collision/nested"), "nested").unwrap();
        }
        f.work(&["add", "-A"]);
        f.work(&["commit", "-qm", side]);
        f.push(side, side);
    }
    let merge = f.compare("main", "topic", CompareMode::MergePreview).merge;
    let Some(MergePreview::Conflicts { paths, count }) = merge else {
        panic!("missing conflicts")
    };
    assert_eq!(count, 5);
    // One binary or structural conflict rules out an editor for the whole PR.
    assert!(matches!(
        rv_git::prepare_resolution(
            File::open(&f.repo).unwrap(),
            MARKER,
            BranchPin {
                name: "main",
                tip: &f.id("main")
            },
            BranchPin {
                name: "topic",
                tip: &f.id("topic")
            },
            Instant::now() + Duration::from_secs(5),
        ),
        Err(ReadError::Invalid)
    ));
    assert_eq!(
        paths
            .iter()
            .map(|p| (p.path.as_str(), p.reason))
            .collect::<Vec<_>>(),
        vec![
            ("bin", MergeReason::Binary),
            ("both", MergeReason::AddAdd),
            ("collision", MergeReason::FileDirectory),
            ("loose.txt", MergeReason::ModifyDelete),
            ("док/фреза.txt", MergeReason::Overlap)
        ]
    );
    assert!(f
        .compare("main", "topic", CompareMode::History)
        .merge
        .is_none());
    assert!(f
        .compare("archive", "main", CompareMode::MergePreview)
        .merge
        .is_none());
}

#[test]
fn resolution_matches_the_git_index_for_packed_and_loose_tips_and_honors_the_read_gate() {
    let f = Fixture::new();
    let w = f.dir.join("source");
    fs::write(w.join("spec"), "A\r\nold\r\nC\r\nD").unwrap();
    f.work(&["add", "spec"]);
    f.work(&["commit", "-qm", "Shared file"]);
    let base = f.work(&["rev-parse", "HEAD"]);
    f.work(&["branch", "topic"]);
    fs::write(w.join("spec"), "A\r\nleft\r\nC\r\nnew").unwrap();
    fs::write(w.join("from-main"), "target\n").unwrap();
    f.work(&["add", "-A"]);
    f.work(&["commit", "-qm", "Target"]);
    f.push("main", "main");
    f.work(&["switch", "-q", "topic"]);
    fs::write(w.join("spec"), "A\r\nright\r\nC\r\nD").unwrap();
    f.work(&["commit", "-qam", "Source"]);
    f.push("topic", "topic");
    let source = f.id("topic");
    let target = f.id("main");
    fs::write(w.join("spec"), "A\r\nours & theirs\r\nC\r\nnew").unwrap();
    f.work(&["checkout", "main", "--", "from-main"]);
    f.work(&["add", "spec"]);
    let tree = f.work(&["write-tree"]);
    let deadline = || Instant::now() + Duration::from_secs(5);
    let prepare = |head: &str| {
        rv_git::prepare_resolution(
            File::open(&f.repo).unwrap(),
            MARKER,
            BranchPin {
                name: "main",
                tip: &target,
            },
            BranchPin {
                name: "topic",
                tip: head,
            },
            deadline(),
        )
    };
    let finish = |plan: rv_git::PreparedResolution, allowed| {
        plan.finish(File::open(&f.repo).unwrap(), MARKER, deadline(), || allowed)
    };
    for packed in [false, true] {
        if packed {
            git(&f.repo, &["-c", "gc.packRefs=false", "gc", "--prune=now"]);
        }
        let count = git(&f.repo, &["count-objects", "-v"]);
        let refs = git(&f.repo, &["show-ref"]);
        assert!(matches!(
            finish(prepare(&source).unwrap(), false),
            Err(ReadError::Denied)
        ));
        let (plan, current) = finish(prepare(&source).unwrap(), true).unwrap();
        assert!(current);
        assert_eq!(rv_git::merge_hex(plan.ancestor), base);
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.files[0].path, "spec");
        let edits = ["ours & theirs\n"];
        assert_eq!(plan.results(&edits).unwrap(), ["A\nours & theirs\nC\nnew"]);
        assert_eq!(rv_git::merge_hex(plan.resolve(&edits).unwrap().tree), tree);
        assert_eq!(git(&f.repo, &["count-objects", "-v"]), count);
        assert_eq!(git(&f.repo, &["show-ref"]), refs);
    }
    let pending = prepare(&source).unwrap();
    f.work(&["commit", "-qm", "Later push"]);
    f.push("topic", "topic");
    assert!(finish(pending, true).is_err());
    let (unchanged, current) = finish(prepare(&source).unwrap(), true).unwrap();
    assert!(!current);
    assert_eq!(rv_git::merge_hex(unchanged.ancestor), base);
    assert!(prepare(&f.id("archive")).is_err());
}

#[test]
fn diff_and_merge_share_one_pinned_pack_work_limit() {
    use rv_git::MergePreview;
    let f = Fixture::new();
    let w = f.dir.join("source");
    // Make one ~350 KiB incompressible frame. Replaying the same packed
    // history twice would exhaust the 32 MiB verification budget.
    let mut state = 123u32;
    for i in 0..28 {
        let bytes: Vec<_> = (0..12_800)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        fs::write(w.join(format!("sample-{i}")), bytes).unwrap();
    }
    f.work(&["add", "-A"]);
    f.work(&["commit", "-qm", "Files"]);
    for i in 0..28 {
        f.work(&["commit", "--allow-empty", "-qm", &format!("Base {i}")]);
    }
    f.work(&["branch", "topic"]);
    fs::write(w.join("left"), "one").unwrap();
    f.work(&["add", "left"]);
    f.work(&["commit", "-qm", "Left"]);
    f.push("main", "main");
    f.work(&["switch", "-q", "topic"]);
    fs::write(w.join("right"), "two").unwrap();
    f.work(&["add", "right"]);
    f.work(&["commit", "-qm", "Right"]);
    f.push("topic", "topic");
    git(&f.repo, &["-c", "gc.packRefs=false", "gc", "--prune=now"]);
    let expected = f.work(&["merge-tree", "--write-tree", "main", "topic"]);
    let report = f.compare("main", "topic", CompareMode::ChangesWithMerge);
    assert_eq!(report.merge, Some(MergePreview::Clean { tree: expected }));
    assert_eq!(report.files.unwrap().len(), 1);
}
