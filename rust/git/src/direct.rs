// SPDX-License-Identifier: MIT
//! Direct, checked Git read seam. No child process, IPC, or emulator.
//! Caller retains shared repository lock and validates tenant/registered root
//! at both boundaries. All results share one final authorization check.
use crate::{json::{Field,Params},storage};
use std::{
    fs::File,
    os::{fd::AsRawFd,unix::fs::MetadataExt},
    time::{Duration,Instant},
};

unsafe extern "C" {
    fn fcntl(fd:i32,cmd:i32,...)->i32;
    fn geteuid()->u32;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadOp {
    Branches,
    Browse,
    Search,
    /// Use the same line endings as an HTML source preview. Machine clients
    /// retain the original LF-delimited search contract.
    SearchPage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError { Invalid, Unavailable, Stale, TooLarge, Denied }

enum Input { Branches, Browse(storage::Browse), Search(storage::search::Selection) }

fn browse(p:&Params)->Option<storage::Browse> {
    let mut branch="main".to_owned();
    let mut path=String::new();
    let mut tip=None;
    let mut file=false;
    let mut history=false;
    for (key,value) in p {
        let Field::Text(word)=value else{return None};
        match key.as_str() {
            "branch"=>branch=word.clone(),
            "path"=>path=word.clone(),
            "expected_tip"=>tip=Some(word.clone()),
            "section"=>match word.as_str(){
                "file"=>file=true,
                "history"=>history=true,
                "tree"=>{},
                _=>return None,
            },
            _=>return None,
        }
    }
    storage::Browse::new(branch,path,tip,file,history)
}

pub(crate) fn owned(root:File, registration:&[u8])->Option<storage::Repo> {
    if registration.is_empty() || registration.len()>128{return None}
    let uid=unsafe{geteuid()};
    if uid==0{return None}
    let flags=unsafe{fcntl(root.as_raw_fd(),3)}; // Linux F_GETFL; no variadic value
    if flags<0 || flags&3!=0 || flags&0o10000000!=0{return None} // O_ACCMODE/O_PATH
    let meta=root.metadata().ok()?;
    if !meta.is_dir() || meta.uid()!=uid || meta.mode()&0o7777!=0o700{return None}
    storage::Repo::registered(root,registration)
}

/// Prepared private output; release only under the caller's fresh checks.
pub struct PreparedRead {
    repo:storage::Repo,
    refs:Vec<(String,String)>,
    packed:Option<storage::Catalogue>,
    body:String,
    search:Option<crate::SearchReport>,
    until:Instant,
}

/// The caller must enforce repo-scoped authorization and an acquired shared
/// repo lock before calling. For Search it also owns the durable rate limiter.
pub fn prepare_read(
    root:File,
    registration:&[u8],
    op:ReadOp,
    args:&Params,
    until:Instant,
)->Result<PreparedRead,ReadError> {
    let searching=matches!(op,ReadOp::Search|ReadOp::SearchPage);
    let cap=if searching {5} else {4};
    let until=until.min(Instant::now()+Duration::from_secs(cap));
    if Instant::now()>=until{return Err(ReadError::Unavailable)}
    if args.len()>6 || args.iter().enumerate().any(|(i,(key,_))|args[..i].iter().any(|(other,_)|key==other)){
        return Err(ReadError::Invalid)
    }
    let spec=match op {
        ReadOp::Branches if args.is_empty()=>Input::Branches,
        ReadOp::Branches=>return Err(ReadError::Invalid),
        ReadOp::Browse=>Input::Browse(browse(args).ok_or(ReadError::Invalid)?),
        ReadOp::Search|ReadOp::SearchPage=>Input::Search(
            storage::search::Selection::parse(args,op==ReadOp::SearchPage).ok_or(ReadError::Invalid)?
        ),
    };
    let fallback=if searching{ReadError::Unavailable}else{ReadError::Invalid};
    let repo=owned(root,registration).ok_or(fallback)?;
    let refs=repo.refs(until).ok_or(fallback)?;
    let packed=if op==ReadOp::Branches{None}else{Some(storage::Catalogue::load(&repo,until).ok_or(fallback)?)};
    let mut search=None;
    let body=match spec{
        Input::Branches=>storage::json_branches(&refs),
        Input::Browse(selection)=>repo.tree(&refs,&selection,until,packed.as_ref()).ok_or(fallback)?,
        Input::Search(selection)=>{
            let (body, report)=storage::search::run(&repo,&refs,&selection,packed.as_ref().ok_or(fallback)?,until)
            .map_err(|err|match err{
                storage::search::Failure::Invalid=>ReadError::Invalid,
                storage::search::Failure::Unavailable=>ReadError::Unavailable,
                storage::search::Failure::Stale=>ReadError::Stale,
            })?;
            search=Some(report);
            body
        }
    };
    if body.len()>1024*1024{return Err(ReadError::TooLarge)}
    if Instant::now()>=until{return Err(ReadError::Unavailable)}
    Ok(PreparedRead{repo,refs,packed,body,search,until})
}

impl PreparedRead {
    /// Caller supplies fresh registered root under the still-held shared
    /// lock. Authorization must recheck the original live identity and scope,
    /// not trust a cached decision. Denied/stale results never expose bytes.
    pub fn finish(
        self,
        fresh_root:File,
        registration:&[u8],
        until:Instant,
        authorize:impl FnOnce()->bool,
    )->Result<String,ReadError> {
        self.validate(fresh_root,registration,until,authorize)?;
        Ok(self.body)
    }

    /// Return the search matches without requiring a second parser for
    /// private JSON. Consumes the same single-use authorization witness.
    pub fn finish_search(
        self,
        fresh_root:File,
        registration:&[u8],
        until:Instant,
        authorize:impl FnOnce()->bool,
    )->Result<crate::SearchReport,ReadError> {
        self.validate(fresh_root,registration,until,authorize)?;
        self.search.ok_or(ReadError::Invalid)
    }

    fn validate(
        &self,
        fresh_root:File,
        registration:&[u8],
        until:Instant,
        authorize:impl FnOnce()->bool,
    )->Result<(),ReadError> {
        let until=until.min(self.until);
        if Instant::now()>=until{return Err(ReadError::Unavailable)}
        let fresh=owned(fresh_root,registration).ok_or(ReadError::Denied)?;
        self.repo.same_registered(&fresh).ok_or(ReadError::Denied)?;
        if fresh.refs(until).ok_or(ReadError::Unavailable)?!=self.refs {
            return Err(ReadError::Stale)
        }
        if self.packed.as_ref().is_some_and(|p|!p.still(&fresh,until)) {
            return Err(ReadError::Stale)
        }
        if !authorize(){return Err(ReadError::Denied)}
        if Instant::now()>=until{return Err(ReadError::Unavailable)}
        Ok(())
    }
}

/// A browser-only projection. It is not a new operation on the MCP wire.
pub struct PreparedCommit {
    snapshot: PreparedRead,
    report: crate::CommitReport,
}

/// Keep the caller's repository gate held until finish. File numbers index
/// the sorted changes of this exact commit, starting at zero.
pub fn prepare_commit(
    root: File,
    registration: &[u8],
    branch: &str,
    expected_tip: &str,
    oid: &str,
    file: Option<usize>,
    until: Instant,
) -> Result<PreparedCommit, ReadError> {
    let selection = file.map_or(
        storage::commit::Selection::First,
        storage::commit::Selection::Index,
    );
    prepare_commit_selected(root, registration, branch, expected_tip, oid, selection, until)
}

/// Prepare a commit comparison with a literal changed path selected.
pub fn prepare_commit_for_path(
    root: File,
    registration: &[u8],
    branch: &str,
    expected_tip: &str,
    oid: &str,
    path: &str,
    until: Instant,
) -> Result<PreparedCommit, ReadError> {
    if !storage::file_history::valid_path(path) {
        return Err(ReadError::Invalid);
    }
    let selection = storage::commit::Selection::Path(path);
    prepare_commit_selected(root, registration, branch, expected_tip, oid, selection, until)
}

fn prepare_commit_selected(
    root: File,
    registration: &[u8],
    branch: &str,
    expected_tip: &str,
    oid: &str,
    selection: storage::commit::Selection<'_>,
    until: Instant,
) -> Result<PreparedCommit, ReadError> {
    if !crate::valid_branch(branch.as_bytes())
        || !crate::hex_id(expected_tip.as_bytes())
        || !crate::hex_id(oid.as_bytes())
    {
        return Err(ReadError::Invalid);
    }
    let (snapshot, pack) = pinned_branch(root, registration, branch, expected_tip, until)?;
    let mut report = storage::commit::read(
        &snapshot.repo,
        &pack,
        expected_tip,
        oid,
        selection,
        snapshot.until,
    )?;
    for (id, branch) in &mut report.other_parents {
        *branch = snapshot.refs.iter().find(|(_, tip)| tip == id).map(|(name, _)| name.clone());
    }
    Ok(PreparedCommit {
        snapshot: snapshot.with_pack(pack),
        report,
    })
}

fn pinned_branch(
    root: File,
    registration: &[u8],
    branch: &str,
    expected_tip: &str,
    until: Instant,
) -> Result<(PreparedRead, storage::Catalogue), ReadError> {
    let snapshot = prepare_read(root, registration, ReadOp::Branches, &vec![], until)?;
    if !snapshot
        .refs
        .iter()
        .any(|(name, oid)| name == branch && oid == expected_tip)
    {
        return Err(ReadError::Stale);
    }
    let pack = storage::Catalogue::load(&snapshot.repo, snapshot.until)
        .ok_or(ReadError::Unavailable)?;
    Ok((snapshot, pack))
}

impl PreparedRead {
    fn with_pack(mut self, pack: storage::Catalogue) -> Self {
        self.packed = Some(pack);
        self
    }
}

impl PreparedCommit {
    pub fn finish(
        self,
        fresh_root: File,
        registration: &[u8],
        until: Instant,
        authorize: impl FnOnce() -> bool,
    ) -> Result<crate::CommitReport, ReadError> {
        self.snapshot.validate(fresh_root, registration, until, authorize)?;
        Ok(self.report)
    }
}

/// A branch name and the exact object ID previously advertised for it.
#[derive(Clone, Copy)]
pub struct BranchPin<'a> {
    pub name: &'a str,
    pub tip: &'a str,
}

/// A retired ref proven by a complete repository-bound journal receipt.
/// It can witness an authorized historical review without advertising a ref.
#[derive(Clone, Copy)]
pub struct ArchivedBranch {
    pub ordinal: u32,
    pub tip: [u8; 20],
    pub directory: (u64, u64),
    pub inode: (u64, u64),
}

pub struct PreparedBranchHistory {
    snapshot: PreparedRead,
    rows: Vec<crate::HistoryCommit>,
}

pub fn prepare_branch_history(
    root: File,
    registration: &[u8],
    branch: BranchPin<'_>,
    until: Instant,
) -> Result<PreparedBranchHistory, ReadError> {
    let (snapshot, pack) = pinned_branch(root, registration, branch.name, branch.tip, until)?;
    let rows = storage::commit::insights::read(&snapshot.repo, &pack, branch.tip, snapshot.until)?;
    if Instant::now() >= snapshot.until {
        return Err(ReadError::Unavailable);
    }
    Ok(PreparedBranchHistory { snapshot: snapshot.with_pack(pack), rows })
}

impl PreparedBranchHistory {
    pub fn finish(
        self,
        fresh_root: File,
        registration: &[u8],
        until: Instant,
        authorize: impl FnOnce() -> bool,
    ) -> Result<Vec<crate::HistoryCommit>, ReadError> {
        self.snapshot.validate(fresh_root, registration, until, authorize)?;
        Ok(self.rows)
    }
}

/// The reader holds the repository gate through final authorization. No
/// report is exposed unless both tips, the packs and the registration agree.
pub struct PreparedComparison {
    snapshot: PreparedRead,
    report: crate::BranchComparison,
    archives: [Option<ArchivedBranch>; 2],
}

pub fn prepare_comparison(
    root: File,
    registration: &[u8],
    base: BranchPin<'_>,
    head: BranchPin<'_>,
    mode: crate::CompareMode,
    file: Option<usize>,
    until: Instant,
) -> Result<PreparedComparison, ReadError> {
    prepare_range(root, registration, base, head, Range::Current(mode), file, until, [None; 2])
}

/// Read the immutable commit pair of an authorized PR. Names here are
/// reachability witnesses supplied by the stored PR. After a fast-forward
/// the target alone can witness both sides. The tips of a later review
/// may also coincide if the changes have already landed. In that case
/// both witnesses are still checked, and the change set is empty.
pub fn prepare_pull_review(
    root: File,
    registration: &[u8],
    base: BranchPin<'_>,
    head: BranchPin<'_>,
    mode: crate::CompareMode,
    file: Option<usize>,
    until: Instant,
) -> Result<PreparedComparison, ReadError> {
    prepare_archived_review(root, registration, base, head, mode, file, until, [None; 2])
}

pub fn prepare_archived_review(
    root: File,
    registration: &[u8],
    base: BranchPin<'_>,
    head: BranchPin<'_>,
    mode: crate::CompareMode,
    file: Option<usize>,
    until: Instant,
    archives: [Option<ArchivedBranch>; 2],
) -> Result<PreparedComparison, ReadError> {
    if !matches!(mode, crate::CompareMode::History | crate::CompareMode::Changes)
        || (mode == crate::CompareMode::History && file.is_some())
    {
        return Err(ReadError::Invalid);
    }
    prepare_range(root, registration, base, head, Range::Reviewed(mode), file, until, archives)
}

enum Range {
    Current(crate::CompareMode),
    Reviewed(crate::CompareMode),
}

fn prepare_range(
    root: File,
    registration: &[u8],
    base: BranchPin<'_>,
    head: BranchPin<'_>,
    range: Range,
    file: Option<usize>,
    until: Instant,
    archives: [Option<ArchivedBranch>; 2],
) -> Result<PreparedComparison, ReadError> {
    use storage::commit::branches::Point;
    for pin in [base, head] {
        if !crate::valid_branch(pin.name.as_bytes()) || !crate::hex_id(pin.tip.as_bytes()) {
            return Err(ReadError::Invalid);
        }
    }
    let snapshot = prepare_read(root, registration, ReadOp::Branches, &vec![], until)?;
    let advertised = |name: &str, archive: Option<ArchivedBranch>| {
        if let Some(archive) = archive {
            if snapshot.refs.iter().any(|(branch, _)| branch == name) {
                return Err(ReadError::Stale);
            }
            return snapshot.repo.archive_tip(archive).ok_or(ReadError::Stale);
        }
        snapshot.refs.iter().find(|(n, _)| n == name)
            .map(|(_, oid)| oid.clone()).ok_or(ReadError::Stale)
    };
    let base_advertised = advertised(base.name, archives[0])?;
    let head_advertised = advertised(head.name, archives[1])?;
    let base = Point { advertised: &base_advertised, recorded: base.tip };
    let head = Point { advertised: &head_advertised, recorded: head.tip };
    let mode = match range {
        Range::Current(_) if base.advertised != base.recorded || head.advertised != head.recorded => {
            return Err(ReadError::Stale);
        }
        Range::Current(mode) | Range::Reviewed(mode) => mode,
    };
    let mut pack = storage::Catalogue::load(&snapshot.repo, snapshot.until)
        .ok_or(ReadError::Unavailable)?;
    if mode.previews_merge() {pack.retain_merge_reads();}
    let pins = (base.recorded, head.recorded);
    let mut report = storage::commit::branches::read(
        &snapshot.repo, &pack, base, head, mode, file, snapshot.until,
    )?;
    if mode.previews_merge() && report.ahead > 0 && report.behind > 0 {
        if let crate::MergeBase::Unique(ancestor) = &report.merge_base {
            report.merge = Some(storage::merge::preview(
                &snapshot.repo, &pack, &snapshot.refs, pins, ancestor, snapshot.until,
            ));
        }
    }
    if archives[1].is_some() {
        report.head_current = false;
        for commit in &mut report.commits { commit.linkable = false; }
    }
    Ok(PreparedComparison { snapshot: snapshot.with_pack(pack), report, archives })
}

impl PreparedComparison {
    pub fn finish(
        self,
        fresh_root: File,
        registration: &[u8],
        until: Instant,
        authorize: impl FnOnce() -> bool,
    ) -> Result<crate::BranchComparison, ReadError> {
        if self.archives.iter().any(Option::is_some) {
            let fresh = fresh_root.try_clone().map_err(|_| ReadError::Stale)?;
            let repo = storage::Repo::registered(fresh, registration).ok_or(ReadError::Stale)?;
            if self.archives.into_iter().flatten().any(|archive| repo.archive_tip(archive).is_none()) {
                return Err(ReadError::Stale);
            }
        }
        self.snapshot.validate(fresh_root, registration, until, authorize)?;
        Ok(self.report)
    }
}

/// A resolution plan is private until the same snapshot, packs, permissions
/// and repository have been verified again by the caller.
pub struct PreparedResolution {
    snapshot: PreparedRead,
    plan: crate::ResolutionPlan,
    current: bool,
}

/// Reconstruct the original comparison even after a later push, so a POST
/// can redisplay a stale draft without applying it to different files.
/// Only recorded, independently reachable PR pins may be supplied here.
pub fn prepare_resolution(
    root: File,
    registration: &[u8],
    base: BranchPin<'_>,
    head: BranchPin<'_>,
    until: Instant,
) -> Result<PreparedResolution, ReadError> {
    use storage::commit::branches::Point;
    if base.name == head.name || base.tip == head.tip
        || [base, head].iter().any(|pin| {
            !crate::valid_branch(pin.name.as_bytes()) || !crate::hex_id(pin.tip.as_bytes())
        })
    {
        return Err(ReadError::Invalid);
    }
    let snapshot = prepare_read(root, registration, ReadOp::Branches, &vec![], until)?;
    let advertised = |name: &str| {
        snapshot.refs.iter().find(|(n, _)| n == name)
            .map(|(_, oid)| oid.as_str()).ok_or(ReadError::Stale)
    };
    let base = Point { advertised: advertised(base.name)?, recorded: base.tip };
    let head = Point { advertised: advertised(head.name)?, recorded: head.tip };
    let current = base.recorded == base.advertised && head.recorded == head.advertised;
    let pins = (base.recorded, head.recorded);
    let mut pack = storage::Catalogue::load(&snapshot.repo, snapshot.until)
        .ok_or(ReadError::Unavailable)?;
    pack.retain_merge_reads();
    let history = storage::commit::branches::read(
        &snapshot.repo, &pack, base, head, crate::CompareMode::History, None, snapshot.until,
    )?;
    let crate::MergeBase::Unique(ancestor) = history.merge_base else {
        return Err(ReadError::Invalid);
    };
    if history.ahead == 0 || history.behind == 0 {
        return Err(ReadError::Invalid);
    }
    let plan = storage::merge::editor(
        &snapshot.repo, &pack, &snapshot.refs, pins, &ancestor, snapshot.until,
    ).ok_or(ReadError::Invalid)?;
    Ok(PreparedResolution { snapshot: snapshot.with_pack(pack), plan, current })
}

impl PreparedResolution {
    pub fn finish(
        self,
        fresh_root: File,
        registration: &[u8],
        until: Instant,
        authorize: impl FnOnce() -> bool,
    ) -> Result<(crate::ResolutionPlan, bool), ReadError> {
        self.snapshot.validate(fresh_root, registration, until, authorize)?;
        Ok((self.plan, self.current))
    }
}

/// Prepared private file history under the caller's shared repository lock.
pub struct PreparedFileHistory {
    snapshot: PreparedRead,
    history: crate::FileHistory,
}

/// Read changes to one literal file path in the latest first-parent commits
/// of a pinned branch. An optional revision selects a preview in that window.
pub fn prepare_file_history(
    root: File,
    registration: &[u8],
    branch: &str,
    expected_tip: &str,
    path: &str,
    revision: Option<&str>,
    until: Instant,
) -> Result<PreparedFileHistory, ReadError> {
    prepare_file_selection(
        root,
        registration,
        branch,
        expected_tip,
        path,
        storage::file_history::Selection::History(revision),
        until,
    )
}

/// Prepare both versions of one exact file from the pinned first-parent
/// window. Both commits must contain the file.
pub fn prepare_file_comparison(
    root: File,
    registration: &[u8],
    branch: &str,
    expected_tip: &str,
    path: &str,
    base: &str,
    revision: &str,
    until: Instant,
) -> Result<PreparedFileHistory, ReadError> {
    prepare_file_selection(
        root,
        registration,
        branch,
        expected_tip,
        path,
        storage::file_history::Selection::Comparison { base, revision },
        until,
    )
}

/// Prepare the line origins of one file version in the pinned first-parent
/// window. Finish under the same repository lock and live authorization.
pub fn prepare_file_blame(
    root: File,
    registration: &[u8],
    branch: &str,
    expected_tip: &str,
    path: &str,
    revision: &str,
    until: Instant,
) -> Result<PreparedFileHistory, ReadError> {
    prepare_file_selection(
        root,
        registration,
        branch,
        expected_tip,
        path,
        storage::file_history::Selection::Blame(revision),
        until,
    )
}

fn prepare_file_selection(
    root: File,
    registration: &[u8],
    branch: &str,
    expected_tip: &str,
    path: &str,
    selection: storage::file_history::Selection<'_>,
    until: Instant,
) -> Result<PreparedFileHistory, ReadError> {
    if !crate::valid_branch(branch.as_bytes())
        || !crate::hex_id(expected_tip.as_bytes())
        || !storage::file_history::valid_path(path)
        || !selection.valid()
    {
        return Err(ReadError::Invalid);
    }
    let (snapshot, pack) = pinned_branch(root, registration, branch, expected_tip, until)?;
    let history = storage::file_history::read(
        &snapshot.repo,
        &pack,
        expected_tip,
        path,
        selection,
        snapshot.until,
    )?;
    Ok(PreparedFileHistory {
        snapshot: snapshot.with_pack(pack),
        history,
    })
}

impl PreparedFileHistory {
    /// Verify the same registered root, refs, packs and live authorization
    /// under the caller's still-held shared repository lock.
    pub fn finish(
        self,
        fresh_root: File,
        registration: &[u8],
        until: Instant,
        authorize: impl FnOnce() -> bool,
    ) -> Result<crate::FileHistory, ReadError> {
        self.snapshot.validate(fresh_root, registration, until, authorize)?;
        Ok(self.history)
    }
}
