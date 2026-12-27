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
    if !crate::valid_branch(branch.as_bytes())
        || !crate::hex_id(expected_tip.as_bytes())
        || !crate::hex_id(oid.as_bytes())
    {
        return Err(ReadError::Invalid);
    }
    let mut snapshot = prepare_read(root, registration, ReadOp::Branches, &vec![], until)?;
    let tip = snapshot.refs.iter().find(|(b, _)| b == branch).map(|(_, id)| id);
    let Some(tip) = tip.filter(|id| id.as_str() == expected_tip) else {
        return Err(ReadError::Stale);
    };
    let pack = storage::Catalogue::load(&snapshot.repo, snapshot.until)
        .ok_or(ReadError::Unavailable)?;
    let report = storage::commit::read(&snapshot.repo, &pack, tip, oid, file, snapshot.until)?;
    snapshot.packed = Some(pack);
    Ok(PreparedCommit { snapshot, report })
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
