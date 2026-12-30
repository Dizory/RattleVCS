// SPDX-License-Identifier: MIT
//! Native Rust Git repository domain. Filesystem custody, repository locks,
//! and request authentication remain the responsibility of the caller.
#![cfg(all(target_os="linux",any(target_arch="x86_64",target_arch="aarch64")))]
mod branch_policy;
pub mod checks;
use rv_kernel::ordinary_limits;
pub use rv_kernel::ordinary_limits::RELEASE_TAGS as MAX_RELEASE_TAGS;
pub use rv_kernel::ordinary_limits::BRANCH_TRANSACTIONS;
pub use branch_policy::good_short as valid_branch;
use rv_kernel::graph_links;
pub mod json;
mod named_refs;
mod oid;
mod packed_refs;
mod printable;
mod refs;
mod storage;
mod zlib;

pub fn hex_id(v:&[u8])->bool{
 v.len()==40 && v.iter().all(|c|c.is_ascii_digit() || (b'a'..=b'f').contains(c)) && v.iter().any(|&c|c!=b'0')
}

mod direct;
pub use direct::{prepare_read,PreparedRead,ReadError,ReadOp};
pub use storage::search::valid_query as valid_search_query;
pub use direct::{prepare_archived_review, prepare_comparison, prepare_pull_review, ArchivedBranch, BranchPin, PreparedComparison};
pub use direct::{prepare_branch_history, PreparedBranchHistory};
pub use storage::commit::insights::{Author as HistoryAuthor, HistoryCommit};
pub use direct::{prepare_resolution, PreparedResolution};
pub use rv_kernel::merge::{
    check_replacements, hex as merge_hex, Chunk as ResolutionChunk, ConflictFile, ReplacementError,
    ResolutionPlan,
};
pub use storage::commit::branches::{BranchCommit, BranchComparison, CompareMode, MergeBase};
pub use storage::merge::MergePreview;
pub use rv_kernel::merge::{Conflict as MergeConflict, Reason as MergeReason};
pub use rv_kernel::merge::{editable_text, valid_edit_path, valid_message as valid_edit_message};
pub use direct::{
    prepare_commit, prepare_commit_for_path, prepare_file_blame, prepare_file_comparison,
    prepare_file_history, PreparedCommit, PreparedFileHistory,
};
pub use storage::commit::{CommitReport,ChangedFile,FilePatch};
pub use storage::file_history::{FileChange, FileContent, FileHistory, FileSnapshot, LineOrigin};
pub use storage::snapshot::{prepare_snapshot, PreparedSnapshot, SourceFile, SourceSnapshot};
pub use storage::search::{SearchHit,SearchLocation,SearchReport};

const MAX:usize=16*1024*1024;
fn starts(v:&[u8],p:&[u8])->bool{v.starts_with(p)}
fn add(o:&mut Vec<u8>,b:&[u8]){o.extend_from_slice(b);}
fn newline(v:&[u8],start:usize)->usize{
    v[start..].iter().position(|c|*c==b'\n').map_or(v.len(),|i|start+i)
}

pub use storage::pr::{prepare_pr,PreparedPr,PrMode};
