// SPDX-License-Identifier: MIT
//! A PR preview borrows the same pinned catalogue and shared lock as history.
//! Never expose generated objects to the caller or persist them on GET.
use super::{hex, Catalogue, Repo, Rows};
use rv_kernel::merge::{self, Conflict, Id, Refusal};
use rv_kernel::ordinary_limits::{EXPORT_PACK, GRAPH_BYTES};
use std::time::Instant;

// Repository reads charge both the stored representation and decoded body.
// The merge kernel separately enforces the canonical graph budget.
const GRAPH_READ_WORK: usize = EXPORT_PACK + GRAPH_BYTES;

#[derive(Debug, PartialEq, Eq)]
pub enum MergePreview {
    Clean { tree: String },
    Conflicts { paths: Vec<Conflict>, count: usize },
    Limited(Conflict),
    Unsupported,
}

fn id(value: &str) -> Option<Id> {
    if !crate::hex_id(value.as_bytes()) {
        return None;
    }
    let mut result = [0; 20];
    for (i, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(result)
}

fn plain_info(repo: &Repo) -> bool {
    let info = super::anchored(&repo.root, "info");
    match std::fs::symlink_metadata(&info) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Ok(_) => {
            super::dir_at(&repo.root, "info", repo.mid)
                .and_then(|dir| super::optional(&dir, "attributes", 0, repo.mid))
                == Some(None)
        }
        _ => false,
    }
}

pub(crate) fn preview(
    repo: &Repo,
    pack: &Catalogue,
    refs: &Rows,
    (base, head): (&str, &str),
    ancestor: &str,
    until: Instant,
) -> MergePreview {
    if !plain_info(repo) {
        return MergePreview::Limited(Conflict {
            path: "info/attributes".into(),
            reason: merge::Reason::Attributes,
        });
    }
    let ids = refs
        .iter()
        .map(|(_, value)| id(value))
        .collect::<Option<Vec<_>>>();
    let (Some(roots), Some(target), Some(source)) = (ids, id(base), id(head)) else {
        return MergePreview::Unsupported;
    };
    let mut total = 0;
    let read = |id: Id, kind: &[u8]| {
        repo.object_with_budget(&hex(&id), kind, &mut total, until, Some(pack), GRAPH_READ_WORK)
    };
    match merge::prepare(roots.into_iter(), target, source, read, until) {
        Ok(plan) if hex(&plan.ancestor) == ancestor => MergePreview::Clean {
            tree: hex(&plan.tree),
        },
        Err(Refusal::Limited(detail)) => MergePreview::Limited(detail),
        Err(Refusal::Conflicts { paths, count }) => MergePreview::Conflicts { paths, count },
        _ => MergePreview::Unsupported,
    }
}

pub(crate) fn editor(
    repo: &Repo,
    pack: &Catalogue,
    refs: &Rows,
    (base, head): (&str, &str),
    ancestor: &str,
    until: Instant,
) -> Option<merge::ResolutionPlan> {
    if !plain_info(repo) {
        return None;
    }
    let (target, source) = (id(base)?, id(head)?);
    let mut roots = refs
        .iter()
        .map(|(_, value)| id(value))
        .collect::<Option<Vec<_>>>()?;
    // The branch reader has already proved membership in each advertised
    // history. A changed pin is useful solely for stale drafts or exact replay.
    for pin in [target, source] {
        if !roots.contains(&pin) {
            roots.push(pin);
        }
    }
    let mut total = 0;
    let read = |id: Id, kind: &[u8]| {
        repo.object_with_budget(&hex(&id), kind, &mut total, until, Some(pack), GRAPH_READ_WORK)
    };
    let plan = merge::resolution(roots.into_iter(), target, source, read, until).ok()?;
    (hex(&plan.ancestor) == ancestor).then_some(plan)
}
