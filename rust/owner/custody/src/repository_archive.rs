// SPDX-License-Identifier: MIT
//! Read repository archival state from the physically admitted workspace.
//! An unavailable catalogue never authorizes a publication.
use super::{
    automation,
    pr_sql::{n, V::T},
    Admission, Db,
};
use std::path::Path;

pub(super) fn stored(db: &Db, slug: &str) -> Option<bool> {
    let table = n(
        db,
        b"SELECT count(*) FROM sqlite_schema WHERE name='repository_archives' AND type='table'",
        &[],
    )?;
    match table {
        0 => Some(false),
        1 => match n(
            db,
            b"SELECT coalesce((SELECT archived FROM repository_archives WHERE slug=?1),0)",
            &[T(slug)],
        )? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        },
        _ => None,
    }
}

/// Writes must check this under the same gate as the publication.
pub fn repository_archived(claim: &Admission) -> Option<bool> {
    claim.verify().ok()?;
    repository_archived_at(claim.auth_path().ok()?, claim.slug())
}

/// Equivalent check for an already attested auth path in LFS and classic Git.
pub fn repository_archived_at(auth: &Path, slug: &str) -> Option<bool> {
    let Some(db) = automation::catalog_at(auth, false)? else {
        return Some(false);
    };
    let archived = stored(&db, slug)?;
    db.signed_id()?;
    Some(archived)
}
