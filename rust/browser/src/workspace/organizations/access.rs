// SPDX-License-Identifier: MIT
//! Materialize organization grants for the existing Git and browser ACL readers.
use super::*;
use crate::Val::{Num as N, Text as T};

const EFFECTIVE: &str = "CASE g.level WHEN 'contributor' THEN 2 WHEN 'viewer' THEN 1 ELSE 0 END";
const PLAN: &str = "CREATE TEMP TABLE org_grant_plan(
 slug TEXT NOT NULL, username TEXT NOT NULL,
 direct INTEGER NOT NULL, inherited INTEGER NOT NULL,
 PRIMARY KEY(slug,username)
) WITHOUT ROWID";
const SNAPSHOT: &str = "
WITH team_access AS (
 SELECT grants.slug,member.username,max(grants.level) AS level
 FROM ws.org_team_grants grants
 JOIN ws.org_team_members member ON member.org=grants.org AND member.team=grants.team
 JOIN main.users u ON u.username=member.username AND u.role<>'owner'
 JOIN main.repositories r ON r.slug=grants.slug
 WHERE grants.org=?1
 GROUP BY grants.slug,member.username
), impacted(slug,username) AS (
 SELECT slug,username FROM ws.org_access WHERE org=?1
 UNION SELECT slug,username FROM team_access
)
INSERT INTO temp.org_grant_plan(slug,username,direct,inherited)
SELECT i.slug,i.username,coalesce(o.direct,CASE g.level WHEN 'contributor' THEN 2 WHEN 'viewer' THEN 1 ELSE 0 END),
       coalesce(p.level,0)
FROM impacted i
LEFT JOIN ws.org_access o ON o.org=?1 AND o.slug=i.slug AND o.username=i.username
LEFT JOIN main.repo_grants g ON g.slug=i.slug AND g.username=i.username
LEFT JOIN team_access p ON p.slug=i.slug AND p.username=i.username";

fn n(db: &Db, sql: &str, args: &[Val<'_>]) -> Result<i64> {
    db.number(sql.as_bytes(), args).ok_or(Error::Io)
}

fn run(db: &Db, sql: &str, args: &[Val<'_>]) -> Result<()> {
    db.exec(sql.as_bytes(), args).ok_or(Error::Io)
}

/// Recompute exactly this organization's current and previously inherited
/// pairs. Reject out-of-band effective-grant changes rather than resurrecting
/// a stale direct grant. The caller rolls back membership and ACL together.
pub(super) fn refresh(db: &Db, organization: i64) -> Result<()> {
    let arg = [N(organization)];
    let drift = format!(
        "SELECT count(*) FROM ws.org_access a
         LEFT JOIN main.repo_grants g ON g.slug=a.slug AND g.username=a.username
         WHERE a.org=?1 AND max(a.direct,a.inherited)<>{EFFECTIVE}"
    );
    if n(db, &drift, &arg)? != 0 {
        return Err(Error::Conflict);
    }

    run(db, PLAN, &[])?;
    run(db, SNAPSHOT, &arg)?;
    run(
        db,
        "DELETE FROM main.personal_tokens AS t WHERE EXISTS(
         SELECT 1 FROM temp.org_grant_plan p WHERE p.slug=t.slug AND p.username=t.username
         AND (max(p.direct,p.inherited)=0 OR (max(p.direct,p.inherited)=1 AND t.scope='write')))",
        &[],
    )?;
    run(
        db,
        "DELETE FROM main.repo_grants WHERE (slug,username) IN (
         SELECT slug,username FROM temp.org_grant_plan WHERE max(direct,inherited)=0)",
        &[],
    )?;
    run(
        db,
        "INSERT INTO main.repo_grants(slug,username,level)
         SELECT slug,username,CASE max(direct,inherited) WHEN 2 THEN 'contributor' ELSE 'viewer' END
         FROM temp.org_grant_plan WHERE max(direct,inherited)>0
         ON CONFLICT(slug,username) DO UPDATE SET level=excluded.level WHERE level<>excluded.level",
        &[],
    )?;
    run(
        db,
        "INSERT INTO ws.org_access(org,slug,username,direct,inherited)
         SELECT ?1,slug,username,direct,inherited FROM temp.org_grant_plan WHERE inherited>0
         ON CONFLICT(slug,username) DO UPDATE SET inherited=excluded.inherited",
        &arg,
    )?;
    run(
        db,
        "DELETE FROM ws.org_access WHERE org=?1 AND (slug,username) IN (
         SELECT slug,username FROM temp.org_grant_plan WHERE inherited=0)",
        &arg,
    )?;
    run(db, "DROP TABLE temp.org_grant_plan", &[])
}

pub(super) fn level(word: &str) -> Option<i64> {
    match word {
        "none" => Some(0),
        "viewer" => Some(1),
        "contributor" => Some(2),
        _ => None,
    }
}

/// The legacy direct grant editor continues to change the direct level.
/// Team membership may independently keep part or all of the effective level.
pub(in super::super) fn direct(
    db: &Db,
    workspace: bool,
    slug: &str,
    username: &str,
    requested: &str,
) -> Result<()> {
    let requested = level(requested).ok_or(Error::Invalid)?;
    let key = [T(slug), T(username)];
    let inherited = if workspace {
        let query = format!(
            "SELECT count(*) FROM ws.org_access a
             LEFT JOIN main.repo_grants g ON g.slug=a.slug AND g.username=a.username
             WHERE a.slug=?1 AND a.username=?2 AND max(a.direct,a.inherited)<>{EFFECTIVE}"
        );
        if n(db, &query, &key)? != 0 {
            return Err(Error::Conflict);
        }
        let inherited = n(db, "SELECT coalesce((SELECT inherited FROM ws.org_access WHERE slug=?1 AND username=?2),0)", &key)?;
        if inherited > 0 {
            run(db, "UPDATE ws.org_access SET direct=?3 WHERE slug=?1 AND username=?2",
                &[T(slug), T(username), N(requested)])?;
        }
        inherited
    } else {
        0
    };
    let effective = requested.max(inherited);
    if effective == 0 {
        run(db, "DELETE FROM main.repo_grants WHERE slug=?1 AND username=?2", &key)?;
        run(db, "DELETE FROM main.personal_tokens WHERE slug=?1 AND username=?2", &key)?;
    } else {
        let level = if effective == 2 { "contributor" } else { "viewer" };
        run(
            db,
            "INSERT INTO main.repo_grants(slug,username,level) VALUES(?1,?2,?3)
             ON CONFLICT(slug,username) DO UPDATE SET level=excluded.level",
            &[T(slug), T(username), T(level)],
        )?;
        if effective == 1 {
            run(db, "DELETE FROM main.personal_tokens WHERE slug=?1 AND username=?2 AND scope='write'", &key)?;
        }
    }
    Ok(())
}
