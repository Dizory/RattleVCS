// SPDX-License-Identifier: MIT
//! Organization and team membership for the repository workspace.
use super::*;
mod access;
mod view;
pub(super) use view::view;
pub(super) use access::direct;

const MAX_ORGS: i64 = 32;
const MAX_MEMBERS: i64 = 128;
const MAX_TEAMS: i64 = 24;
const MAX_REPOS: i64 = 8;

fn management(ctx: &Context<'_>, org: i64) -> Result<(bool, bool)> {
    let rows = ctx.get::<2>(
        "SELECT o.name,coalesce(m.role,'') FROM ws.org_organizations o
         LEFT JOIN ws.org_members m ON m.org=o.id AND m.username=?2 WHERE o.id=?1",
        &[N(org), T(&ctx.actor.name)],
        1,
    )?;
    let [_, role] = rows.first().ok_or(Error::Missing)?;
    if role.is_empty() && !ctx.owner() {
        return Err(Error::Missing);
    }
    let owner = ctx.owner() || role == "owner";
    Ok((owner, owner || role == "admin"))
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Denied)
}

fn remaining(count: i64, cap: i64) -> Result<()> {
    (count < cap).then_some(()).ok_or(Error::Full)
}

fn target_user(ctx: &Context<'_>, raw: String) -> Result<String> {
    let b = raw.as_bytes();
    if b.is_empty()
        || b.len() > 32
        || !b[0].is_ascii_lowercase()
        || !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_'))
    {
        return Err(Error::Invalid);
    }
    if ctx.n("SELECT count(*) FROM main.users WHERE username=?1", &[T(&raw)])? != 1 {
        return Err(Error::Missing);
    }
    Ok(raw)
}

fn unique_organization(ctx: &Context<'_>, name: &str, except: i64) -> Result<()> {
    if ctx.n("SELECT count(*) FROM ws.org_organizations WHERE name=?1 AND id<>?2", &[T(name), N(except)])? != 0 {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn unique_team(ctx: &Context<'_>, org: i64, name: &str, except: i64) -> Result<()> {
    if ctx.n("SELECT count(*) FROM ws.org_teams WHERE org=?1 AND name=?2 AND id<>?3", &[N(org), T(name), N(except)])? != 0 {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn team(ctx: &Context<'_>, org: i64, f: &mut Fields) -> Result<i64> {
    let team = f.id("team")?;
    if ctx.n("SELECT count(*) FROM ws.org_teams WHERE org=?1 AND id=?2", &[N(org), N(team)])? != 1 {
        return Err(Error::Missing);
    }
    Ok(team)
}

fn repo(ctx: &Context<'_>, name: &str) -> Result<()> {
    if !copy_lease::slug(name) {
        return Err(Error::Invalid);
    }
    if !ctx.actor.visible.iter().any(|r| r == name) {
        return Err(Error::Missing);
    }
    Ok(())
}

fn update_member(ctx: &Context<'_>, org: i64, f: &mut Fields) -> Result<()> {
    require(ctx.owner())?;
    let name = target_user(ctx, f.take("user")?)?;
    let role = f.take("role")?;
    if !matches!(role.as_str(), "owner" | "admin" | "member" | "none") {
        return Err(Error::Invalid);
    }
    let rows = ctx.get::<1>(
        "SELECT role FROM ws.org_members WHERE org=?1 AND username=?2",
        &[N(org), T(&name)],
        1,
    )?;
    if rows.first().is_some_and(|[value]| value == "owner") && role != "owner"
        && ctx.n("SELECT count(*) FROM ws.org_members WHERE org=?1 AND role='owner'", &[N(org)])? == 1
    {
        return Err(Error::Conflict);
    }
    if role == "none" {
        ctx.change("DELETE FROM ws.org_members WHERE org=?1 AND username=?2", &[N(org), T(&name)])?;
        access::refresh(ctx.db, org)?;
    } else {
        if rows.is_empty() {
            remaining(ctx.n("SELECT count(*) FROM ws.org_members WHERE org=?1", &[N(org)])?, MAX_MEMBERS)?;
        }
        ctx.exec(
            "INSERT INTO ws.org_members(org,username,role) VALUES(?1,?2,?3)
             ON CONFLICT(org,username) DO UPDATE SET role=excluded.role",
            &[N(org), T(&name), T(&role)],
        )?;
    }
    Ok(())
}

fn update_repository(ctx: &Context<'_>, org: i64, f: &mut Fields, attach: bool) -> Result<()> {
    require(ctx.owner())?;
    let slug = f.take("repository")?;
    repo(ctx, &slug)?;
    if attach {
        require(ctx.writable_repos.contains(&slug.as_str()))?;
        remaining(ctx.n("SELECT count(*) FROM ws.org_repositories WHERE org=?1", &[N(org)])?, MAX_REPOS)?;
        if ctx.n("SELECT count(*) FROM ws.org_repositories WHERE slug=?1", &[T(&slug)])? != 0 {
            return Err(Error::Conflict);
        }
        ctx.exec("INSERT INTO ws.org_repositories(org,slug) VALUES(?1,?2)", &[N(org), T(&slug)])?;
    } else {
        ctx.change("DELETE FROM ws.org_repositories WHERE org=?1 AND slug=?2", &[N(org), T(&slug)])?;
        access::refresh(ctx.db, org)?;
    }
    Ok(())
}

fn update_team_member(ctx: &Context<'_>, org: i64, id: i64, f: &mut Fields, add: bool) -> Result<()> {
    require(ctx.owner())?;
    let name = target_user(ctx, f.take("user")?)?;
    if ctx.n("SELECT count(*) FROM ws.org_members WHERE org=?1 AND username=?2", &[N(org), T(&name)])? != 1 {
        return Err(Error::Missing);
    }
    let fields = [N(org), N(id), T(&name)];
    let exists = ctx.n("SELECT count(*) FROM ws.org_team_members WHERE org=?1 AND team=?2 AND username=?3", &fields)? == 1;
    if exists == add {
        return Err(Error::Conflict);
    }
    if add {
        let scopes = ctx.get::<1>("SELECT slug FROM ws.org_team_grants WHERE org=?1 AND team=?2", &[N(org), N(id)], MAX_REPOS as usize)?;
        require(scopes.iter().all(|[slug]| ctx.writable_repos.contains(&slug.as_str())))?;
        ctx.exec("INSERT INTO ws.org_team_members(org,team,username) VALUES(?1,?2,?3)", &fields)?;
    } else {
        ctx.change("DELETE FROM ws.org_team_members WHERE org=?1 AND team=?2 AND username=?3", &fields)?;
    }
    access::refresh(ctx.db, org)
}

fn update_team_grant(ctx: &Context<'_>, org: i64, id: i64, f: &mut Fields) -> Result<()> {
    require(ctx.owner())?;
    let slug = f.take("repository")?;
    repo(ctx, &slug)?;
    if ctx.n("SELECT count(*) FROM ws.org_repositories WHERE org=?1 AND slug=?2", &[N(org), T(&slug)])? != 1 {
        return Err(Error::Missing);
    }
    let access = access::level(&f.take("level")?).ok_or(Error::Invalid)?;
    if access == 0 {
        ctx.change("DELETE FROM ws.org_team_grants WHERE org=?1 AND team=?2 AND slug=?3", &[N(org), N(id), T(&slug)])?;
    } else {
        require(ctx.writable_repos.contains(&slug.as_str()))?;
        ctx.exec(
            "INSERT INTO ws.org_team_grants(org,team,slug,level) VALUES(?1,?2,?3,?4)
             ON CONFLICT(org,team,slug) DO UPDATE SET level=excluded.level",
            &[N(org), N(id), T(&slug), N(access)],
        )?;
    }
    access::refresh(ctx.db, org)
}

pub(super) fn apply(ctx: &Context<'_>, action: &str, f: &mut Fields) -> Result<String> {
    let base = ctx.base();
    if action == "create_organization" {
        require(ctx.owner())?;
        let name = f.name("name", 64)?;
        remaining(ctx.n("SELECT count(*) FROM ws.org_organizations", &[])?, MAX_ORGS)?;
        unique_organization(ctx, &name, 0)?;
        ctx.exec("INSERT INTO ws.org_organizations(name,creator,created) VALUES(?1,?2,?3)",
            &[T(&name), T(&ctx.actor.name), N(ctx.now)])?;
        let org = ctx.n("SELECT last_insert_rowid()", &[])?;
        ctx.exec("INSERT INTO ws.org_members(org,username,role) VALUES(?1,?2,'owner')", &[N(org), T(&ctx.actor.name)])?;
        ctx.audit("organization.created", &format!("org:{org}"), &name)?;
        return Ok(format!("{base}?org={org}"));
    }

    let org = f.id("org")?;
    let (owner, manager) = management(ctx, org)?;
    let mut redirect = format!("{base}?org={org}");
    match action {
        "rename_organization" => {
            require(owner)?;
            let name = f.name("name", 64)?;
            unique_organization(ctx, &name, org)?;
            ctx.change("UPDATE ws.org_organizations SET name=?2 WHERE id=?1", &[N(org), T(&name)])?;
        }
        "remove_organization" => {
            require(ctx.owner())?;
            ctx.exec("DELETE FROM ws.org_repositories WHERE org=?1", &[N(org)])?;
            access::refresh(ctx.db, org)?;
            ctx.change("DELETE FROM ws.org_organizations WHERE id=?1", &[N(org)])?;
            redirect = base;
        }
        "organization_member" => update_member(ctx, org, f)?,
        "attach_repository" | "detach_repository" => update_repository(ctx, org, f, action == "attach_repository")?,
        "create_team" => {
            require(manager)?;
            let name = f.name("name", 64)?;
            remaining(ctx.n("SELECT count(*) FROM ws.org_teams WHERE org=?1", &[N(org)])?, MAX_TEAMS)?;
            unique_team(ctx, org, &name, 0)?;
            ctx.exec("INSERT INTO ws.org_teams(org,name) VALUES(?1,?2)", &[N(org), T(&name)])?;
            let id = ctx.n("SELECT last_insert_rowid()", &[])?;
            let _ = write!(redirect, "&team={id}");
        }
        "rename_team" | "remove_team" | "add_team_member" | "remove_team_member" | "team_grant" => {
            let id = team(ctx, org, f)?;
            match action {
                "rename_team" => {
                    require(manager)?;
                    let name = f.name("name", 64)?;
                    unique_team(ctx, org, &name, id)?;
                    ctx.change("UPDATE ws.org_teams SET name=?3 WHERE org=?1 AND id=?2", &[N(org), N(id), T(&name)])?;
                }
                "remove_team" => {
                    require(ctx.owner())?;
                    ctx.change("DELETE FROM ws.org_teams WHERE org=?1 AND id=?2", &[N(org), N(id)])?;
                    access::refresh(ctx.db, org)?;
                }
                "add_team_member" | "remove_team_member" => update_team_member(ctx, org, id, f, action == "add_team_member")?,
                _ => update_team_grant(ctx, org, id, f)?,
            }
            if action != "remove_team" {
                let _ = write!(redirect, "&team={id}");
            }
        }
        _ => return Err(Error::Invalid),
    }
    ctx.audit("organization.updated", &format!("org:{org}"), action)?;
    Ok(redirect)
}
