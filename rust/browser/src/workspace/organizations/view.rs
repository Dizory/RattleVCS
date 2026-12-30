// SPDX-License-Identifier: MIT
use super::*;

fn title(ctx: &Context<'_>) -> &'static str {
    ctx.t("Организации и команды", "Organizations and teams")
}

fn role_label(ctx: &Context<'_>, role: &str) -> &'static str {
    match role {
        "owner" => ctx.t("Владелец", "Owner"),
        "admin" => ctx.t("Администратор", "Administrator"),
        "member" => ctx.t("Участник", "Member"),
        _ => ctx.t("Без доступа к организации", "No organization access"),
    }
}

fn grant_label(ctx: &Context<'_>, level: &str) -> &'static str {
    match level {
        "1" | "viewer" => ctx.t("Чтение", "Viewer"),
        "2" | "contributor" => ctx.t("Вклад", "Contributor"),
        _ => ctx.t("Без доступа к репозиторию", "No repository grant"),
    }
}

fn scoped_form(ctx: &Context<'_>, action: &'static str, org: i64, team: Option<i64>) -> String {
    let mut form = ctx.form(action);
    if org > 0 {
        form.push_str(&num_field("org", org));
    }
    if let Some(team) = team {
        form.push_str(&num_field("team", team));
    }
    form
}

fn action(form: String, fields: &str, label: &str, primary: bool) -> String {
    format!("{form}{fields}{}</form>", button(label, primary))
}

fn name_field(ctx: &Context<'_>, value: &str) -> String {
    format!(r#"<label>{}<input name="name" value="{}" required maxlength="64"></label>"#,
        ctx.t("Название", "Name"), e(value))
}

fn select(name: &str, label: &str, choices: &str) -> String {
    format!(r#"<label>{label}<select name="{name}" required>{choices}</select></label>"#)
}

fn roles(ctx: &Context<'_>, current: &str) -> String {
    let roles = if current.is_empty() { &["member", "admin", "owner"][..] } else { &["member", "admin", "owner", "none"][..] };
    let options = roles.iter().map(|role| option(role, role_label(ctx, role), *role == current)).collect::<String>();
    select("role", ctx.t("Роль в организации", "Organization role"), &options)
}

fn grants(ctx: &Context<'_>, current: &str) -> String {
    let pick = [("viewer", "1"), ("contributor", "2"), ("none", "0")].iter()
        .map(|(level, key)| option(level, grant_label(ctx, key), *key == current)).collect::<String>();
    select("level", ctx.t("Доступ команды", "Team access"), &pick)
}

fn show_members(ctx: &Context<'_>, org: i64) -> Result<String> {
    let list = ctx.get::<2>("SELECT m.username,m.role FROM ws.org_members m
        JOIN main.users u ON u.username=m.username WHERE m.org=?1 ORDER BY m.username", &[N(org)], MAX_MEMBERS as usize)?;
    let mut rows = String::new();
    for [user, role] in &list {
        let change = if ctx.owner() {
            let f = scoped_form(ctx, "organization_member", org, None);
            action(f, &(hidden("user", user) + &roles(ctx, role)), ctx.t("Сохранить роль", "Save role"), false)
        } else {
            String::new()
        };
        let _ = write!(rows, r#"<li class="ws-row"><strong>{}</strong><span>{}</span>{change}</li>"#,
            e(user), role_label(ctx, role));
    }
    let add = if ctx.owner() {
        let users = ctx.get::<1>(
            "SELECT u.username FROM main.users u LEFT JOIN ws.org_members m ON m.username=u.username AND m.org=?1
             WHERE m.username IS NULL ORDER BY u.username LIMIT 512", &[N(org)], 512,
        )?;
        let choices = users.iter().map(|[name]| option(name, name, false)).collect::<String>();
        if choices.is_empty() { String::new() } else {
            let user = select("user", ctx.t("Пользователь", "User"), &choices);
            let f = scoped_form(ctx, "organization_member", org, None);
            action(f, &(user + &roles(ctx, "")), ctx.t("Добавить участника", "Add member"), true)
        }
    } else {
        String::new()
    };
    Ok(format!(r#"<section class="ws-panel"><h2>{}</h2><ul class="ws-list">{rows}</ul>{add}</section>"#,
        ctx.t("Участники организации", "Organization members")))
}

fn show_repos(ctx: &Context<'_>, org: i64) -> Result<String> {
    let repos = ctx.get::<1>("SELECT slug FROM ws.org_repositories WHERE org=?1 ORDER BY slug", &[N(org)], MAX_REPOS as usize)?;
    let mut rows = String::new();
    for [repo] in repos.iter().filter(|[repo]| ctx.actor.visible.contains(repo)) {
        let remove = if ctx.owner() {
            action(scoped_form(ctx, "detach_repository", org, None),
                &hidden("repository", repo), ctx.t("Отсоединить репозиторий", "Detach repository"), false)
        } else {
            String::new()
        };
        let _ = write!(rows, r#"<li class="ws-row"><a href="/r/{}">{}</a>{remove}</li>"#, e(repo), e(repo));
    }
    let attach = if ctx.owner() {
        let all = ctx.get::<1>("SELECT slug FROM ws.org_repositories ORDER BY slug", &[], (MAX_ORGS * MAX_REPOS) as usize)?;
        let options = ctx.writable_repos.iter().filter(|slug| !all.iter().any(|[a]| a.as_str() == **slug))
            .map(|slug| option(slug, slug, false)).collect::<String>();
        if options.is_empty() { String::new() } else {
            action(scoped_form(ctx, "attach_repository", org, None),
                &select("repository", ctx.t("Репозиторий", "Repository"), &options),
                ctx.t("Подключить репозиторий", "Attach repository"), true)
        }
    } else {
        String::new()
    };
    let content = if rows.is_empty() {
        empty(ctx.t("Нет доступных репозиториев.", "No visible repositories."))
    } else {
        format!(r#"<ul class="ws-list">{rows}</ul>"#)
    };
    Ok(format!(r#"<section class="ws-panel"><h2>{}</h2>{content}{attach}</section>"#,
        ctx.t("Репозитории организации", "Organization repositories")))
}

fn show_team(ctx: &Context<'_>, org: i64, id: i64, manager: bool) -> Result<String> {
    let team = ctx.get::<1>("SELECT name FROM ws.org_teams WHERE org=?1 AND id=?2", &[N(org), N(id)], 1)?;
    let [name] = team.first().ok_or(Error::Missing)?;
    let members = ctx.get::<1>("SELECT username FROM ws.org_team_members WHERE org=?1 AND team=?2 ORDER BY username",
        &[N(org), N(id)], MAX_MEMBERS as usize)?;
    let mut rows = String::new();
    for [user] in &members {
        let remove = if ctx.owner() {
            action(scoped_form(ctx, "remove_team_member", org, Some(id)), &hidden("user", user),
                ctx.t("Исключить из команды", "Remove from team"), false)
        } else {
            String::new()
        };
        let _ = write!(rows, r#"<li class="ws-row"><strong>{}</strong>{remove}</li>"#, e(user));
    }
    let mut invite = String::new();
    let mut remove = String::new();
    if ctx.owner() {
        let available = ctx.get::<1>(
            "SELECT o.username FROM ws.org_members o LEFT JOIN ws.org_team_members t
             ON t.org=o.org AND t.username=o.username AND t.team=?2
             WHERE o.org=?1 AND t.username IS NULL ORDER BY o.username",
            &[N(org), N(id)], MAX_MEMBERS as usize,
        )?;
        let choices = available.iter().map(|[name]| option(name, name, false)).collect::<String>();
        if !choices.is_empty() {
            invite = action(scoped_form(ctx, "add_team_member", org, Some(id)),
                &select("user", ctx.t("Участник организации", "Organization member"), &choices),
                ctx.t("Добавить в команду", "Add to team"), true);
        }
        remove = action(scoped_form(ctx, "remove_team", org, Some(id)), "", ctx.t("Удалить команду", "Delete team"), false);
    }
    let title = e(name);
    let rename = if manager {
        action(scoped_form(ctx, "rename_team", org, Some(id)), &name_field(ctx, name),
            ctx.t("Переименовать команду", "Rename team"), false)
    } else {
        String::new()
    };
    let repo_grants = ctx.get::<2>("SELECT r.slug,coalesce(g.level,0) FROM ws.org_repositories r
        LEFT JOIN ws.org_team_grants g ON g.org=r.org AND g.slug=r.slug AND g.team=?2
        WHERE r.org=?1 ORDER BY r.slug", &[N(org), N(id)], MAX_REPOS as usize)?;
    let mut access = String::new();
    for [slug, level] in repo_grants.iter().filter(|[slug, _]| ctx.actor.visible.contains(slug)) {
        let f = if ctx.owner() {
            action(scoped_form(ctx, "team_grant", org, Some(id)), &(hidden("repository", slug) + &grants(ctx, level)),
                ctx.t("Сохранить доступ", "Save access"), false)
        } else {
            String::new()
        };
        let _ = write!(access, r#"<li class="ws-row"><a href="/r/{}">{}</a><span>{}</span>{f}</li>"#,
            e(slug), e(slug), grant_label(ctx, level));
    }
    let list = if rows.is_empty() { empty(ctx.t("В команде пока нет участников.", "No team members yet.")) }
        else { format!(r#"<ul class="ws-list">{rows}</ul>"#) };
    let access = if access.is_empty() { empty(ctx.t("Нет доступных репозиториев.", "No visible repositories.")) }
        else { format!(r#"<ul class="ws-list">{access}</ul>"#) };
    Ok(format!(r#"<section class="ws-panel"><h2>{title}</h2>{rename}<h3>{}</h3>{list}{invite}<h3>{}</h3>{access}{remove}</section>"#,
        ctx.t("Участники команды", "Team members"), ctx.t("Доступ команды к репозиториям", "Team repository access")))
}

fn show_org(ctx: &Context<'_>, org: i64, selected: i64) -> Result<(String, String)> {
    let (owner, manager) = management(ctx, org)?;
    let rows = ctx.get::<1>("SELECT name FROM ws.org_organizations WHERE id=?1", &[N(org)], 1)?;
    let [name] = rows.first().ok_or(Error::Missing)?;
    let rename = if owner {
        action(scoped_form(ctx, "rename_organization", org, None),
            &name_field(ctx, name), ctx.t("Переименовать", "Rename organization"), false)
    } else {
        String::new()
    };
    let base = ctx.base();
    let back = format!(r#"<a class="btn" href="{base}">{}</a>"#, title(ctx));
    let mut html = heading(name, &(back + &rename));
    html.push_str(&show_members(ctx, org)?);
    html.push_str(&show_repos(ctx, org)?);
    let teams = ctx.get::<2>("SELECT id,name FROM ws.org_teams WHERE org=?1 ORDER BY name,id", &[N(org)], MAX_TEAMS as usize)?;
    let links = teams.iter().map(|[n, name]| format!(
        r#"<li class="ws-row"><a href="{base}?org={org}&amp;team={}">{}</a></li>"#, e(n), e(name))).collect::<String>();
    let list = if links.is_empty() { empty(ctx.t("Команд пока нет.", "No teams yet.")) }
        else { format!(r#"<ul class="ws-list">{links}</ul>"#) };
    let create = if manager {
        action(scoped_form(ctx, "create_team", org, None), &name_field(ctx, ""), ctx.t("Создать команду", "Create team"), true)
    } else {
        String::new()
    };
    let _ = write!(html, r#"<section class="ws-panel"><h2>{}</h2>{list}{create}</section>"#, ctx.t("Команды", "Teams"));
    if selected != 0 {
        html.push_str(&show_team(ctx, org, selected, manager)?);
    }
    if ctx.owner() {
        let label = ctx.t("Удалить организацию", "Delete organization");
        let remove = action(scoped_form(ctx, "remove_organization", org, None), "", label, false);
        let _ = write!(html, r#"<details class="ws-panel"><summary>{label}</summary>{remove}</details>"#);
    }
    Ok((name.clone(), html))
}

pub(in super::super) fn view(ctx: &Context<'_>, mut q: Fields) -> Result<(String, String)> {
    let org = q.filter("org")?;
    let team = q.filter("team")?;
    q.done()?;
    if org != 0 {
        return show_org(ctx, org, team);
    }
    if team != 0 {
        return Err(Error::Invalid);
    }
    let list = ctx.get::<2>("SELECT o.id,o.name FROM ws.org_organizations o
        LEFT JOIN ws.org_members m ON m.org=o.id AND m.username=?1
        WHERE ?2=1 OR m.username IS NOT NULL ORDER BY o.name,o.id",
        &[T(&ctx.actor.name), N(i64::from(ctx.owner()))], MAX_ORGS as usize)?;
    let base = ctx.base();
    let rows = list.iter().map(|[id, name]| format!(
        r#"<li class="ws-row"><a href="{base}?org={}">{}</a></li>"#, e(id), e(name))).collect::<String>();
    let create = if ctx.owner() {
        action(ctx.form("create_organization"), &name_field(ctx, ""), ctx.t("Создать организацию", "Create organization"), true)
    } else {
        String::new()
    };
    let title = title(ctx);
    let listing = if rows.is_empty() {
        empty(ctx.t("Нет доступных организаций.", "No visible organizations."))
    } else {
        format!(r#"<ul class="ws-list">{rows}</ul>"#)
    };
    Ok((title.into(), heading(title, &create) + &listing))
}
