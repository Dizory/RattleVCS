// SPDX-License-Identifier: MIT
//! Private dependency inventory and owner-approved targets. The inventory is
//! derived from one live branch head, with fresh checks again at submission.
use super::*;
mod manifests;
use manifests::{manifest, parse, valid_name, version};
const MAX_GOALS: usize = 256;
const PAGE: usize = 24;

#[derive(Debug)]
struct Goal {
    id: i64,
    tool: String,
    name: String,
    target: String,
    author: String,
    updated: String,
}

fn catalogue(c: &Context) -> Result<Vec<Goal>> {
    c.get::<6>("SELECT id,tool,name,target,author,updated FROM ws.dependency_versions WHERE slug=?1 ORDER BY tool,name",&[T(c.slug)],MAX_GOALS)?
        .into_iter().map(|[id,tool,name,target,author,updated]|{
            if !valid_name(&tool,&name)||version(&target).is_none(){return Err(Error::Io)}
            Ok(Goal{id:number(&id)?,tool,name,target,author,updated})
        }).collect()
}

fn configure(c: &Context, f: &mut Fields, remove: bool) -> Result<String> {
    if !c.owner() {
        return Err(Error::Denied);
    }
    let id = f.number("id")?;
    let tool = f.take("tool")?;
    let name = f.take("name")?;
    if !valid_name(&tool, &name) {
        return Err(Error::Invalid);
    }
    let prev = catalogue(c)?
        .into_iter()
        .find(|row| row.tool == tool && row.name == name);
    if prev.as_ref().map_or(0, |g| g.id) != id || remove && id == 0 {
        return Err(Error::Conflict);
    }
    if id > 0 {
        c.change(
            "DELETE FROM ws.dependency_versions WHERE slug=?1 AND id=?2",
            &[T(c.slug), N(id)],
        )?;
    }
    let subject = format!("{tool}/{name}");
    if remove {
        c.audit("dependency.removed", &subject, "")?;
    } else {
        let target = f.take("target")?;
        if version(&target).is_none() {
            return Err(Error::Invalid);
        }
        if c.n(
            "SELECT count(*) FROM ws.dependency_versions WHERE slug=?1",
            &[T(c.slug)],
        )? >= MAX_GOALS as i64
        {
            return Err(Error::Full);
        }
        // Allocate a new identifier even when returning to an earlier version.
        // An old browser form cannot revive a previously withdrawn recommendation.
        c.change(
            "INSERT INTO ws.dependency_versions(slug,tool,name,target,author,updated)
                  VALUES(?1,?2,?3,?4,?5,?6)",
            &[
                T(c.slug),
                T(&tool),
                T(&name),
                T(&target),
                T(&c.actor.name),
                N(c.now),
            ],
        )?;
        c.audit("dependency.approved", &subject, &target)?;
    }
    Ok(format!("{}?manage=1", c.base()))
}

fn upgrade(db: &Db, g: &Goal, body: &str) -> Result<String> {
    let mut updated = body.to_owned();
    let mut changed = false;
    for pin in parse(db, &g.tool, body)?.into_iter().rev() {
        if pin.name == g.name && version(pin.current) < version(&g.target) {
            updated.replace_range(pin.range, &g.target);
            changed = true;
        }
    }
    if !changed {
        return Err(Error::Conflict);
    }
    if !rv_git::editable_text(&updated) {
        return Err(Error::Full);
    }
    Ok(updated)
}

pub(super) fn apply(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    match act {
        "approve" | "remove" => return configure(c, f, act == "remove"),
        "prepare" => {}
        _ => return Err(Error::Invalid),
    }
    let (branch, oid) = release::selection(c, f)?;
    let id = f.id("id")?;
    let path = f.take("path")?;
    let goal = catalogue(c)?
        .into_iter()
        .find(|g| g.id == id)
        .ok_or(Error::Conflict)?;
    if manifest(&path) != Some(goal.tool.as_str()) {
        return Err(Error::Invalid);
    }
    let tree = c
        .repo
        .ok_or(Error::Missing)?
        .snapshot(&branch, &oid, None)
        .map_err(archive::error)?;
    let file = tree
        .files
        .iter()
        .find(|x| x.name == path)
        .ok_or(Error::Missing)?;
    let text = str::from_utf8(&file.bytes).map_err(|_| Error::Invalid)?;
    let body = upgrade(c.db, &goal, text)?;
    let subject = format!("{}/{}", goal.tool, goal.name);
    let at = archive::digest(path.as_bytes())?;
    let label = format!(
        "{} {} · {} · {}",
        goal.name.chars().take(24).collect::<String>(),
        goal.target.chars().take(16).collect::<String>(),
        &oid[..8],
        &at[..6]
    );
    let url = environments::from_update(c, &label, &branch, &oid, &path, &body)?;
    c.audit("dependency.prepared", &subject, &goal.target)?;
    Ok(url)
}

fn goal_fields(g: &Goal) -> String {
    num_field("id", g.id) + &hidden("tool", &g.tool) + &hidden("name", &g.name)
}
fn target_input(c: &Context, target: &str) -> String {
    format!(
        r#"<label>{}<input type="text" name="target" required maxlength="32" value="{}" placeholder="1.2.3" autocomplete="off"></label>"#,
        c.t("Версия", "Version"),
        e(target)
    )
}

fn manage(c: &Context, goals: &[Goal], offset: usize, out: &mut String) -> Result<()> {
    let t = |a, b| c.t(a, b);
    let editable = c.owner() && !c.archived;
    if editable {
        let _ = write!(
            out,
            r#"<section class="ws-panel">{}{}<label>{}<select name="tool"><option value="cargo">Cargo</option><option value="npm">npm</option><option value="pip">pip</option></select></label><label>{}<input required name="name" maxlength="96" autocomplete="off" placeholder="example"></label>{}{}</form></section>"#,
            c.form("approve"),
            num_field("id", 0),
            t("Менеджер", "Package manager"),
            t("Пакет", "Package"),
            target_input(c, ""),
            button(t("Одобрить версию", "Approve version"), true)
        );
    }
    if goals.is_empty() {
        out.push_str(&empty(t("Нет одобренных версий.", "No approved versions.")));
    }
    out.push_str(r#"<div class="ws-feed">"#);
    for g in goals.iter().skip(offset).take(PAGE) {
        let _ = write!(
            out,
            r#"<article class="ws-item"><div><span class="ws-title">{}</span> <code>{}</code><small>{} · {} · {}</small></div>"#,
            e(&g.name),
            e(&g.target),
            e(&g.tool),
            e(&g.author),
            stamp(&g.updated)
        );
        if editable {
            let _ = write!(
                out,
                r#"<div class="ws-tools">{}{}{}{}</form>{}{}{}</form></div>"#,
                c.form("approve"),
                goal_fields(g),
                target_input(c, &g.target),
                button(t("Сохранить", "Save"), false),
                c.form("remove"),
                goal_fields(g),
                button(t("Убрать", "Remove"), false)
            );
        }
        out.push_str("</article>")
    }
    out.push_str("</div>");
    pages(c, "manage=1", offset, goals.len(), out);
    Ok(())
}

fn pages(c: &Context, params: &str, offset: usize, len: usize, out: &mut String) {
    let base = c.base();
    out.push_str(r#"<nav class="ws-range">"#);
    for (enabled, page, title) in [
        (
            offset > 0,
            offset.saturating_sub(PAGE),
            c.t("Назад", "Previous"),
        ),
        (offset + PAGE < len, offset + PAGE, c.t("Далее", "Next")),
    ] {
        if enabled {
            let _ = write!(
                out,
                r#"<a class="btn" href="{base}?{params}&amp;offset={page}">{title}</a>"#
            );
        }
    }
    out.push_str("</nav>");
}

fn inventory(
    c: &Context,
    goals: &[Goal],
    branch: &str,
    offset: usize,
    out: &mut String,
) -> Result<()> {
    let t = |a, b| c.t(a, b);
    let Some((branch, oid)) = (if branch.is_empty() {
        c.branches
            .iter()
            .find(|(b, _)| b == "main")
            .or_else(|| c.branches.first())
    } else {
        Some(
            c.branches
                .iter()
                .find(|(b, _)| b == branch)
                .ok_or(Error::Missing)?,
        )
    }) else {
        out.push_str(&empty(t("Сначала добавьте коммит.", "Add a commit first.")));
        return Ok(());
    };
    let _ = write!(
        out,
        r#"<form class="ws-filter" action="{}" method="get"><label>{}<select name="branch">"#,
        c.base(),
        t("Ветка", "Branch")
    );
    for (b, o) in c.branches {
        out.push_str(&option(
            b,
            &format!("{b} · {}", o.get(..10).ok_or(Error::Io)?),
            b == branch,
        ));
    }
    let _ = write!(
        out,
        "</select></label>{}</form>",
        button(t("Проверить", "Check"), false)
    );
    let tree = c
        .repo
        .ok_or(Error::Missing)?
        .snapshot(branch, oid, None)
        .map_err(archive::error)?;
    let mut count = 0usize;
    let mut available = 0usize;
    let mut manifests = 0usize;
    let mut cards = String::new();
    for file in &tree.files {
        let Some(tool) = manifest(&file.name) else {
            continue;
        };
        manifests += 1;
        if manifests > 128 {
            return Err(Error::Full);
        }
        let Ok(body) = str::from_utf8(&file.bytes) else {
            continue;
        };
        for pin in parse(c.db, tool, body)? {
            let goal = goals.iter().find(|g| g.tool == tool && g.name == pin.name);
            let newer = goal.filter(|g| version(pin.current) < version(&g.target));
            available += usize::from(newer.is_some());
            count += 1;
            if count <= offset || count > offset + PAGE {
                continue;
            }
            let row = body.as_bytes()[..pin.range.start]
                .iter()
                .filter(|b| **b == b'\n')
                .count()
                + 1;
            let _ = write!(
                cards,
                r#"<article class="ws-item"><div><span class="ws-title">{}</span> <code>{}</code><small>{} · {}:{row}</small></div>"#,
                e(pin.name),
                e(pin.current),
                e(tool),
                e(&file.name)
            );
            if let Some(g) = newer {
                let _ = write!(
                    cards,
                    r#"<div class="ws-tools"><span class="ws-state">{}</span>"#,
                    e(&g.target)
                );
                if c.can_write() {
                    let _ = write!(
                        cards,
                        "{}{}{}{}{}</form>",
                        c.form("prepare"),
                        num_field("id", g.id),
                        hidden("pin", format!("{oid}:{branch}")),
                        hidden("path", &file.name),
                        button(t("Подготовить правку", "Prepare update"), true)
                    );
                }
                cards.push_str("</div>");
            } else {
                let hint = if goal.is_some() {
                    t("Обновление не требуется", "No update needed")
                } else {
                    t("Версия не задана", "No approved version")
                };
                let _ = write!(cards, "<small>{hint}</small>");
            }
            cards.push_str("</article>");
        }
    }
    let _ = write!(
        out,
        r#"<p class="muted">{} {count} · {} {available}</p>"#,
        t("Зависимостей", "Dependencies"),
        t("Доступных обновлений", "Available updates")
    );
    if cards.is_empty() {
        out.push_str(&empty(t(
            "В выбранной версии нет подходящих записей.",
            "No matching entries at this revision.",
        )));
    } else {
        let _ = write!(out, r#"<div class="ws-feed">{cards}</div>"#);
    }
    pages(
        c,
        &format!("branch={}", repo_editor::pct(branch)),
        offset,
        count,
        out,
    );
    Ok(())
}

pub(super) fn view(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let t = |a, b| c.t(a, b);
    let offset = q.filter("offset")? as usize;
    let show = q.filter("manage")?;
    let branch = q.opt("branch");
    q.done()?;
    if show > 1 || show == 1 && !branch.is_empty() || offset % PAGE != 0 {
        return Err(Error::Invalid);
    }
    let title = t("Зависимости", "Dependencies");
    let (suffix, caption) = if show == 1 {
        ("", t("К списку зависимостей", "View dependencies"))
    } else {
        ("?manage=1", t("Одобренные версии", "Approved versions"))
    };
    let mut out = heading(
        title,
        &format!(
            r#"<a class="btn" href="{}{suffix}">{caption}</a>"#,
            c.base()
        ),
    );
    let goals = catalogue(c)?;
    if show == 1 {
        let _=write!(out,r#"<p class="muted">{}</p>"#,t("Владелец задаёт версии отдельно для каждого репозитория. Сверка выполняется локально.","The owner selects versions per repository. Checks run locally."));
        manage(c, &goals, offset, &mut out)?;
    } else {
        let _=write!(out,r#"<p class="muted">{}</p>"#,t("Проверяем простые версии X.Y.Z в Cargo.toml, package.json и requirements.txt до 8 КиБ. Правки попадут в вашу личную среду для проверки. Файлы блокировки обновите перед слиянием.","Checks simple X.Y.Z entries in Cargo.toml, package.json and requirements.txt up to 8 KiB. Review updates in a private workspace. Refresh lockfiles before merging."));
        inventory(c, &goals, &branch, offset, &mut out)?;
    }
    Ok((title.into(), out))
}
