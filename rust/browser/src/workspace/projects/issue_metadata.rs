// SPDX-License-Identifier: MIT
//! Project metadata and canonical board actions embedded on an issue.
use super::*;

pub(super) fn form(
    c: &Context,
    p: i64,
    issue: i64,
    version: &str,
    action: &'static str,
    surface: Editor,
) -> String {
    let mut html = controls(c, p, &issue.to_string(), version, action);
    if surface.issue() {
        html.push_str(&hidden("from", "issue"));
    }
    html
}

pub(super) fn summary(
    c: &Context,
    data: &Data,
    assignee: &str,
    milestone: &str,
    priority: &str,
) -> String {
    let t = |a, b| c.t(a, b);
    let assigned = if assignee.is_empty() {
        t("Без исполнителя", "Unassigned")
    } else {
        assignee
    };
    let priority = if priority == "0" {
        t("Не задан", "No priority").to_owned()
    } else {
        format!("P{priority}")
    };
    let mut html = format!(
        r#"<dl class="issue-project-summary"><div><dt>{}</dt><dd>{}</dd></div><div><dt>{}</dt><dd>{}</dd></div><div><dt>{}</dt><dd>"#,
        t("Исполнитель", "Assignee"),
        e(assigned),
        t("Приоритет", "Priority"),
        e(&priority),
        t("Этап", "Milestone")
    );
    if let Some([id, title, due, _, total, complete]) =
        data.milestones.iter().find(|[id, ..]| id == milestone)
    {
        let _ = write!(
            html,
            r#"<a href="{}?milestone={}">{}</a>"#,
            c.base(),
            e(id),
            e(title)
        );
        if !due.is_empty() {
            let _ = write!(html, r#" <time datetime="{}">{}</time>"#, e(due), e(due));
        }
        if total != "0" {
            let _ = write!(
                html,
                r#" <progress max="{}" value="{}" aria-label="{}"></progress> <span>{}/{}</span>"#,
                e(total),
                e(complete),
                t("Прогресс этапа", "Milestone progress"),
                e(complete),
                e(total)
            );
        }
    } else {
        html.push_str(t("Без этапа", "No milestone"));
    }
    html.push_str("</dd></div></dl>");
    html
}

pub(in crate::workspace) fn panel(
    c: &Context,
    i: i64,
    attached: bool,
    issue_closed: bool,
) -> Result<String> {
    let t = |a, b| c.t(a, b);
    let base = c.base();
    let data = Data::load(c, 0, attached)?;
    let surface = Editor::Issue { attached };
    let mut html = format!(
        r#"<section id="issue-projects" class="ws issue-projects" aria-labelledby="issue-projects-title"><div class="ws-head"><h2 id="issue-projects-title">{}</h2><a class="btn" href="{base}?issue={i}">{}</a></div>"#,
        t("Параметры задачи", "Issue details"),
        t("Открыть в проектах", "Open in projects")
    );
    html.push_str(&editor(c, &data, 0, i, surface)?);
    let (cards, columns) = if attached {
        (c.get::<3>("SELECT project,stage,version FROM ws.cards WHERE slug=?1 AND issue=?2 ORDER BY project",
            &[T(c.slug), N(i)], 25)?,
         c.get::<3>("SELECT project,position,title FROM ws.stages WHERE slug=?1 ORDER BY project,position",
            &[T(c.slug)], 150)?)
    } else {
        (Vec::new(), Vec::new())
    };
    let _ = write!(
        html,
        r#"<div class="ws-edit"><h3>{}</h3>"#,
        t("Доски", "Boards")
    );
    let boards = std::iter::once(("0", t("Все задачи", "All issues"))).chain(
        data.boards
            .iter()
            .map(|[id, title]| (id.as_str(), title.as_str())),
    );
    let mut available = String::new();
    let defaults = Data::defaults();
    for (id, name) in boards {
        let card = cards.iter().find(|[project, ..]| project == id);
        if id != "0" && card.is_none() {
            available.push_str(&option(id, name, false));
            continue;
        }
        let project = number(id)?;
        let (stage, version) = card.map_or(
            (if issue_closed { "4" } else { "1" }, "0"),
            |[_, stage, version]| (stage.as_str(), version.as_str()),
        );
        let entries = columns
            .iter()
            .filter(|[p, ..]| p == id)
            .map(|[_, position, title]| (position.as_str(), title.as_str()))
            .collect::<Vec<_>>();
        let choices = if entries.is_empty() {
            defaults
                .iter()
                .map(|[pos, title]| (pos.as_str(), title.as_str()))
                .collect::<Vec<_>>()
        } else {
            entries
        };
        let current = choices
            .iter()
            .find(|(pos, _)| pos == &stage)
            .ok_or(Error::Io)?;
        let _ = write!(
            html,
            r#"<div class="ws-item"><div><a href="{base}?project={project}#card-{i}">{}</a><span class="ws-state">{}</span></div>"#,
            e(name),
            e(Data::column(c, current.1))
        );
        if c.can_write() {
            let opts = choices
                .into_iter()
                .map(|(pos, title)| option(pos, Data::column(c, title), pos == stage))
                .collect::<String>();
            let _ = write!(
                html,
                r#"{}<select name="stage" aria-label="{} · {}">{opts}</select>{}</form>"#,
                form(c, project, i, version, "move", surface),
                t("Колонка", "Column"),
                e(name),
                button(t("Переместить", "Move"), false)
            );
            if project > 0 {
                let _ = write!(
                    html,
                    "{}</form>",
                    form(c, project, i, version, "remove", surface)
                        + &button(t("Убрать с доски", "Remove from board"), false)
                );
            }
        }
        html.push_str("</div>");
    }
    if c.can_write() && !available.is_empty() {
        let _ = write!(
            html,
            r#"{}{}{}{}{}<select name="project" aria-label="{}">{available}</select>{}</form>"#,
            c.form("move"),
            hidden("issue", i),
            hidden("version", 0),
            hidden("stage", 1),
            hidden("from", "issue"),
            t("Доска", "Board"),
            button(t("Добавить на доску", "Add to board"), false)
        );
    }
    html.push_str("</div></section>");
    Ok(html)
}
