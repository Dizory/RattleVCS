// SPDX-License-Identifier: MIT
//! A card always refers to a real issue in this repository. The built-in
//! board contains every issue, named boards contain explicit selections.
use super::*;
mod issue_metadata;
mod issue_list;
pub(super) use issue_metadata::panel as issue_panel;
pub(super) use issue_list::load as list_scope;
const COLORS: [&str; 7] = ["blue", "green", "red", "violet", "orange", "gray", "cyan"];
const STAGES: [(&str, &str); 4] = [
    ("В планах", "Backlog"),
    ("В работе", "In progress"),
    ("Проверка", "In review"),
    ("Готово", "Done"),
];

fn date(v: &str) -> bool {
    if v.is_empty() {
        return true;
    }
    let b = v.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b
            .iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return false;
    }
    let Ok(y) = v[..4].parse::<u32>() else {
        return false;
    };
    let Ok(m) = v[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(d) = v[8..].parse::<u32>() else {
        return false;
    };
    y >= 1
        && d >= 1
        && d <= match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
            2 => 28,
            _ => 0,
        }
}

fn project(c: &Context, p: i64) -> Result<()> {
    if p > 0
        && c.n(
            "SELECT count(*) FROM ws.projects WHERE slug=?1 AND id=?2",
            &[T(c.slug), N(p)],
        )? != 1
    {
        return Err(Error::Missing);
    }
    Ok(())
}
fn issue(c: &Context, i: i64) -> Result<()> {
    if c.n(
        "SELECT count(*) FROM main.issues WHERE slug=?1 AND number=?2",
        &[T(c.slug), N(i)],
    )? == 1
    {
        Ok(())
    } else {
        Err(Error::Missing)
    }
}
fn check_user(c: &Context, user: &str) -> Result<()> {
    if !user.is_empty()&&c.n("SELECT count(*) FROM main.users u WHERE u.username=?1 AND
        (u.role='owner' OR EXISTS(SELECT 1 FROM main.repo_grants g WHERE g.slug=?2 AND g.username=u.username))",
        &[T(user),T(c.slug)])?!=1{return Err(Error::Invalid)}
    Ok(())
}
fn setup_board(c: &Context, p: i64) -> Result<()> {
    if c.n(
        "SELECT count(*) FROM ws.stages WHERE slug=?1 AND project=?2",
        &[T(c.slug), N(p)],
    )? == 0
    {
        // Empty names are not accepted from forms. Store translation-neutral
        // defaults as an explicit token so colleagues can use different locales.
        for n in 1..=4 {
            c.exec(
                "INSERT INTO ws.stages(slug,project,position,title) VALUES(?1,?2,?3,?4)",
                &[T(c.slug), N(p), N(n), T(&format!("@{n}"))],
            )?;
        }
    }
    Ok(())
}
pub(super) fn apply(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    let s = c.slug;
    let base = c.base();
    let user = &c.actor.name;
    let p = f.filter("project")?;
    project(c, p)?;
    let back = format!("{base}?project={p}");
    let from = f.opt("from");
    let issue_return = from == "issue";
    if !from.is_empty() && !(issue_return && matches!(act, "move" | "remove" | "ticket" | "tag" | "untag")) {
        return Err(Error::Invalid);
    }
    match act {
        "create-project" | "create-label" | "create-milestone" => {
            let title = f.name("name", if act == "create-label" { 32 } else { 64 })?;
            let (table, max) = match act {
                "create-project" => ("projects", 24),
                "create-label" => ("labels", 48),
                _ => ("milestones", 48),
            };
            if c.n(
                &format!("SELECT count(*) FROM ws.{table} WHERE slug=?1"),
                &[T(s)],
            )? >= max
            {
                return Err(Error::Full);
            }
            if act == "create-project" {
                c.change("INSERT OR IGNORE INTO ws.projects(slug,name,creator,created) VALUES(?1,?2,?3,?4)",&[T(s),T(&title),T(user),N(c.now)])?;
                let id = c.n("SELECT last_insert_rowid()", &[])?;
                setup_board(c, id)?;
                c.audit("project.created", &id.to_string(), &title)?;
                return Ok(format!("{base}?project={id}"));
            }
            if act == "create-label" {
                let color = f.take("color")?;
                if !COLORS.contains(&color.as_str()) {
                    return Err(Error::Invalid);
                }
                c.change(
                    "INSERT OR IGNORE INTO ws.labels(slug,name,color) VALUES(?1,?2,?3)",
                    &[T(s), T(&title), T(&color)],
                )?;
                c.audit("label.created", "", &title)?;
            } else {
                let due = f.opt("due");
                if !date(&due) {
                    return Err(Error::Invalid);
                }
                c.change(
                    "INSERT OR IGNORE INTO ws.milestones(slug,name,due) VALUES(?1,?2,?3)",
                    &[T(s), T(&title), T(&due)],
                )?;
                c.audit("milestone.created", "", &title)?;
            }
            return Ok(format!("{back}&manage=1"));
        }
        "milestone-state" => {
            let id = f.id("milestone")?;
            let was = f.number("closed")?;
            if was > 1 {
                return Err(Error::Invalid);
            }
            c.change(
                "UPDATE ws.milestones SET closed=1-closed WHERE slug=?1 AND id=?2 AND closed=?3",
                &[T(s), N(id), N(was)],
            )?;
            c.audit(
                "milestone.changed",
                &id.to_string(),
                if was == 0 { "closed" } else { "open" },
            )?;
            return Ok(format!("{back}&manage=1"));
        }
        "rename-stage" | "add-stage" => {
            let title = f.name("name", 30)?;
            if title.starts_with('@') {
                return Err(Error::Invalid);
            }
            setup_board(c, p)?;
            if act == "rename-stage" {
                let pos = f.id("stage")?;
                let old = f.take("previous")?;
                c.change("UPDATE OR IGNORE ws.stages SET title=?4 WHERE slug=?1 AND project=?2 AND position=?3 AND title=?5 COLLATE BINARY",
                    &[T(s),N(p),N(pos),T(&title),T(&old)])?;
            } else {
                let next = c.n(
                    "SELECT count(*)+1 FROM ws.stages WHERE slug=?1 AND project=?2",
                    &[T(s), N(p)],
                )?;
                if next > 6 {
                    return Err(Error::Full);
                }
                c.change("INSERT OR IGNORE INTO ws.stages(slug,project,position,title) VALUES(?1,?2,?3,?4)",&[T(s),N(p),N(next),T(&title)])?;
            }
            c.audit("project.column", &p.to_string(), &title)?;
            return Ok(format!("{back}&manage=1"));
        }
        _ => (),
    }
    let i = f.id("issue")?;
    issue(c, i)?;
    let redirect = |board: String| {
        if issue_return { format!("/r/{s}/issues/{i}#issue-projects") } else { board }
    };
    let version = f.number("version")?;
    let subject = format!("issue:{i}");
    match act {
        "move" => {
            let stage = f.id("stage")?;
            setup_board(c, p)?;
            if c.n(
                "SELECT count(*) FROM ws.stages WHERE slug=?1 AND project=?2 AND position=?3",
                &[T(s), N(p), N(stage)],
            )? != 1
            {
                return Err(Error::Invalid);
            }
            let old=c.n("SELECT coalesce((SELECT version FROM ws.cards WHERE slug=?1 AND project=?2 AND issue=?3),0)",&[T(s),N(p),N(i)])?;
            if version != old {
                return Err(Error::Conflict);
            }
            c.change("INSERT INTO ws.cards(slug,project,issue,stage,version,changed_by,changed) VALUES(?1,?2,?3,?4,?5+1,?6,?7)
                    ON CONFLICT(slug,project,issue) DO UPDATE SET stage=excluded.stage,version=excluded.version,changed_by=excluded.changed_by,changed=excluded.changed
                    WHERE version=?5",&[T(s),N(p),N(i),N(stage),N(version),T(user),N(c.now)])?;
            c.audit("issue.moved", &subject, &format!("{p}/{stage}"))?;
            Ok(redirect(format!("{back}#card-{i}")))
        }
        "remove" if p > 0 => {
            c.change(
                "DELETE FROM ws.cards WHERE slug=?1 AND project=?2 AND issue=?3 AND version=?4",
                &[T(s), N(p), N(i), N(version)],
            )?;
            c.audit("project.removed", &subject, &p.to_string())?;
            Ok(redirect(back))
        }
        "ticket" | "tag" | "untag" => {
            let old = c.n(
                "SELECT coalesce((SELECT version FROM ws.tickets WHERE slug=?1 AND issue=?2),0)",
                &[T(s), N(i)],
            )?;
            if old != version {
                return Err(Error::Conflict);
            }
            if act == "ticket" {
                let assignee = f.take("assignee")?;
                check_user(c, &assignee)?;
                let priority = f.number("priority")?;
                let milestone = f.number("milestone")?;
                if priority > 4
                    || milestone != 0
                        && c.n(
                            "SELECT count(*) FROM ws.milestones WHERE slug=?1 AND id=?2 AND
                  (closed=0 OR id=(SELECT milestone FROM ws.tickets WHERE slug=?1 AND issue=?3))",
                            &[T(s), N(milestone), N(i)],
                        )? != 1
                {
                    return Err(Error::Invalid);
                }
                c.change("INSERT INTO ws.tickets VALUES(?1,?2,?3+1,?4,?5,?6,?7,?8)
                        ON CONFLICT(slug,issue) DO UPDATE SET version=excluded.version,assignee=excluded.assignee,milestone=excluded.milestone,
                        priority=excluded.priority,changed_by=excluded.changed_by,changed=excluded.changed WHERE version=?3",
                    &[T(s),N(i),N(version),T(&assignee),N(milestone),N(priority),T(user),N(c.now)])?;
                c.audit("issue.assigned", &subject, &assignee)?;
            } else {
                let label = f.id("label")?;
                let key = [T(s), N(i), N(label)];
                if act == "tag" {
                    if c.n(
                        "SELECT count(*) FROM ws.tags WHERE slug=?1 AND issue=?2",
                        &key[..2],
                    )? >= 8
                    {
                        return Err(Error::Full);
                    }
                    c.change("INSERT OR IGNORE INTO ws.tags SELECT ?1,?2,id FROM ws.labels WHERE slug=?1 AND id=?3",&key)?;
                } else {
                    c.change(
                        "DELETE FROM ws.tags WHERE slug=?1 AND issue=?2 AND label=?3",
                        &key,
                    )?;
                }
                c.exec("INSERT INTO ws.tickets VALUES(?1,?2,?3+1,'',0,0,?4,?5)
                     ON CONFLICT(slug,issue) DO UPDATE SET version=excluded.version,changed_by=excluded.changed_by,changed=excluded.changed",
                     &[T(s),N(i),N(version),T(user),N(c.now)])?;
                c.audit(
                    if act == "tag" {
                        "issue.labeled"
                    } else {
                        "issue.unlabeled"
                    },
                    &subject,
                    &label.to_string(),
                )?;
            }
            Ok(redirect(format!("{back}&issue={i}")))
        }
        _ => Err(Error::Invalid),
    }
}

struct Data {
    boards: Vec<[String; 2]>,
    columns: Vec<[String; 2]>,
    members: Vec<[String; 1]>,
    milestones: Vec<[String; 6]>,
    labels: Vec<[String; 3]>,
}
impl Data {
    fn load(c: &Context, p: i64, attached: bool) -> Result<Self> {
        let args = [T(c.slug), N(p)];
        let slug = &args[..1];
        let members=c.get("SELECT username FROM main.users u WHERE role='owner' OR EXISTS
            (SELECT 1 FROM main.repo_grants g WHERE g.username=u.username AND g.slug=?1) ORDER BY username",slug,512)?;
        if !attached {
            return Ok(Self {
                boards: Vec::new(), columns: Self::defaults(), members,
                milestones: Vec::new(), labels: Vec::new(),
            });
        }
        let boards = c.get(
            "SELECT id,name FROM ws.projects WHERE slug=?1 ORDER BY name",
            slug,
            24,
        )?;
        let mut columns = c.get(
            "SELECT position,title FROM ws.stages WHERE slug=?1 AND project=?2 ORDER BY position",
            &args,
            6,
        )?;
        if columns.is_empty() {
            columns = Self::defaults();
        }
        let milestones=c.get("SELECT m.id,m.name,m.due,m.closed,count(i.number),coalesce(sum(i.status='closed'),0)
          FROM ws.milestones m LEFT JOIN ws.tickets t ON m.slug=t.slug AND m.id=t.milestone
          LEFT JOIN main.issues i ON t.slug=i.slug AND t.issue=i.number WHERE m.slug=?1 GROUP BY m.id ORDER BY m.closed,m.due='',m.due,m.name",slug,48)?;
        let labels = c.get(
            "SELECT id,name,color FROM ws.labels WHERE slug=?1 ORDER BY name",
            slug,
            48,
        )?;
        Ok(Self {
            boards,
            columns,
            members,
            milestones,
            labels,
        })
    }
    fn defaults() -> Vec<[String; 2]> {
        (1..=4).map(|i| [i.to_string(), format!("@{i}")]).collect()
    }
    fn column<'a>(c: &Context, title: &'a str) -> &'a str {
        if let Some((ru, en)) = title
            .strip_prefix('@')
            .and_then(|i| i.parse::<usize>().ok())
            .and_then(|i| STAGES.get(i.wrapping_sub(1)))
        {
            c.t(ru, en)
        } else {
            title
        }
    }
    fn stages(&self, c: &Context, index: &str) -> String {
        self.columns
            .iter()
            .map(|[pos, title]| option(pos, Self::column(c, title), pos == index))
            .collect()
    }
}
pub(super) fn chip(color: &str, name: &str) -> String {
    let choice = if COLORS.contains(&color) {
        color
    } else {
        "gray"
    };
    format!(r#"<span class="ws-tag ws-{choice}">{}</span>"#, e(name))
}
fn controls(c: &Context, p: i64, i: &str, version: &str, act: &'static str) -> String {
    format!(
        "{}{}{}{}",
        c.form(act),
        hidden("project", p),
        hidden("issue", i),
        hidden("version", version)
    )
}
fn manage(c: &Context, d: &Data, p: i64, html: &mut String) {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let add = button(t("Добавить", "Add"), true);
    let project = hidden("project", p);
    let title = t("Колонки доски", "Board columns");
    let _ = write!(html, r#"<div class="ws-manage"><section><h2>{title}</h2>"#);
    for [pos, old] in &d.columns {
        let _ = write!(
            html,
            r#"{}{}{}{}<input required name="name" maxlength="30" aria-label="{title} {pos}" value="{}">{}</form>"#,
            c.form("rename-stage"),
            project,
            hidden("stage", pos),
            hidden("previous", old),
            e(Data::column(c, old)),
            button(t("Переименовать", "Rename"), false)
        );
    }
    if d.columns.len() < 6 {
        let _ = write!(
            html,
            r#"{}{}<input required name="name" maxlength="30" aria-label="{}" placeholder="{}">{add}</form>"#,
            c.form("add-stage"),
            project,
            t("Новая колонка", "New column"),
            t("Новая колонка", "New column")
        );
    }
    html.push_str("</section><section>");
    let name = t("Название метки", "Label name");
    let _ = write!(
        html,
        r#"<h2>{}</h2>{}{}<input name="name" required maxlength="32" aria-label="{name}" placeholder="{name}"><select name="color" aria-label="{}">"#,
        t("Метки", "Labels"),
        c.form("create-label"),
        project,
        t("Цвет", "Color")
    );
    for (col, ru) in COLORS.iter().zip([
        "Синий",
        "Зелёный",
        "Красный",
        "Фиолетовый",
        "Оранжевый",
        "Серый",
        "Бирюзовый",
    ]) {
        html.push_str(&option(col, c.t(ru, col), false))
    }
    let _ = write!(html, r#"</select>{add}</form><div class="ws-tags">"#);
    for [_, name, color] in &d.labels {
        html.push_str(&chip(color, name))
    }
    let name = t("Название этапа", "Milestone name");
    let _ = write!(
        html,
        r#"</div></section><section><h2>{}</h2>{}{}<input name="name" required maxlength="64" aria-label="{name}" placeholder="{name}"><input type="date" name="due" aria-label="{}">{add}</form>"#,
        t("Этапы", "Milestones"),
        c.form("create-milestone"),
        project,
        t("Срок", "Due date")
    );
    for [id, name, due, closed, total, done] in &d.milestones {
        let _ = write!(
            html,
            r#"<div class="ws-progress"><div><a href="{}?project={p}&amp;milestone={id}">{}</a><small>{} · {done}/{total}</small><progress max="{}" value="{done}">{done}/{total}</progress></div>{}{}{}{}{}</form></div>"#,
            c.base(),
            e(name),
            e(due),
            if total == "0" { "1" } else { total },
            c.form("milestone-state"),
            project,
            hidden("milestone", id),
            hidden("closed", closed),
            button(
                if closed == "1" {
                    t("Открыть", "Reopen")
                } else {
                    t("Завершить", "Close")
                },
                false
            )
        );
    }
    html.push_str("</section></div>");
}
#[derive(Clone, Copy)]
enum Editor {
    Board,
    Issue { attached: bool },
}
impl Editor {
    fn issue(self) -> bool {
        matches!(self, Self::Issue { .. })
    }
}

fn editor(c: &Context, d: &Data, p: i64, i: i64, surface: Editor) -> Result<String> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let key = [T(c.slug), N(i)];
    let attached = !matches!(surface, Editor::Issue { attached: false });
    let query = if attached {
        "SELECT i.title,i.status,coalesce(t.version,0),coalesce(t.assignee,''),coalesce(t.milestone,0),coalesce(t.priority,0)
         FROM main.issues i LEFT JOIN ws.tickets t ON t.slug=i.slug AND t.issue=i.number WHERE i.slug=?1 AND i.number=?2"
    } else {
        "SELECT title,status,0,'',0,0 FROM main.issues WHERE slug=?1 AND number=?2"
    };
    let [title, status, v, assignee, milestone, priority] = c.get(query, &key, 1)?.pop().ok_or(Error::Missing)?;
    let mut html = if surface.issue() { String::from(r#"<div class="ws-edit">"#) } else { format!(
        r#"<div class="ws-edit"><div><a href="/r/{}/issues/{i}">#{i} · {}</a> <span class="ws-state">{}</span></div>"#,
        c.slug,
        e(&title),
        if status == "open" {
            t("Открыта", "Open")
        } else {
            t("Закрыта", "Closed")
        }
    ) };
    let save = button(t("Сохранить", "Save"), true);
    let edit = |act| issue_metadata::form(c, p, i, &v, act, surface);
    let mut users = option("", t("Без исполнителя", "Unassigned"), assignee.is_empty());
    for [user] in &d.members {
        users.push_str(&option(user, user, *user == assignee))
    }
    let mut miles = option("0", t("Без этапа", "No milestone"), milestone == "0");
    for [id, name, _, closed, ..] in &d.milestones {
        if closed == "0" || *id == milestone {
            miles.push_str(&option(id, name, *id == milestone))
        }
    }
    let mut priorities = option("0", t("Не задан", "No priority"), priority == "0");
    for n in 1..=4 {
        priorities.push_str(&option(
            &n.to_string(),
            &format!("P{n}"),
            priority == n.to_string(),
        ))
    }
    if surface.issue() {
        html.push_str(&issue_metadata::summary(c, d, &assignee, &milestone, &priority));
    }
    if c.can_write() {
        let _ = write!(
            html,
            r#"{}<label>{}<select name="assignee">{users}</select></label><label>{}<select name="milestone">{miles}</select></label><label>{}<select name="priority">{priorities}</select></label>{save}</form>"#,
            edit("ticket"),
            t("Исполнитель", "Assignee"),
            t("Этап", "Milestone"),
            t("Приоритет", "Priority")
        );
    } else if !surface.issue() {
        let _ = write!(
            html,
            r#"<p>{} · {} · P{priority}</p>"#,
            e(&assignee),
            e(&d.milestones
                .iter()
                .find(|[id, ..]| *id == milestone)
                .map_or("", |[_, n, ..]| n))
        );
    }
    let tagged = if attached { c.get::<1>(
        "SELECT label FROM ws.tags WHERE slug=?1 AND issue=?2",
        &key,
        8,
    )? } else { Vec::new() };
    let mut available = String::new();
    let _ = write!(
        html,
        r#"<h2>{}</h2><div class="ws-tags">"#,
        t("Метки", "Labels")
    );
    for [id, name, col] in &d.labels {
        if tagged.iter().any(|[tag]| tag == id) {
            if c.can_write() {
                let _ = write!(
                    html,
                    r#"{}{}<button type="submit" class="ws-remove" aria-label="{} {}">{} ×</button></form>"#,
                    edit("untag"),
                    hidden("label", id),
                    t("Снять метку", "Remove label"),
                    e(name),
                    chip(col, name)
                );
            } else {
                html.push_str(&chip(col, name))
            }
        } else {
            available.push_str(&option(id, name, false))
        }
    }
    if c.can_write() && !available.is_empty() && tagged.len() < 8 {
        let _ = write!(
            html,
            r#"{}<select name="label" aria-label="{}">{available}</select>{}</form>"#,
            edit("tag"),
            t("Метка", "Label"),
            button(t("Добавить метку", "Add label"), false)
        );
    }
    if d.labels.is_empty() {
        html.push_str(t("Метки пока не созданы.", "No labels yet."))
    }
    html.push_str("</div></div>");
    Ok(html)
}

pub(super) fn view(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let p = q.filter("project")?;
    project(c, p)?;
    let i = q.filter("issue")?;
    let editing = q.filter("manage")?;
    let milestone = q.filter("milestone")?;
    let label = q.filter("label")?;
    let by = q.opt("assignee");
    let state = q.opt("state");
    let search = q.opt("q");
    let offset = q.filter("offset")?;
    if editing > 1
        || i != 0 && editing == 1
        || offset > 512
        || !matches!(state.as_str(), "" | "open" | "closed")
        || search.len() > 120
    {
        return Err(Error::Invalid);
    }
    q.done()?;
    check_user(c, &by)?;
    let d = Data::load(c, p, true)?;
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = if p == 0 {
        t("Доска задач", "Issue board")
    } else {
        d.boards
            .iter()
            .find(|[id, _]| id == &p.to_string())
            .map(|[_, s]| s.as_str())
            .ok_or(Error::Missing)?
    };
    let base = c.base();
    let mut actions = format!(
        r#"<a class="btn" href="/r/{}/issues">{}</a>"#,
        c.slug,
        t("К задачам", "Issues")
    );
    if c.can_write() {
        let _ = write!(
            actions,
            r#"<a class="btn" href="{base}?project={p}&amp;manage=1">{}</a><details class="ws-pop"><summary class="btn btn-primary">{}</summary>{}<label>{}<input maxlength="64" name="name" required></label>{}</form></details>"#,
            t("Настроить", "Manage"),
            t("Новый проект", "New project"),
            c.form("create-project"),
            t("Название", "Name"),
            button(t("Создать", "Create"), true)
        );
    }
    let mut html = heading(title, &actions);
    if i != 0 || editing != 0 {
        let _ = write!(
            html,
            r#"<a class="ws-back" href="{base}?project={p}">← {}</a>"#,
            t("К доске", "Back to board")
        );
        if i != 0 {
            html.push_str(&editor(c, &d, p, i, Editor::Board)?)
        } else if c.can_write() {
            manage(c, &d, p, &mut html)
        } else {
            return Err(Error::Denied);
        }
        return Ok((title.into(), html));
    }
    let mut projects = option("0", t("Все задачи", "All issues"), p == 0);
    for [id, name] in &d.boards {
        projects.push_str(&option(id, name, id == &p.to_string()))
    }
    let mut users = option("", t("Все исполнители", "All assignees"), by.is_empty());
    for [name] in &d.members {
        users.push_str(&option(name, name, name == &by))
    }
    let mut tags = option("0", t("Все метки", "All labels"), label == 0);
    for [id, name, _] in &d.labels {
        tags.push_str(&option(id, name, id == &label.to_string()))
    }
    let mut miles = option("0", t("Все этапы", "All milestones"), milestone == 0);
    for [id, name, ..] in &d.milestones {
        miles.push_str(&option(id, name, id == &milestone.to_string()))
    }
    let statuses = option("", t("Любое состояние", "Any state"), state.is_empty())
        + &option("open", t("Открытые", "Open"), state == "open")
        + &option("closed", t("Закрытые", "Closed"), state == "closed");
    let search_label = t("Поиск по названию", "Find by title");
    let _ = write!(
        html,
        r#"<form class="ws-filter" method="get" action="{base}"><select name="project" aria-label="{}">{projects}</select><input name="q" aria-label="{search_label}" placeholder="{search_label}" maxlength="120" type="search" value="{}">"#,
        t("Проект", "Project"),
        e(&search)
    );
    for (name, aria, options) in [
        ("assignee", t("Исполнитель", "Assignee"), users),
        ("milestone", t("Этап", "Milestone"), miles),
        ("label", t("Метка", "Label"), tags),
        ("state", t("Состояние", "State"), statuses),
    ] {
        let _ = write!(
            html,
            r#"<select name="{name}" aria-label="{aria}">{options}</select>"#
        );
    }
    let _ = write!(
        html,
        r#"{}<a href="{base}?project={p}">{}</a></form>"#,
        button(t("Применить", "Apply"), false),
        t("Сбросить", "Reset")
    );
    if p > 0 && c.can_write() {
        let mut available = String::new();
        for [id,name] in c.get::<2>("SELECT number,title FROM main.issues i WHERE slug=?1 AND NOT EXISTS
            (SELECT 1 FROM ws.cards c WHERE c.slug=i.slug AND project=?2 AND c.issue=i.number) ORDER BY number DESC",&[T(c.slug),N(p)],512)?{
            available.push_str(&option(&id,&format!("#{id} {name}"),false))
        }
        if !available.is_empty() {
            let _ = write!(
                html,
                r#"<div class="ws-add">{}{}{}<select name="issue" aria-label="{}">{available}</select><select name="stage" aria-label="{}">{}</select>{}</form></div>"#,
                c.form("move"),
                hidden("project", p),
                num_field("version", 0),
                t("Задача", "Issue"),
                t("Колонка", "Column"),
                d.stages(c, "1"),
                button(t("На доску", "Add to board"), false)
            );
        }
    }
    let mut rows=c.get::<9>("SELECT i.number,i.title,i.status,coalesce(a.stage,CASE i.status WHEN 'closed' THEN 4 ELSE 1 END),
        coalesce(a.version,0),coalesce(t.assignee,''),coalesce(m.name,''),coalesce(t.priority,0),i.author
        FROM main.issues i LEFT JOIN ws.cards a ON a.slug=i.slug AND a.issue=i.number AND a.project=?2
        LEFT JOIN ws.tickets t ON t.slug=i.slug AND t.issue=i.number
        LEFT JOIN ws.milestones m ON m.slug=i.slug AND m.id=t.milestone WHERE i.slug=?1 AND (?2=0 OR a.issue IS NOT NULL)
        AND (?3='' OR i.status=?3) AND (?4='' OR t.assignee=?4) AND (?5=0 OR t.milestone=?5)
        AND (?6=0 OR EXISTS(SELECT 1 FROM ws.tags l WHERE l.issue=i.number AND l.slug=i.slug AND l.label=?6))
        ORDER BY CASE WHEN coalesce(t.priority,0)=0 THEN 5 ELSE t.priority END,i.number DESC",
        &[T(c.slug),N(p),T(&state),T(&by),N(milestone),N(label)],512)?;
    let needle = search.to_lowercase();
    rows.retain(|[_, title, ..]| title.to_lowercase().contains(&needle));
    let total = rows.len();
    let range: Vec<_> = rows.into_iter().skip(offset as usize).take(48).collect();
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    for [id,name,color] in c.get::<3>("SELECT t.issue,l.name,l.color FROM ws.tags t JOIN ws.labels l ON t.slug=l.slug AND t.label=l.id WHERE t.slug=?1 ORDER BY l.name",&[T(c.slug)],4096)? {
        labels.entry(id).or_default().push_str(&chip(&color,&name))
    }
    let _ = write!(
        html,
        r#"<div class="ws-board ws-cols-{}">"#,
        d.columns.len()
    );
    for [pos, name] in &d.columns {
        let mut cards = String::new();
        let mut count = 0;
        for [id, title, status, stage, v, user, mile, priority, author] in &range {
            if stage != pos {
                continue;
            }
            count += 1;
            let state = if status == "open" {
                t("Открыта", "Open")
            } else {
                t("Закрыта", "Closed")
            };
            let _ = write!(
                cards,
                r#"<li id="card-{id}" class="ws-card"><div class="ws-meta"><span class="ws-state ws-{}">{state}</span> #{id} · {}</div><a class="ws-title" href="/r/{}/issues/{id}">{}</a><div class="ws-tags">"#,
                e(status),
                e(author),
                c.slug,
                e(title)
            );
            if let Some(tags) = labels.get(id) {
                cards.push_str(tags)
            }
            if priority != "0" {
                cards.push_str(&chip("gray", &format!("P{priority}")))
            }
            cards.push_str("</div>");
            if !user.is_empty() {
                let _ = write!(cards, r#"<small>@{}</small>"#, e(user));
            }
            if !mile.is_empty() {
                let _ = write!(cards, r#"<small>{}</small>"#, e(mile));
            }
            let _ = write!(
                cards,
                r#"<a class="ws-detail" href="{base}?project={p}&amp;issue={id}">{}</a>"#,
                t("Сведения", "Details")
            );
            if c.can_write() {
                let _ = write!(
                    cards,
                    r#"<div class="ws-move">{}<select name="stage" aria-label="{} #{id}">{}</select>{}</form>"#,
                    controls(c, p, id, v, "move"),
                    t("Переместить задачу", "Move issue"),
                    d.stages(c, stage),
                    button(t("Перенести", "Move"), false)
                );
                if p > 0 {
                    let _ = write!(
                        cards,
                        r#"{}<button class="btn" type="submit" title="{}" aria-label="{} #{id}">×</button></form>"#,
                        controls(c, p, id, v, "remove"),
                        t("Снять с доски", "Remove from board"),
                        t("Снять с доски", "Remove from board")
                    );
                }
                cards.push_str("</div>");
            }
            cards.push_str("</li>");
        }
        let _ = write!(
            html,
            r#"<section class="ws-stage"><h2><span class="ws-dot"></span>{} <span class="ws-count">{count}</span></h2><ul>{cards}</ul></section>"#,
            e(Data::column(c, name))
        );
    }
    html.push_str("</div>");
    if total == 0 {
        html.push_str(&empty(t(
            "На доске пока нет подходящих задач.",
            "No matching issues on this board.",
        )))
    }
    if total > 48 || offset != 0 {
        html.push_str(r#"<div class="ws-tools">"#);
        for (next, text) in [
            (offset - 48, t("Назад", "Previous")),
            (offset + 48, t("Далее", "Next")),
        ] {
            if next >= 0 && next < (total as i64) {
                let _ = write!(
                    html,
                    r#"<form method="get" action="{base}">{}{}{}{}{}{}{}{}</form>"#,
                    hidden("project", p),
                    hidden("q", &search),
                    hidden("label", label),
                    hidden("assignee", &by),
                    hidden("milestone", milestone),
                    hidden("state", &state),
                    hidden("offset", next),
                    button(text, false)
                );
            }
        }
        html.push_str("</div>");
    }
    Ok((title.into(), html))
}
