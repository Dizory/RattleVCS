// SPDX-License-Identifier: MIT
//! Opt-in, repository-local installations. A permission change starts at
//! the current event cursor, never replays older issues under a new grant.
use super::*;
use rv_automation::extensions::{App, CATALOGUE, TRACK_STATE};

fn targets(c: &Context, app: App) -> Result<Vec<[String; 2]>> {
    let sql = match app {
        App::Labels => "SELECT id,name FROM ws.labels WHERE slug=?1 ORDER BY name",
        App::Board => "SELECT id,name FROM ws.projects WHERE slug=?1 ORDER BY name",
        App::Milestones => {
            "SELECT id,name FROM ws.milestones WHERE slug=?1 AND closed=0 ORDER BY name"
        }
    };
    c.get(sql, &[T(c.slug)], 128)
}
pub(super) fn apply(c: &Context, action: &str, f: &mut Fields) -> Result<String> {
    if !c.owner() {
        return Err(Error::Denied);
    }
    let app = App::from_id(&f.take("app")?).ok_or(Error::Invalid)?;
    let id = app.id();
    let version = f.number("version")?;
    let [v, enabled] = c
        .get(
            "SELECT version,enabled FROM ws.extensions WHERE slug=?1 AND app=?2",
            &[T(c.slug), T(id)],
            1,
        )?
        .pop()
        .unwrap_or(["0".into(), "0".into()]);
    if number(&v)? != version {
        return Err(Error::Conflict);
    }
    let installed = enabled == "1";
    let cursor = c.n(
        "SELECT coalesce(max(sequence),0) FROM main.forge_events WHERE slug=?1",
        &[T(c.slug)],
    )?;
    let event = match action {
        "remove" if installed => {
            c.change("UPDATE ws.extensions SET enabled=0,permissions=0,target=0,keyword='',cursor=?1,version=version+1,author=?2,changed=?3,applied=0
                       WHERE slug=?4 AND app=?5 AND version=?6",
                     &[N(cursor),T(&c.actor.name),N(c.now),T(c.slug),T(id),N(version)])?;
            "extension.remove"
        }
        "install" | "update" if (action == "update") == installed => {
            let target = f.id("target")?;
            if !targets(c, app)?
                .iter()
                .any(|[n, _]| n == &target.to_string())
            {
                return Err(Error::Invalid);
            }
            let keyword = f.opt("keyword").trim().to_owned();
            if keyword.chars().count() > 64 || keyword.chars().any(char::is_control) {
                return Err(Error::Invalid);
            }
            if f.opt("read") != "1" || f.opt("write") != id {
                return Err(Error::Denied);
            }
            let permissions = match f.opt("state").as_str() {
                "" => app.required(),
                "1" => app.required() | TRACK_STATE,
                _ => return Err(Error::Invalid),
            };
            if !app.authorized(permissions) {
                return Err(Error::Denied);
            }
            c.change("INSERT INTO ws.extensions(slug,app,author,version,enabled,permissions,target,keyword,cursor,changed,applied)
              VALUES(?1,?2,?3,?4+1,1,?5,?6,?7,?8,?9,0)
              ON CONFLICT(slug,app) DO UPDATE SET author=excluded.author,version=excluded.version,enabled=1,
              permissions=excluded.permissions,target=excluded.target,keyword=excluded.keyword,cursor=excluded.cursor,changed=excluded.changed,
              applied=CASE WHEN enabled=1 THEN applied ELSE 0 END WHERE version=?4",
              &[T(c.slug),T(id),T(&c.actor.name),N(version),N(permissions),N(target),T(&keyword),N(cursor),N(c.now)])?;
            if installed {
                "extension.edit"
            } else {
                "extension.install"
            }
        }
        _ => return Err(Error::Conflict),
    };
    c.audit(event, id, "")?;
    Ok(format!("{}#{id}", c.base()))
}

pub(super) fn view(c: &Context, q: Fields) -> Result<(String, String)> {
    q.done()?;
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Расширения", "Extensions");
    let mut out = heading(
        title,
        &format!(
            r#"<a class="btn" href="/r/{}/projects">{}</a>"#,
            c.slug,
            t("Доска задач", "Issue board")
        ),
    );
    let _=write!(out,r#"<p class="ws-note">{}</p><div class="ws-apps">"#,t(
        "Встроенные расширения работают на этом сервере. Они обрабатывают новые события только в текущем репозитории.",
        "Built-in extensions run on this server. They process new events for this repository only."));
    for app in CATALOGUE {
        let id = app.id();
        let (name,what,target_label,grant,requirement)=match app {
            App::Labels=>(
                t("Автометки","Auto-label"),
                t("Добавляет метку при создании задачи. Для отбора можно указать слово или фразу из заголовка.",
                  "Apply a label to new issues. Optionally match a word or phrase in the title."),
                t("Метка","Label"),t("Добавлять выбранную метку","Apply the selected label"),
                t("Создайте метку на доске задач.","Create a label on the issue board.")),
            App::Board=>(
                t("Задачи в проекте","Project intake"),
                t("Добавляет новые задачи в первую колонку проекта. При смене статуса карточку можно переносить между первой и последней колонками.",
                  "Send new issues to the first project column. Optionally move cards between the first and last columns on status changes."),
                t("Проект","Project"),t("Добавлять карточки в проект","Add cards to this project"),
                t("Сначала создайте проект на доске.","Create a project on the issue board first.")),
            App::Milestones=>(
                t("Планирование этапа","Milestone planner"),
                t("Привязывает новые задачи к открытому этапу. Существующее назначение сохраняется.",
                  "Assign new issues to an open milestone. Existing assignments are kept."),
                t("Этап","Milestone"),t("Назначать выбранный этап","Assign the selected milestone"),
                t("Нужен открытый этап на доске задач.","Add an open milestone on the issue board."))
        };
        let row=c.get("SELECT version,enabled,target,keyword,permissions,applied FROM ws.extensions WHERE slug=?1 AND app=?2",
            &[T(c.slug),T(id)],1)?.pop();
        let [version, enabled, selected, keyword, permissions, applied] = row.unwrap_or([
            "0".into(),
            "0".into(),
            "0".into(),
            String::new(),
            "0".into(),
            "0".into(),
        ]);
        let installed = enabled == "1";
        let _ = write!(
            out,
            r#"<article class="ws-panel" id="{id}"><div class="ws-head"><h2>{name}</h2><span class="ws-state">{}</span></div><p>{what}</p>"#,
            if installed {
                t("Подключено", "Installed")
            } else {
                t("Доступно", "Available")
            }
        );
        if installed {
            let _ = write!(
                out,
                r#"<small>{} {applied}</small>"#,
                t("Выполнено действий", "Actions completed")
            );
        }
        if c.owner() {
            let choices = targets(c, app)?;
            let fields = format!("{}{}", hidden("app", id), hidden("version", &version));
            if choices.is_empty() {
                let _ = write!(
                    out,
                    r#"<a class="ws-next" href="/r/{}/projects">{requirement}</a>"#,
                    c.slug
                );
            } else {
                let label = if installed {
                    t("Настроить", "Configure")
                } else {
                    t("Подключить", "Install")
                };
                let act = if installed { "update" } else { "install" };
                let _ = write!(
                    out,
                    r#"<details><summary>{label}</summary>{}{fields}<label>{target_label}<select name="target" required>"#,
                    c.form(act)
                );
                for [value, caption] in choices {
                    out.push_str(&option(&value, &caption, value == selected));
                }
                let checked = if installed { " checked" } else { "" };
                let _ = write!(
                    out,
                    r#"</select></label><label>{}<input type="text" name="keyword" maxlength="64" value="{}" placeholder="{}"></label>
                <fieldset class="ws-topics"><legend>{}</legend><label><input type="checkbox" name="read" value="1" required{checked}>{}</label>
                <label><input type="checkbox" name="write" value="{id}" required{checked}>{grant}</label>"#,
                    t("Фраза в заголовке", "Title contains"),
                    e(&keyword),
                    t("Все новые задачи", "All new issues"),
                    t("Разрешения", "Permissions"),
                    t("Читать заголовки задач", "Read issue titles")
                );
                if app == App::Board {
                    let _ = write!(
                        out,
                        r#"<label><input type="checkbox" name="state" value="1"{}>{}</label>"#,
                        if number(&permissions)? & TRACK_STATE != 0 {
                            " checked"
                        } else {
                            ""
                        },
                        t(
                            "Перемещать карточки при закрытии и повторном открытии",
                            "Move cards when issues close and reopen"
                        )
                    );
                }
                let _ = write!(
                    out,
                    "</fieldset>{}</form></details>",
                    button(
                        if installed {
                            t("Сохранить", "Save")
                        } else {
                            label
                        },
                        true
                    )
                );
            }
            if installed {
                let _ = write!(
                    out,
                    "{}{fields}{}</form>",
                    c.form("remove"),
                    button(t("Отключить", "Remove"), false)
                );
            }
        }
        out.push_str("</article>");
    }
    out.push_str("</div>");
    Ok((title.into(), out))
}
