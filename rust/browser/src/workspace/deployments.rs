// SPDX-License-Identifier: MIT
//! Owner-authorized delivery after an exact matching, successful push run.
//! Removing or editing the workflow cannot redirect an existing policy.
use super::*;

pub(super) fn configure(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    if !c.owner() {
        return Err(Error::Denied);
    }
    let base = c.base();
    let kind = f.take("kind")?;
    if !matches!(kind.as_str(), "pages" | "package") {
        return Err(Error::Invalid);
    }
    let id = f.number("target")?;
    let slug = c.slug;
    if id
        != c.n(
            "SELECT coalesce((SELECT id FROM ws.deployment_targets WHERE slug=?1 AND kind=?2),0)",
            &[T(slug), T(&kind)],
        )?
    {
        return Err(Error::Conflict);
    }
    if id != 0 {
        c.change(
            "DELETE FROM ws.deployment_targets WHERE slug=?1 AND kind=?2 AND id=?3",
            &[T(slug), T(&kind), N(id)],
        )?;
    }
    if act == "stop-delivery" {
        if id == 0 {
            return Err(Error::Missing);
        }
        c.audit("deployment.removed", &kind, "")?;
    } else {
        let selected = f.take("workflow")?;
        let (flow, v) = selected.split_once(':').ok_or(Error::Invalid)?;
        let flow = number(flow)?;
        let version = number(v)?;
        let path = f.name("path", 384)?;
        let title = f.name("title", 90)?;
        let preview = f.number("preview")?;
        let (branch, _) = release::selection(c, f)?;
        if !rv_automation::site::input(&path)
            || preview > 1
            || kind == "package" && (preview != 0 || !release::package_name(&title))
        {
            return Err(Error::Invalid);
        }
        // Never allow manual-only jobs or a different branch as a trigger.
        if c.n("SELECT count(*) FROM ws.workflows WHERE slug=?1 AND enabled=1 AND id=?2 AND version=?3 AND trigger_branch IN ('*',?4)",&[T(slug),N(flow),N(version),T(&branch)])?!=1{
            return Err(Error::Conflict)
        }
        c.change("INSERT INTO ws.deployment_targets(slug,kind,workflow,version,branch,path,title,preview,author,updated)
                  VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",&[T(slug),T(&kind),N(flow),N(version),T(&branch),T(&path),T(&title),N(preview),T(&c.actor.name),N(c.now)])?;
        c.audit("deployment.configured", &kind, &branch)?;
    }
    Ok(format!("{base}?delivery=1"))
}

pub(super) fn view(c: &Context) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Автопубликация", "Continuous delivery");
    let base = c.base();
    let mut html = heading(
        title,
        &format!(
            r#"<a class="btn" href="{base}">{}</a>"#,
            t("Проверки", "Actions")
        ),
    );
    let _=write!(html,r#"<p class="ws-note">{}</p>"#,t(
        "После успешной проверки при отправке кода Forge собирает сайт или публикует пакет из того же коммита. При изменении проверки нужно заново подтвердить правило. Ручной запуск и повтор ничего не публикуют.",
        "A successful push check builds a site or publishes a package from that exact commit. Reconfirm this rule after editing the workflow. Manual runs and retries never publish."));
    let flows=c.get::<4>("SELECT id,version,name,trigger_branch FROM ws.workflows WHERE slug=?1 AND enabled=1 AND trigger_branch<>'' ORDER BY name",&[T(c.slug)],8)?;
    let editable = c.owner() && !c.archived;
    if editable && flows.is_empty() {
        let _ = write!(
            html,
            r#"<p class="ws-panel"><a href="{base}?edit=0">{}</a></p>"#,
            t(
                "Создайте проверку с запуском при отправке кода.",
                "Set up a workflow that runs on push."
            )
        );
    }
    for kind in ["pages", "package"] {
        let pages = kind == "pages";
        let [id,flow,version,branch,path,name,preview,author,updated]=c.get(
            "SELECT id,workflow,version,branch,path,title,preview,author,updated FROM ws.deployment_targets WHERE slug=?1 AND kind=?2",
            &[T(c.slug),T(kind)],1)?.pop().unwrap_or_else(||["0".into(),"".into(),"".into(),"main".into(),if pages{"README.md".into()}else{"".into()},
                c.slug.into(),if pages{"1".into()}else{"0".into()},"".into(),"".into()]);
        let saved = id != "0";
        let live = flows.iter().any(|[wid, v, _, trigger]| {
            *wid == flow && *v == version && (trigger == "*" || trigger == &branch)
        });
        let caption = if pages {
            t("Сайт проекта", "Project site")
        } else {
            t("Пакет", "Package")
        };
        let _ = write!(
            html,
            r#"<section class="ws-panel ws-delivery"><header class="ws-head"><h2>{caption}</h2><a href="/r/{}/{}">{}</a></header>"#,
            c.slug,
            if pages { "pages?manage=1" } else { "packages" },
            if pages {
                t("Сборки сайта", "Site builds")
            } else {
                t("Все пакеты", "All packages")
            }
        );
        if saved {
            let state = if !live || c.archived {
                t("Приостановлено", "Paused")
            } else if preview == "1" {
                t("Предпросмотр", "Preview only")
            } else {
                t("Автопубликация включена", "Auto-publish enabled")
            };
            let _ = write!(
                html,
                r#"<p><span class="ws-state">{state}</span> · <code>{}</code> · {} · {} · {}</p>"#,
                e(&branch),
                e(&path),
                e(&author),
                stamp(&updated)
            );
            if !live {
                let _ = write!(
                    html,
                    r#"<p class="ws-warning">{}</p>"#,
                    t(
                        "Проверка изменилась. Выберите актуальную версию и подтвердите правило.",
                        "The workflow changed. Select the current version and confirm the rule."
                    )
                );
            }
        } else {
            let _ = write!(
                html,
                "<p>{}</p>",
                t("Публикация не настроена.", "Delivery is off.")
            );
        }
        if editable && !flows.is_empty() && !c.branches.is_empty() {
            let _ = write!(
                html,
                r#"{}{}{}<label>{}<select name="workflow" required>"#,
                c.form("delivery"),
                hidden("target", &id),
                hidden("kind", kind),
                t("Проверка", "Workflow")
            );
            for [wid, v, label, trigger] in &flows {
                let trigger = if trigger == "*" {
                    t("все ветки", "all branches")
                } else {
                    trigger
                };
                html.push_str(&option(
                    &format!("{wid}:{v}"),
                    &format!("{label} · v{v} · {trigger}"),
                    wid == &flow,
                ));
            }
            let _ = write!(
                html,
                r#"</select></label>{}<label>{}<input required name="title" value="{}" maxlength="{}"></label><label>{}<input required name="path" value="{}" placeholder="{}" maxlength="384"></label>"#,
                release::pins(c, &branch),
                if pages {
                    t("Название", "Title")
                } else {
                    t("Имя пакета", "Package name")
                },
                e(&name),
                if pages { 90 } else { 64 },
                if pages {
                    t("Файл или каталог", "File or directory")
                } else {
                    t("Файл в Git", "File in Git")
                },
                e(&path),
                if pages { "docs" } else { "dist/app.zip" }
            );
            if pages {
                let _ = write!(
                    html,
                    r#"<label>{}<select name="preview" required>{}{}</select></label>"#,
                    t("После сборки", "After build"),
                    option(
                        "1",
                        t("Только предпросмотр", "Preview only"),
                        preview == "1"
                    ),
                    option(
                        "0",
                        t("Опубликовать на сайте", "Publish to site"),
                        preview == "0"
                    )
                );
            } else {
                html.push_str(&hidden("preview", 0));
            }
            let _ = write!(
                html,
                "{}</form><small>{}</small>",
                button(t("Подтвердить правило", "Confirm rule"), true),
                if pages {
                    t(
                "Укажите отдельный Markdown-файл или каталог. Предпросмотр можно опубликовать вручную после проверки.",
                "Choose one Markdown file or a directory. Preview builds can be published after review.")
                } else {
                    t(
                "Версия пакета — git- и полный идентификатор коммита. Повторная публикация версии запрещена.",
                "Versions use git- followed by the full commit ID. A version can be published once.")
                }
            );
        }
        if editable && saved {
            let _ = write!(
                html,
                "{}{}{}{}</form>",
                c.form("stop-delivery"),
                hidden("target", &id),
                hidden("kind", kind),
                button(t("Отключить", "Disable"), false)
            );
        }
        html.push_str("</section>");
    }
    Ok((title.into(), html))
}

pub(super) fn output(c: &Context, run: i64) -> Result<String> {
    let t = |a, b| c.t(a, b);
    let mut html = String::new();
    let rows=c.get::<6>("SELECT kind,result,artifact,title,path,
      CASE WHEN kind='pages' AND EXISTS(SELECT 1 FROM ws.sites s WHERE s.slug=d.slug AND s.build=d.artifact) THEN 2
           WHEN kind='pages' THEN EXISTS(SELECT 1 FROM ws.page_builds b WHERE b.slug=d.slug AND b.id=d.artifact)
           ELSE EXISTS(SELECT 1 FROM ws.packages p WHERE p.slug=d.slug AND p.id=d.artifact AND p.withdrawn=0) END
      FROM ws.deployments d WHERE slug=?1 AND run=?2 ORDER BY kind",&[T(c.slug),N(run)],2)?;
    if rows.is_empty() {
        return Ok(html);
    }
    let _ = write!(
        html,
        r#"<section class="ws-panel"><h2>{}</h2>"#,
        t("Результаты публикации", "Deployment results")
    );
    for [kind, result, id, title, path, exists] in rows {
        let (label, color) = match result.as_str() {
            "failed" => (t("Ошибка публикации", "Deployment failed"), "ws-fail"),
            "published" => (t("Опубликовано", "Published"), "ws-pass"),
            "preview" => (t("Собран предпросмотр", "Preview built"), "ws-pass"),
            _ => return Err(Error::Io),
        };
        let _ = write!(
            html,
            r#"<div class="ws-item"><div><span class="ws-title">{}</span><small>{}</small></div><div class="ws-tools"><span class="{color}">{label}</span>"#,
            e(&title),
            e(&path)
        );
        if exists=="1" && kind=="pages" && !c.can_write() {
            let _=write!(html,"<small>{}</small>",t("Доступна участникам с правом записи","Available to contributors"));
        } else if exists != "0" {
            let (href, caption) = if exists=="2" {
                ("pages".to_string(),t("Открыть сайт","View site"))
            } else if kind == "pages" {
                (
                    format!("pages?preview={id}"),
                    t("Смотреть сборку", "View build"),
                )
            } else {
                (
                    format!("packages?download={id}"),
                    t("Скачать пакет", "Download package"),
                )
            };
            let _ = write!(
                html,
                r#"<a class="btn" href="/r/{}/{href}">{caption}</a>"#,
                c.slug
            );
        } else if result == "failed" {
            let _ = write!(
                html,
                r#"<small>{}</small>"#,
                t(
                    "Проверьте путь, формат файла, доступное место и версию.",
                    "Check the path, format, quota and version."
                )
            );
        } else {
            let _ = write!(
                html,
                "<small>{}</small>",
                t("Больше недоступно", "No longer available")
            );
        }
        html.push_str("</div></div>");
    }
    html.push_str("</section>");
    Ok(html)
}
