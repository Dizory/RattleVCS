// SPDX-License-Identifier: MIT
use super::*;
use repo_editor::pct;

fn home(c: &Context) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Мои среды разработки", "My workspaces");
    let base = c.base();
    let mut out = heading(title, "");
    let _=write!(out,r#"<p class="ws-note">{}</p>"#,t(
        "Личные копии кода. Можно изменить несколько файлов, проверить сборку и скачать патч. Ветка останется прежней до коммита.",
        "Edit files privately, check your build and download a patch. The branch stays unchanged until you commit."));
    if c.branches.is_empty() {
        out.push_str(&empty(t(
            "Для первой среды добавьте в репозиторий коммит.",
            "Add a commit before creating a workspace.",
        )));
    } else {
        let _ = write!(
            out,
            r#"<section class="ws-panel">{}<label>{}<input required name="name" maxlength="64" placeholder="{}"></label>{}{}</form></section>"#,
            c.form("create"),
            t("Название", "Name"),
            t("Например, правки документации", "Documentation edits"),
            release::pins(c, "main"),
            button(t("Создать среду", "New workspace"), true)
        );
    }
    out.push_str(r#"<div class="ws-feed">"#);
    let rows=c.get::<7>("SELECT id,name,branch,oid,running,updated,(SELECT count(*) FROM ws.changes WHERE environment=e.id)
        FROM ws.environments e WHERE slug=?1 AND owner=?2 ORDER BY updated DESC,id DESC",
        &[T(c.slug),T(&c.actor.name)],MAX_SPACES as usize)?;
    for [id, name, b, o, r, updated, count] in rows {
        let _ = write!(
            out,
            r#"<article class="ws-item"><div><a class="ws-title" href="{base}?id={id}">{}</a><small>{} · <code>{}</code> · {} {count} · {}</small></div><span class="ws-state">{}</span></article>"#,
            e(&name),
            e(&b),
            e(o.get(..10).ok_or(Error::Io)?),
            t("Изменений", "Changes"),
            stamp(&updated),
            if r == "1" {
                t("Запущена", "Running")
            } else {
                t("Остановлена", "Stopped")
            }
        );
    }
    out.push_str("</div>");
    Ok((title.into(), out))
}

fn files(
    c: &Context,
    s: &Environment,
    tree: &SourceSnapshot,
    delta: &Overlay,
    focus: &str,
    filter: &str,
    start: i64,
) -> String {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let home = s.path(c);
    let mut rows = tree
        .files
        .iter()
        .map(|f| f.name.as_str())
        .chain(delta.keys().map(String::as_str))
        .collect::<Vec<_>>();
    rows.sort_unstable();
    rows.dedup();
    let search = filter.to_lowercase();
    rows.retain(|name| name.to_lowercase().contains(&search));
    rows.sort_by_key(|name| !delta.contains_key(*name));
    let mut out = format!(
        r#"<aside class="ws-tree"><div class="ws-tree-head"><a href="{home}">{}</a><a href="{home}&amp;new=1">+ {}</a></div><form method="get" action="{}">{}<input type="search" name="q" value="{}" aria-label="{}" placeholder="{}" maxlength="128"></form>"#,
        t("Обзор", "Overview"),
        t("Файл", "File"),
        c.base(),
        num_field("id", s.id),
        e(filter),
        t("Поиск по пути", "Find a file"),
        t("Фильтр файлов", "Filter files")
    );
    let from = start as usize;
    out.push_str(r#"<div class="ws-tree-files">"#);
    for &path in rows.iter().skip(from).take(32) {
        let marker = if path == focus {
            r#" aria-current="page""#
        } else {
            ""
        };
        let icon = match delta.get(path) {
            Some(None) => r#"<span class="ws-fail">−</span>"#,
            Some(Some(_)) if original(tree, path).is_none() => r#"<span class="ws-pass">+</span>"#,
            Some(_) => r#"<span class="ws-change">M</span>"#,
            None => r#"<span>·</span>"#,
        };
        let _ = write!(
            out,
            r#"<a href="{home}&amp;file={}&amp;q={}&amp;offset={from}"{marker}>{icon}<span>{}</span></a>"#,
            pct(path),
            pct(filter),
            e(path)
        );
    }
    if rows.len() <= from {
        out.push_str(&empty(t("Файлы не найдены.", "No files found.")))
    }
    out.push_str("</div><div class=\"ws-tools\">");
    for (ok, n, label) in [
        (from > 0, from.saturating_sub(32), t("Назад", "Previous")),
        (from + 32 < rows.len(), from + 32, t("Далее", "Next")),
    ] {
        if ok {
            let _ = write!(
                out,
                r#"<a class="btn" href="{home}&amp;q={}&amp;offset={n}">{label}</a>"#,
                pct(filter)
            );
        }
    }
    out.push_str("</div></aside>");
    out
}

fn summary(c: &Context, s: &Environment, delta: &Overlay) -> String {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let export = format!("{}?download={}&amp;version={}", c.base(), s.id, s.version);
    let mut out = format!(
        r#"<section class="ws-lab"><div class="ws-head"><h2>{} · {}</h2><div class="ws-tools"><a href="{export}&amp;format=source" class="btn">{}</a>"#,
        t("Изменения", "Changes"),
        delta.len(),
        t("Исходники ZIP", "Source ZIP")
    );
    if !delta.is_empty() {
        let _ = write!(
            out,
            r#"<a class="btn" href="{export}&amp;format=patch">{}</a>"#,
            t("Скачать патч", "Download patch")
        );
    }
    out.push_str("</div></div>");
    if !s.current(c) {
        let _=write!(out,r#"<div class="ws-panel"><p>{}</p>"#,t("Ветка изменилась. Обновление сохранит правки, если в этих же файлах нет новых изменений.",
            "The branch moved. Sync keeps your edits if the same files did not change upstream."));
        if let Some((b, o)) = c.branches.iter().find(|(b, _)| *b == s.branch) {
            let _ = write!(
                out,
                "{}{}{}</form>",
                s.form(c, "sync"),
                hidden("pin", format!("{o}:{b}")),
                button(t("Обновить основу", "Sync branch"), false)
            );
        }
        out.push_str("</div>");
    }
    if delta.is_empty() {
        let _ = write!(
            out,
            r#"<p class="ws-note">{}</p>"#,
            t(
                "Выберите файл слева или создайте новый. Черновики видны только вам.",
                "Choose a file or add a new one. Your drafts are private."
            )
        );
    } else {
        let _=write!(out,r#"<p class="ws-note">{}</p><div class="ws-feed">"#,t(
            "Откройте изменённый файл для подготовки коммита или примените патч в локальной копии командой git apply.",
            "Open a changed file to prepare a commit or use git apply in a local checkout."));
        for path in delta.keys() {
            let _ = write!(
                out,
                r#"<div class="ws-item"><a href="{}&amp;file={}">{}</a>{}{}{}</form></div>"#,
                s.path(c),
                pct(path),
                e(path),
                s.form(c, "restore"),
                hidden("path", path),
                button(t("Отменить правку", "Revert"), false)
            );
        }
        out.push_str("</div>");
    }
    let script = if s.script.is_empty() {
        "require README.md\ntext README.md"
    } else {
        &s.script
    };
    let _ = write!(
        out,
        r#"<section class="ws-panel"><h2>{}</h2><p>{} <a href="/r/{}/actions">{}</a></p>{}<label class="ws-wide">{}<textarea class="ws-script" name="script" rows="3" maxlength="2048" required spellcheck="false">{}</textarea></label>{}</form>"#,
        t("Проверить изменения", "Check changes"),
        t(
            "Временная проверка действует только в этой среде.",
            "This check runs only in your workspace."
        ),
        c.slug,
        t("Проверки репозитория", "Repository actions"),
        s.form(c, "check"),
        t("Шаги проверки", "Check steps"),
        e(script),
        button(t("Запустить", "Run check"), false)
    );
    if !s.result.is_empty() {
        let _ = write!(
            out,
            r#"<pre class="ws-log">{} · {}</pre>"#,
            e(&s.result),
            e(&s.log)
        );
    }
    let source = if s.source.is_empty() {
        "README.md"
    } else {
        &s.source
    };
    let _ = write!(
        out,
        r#"</section><section class="ws-panel"><h2>{}</h2><p>{}</p>{}<label>{}<input name="source" required value="{}" maxlength="384"></label>{}</form>"#,
        t("Сборка документации", "Build documentation"),
        t(
            "Соберите локальный сайт из Markdown с учётом правок. Публикация в Pages не изменится.",
            "Build a private Markdown site with your changes. Published Pages stay unchanged."
        ),
        s.form(c, "build"),
        t("Файл или каталог", "File or directory"),
        e(source),
        button(t("Собрать", "Build"), true)
    );
    if !s.manifest.is_empty() {
        let _ = write!(
            out,
            r#"<a href="{export}&amp;format=site" class="btn">{}</a>"#,
            t("Скачать сборку ZIP", "Download build ZIP")
        );
    }
    out.push_str("</section></section>");
    out
}

fn editor(
    c: &Context,
    s: &Environment,
    tree: &SourceSnapshot,
    delta: &Overlay,
    path: &str,
    create: bool,
) -> Result<String> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let old = original(tree, path);
    if !create && old.is_none() && !delta.contains_key(path) {
        return Err(Error::Missing);
    }
    let before = old.map(text).transpose();
    if !create && (!valid(path) || before.is_err()) {
        return Ok(empty(t(
            "Доступно редактирование текстовых файлов UTF-8 до 8 КиБ.",
            "The editor accepts UTF-8 text files up to 8 KiB.",
        )));
    }
    let before = before?;
    let now = delta.get(path).map_or(before, |s| s.as_deref());
    let mut out = String::from(r#"<section class="ws-lab ws-file">"#);
    if create || now.is_some() {
        out.push_str(&s.form(c, if create { "add" } else { "save" }));
        if create {
            let _ = write!(
                out,
                r#"<label>{}<input name="path" maxlength="1024" placeholder="docs/index.md" required></label>"#,
                t("Путь нового файла", "New file path")
            );
        } else {
            let _ = write!(out, "{}<h2>{}</h2>", hidden("path", path), e(path));
        }
        let _ = write!(
            out,
            r#"<label>{}<textarea name="contents" class="ws-script" spellcheck="false" maxlength="8192" rows="18">
{}</textarea></label><div class="ws-tools">{}<a href="{}">{}</a></div></form>"#,
            t(
                "Содержимое · UTF-8, до 8 КиБ",
                "Contents · UTF-8, 8 KiB maximum"
            ),
            e(now.unwrap_or_default()),
            button(t("Сохранить в среде", "Save in workspace"), true),
            s.path(c),
            t("К обзору", "Overview")
        );
    } else {
        let _ = write!(
            out,
            r#"<p class="ws-note">{} <code>{}</code></p>"#,
            t("Удалён в этой среде", "Removed in this workspace"),
            e(path)
        );
    }
    if !create {
        out.push_str(r#"<div class="ws-tools">"#);
        if delta.contains_key(path) {
            let _ = write!(
                out,
                "{}{}{}</form>",
                s.form(c, "restore"),
                hidden("path", path),
                button(t("Отменить правку", "Revert"), false)
            );
            if s.current(c) {
                // Send the saved text into the ordinary editor's explicit
                // review step. It independently checks the live branch, CSRF
                // and user. This button alone never publishes anything.
                let mode = if before.is_none() {
                    "add"
                } else if now.is_some() {
                    "edit"
                } else {
                    "delete"
                };
                let _ = write!(
                    out,
                    r#"<form method="post" action="/r/{}/edit">{}{}{}{}{}{}{}{}{}{}</form>"#,
                    c.slug,
                    hidden("csrf", &c.actor.csrf),
                    hidden("mode", mode),
                    hidden("branch", &s.branch),
                    hidden("expected", &s.oid),
                    hidden("shown", &s.oid),
                    hidden("path", path),
                    hidden(
                        "subject",
                        t("Изменение из среды разработки", "Workspace change")
                    ),
                    hidden("text", now.unwrap_or_default()),
                    hidden("act", "review"),
                    button(t("Подготовить коммит", "Review for commit"), false)
                );
            }
        }
        if now.is_some() {
            let _ = write!(
                out,
                r#"<details><summary>{}</summary>{}{}{}</form></details>"#,
                t("Удалить файл", "Delete file"),
                s.form(c, "delete"),
                hidden("path", path),
                button(t("Удалить в этой среде", "Remove from workspace"), false)
            );
        }
        out.push_str("</div>");
    }
    out.push_str("</section>");
    Ok(out)
}

pub(in super::super) fn view(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    if q.0.is_empty() {
        return home(c);
    }
    let space = load(c, q.id("id")?)?;
    let path = q.opt("file");
    let filter = q.opt("q");
    let new = q.filter("new")?;
    let start = q.filter("offset")?;
    q.done()?;
    if new > 1 || new == 1 && !path.is_empty() || filter.chars().count() > 128 || start > 17000 {
        return Err(Error::Invalid);
    }
    let mut tools = format!(
        r#"<a class="btn" href="{}">{}</a>"#,
        c.base(),
        t("Все среды", "All workspaces")
    );
    if space.running {
        let _ = write!(
            tools,
            "{}{}</form>",
            space.form(c, "stop"),
            button(t("Остановить", "Stop"), false)
        );
    } else {
        let _ = write!(
            tools,
            r#"{}{}<input type="hidden" name="version" value="{}">{}</form><details><summary>{}</summary>{}{}{}</details>"#,
            c.form("start"),
            num_field("id", space.id),
            space.version,
            button(t("Запустить", "Start"), true),
            t("Удалить", "Delete"),
            space.form(c, "remove"),
            button(
                t("Удалить среду и правки", "Delete workspace and edits"),
                false
            ),
            "</form>"
        );
    }
    let mut out = heading(&space.name, &tools);
    let _ = write!(
        out,
        r#"<p class="ws-meta">{} · <code>{}</code> · {}</p>"#,
        e(&space.branch),
        &space.oid[..12],
        if space.running {
            t("Запущена", "Running")
        } else {
            t("Остановлена", "Stopped")
        }
    );
    if space.running {
        let tree = space.files(c)?;
        let delta = space.changes(c)?;
        out.push_str(r#"<div class="ws-jobs ws-work">"#);
        out.push_str(&files(c, &space, &tree, &delta, &path, &filter, start));
        if !path.is_empty() || new == 1 {
            out.push_str(&editor(c, &space, &tree, &delta, &path, new == 1)?);
        } else {
            out.push_str(&summary(c, &space, &delta))
        }
        out.push_str("</div>");
    } else {
        out.push_str(&empty(t(
            "Правки сохранены. Запустите среду, чтобы продолжить.",
            "Your changes are saved. Start the workspace to continue.",
        )));
    }
    Ok((space.name, out))
}
