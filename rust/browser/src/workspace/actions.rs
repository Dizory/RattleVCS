// SPDX-License-Identifier: MIT
//! Check definitions are edited by owners. Writers may run them, but cannot
//! modify the definition behind a required check or submit their own results.
use super::*;
use release::{pins, selection};
use rv_git::checks;

fn rules(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    if !c.owner() {
        return Err(Error::Denied);
    }
    let branch = f.take("branch")?;
    let version = f.number("version")?;
    let slug = c.slug;
    if !rv_git::valid_branch(branch.as_bytes()) || !c.branches.iter().any(|(b, _)| b == &branch) {
        return Err(Error::Invalid);
    }
    match act {
        "protect" => {
            let approvals = f.number("approvals")?;
            let check = f.filter("workflow")?;
            if approvals > 6
                || check != 0
                    && c.n(
                        "SELECT count(*) FROM ws.workflows WHERE slug=?1 AND enabled=1 AND id=?2",
                        &[T(slug), N(check)],
                    )? != 1
            {
                return Err(Error::Invalid);
            }
            let current = c.n(
                "SELECT coalesce(max(version),0) FROM ws.rules WHERE slug=?1 AND branch=?2",
                &[T(slug), T(&branch)],
            )?;
            if current != version {
                return Err(Error::Conflict);
            }
            c.change("INSERT INTO ws.rules(slug,branch,version,approvals,check_id,author,updated) VALUES(?1,?2,?3,?4,?5,?6,?7)
     ON CONFLICT(slug,branch) DO UPDATE SET version=excluded.version,approvals=excluded.approvals,check_id=excluded.check_id,author=excluded.author,updated=excluded.updated",
     &[T(slug),T(&branch),N(version+1),N(approvals),N(check),T(&c.actor.name),N(c.now)])?;
            c.audit(
                "branch.protect",
                &branch,
                &format!("{approvals} · #{check}"),
            )?;
        }
        "unprotect" => {
            c.change(
                "DELETE FROM ws.rules WHERE slug=?1 AND branch=?2 AND version=?3",
                &[T(slug), T(&branch), N(version)],
            )?;
            c.audit("branch.unprotect", &branch, "")?;
        }
        _ => return Err(Error::Invalid),
    }
    Ok(c.base())
}

fn define(c: &Context, f: &mut Fields) -> Result<String> {
    if !c.owner() {
        return Err(Error::Denied);
    }
    let id = f.filter("id")?;
    let v = f.number("version")?;
    let name = f.name("name", 60)?;
    let script = f.take("script")?.replace("\r\n", "\n");
    let branch = f.take("trigger")?;
    let enabled = f.number("enabled")?;
    if enabled > 1
        || !matches!(branch.as_str(), "" | "*") && !rv_git::valid_branch(branch.as_bytes())
        || checks::parse(&script).is_none()
    {
        return Err(Error::Invalid);
    }
    let s = c.slug;
    if c.n(
        "SELECT count(*) FROM ws.workflows WHERE slug=?1 AND name=?2 AND id!=?3",
        &[T(s), T(&name), N(id)],
    )? != 0
    {
        return Err(Error::Conflict);
    }
    if id == 0 {
        if v != 0 {
            return Err(Error::Invalid);
        }
        if c.n("SELECT count(*) FROM ws.workflows WHERE slug=?1", &[T(s)])? >= 8 {
            return Err(Error::Full);
        }
        c.change("INSERT INTO ws.workflows(slug,name,script,trigger_branch,enabled,author,updated,version) VALUES(?1,?2,?3,?4,?5,?6,?7,1)",
     &[T(s),T(&name),T(&script),T(&branch),N(enabled),T(&c.actor.name),N(c.now)])?;
    } else {
        if enabled == 0
            && c.n(
                "SELECT count(*) FROM ws.rules WHERE slug=?1 AND check_id=?2",
                &[T(s), N(id)],
            )? > 0
        {
            return Err(Error::Conflict);
        }
        c.change("UPDATE ws.workflows SET name=?1,script=?2,trigger_branch=?3,enabled=?4,author=?5,updated=?6,version=version+1 WHERE slug=?7 AND id=?8 AND version=?9",
    &[T(&name),T(&script),T(&branch),N(enabled),T(&c.actor.name),N(c.now),T(s),N(id),N(v)])?;
    }
    c.audit("actions.edit", &name, &branch)?;
    Ok(c.base())
}

pub(super) fn apply(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    if c.op == "rules" {
        return rules(c, act, f);
    }
    if act == "define" {
        return define(c, f);
    }
    if matches!(act,"delivery"|"stop-delivery") {
        return deployments::configure(c,act,f);
    }
    if !matches!(act, "run" | "retry") {
        return Err(Error::Invalid);
    }
    let id = f.id("id")?;
    let v = f.id("version")?;
    let s = c.slug;
    let [name,script]=c.get("SELECT name,script FROM ws.workflows WHERE slug=?1 AND id=?2 AND version=?3 AND enabled=1",&[T(s),N(id),N(v)],1)?.pop().ok_or(Error::Conflict)?;
    let (branch, oid) = if act == "run" {
        selection(c, f)?
    } else {
        let run = f.id("run")?;
        let [branch,oid]=c.get("SELECT branch,oid FROM ws.runs WHERE slug=?1 AND workflow=?2 AND version=?3 AND id=?4",
      &[T(s),N(id),N(v),N(run)],1)?.pop().ok_or(Error::Conflict)?;
        (branch, oid)
    };
    let start = Instant::now();
    let tree = c.repo.ok_or(Error::Io)?.snapshot(&branch, &oid, None).ok();
    let report = checks::execute(&script, tree.as_ref(), start + Duration::from_secs(3));
    c.change("INSERT INTO ws.runs(slug,workflow,version,name,branch,oid,actor,trigger,started,duration_ms,status,script,log)
 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
 &[T(s),N(id),N(v),T(&name),T(&branch),T(&oid),T(&c.actor.name),T(if act=="run"{"manual"}else{"retry"}),N(c.now),N(start.elapsed().as_millis() as i64),T(report.status),T(&script),T(&report.log)])?;
    let run = c.n("SELECT last_insert_rowid()", &[])?;
    integrations::sign(c,run,&rv_automation::report(s,&branch,&oid,report.status,&report.log))?;
    c.exec("DELETE FROM ws.runs WHERE slug=?1 AND id<=(SELECT id FROM ws.runs WHERE slug=?1 ORDER BY id DESC LIMIT 1 OFFSET 64)",&[T(s)])?;
    c.audit(
        "actions.run",
        &format!("run:{run}"),
        &format!("{name} · {}", report.status),
    )?;
    Ok(format!("{}?run={run}", c.base()))
}

fn status(c: &Context, state: &str) -> String {
    let (class, symbol, label) = match state {
        "success" => ("pass", "✓", c.t("Успешно", "Passed")),
        "failure" => ("fail", "×", c.t("Не пройдено", "Failed")),
        _ => ("fail", "!", c.t("Ошибка запуска", "Run error")),
    };
    format!(
        r#"<span class="ws-status ws-{class}"><span aria-hidden="true">{symbol}</span> {label}</span>"#
    )
}
fn branch_rules(c: &Context) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Защита веток", "Branch protection");
    let mut out = heading(
        title,
        &format!(
            r#"<a class="btn" href="/r/{}/actions">{}</a>"#,
            c.slug,
            t("Проверки", "Actions")
        ),
    );
    let flows = c.get::<2>(
        "SELECT id,name FROM ws.workflows WHERE slug=?1 AND enabled=1 ORDER BY name",
        &[T(c.slug)],
        8,
    )?;
    let rules=c.get::<5>("SELECT r.branch,r.approvals,r.check_id,r.version,coalesce(w.name,'') FROM ws.rules r LEFT JOIN ws.workflows w ON w.id=r.check_id AND w.slug=r.slug WHERE r.slug=?1 ORDER BY r.branch",&[T(c.slug)],256)?;
    let _=write!(out,r#"<p class="ws-note">{}</p>"#,t(
  "Защищённую ветку можно изменить только через запрос на слияние. Одобрения относятся к текущей паре коммитов. Обязательная проверка должна пройти на исходном коммите с действующей версией процесса.",
  "Protected branches accept pull requests only. Approvals apply to the current pair of commits. Required checks must pass on the source commit with the current workflow version."));
    if c.branches.is_empty() {
        out.push_str(&empty(t(
            "Сначала создайте ветку.",
            "Create a branch first.",
        )))
    }
    let mut choices = String::new();
    for (b, _) in c.branches {
        if !rules.iter().any(|r| &r[0] == b) {
            choices.push_str(&option(b, b, b == "main"))
        }
    }
    let editor = |version: &str, branch: &str, approvals: &str, check: &str| {
        let mut html = c.form("protect");
        html.push_str(&hidden("version", version));
        if branch.is_empty() {
            let _ = write!(
                html,
                r#"<label>{}<select name="branch" required>{choices}</select></label>"#,
                t("Ветка", "Branch")
            );
        } else {
            html.push_str(&hidden("branch", branch));
        }
        let _ = write!(
            html,
            r#"<label>{}<input type="number" min="0" max="6" name="approvals" value="{approvals}" required></label><label>{}<select name="workflow">{}"#,
            t("Одобрений", "Approvals"),
            t("Обязательная проверка", "Required check"),
            option("0", t("Не требуется", "None"), check == "0")
        );
        for [id, name] in &flows {
            html.push_str(&option(id, name, id == check));
        }
        let _ = write!(
            html,
            "</select></label>{}</form>",
            button(
                if version == "0" {
                    t("Защитить", "Protect")
                } else {
                    t("Сохранить", "Save")
                },
                true
            )
        );
        html
    };
    if c.owner() && !choices.is_empty() {
        let _ = write!(
            out,
            r#"<section class="ws-panel"><h2>{}</h2>{}</section>"#,
            t("Добавить правило", "Add rule"),
            editor("0", "", "0", "0")
        );
    }
    if rules.is_empty() {
        out.push_str(&empty(t(
            "Защищённых веток пока нет.",
            "No protected branches.",
        )))
    }
    for [branch, approvals, check, version, flow] in rules {
        let _ = write!(
            out,
            r#"<section class="ws-panel"><h2><code>{}</code></h2><small>{} · {} {approvals} · {} {}</small>"#,
            e(&branch),
            t("Только через PR", "Pull requests only"),
            t("Одобрений", "Approvals"),
            t("Проверка", "Check"),
            if flow.is_empty() {
                "—".to_string()
            } else {
                e(&flow)
            }
        );
        if c.owner() {
            out.push_str(&editor(&version, &branch, &approvals, &check));
            let _ = write!(
                out,
                r#"<details><summary>{}</summary>{}{}{}{} </form></details>"#,
                t("Снять защиту", "Remove rule"),
                c.form("unprotect"),
                hidden("branch", &branch),
                hidden("version", &version),
                button(t("Разрешить прямую запись", "Allow direct pushes"), false)
            );
        }
        out.push_str("</section>");
    }
    Ok((title.into(), out))
}

fn workflow_editor(c: &Context, id: i64) -> Result<(String, String)> {
    if !c.owner() {
        return Err(Error::Missing);
    }
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = if id == 0 {
        t("Новый процесс", "New workflow")
    } else {
        t("Настройка процесса", "Edit workflow")
    };
    let [name, script, trigger, enabled, v] = if id == 0 {
        [
            "".into(),
            "no-conflicts\nrequire README.md\ntext README.md".into(),
            "*".into(),
            "1".into(),
            "0".into(),
        ]
    } else {
        c.get("SELECT name,script,trigger_branch,enabled,version FROM ws.workflows WHERE slug=?1 AND id=?2",&[T(c.slug),N(id)],1)?.pop().ok_or(Error::Missing)?
    };
    let mut html = heading(
        title,
        &format!(
            r#"<a href="{}">{}</a>"#,
            c.base(),
            t("Все процессы", "All workflows")
        ),
    );
    let mut opts = option("*", t("Все ветки", "All branches"), trigger == "*");
    opts.push_str(&option(
        "",
        t("Только вручную", "Manually only"),
        trigger.is_empty(),
    ));
    for (branch, _) in c.branches {
        opts.push_str(&option(branch, branch, branch == &trigger));
    }
    let _ = write!(
        html,
        r#"<div class="ws-editor"><div class="ws-panel">{}{}{}<label>{}<input name="name" required value="{}" maxlength="60" placeholder="Build"></label><label>{}<select name="trigger">{opts}</select></label><label class="ws-wide">{}<textarea class="ws-script" name="script" rows="9" spellcheck="false" maxlength="2048" required>{}</textarea></label><label>{}<select name="enabled">{}{}</select></label>{}</form></div>"#,
        c.form("define"),
        num_field("id", id),
        hidden("version", v),
        t("Название", "Name"),
        e(&name),
        t("Запуск при push", "Run on push"),
        t("Шаги проверки", "Check steps"),
        e(&script),
        t("Состояние", "State"),
        option("1", t("Включён", "Enabled"), enabled == "1"),
        option("0", t("Приостановлен", "Paused"), enabled == "0"),
        button(t("Сохранить", "Save"), true)
    );
    let _=write!(html,r#"<aside class="ws-panel"><h2>{}</h2><p>{}</p><pre class="ws-log">require README.md
absent debug.log
text LICENSE
contains README.md :: Build
excludes src/lib.rs :: TODO
trimmed README.md
json-object config.json
executable build.sh
max-bytes 1048576
no-conflicts</pre><p>{}</p></aside></div>"#,
  t("Доступные команды","Available commands"),
  t("Один шаг на строку, до 16 шагов. Файлы читаются из выбранного коммита, без доступа к окружению сервера. Комментарии начинаются с #.",
  "Use one step per line, up to 16. The runner reads the selected commit without access to the server environment. Start comments with #."),
  t("Последние две команды проверяют весь снимок. JSON-объект ограничен 32 КиБ. После редактирования обязательную проверку нужно пройти заново.",
  "The last two commands check the whole snapshot. JSON objects are limited to 32 KiB. Editing a workflow invalidates its previous check results."));
    Ok((title.into(), html))
}
fn run_page(c: &Context, id: i64) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let [wid,v,name,branch,oid,actor,trigger,ts,ms,state,script,log,live]=c.get("SELECT r.workflow,r.version,r.name,r.branch,r.oid,r.actor,r.trigger,r.started,r.duration_ms,r.status,r.script,r.log,(w.enabled AND w.version=r.version)
 FROM ws.runs r JOIN ws.workflows w ON r.workflow=w.id AND r.slug=w.slug WHERE r.slug=?1 AND r.id=?2",&[T(c.slug),N(id)],1)?.pop().ok_or(Error::Missing)?;
    let base = c.base();
    let title = format!("{name} #{id}");
    let mut tools = format!(
        r#"<a class="btn" href="{base}?download={id}">{}</a>"#,
        t("Скачать отчёт", "Download report")
    );
    let tip=c.branches.iter().find(|(b,_)|b==&branch).map(|(_,oid)|oid);
    if c.can_write() && live == "1" && tip.is_some() {
        let _ = write!(
            tools,
            "{}{}{}{}{}</form>",
            c.form("retry"),
            hidden("id", &wid),
            hidden("version", &v),
            num_field("run", id),
            button(t("Запустить повторно", "Re-run"), false)
        );
    }
    let mut html = heading(&title, &tools);
    let short=e(oid.get(..10).ok_or(Error::Io)?);
    let commit=if let Some(tip)=tip{
        let link=ui::workspace::commit_link(c.slug,&branch,tip,&oid).ok_or(Error::Io)?;
        format!(r#"<a href="{}"><code>{short}</code></a>"#,e(&link))
    }else{
        format!("<code>{short}</code> · {}",t("Ветка удалена","Branch deleted"))
    };
    let _ = write!(
        html,
        r#"<section class="ws-panel"><div class="ws-tools">{} <code>{}</code> {commit}</div><p>{} · {} · {} · {ms} {} · v{v}</p><pre class="ws-log">{}</pre><details><summary>{}</summary><pre class="ws-log">{}</pre></details></section><a href="{base}">{}</a>"#,
        status(c, &state),
        e(&branch),
        e(&actor),
        source(c, &trigger),
        stamp(&ts),
        t("мс", "ms"),
        e(&log),
        t("Описание проверки", "Workflow definition"),
        e(&script),
        t("Все запуски", "All runs")
    );
    if let Some([version,mac])=c.get("SELECT version,mac FROM ws.signatures WHERE slug=?1 AND run=?2",&[T(c.slug),N(id)],1)?.pop(){
        let _=write!(html,r#"<p class="ws-meta">{} · HMAC-SHA256 · v{} <code class="ws-digest">{}</code></p>"#,t("Подпись отчёта","Report signature"),e(&version),e(&mac));
    }
    html.push_str(&deployments::output(c,id)?);
    Ok((title, html))
}
fn source<'a>(c: &Context, event: &'a str) -> &'a str {
    match event {
        "manual" => c.t("Вручную", "Manual"),
        "retry" => c.t("Повтор", "Re-run"),
        _ => "Push",
    }
}
pub(super) fn view(c: &Context, mut q: Fields) -> Result<(String, String)> {
    if c.op == "rules" {
        q.done()?;
        return branch_rules(c);
    }
    if q.0.contains_key("delivery") {
        if q.number("delivery")?!=1{return Err(Error::Invalid)}
        q.done()?;
        return deployments::view(c)
    }
    if q.0.contains_key("edit") {
        let id = q.number("edit")?;
        q.done()?;
        return workflow_editor(c, id);
    }
    if q.0.contains_key("run") {
        let id = q.id("run")?;
        q.done()?;
        return run_page(c, id);
    }
    let filter = q.filter("workflow")?;
    let s = c.slug;
    let base = c.base();
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Проверки", "Actions");
    let mut tools = format!(
        r#"<a class="btn" href="{base}?delivery=1">{}</a><a class="btn" href="/r/{s}/rules">{}</a>"#,
        t("Автопубликация","Continuous delivery"),
        t("Правила веток", "Branch rules")
    );
    if c.owner() {
        let _ = write!(
            tools,
            r#"<a class="btn btn-primary" href="{base}?edit=0">{}</a>"#,
            t("Новый процесс", "New workflow")
        );
    }
    let mut html = heading(title, &tools);
    let flows=c.get::<5>("SELECT id,name,version,trigger_branch,enabled FROM ws.workflows WHERE slug=?1 ORDER BY name",&[T(s)],8)?;
    if filter > 0 && !flows.iter().any(|f| f[0] == filter.to_string()) {
        return Err(Error::Missing);
    }
    if flows.is_empty() {
        html.push_str(&empty(t(
            "Настройте проверки файлов для каждой отправки кода или запускайте их вручную.",
            "Configure file checks to run on each push or start them manually.",
        )));
        return Ok((title.into(), html));
    }
    let _ = write!(
        html,
        r#"<div class="ws-jobs"><aside class="ws-flow"><a href="{base}">{}</a>"#,
        t("Все процессы", "All workflows")
    );
    for [id, name, v, trigger, enabled] in flows {
        let marker = if id == filter.to_string() {
            r#" aria-current="page""#
        } else {
            ""
        };
        let _ = write!(
            html,
            r#"<section><a class="ws-title" href="{base}?workflow={id}"{marker}>{}</a><small>v{v} · {}</small>"#,
            e(&name),
            if enabled == "0" {
                t("Приостановлен", "Paused").into()
            } else if trigger.is_empty() {
                t("Вручную", "Manual").into()
            } else if trigger == "*" {
                t("Все ветки", "All branches").into()
            } else {
                e(&trigger)
            }
        );
        if c.can_write() && enabled == "1" && !c.branches.is_empty() {
            let _ = write!(
                html,
                r#"<details><summary>{}</summary>{}{}{}{}{}</form></details>"#,
                t("Запустить", "Run workflow"),
                c.form("run"),
                hidden("id", &id),
                hidden("version", &v),
                pins(c, "main"),
                button(t("Запустить", "Run"), true)
            );
        }
        if c.owner() {
            let _ = write!(
                html,
                r#"<a href="{base}?edit={id}">{}</a>"#,
                t("Настроить", "Edit")
            );
        }
        html.push_str("</section>");
    }
    html.push_str(r#"</aside><div><div class="ws-feed">"#);
    let rows=c.get::<9>("SELECT id,name,branch,oid,actor,trigger,started,status,duration_ms FROM ws.runs WHERE slug=?1 AND (?2=0 OR workflow=?2) ORDER BY id DESC LIMIT 64",&[T(s),N(filter)],64)?;
    if rows.is_empty() {
        html.push_str(&empty(t("Запусков пока нет.", "No runs yet.")))
    }
    for [id, name, branch, oid, actor, trigger, ts, state, ms] in rows {
        let _ = write!(
            html,
            r#"<article class="ws-item"><div><a class="ws-title" href="{base}?run={id}">{} #{id}</a><small>{} · {} · <code>{}</code> · {} · {}</small></div><div>{}<small>{ms} {}</small></div></article>"#,
            e(&name),
            source(c, &trigger),
            e(&branch),
            e(oid.get(..10).ok_or(Error::Io)?),
            e(&actor),
            stamp(&ts),
            status(c, &state),
            t("мс", "ms")
        );
    }
    let _ = write!(
        html,
        r#"</div><small>{}</small></div></div>"#,
        t(
            "Хранятся 64 последних запуска репозитория.",
            "The 64 latest repository runs are retained."
        )
    );
    Ok((title.into(), html))
}
