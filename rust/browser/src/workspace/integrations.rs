// SPDX-License-Identifier: MIT
//! Owner-only automation settings. Receipts display metadata, never secrets.
//! The HTTP worker can read these only while holding the publication gate.
use super::*;
use rv_automation::{vault, webhooks};

fn seal(c: &Context, scope: &str, value: &str) -> Result<String> {
    if !vault::valid(value) {
        return Err(Error::Invalid);
    }
    let first=c.n("SELECT (SELECT count(*) FROM ws.report_keys WHERE sealed<>'')+(SELECT count(*) FROM ws.webhooks)",&[])?==0;
    vault::seal(&store::directory(c.db)?, first, scope, value).ok_or(Error::Io)
}
pub(super) fn sign(c: &Context, id: i64, body: &[u8]) -> Result<()> {
    if let Some([version, sealed]) = c
        .get(
            "SELECT version,sealed FROM ws.report_keys WHERE slug=?1 AND sealed<>''",
            &[T(c.slug)],
            1,
        )?
        .pop()
    {
        let scope = format!("reports/{}/{version}", c.slug);
        let mac = vault::sign(&store::directory(c.db)?, &scope, &sealed, body).ok_or(Error::Io)?;
        c.change(
            "INSERT INTO ws.signatures(run,slug,version,mac) VALUES(?1,?2,?3,?4)",
            &[N(id), T(c.slug), N(number(&version)?), T(&mac)],
        )?;
    }
    Ok(())
}

fn signing_key(c: &Context, action: &str, f: &mut Fields) -> Result<String> {
    let slug = c.slug;
    let version = f.number("version")?;
    if c.n(
        "SELECT coalesce(max(version),0) FROM ws.report_keys WHERE slug=?1",
        &[T(slug)],
    )? != version
    {
        return Err(Error::Conflict);
    }
    let v = version + 1;
    let (sealed, event) = match action {
        "rotate-key" => (
            seal(c, &format!("reports/{slug}/{v}"), &f.take("secret")?)?,
            "security.rotate",
        ),
        "remove-key" if version > 0 => (String::new(), "security.remove"),
        _ => return Err(Error::Invalid),
    };
    c.change("INSERT INTO ws.report_keys(slug,version,sealed,author,changed) VALUES(?1,?2,?3,?4,?5)
   ON CONFLICT(slug) DO UPDATE SET version=excluded.version,sealed=excluded.sealed,author=excluded.author,changed=excluded.changed",
   &[T(slug),N(v),T(&sealed),T(&c.actor.name),N(c.now)])?;
    c.audit(event, "CI_REPORT_SIGNING_KEY", &v.to_string())?;
    Ok(c.base())
}
fn cursors(c: &Context) -> Result<(i64, i64)> {
    let key = [T(c.slug)];
    Ok((
        c.n(
            "SELECT coalesce(max(sequence),0) FROM main.forge_events WHERE slug=?1",
            &key,
        )?,
        c.n(
            "SELECT coalesce(max(id),0) FROM ws.activity WHERE slug=?1",
            &key,
        )?,
    ))
}
fn configure(c: &Context, f: &mut Fields, id: i64, version: i64) -> Result<String> {
    let name = f.name("name", 60)?;
    let url = f.take("url")?;
    let key = f.take("secret")?;
    let s = c.slug;
    let mut mask = 0i64;
    for (i, (field, ..)) in webhooks::EVENTS.iter().enumerate() {
        match f.opt(field).as_str() {
            "" => {}
            "1" => mask |= 1 << i,
            _ => return Err(Error::Invalid),
        }
    }
    if mask == 0 || webhooks::target(&url).is_none() {
        return Err(Error::Invalid);
    }
    if c.n(
        "SELECT count(*) FROM ws.webhooks WHERE slug=?1 AND url=?2 AND id!=?3",
        &[T(s), T(&url), N(id)],
    )? != 0
    {
        return Err(Error::Conflict);
    }
    let (event, local) = cursors(c)?;
    let scope = format!("webhook/{s}/{url}");
    let actual = if id == 0 {
        if version != 0 {
            return Err(Error::Invalid);
        }
        if c.n("SELECT count(*) FROM ws.webhooks WHERE slug=?1", &[T(s)])? >= 8 {
            return Err(Error::Full);
        }
        let box_data = seal(c, &scope, &key)?;
        c.change("INSERT INTO ws.webhooks(slug,name,url,events,sealed,version,enabled,author,changed,auth_seq,activity_seq)
   VALUES(?1,?2,?3,?4,?5,1,1,?6,?7,?8,?9)",&[T(s),T(&name),T(&url),N(mask),T(&box_data),T(&c.actor.name),N(c.now),N(event),N(local)])?;
        c.n("SELECT last_insert_rowid()", &[])?
    } else {
        let [before, old] = c
            .get(
                "SELECT url,sealed FROM ws.webhooks WHERE slug=?1 AND id=?2 AND version=?3",
                &[T(s), N(id), N(version)],
                1,
            )?
            .pop()
            .ok_or(Error::Conflict)?;
        let sealed = if key.is_empty() && before == url {
            old
        } else {
            seal(c, &scope, &key)?
        };
        c.change("UPDATE ws.webhooks SET name=?1,url=?2,events=?3,sealed=?4,version=version+1,author=?5,changed=?6,auth_seq=?7,activity_seq=?8
    WHERE slug=?9 AND id=?10 AND version=?11",&[T(&name),T(&url),N(mask),T(&sealed),T(&c.actor.name),N(c.now),N(event),N(local),T(s),N(id),N(version)])?;
        cancel(c, id)?;
        id
    };
    c.audit("webhook.edit", &format!("hook:{actual}"), &name)?;
    Ok(format!("{}?hook={actual}", c.base()))
}
fn cancel(c: &Context, id: i64) -> Result<()> {
    c.exec("UPDATE ws.deliveries SET state='cancelled',updated=?1 WHERE hook=?2 AND state IN ('waiting','sending')",&[N(c.now),N(id)])
}
pub(super) fn apply(c: &Context, action: &str, f: &mut Fields) -> Result<String> {
    if !c.owner() {
        return Err(Error::Denied);
    }
    if c.op == "security" {
        return signing_key(c, action, f);
    }
    let id = f.number("id")?;
    let v = f.number("version")?;
    if action == "configure" {
        return configure(c, f, id, v);
    }
    let s = c.slug;
    let [enabled] = c
        .get(
            "SELECT enabled FROM ws.webhooks WHERE slug=?1 AND id=?2 AND version=?3",
            &[T(s), N(id), N(v)],
            1,
        )?
        .pop()
        .ok_or(Error::Conflict)?;
    let event = match action {
        "ping" if enabled == "1" => {
            let token = vault::id().ok_or(Error::Io)?;
            let message = format!(
                r#"{{"repository":"{s}","event":"ping","issued_at":{}}}"#,
                c.now
            );
            if c.n("SELECT count(*) FROM ws.deliveries WHERE hook=?1 AND state IN ('waiting','sending')",&[N(id)])?>=16{return Err(Error::Full)}
            c.change("INSERT INTO ws.deliveries(token,hook,version,kind,body,state,attempt,due,status,updated)
      VALUES(?1,?2,?3,'ping',?4,'waiting',0,?5,0,?5)",&[T(&token),N(id),N(v),T(&message),N(c.now)])?;
            "webhook.test"
        }
        "retry" if enabled == "1" => {
            let delivery = f.id("delivery")?;
            c.change("UPDATE ws.deliveries SET state='waiting',due=?1,updated=?1 WHERE id=?2 AND hook=?3 AND version=?4 AND state='failed' AND attempt<6",
      &[N(c.now),N(delivery),N(id),N(v)])?;
            "webhook.retry"
        }
        "enable" | "disable" => {
            let enable = action == "enable";
            if enable == (enabled == "1") {
                return Err(Error::Conflict);
            }
            let (a, w) = cursors(c)?;
            c.change("UPDATE ws.webhooks SET enabled=?1,version=version+1,author=?2,changed=?3,auth_seq=?4,activity_seq=?5 WHERE slug=?6 AND id=?7 AND version=?8",
      &[N(enable.into()),T(&c.actor.name),N(c.now),N(a),N(w),T(s),N(id),N(v)])?;
            cancel(c, id)?;
            if enable {
                "webhook.enable"
            } else {
                "webhook.disable"
            }
        }
        "delete" if enabled == "0" => {
            c.change(
                "DELETE FROM ws.webhooks WHERE slug=?1 AND id=?2 AND version=?3",
                &[T(s), N(id), N(v)],
            )?;
            "webhook.delete"
        }
        _ => return Err(Error::Invalid),
    };
    c.audit(event, &format!("hook:{id}"), "")?;
    Ok(if action == "delete" {
        c.base()
    } else {
        format!("{}?hook={id}", c.base())
    })
}

fn secret_field(c: &Context, required: bool) -> String {
    format!(
        r#"<label class="ws-wide">{}<input name="secret" type="password" minlength="32" maxlength="256" autocomplete="new-password" spellcheck="false"{}></label>"#,
        if required {
            c.t("Секрет подписания", "Signing secret")
        } else {
            c.t(
                "Новый секрет при смене адреса",
                "New secret when changing destination",
            )
        },
        if required { " required" } else { "" }
    )
}
fn audit(c: &Context, offset: i64) -> Result<String> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let mut out = format!(
        r#"<h2>{}</h2><div class="ws-feed">"#,
        t("Журнал событий", "Audit log")
    );
    let mut rows = c.get::<4>(
        "SELECT kind,actor,subject,stamp FROM (
   SELECT kind,actor,subject,stamp,id,1 src FROM ws.activity WHERE slug=?1
   UNION ALL SELECT kind,actor,entity,created_at,sequence,0 FROM main.forge_events WHERE slug=?1)
   ORDER BY stamp DESC,src DESC,id DESC LIMIT 33 OFFSET ?2",
        &[T(c.slug), N(offset)],
        33,
    )?;
    let more = rows.len() > 32;
    rows.truncate(32);
    if rows.is_empty() {
        out.push_str(&empty(t(
            "Здесь появятся события репозитория.",
            "No events have been recorded.",
        )))
    }
    for [kind, actor, subject, ts] in rows {
        let _ = write!(
            out,
            r#"<article class="ws-item"><div><span class="ws-title">{}</span><small>{} · <code>{}</code></small></div><small>{}</small></article>"#,
            e(activity::label(c, &kind)),
            e(&actor),
            e(&subject),
            stamp(&ts)
        );
    }
    out.push_str("</div>");
    let base = c.base();
    for (ok, n, word) in [
        (offset > 0, (offset - 32).max(0), t("Назад", "Previous")),
        (more, offset + 32, t("Далее", "Next")),
    ] {
        if ok {
            let _ = write!(out, r#"<a class="btn" href="{base}?offset={n}">{word}</a>"#);
        }
    }
    Ok(out)
}

fn security(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let offset = q.filter("offset")?;
    q.done()?;
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Безопасность", "Security");
    let slug = c.slug;
    let mut out = heading(
        title,
        &format!(
            r#"<a class="btn" href="/r/{slug}/rules">{}</a><a class="btn" href="/r/{slug}/webhooks">{}</a>"#,
            t("Правила веток", "Branch rules"),
            t("Вебхуки", "Webhooks")
        ),
    );
    let [version, active, last] = c
        .get(
            "SELECT version,sealed<>'',changed FROM ws.report_keys WHERE slug=?1",
            &[T(slug)],
            1,
        )?
        .pop()
        .unwrap_or(["0".into(), "0".into(), "0".into()]);
    let _=write!(out,r#"<section class="ws-panel"><h2>{}</h2><p>{}</p><small><code>CI_REPORT_SIGNING_KEY</code> · {} · v{} {}</small><details><summary>{}</summary>{}{}{}{} </form></details>"#,
 t("Подпись отчётов CI","CI report signing"),
 t("Подписывает новые отчёты проверок с помощью HMAC-SHA256. Укажите случайный секрет из 32–256 печатных ASCII-символов без пробелов. После сохранения его можно только заменить или отозвать.",
 "Sign new check reports with HMAC-SHA256. Enter a random secret of 32–256 printable ASCII characters without spaces. A saved secret can only be replaced or revoked."),
 if active=="1"{t("Подпись включена","Signing enabled")}else{t("Подпись отключена","Signing off")},e(&version),if last=="0"{String::new()}else{stamp(&last)},
 if active=="1"{t("Заменить ключ","Replace key")}else{t("Добавить ключ","Add key")},c.form("rotate-key"),hidden("version",&version),secret_field(c,true),button(t("Сохранить","Save"),true));
    if active == "1" {
        let _ = write!(
            out,
            "{}{}{}</form>",
            c.form("remove-key"),
            hidden("version", &version),
            button(t("Отозвать ключ", "Revoke key"), false)
        );
    }
    out.push_str("</section>");
    out.push_str(&audit(c, offset)?);
    Ok((title.into(), out))
}
fn edit(c: &Context, id: i64) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = if id == 0 {
        t("Новый вебхук", "New webhook")
    } else {
        t("Настроить вебхук", "Edit webhook")
    };
    let [name, url, events, version] = if id == 0 {
        ["".into(), "".into(), "1".into(), "0".into()]
    } else {
        c.get(
            "SELECT name,url,events,version FROM ws.webhooks WHERE slug=?1 AND id=?2",
            &[T(c.slug), N(id)],
            1,
        )?
        .pop()
        .ok_or(Error::Missing)?
    };
    let mask = number(&events)?;
    let mut html = heading(
        title,
        &format!(
            r#"<a href="{}">{}</a>"#,
            c.base(),
            t("Все вебхуки", "All webhooks")
        ),
    );
    let _=write!(html,r#"<section class="ws-panel ws-hook"><p>{}</p>{}{}{}<label>{}<input name="name" required maxlength="60" value="{}"></label><label>HTTPS URL<input type="url" name="url" placeholder="https://hooks.example.org/forge" maxlength="768" value="{}" required></label>{}<fieldset class="ws-topics"><legend>{}</legend>"#,
  t("Доставка на общедоступный HTTPS-адрес. Включает идентификаторы событий, репозиторий и автора. Тексты задач и файлы не отправляются. Используйте секрет из 32–256 ASCII-символов без пробелов.",
    "Deliver to a public HTTPS address. Sends event identifiers, repository and actor, excluding issue text and files. Use 32–256 printable ASCII characters without spaces for the secret."),
  c.form("configure"),num_field("id",id),hidden("version",version),t("Название","Name"),e(&name),e(&url),secret_field(c,id==0),t("События","Events"));
    for (i, (field, ru, en)) in webhooks::EVENTS.iter().enumerate() {
        let _ = write!(
            html,
            r#"<label><input type="checkbox" name="{field}" value="1"{}>{}</label>"#,
            if mask & (1 << i) != 0 { " checked" } else { "" },
            t(ru, en)
        );
    }
    let _ = write!(
        html,
        "</fieldset>{}</form></section>",
        button(t("Сохранить", "Save"), true)
    );
    Ok((title.into(), html))
}
fn detail(c: &Context, id: i64) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let base = c.base();
    let [title, url, events, version, enabled] = c
        .get(
            "SELECT name,url,events,version,enabled FROM ws.webhooks WHERE slug=?1 AND id=?2",
            &[T(c.slug), N(id)],
            1,
        )?
        .pop()
        .ok_or(Error::Missing)?;
    let live = enabled == "1";
    let control = |act: &'static str, label: &str, extra: &str| {
        format!(
            "{}{}{}{}{}</form>",
            c.form(act),
            num_field("id", id),
            hidden("version", &version),
            extra,
            button(label, false)
        )
    };
    let mut tools = format!(
        r#"<a class="btn" href="{base}?edit={id}">{}</a>"#,
        t("Настроить", "Edit")
    );
    if live {
        tools.push_str(&control("ping", t("Тестовая доставка", "Send ping"), ""));
        tools.push_str(&control("disable", t("Приостановить", "Pause"), ""));
    } else {
        tools.push_str(&control("enable", t("Включить", "Enable"), ""));
        let _ = write!(
            tools,
            "<details><summary>{}</summary>{}</details>",
            t("Удалить", "Delete"),
            control(
                "delete",
                t("Удалить вебхук и историю", "Delete webhook and history"),
                ""
            )
        );
    }
    let mut out = heading(&title, &tools);
    let mask = number(&events)?;
    let topics = webhooks::EVENTS
        .iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, (_, ru, en))| t(ru, en))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = write!(
        out,
        r#"<section class="ws-panel"><code>{}</code><p>{} · {topics}</p><small>X-Hub-Signature-256 · HMAC-SHA256</small></section><div class="ws-head"><h2>{}</h2><a href="{base}?hook={id}">{}</a></div><div class="ws-feed">"#,
        e(&url),
        if live {
            t("Включён", "Enabled")
        } else {
            t("Приостановлен", "Paused")
        },
        t("История доставки", "Deliveries"),
        t("Обновить", "Refresh")
    );
    let rows=c.get::<9>("SELECT id,kind,token,state,attempt,status,updated,version,body FROM ws.deliveries WHERE hook=?1 ORDER BY id DESC LIMIT 32",&[N(id)],32)?;
    if rows.is_empty() {
        out.push_str(&empty(t("Нет отправленных событий.", "No events yet.")))
    }
    for [num, kind, token, state, attempt, status, ts, v, body] in rows {
        let label = match state.as_str() {
            "done" => t("Доставлено", "Delivered"),
            "sending" => t("Отправка", "Sending"),
            "failed" => t("Ошибка", "Failed"),
            "cancelled" => t("Отменено", "Cancelled"),
            _ => t("В очереди", "Queued"),
        };
        let _ = write!(
            out,
            r#"<article class="ws-item" id="delivery-{num}"><div><span class="ws-title">{} · {label} {}</span><small>{} · {} {}</small><details><summary><code>{}</code></summary><pre class="ws-log">{}</pre></details></div>"#,
            e(&kind),
            if status == "0" {
                String::new()
            } else {
                format!("HTTP {}", e(&status))
            },
            stamp(&ts),
            t("Попыток", "Attempts"),
            e(&attempt),
            e(&token),
            e(&body)
        );
        if live && v == version && state == "failed" && number(&attempt)? < 6 {
            out.push_str(&control(
                "retry",
                t("Повторить", "Retry"),
                &hidden("delivery", num),
            ));
        }
        out.push_str("</article>")
    }
    out.push_str("</div>");
    Ok((title, out))
}
pub(super) fn view(c: &Context, mut q: Fields) -> Result<(String, String)> {
    if c.op == "security" {
        return security(c, q);
    }
    if q.0.contains_key("edit") {
        let n = q.number("edit")?;
        q.done()?;
        return edit(c, n);
    }
    if q.0.contains_key("hook") {
        let n = q.id("hook")?;
        q.done()?;
        return detail(c, n);
    }
    q.done()?;
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Вебхуки", "Webhooks");
    let base = c.base();
    let mut out = heading(
        title,
        &format!(
            r#"<a class="btn btn-primary" href="{base}?edit=0">{}</a>"#,
            t("Новый вебхук", "New webhook")
        ),
    );
    let rows = c.get::<5>(
        "SELECT id,name,url,enabled,changed FROM ws.webhooks WHERE slug=?1 ORDER BY id DESC",
        &[T(c.slug)],
        8,
    )?;
    if rows.is_empty() {
        out.push_str(&empty(t(
            "Получайте уведомления о событиях в своих приложениях по HTTPS.",
            "Receive repository events in your applications over HTTPS.",
        )))
    }
    out.push_str(r#"<div class="ws-feed">"#);
    for [id, name, url, enabled, ts] in rows {
        let _ = write!(
            out,
            r#"<article class="ws-item"><div><a class="ws-title" href="{base}?hook={id}">{}</a><small>{}</small></div><small>{} · {}</small></article>"#,
            e(&name),
            e(&url),
            if enabled == "1" {
                t("Включён", "Enabled")
            } else {
                t("Приостановлен", "Paused")
            },
            stamp(&ts)
        );
    }
    out.push_str("</div>");
    Ok((title.into(), out))
}
