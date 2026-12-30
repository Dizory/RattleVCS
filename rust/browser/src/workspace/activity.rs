// SPDX-License-Identifier: MIT
//! No recipient list is copied from auth. Read positions and saved flags
//! are joined to the current repository only, inside the active session.
use super::*;

pub(super) fn label<'a>(c: &Context, kind: &'a str) -> &'a str {
    let (ru, en) = match kind {
        "issue.opened" => ("Открыта задача", "Issue opened"),
        "issue.closed" => ("Задача закрыта", "Issue closed"),
        "issue.reopened" => ("Задача открыта снова", "Issue reopened"),
        "issue.reply.created" => ("Ответ в задаче", "Issue comment"),
        "issue.mention.created" | "discussion.mention.created" | "pr.mention.created" => {
            ("Упоминание", "Mention")
        }
        "issue.assigned" => ("Изменены сведения о задаче", "Issue details changed"),
        "issue.moved" => ("Задача перемещена", "Issue moved"),
        "issue.labeled" => ("Добавлена метка", "Label added"),
        "issue.unlabeled" => ("Снята метка", "Label removed"),
        "pr.opened" => ("Открыт запрос на слияние", "Pull request opened"),
        "pr.reply.created" => ("Ответ к запросу", "Pull request comment"),
        "pr.merged" => ("Ветки объединены", "Pull request merged"),
        "pr.closed" => ("Запрос закрыт", "Pull request closed"),
        "discussion.topic.created" => ("Новое обсуждение", "Discussion started"),
        "discussion.reply.created" => ("Ответ в обсуждении", "Discussion reply"),
        "discussion.category.created" => ("Новая категория", "Category created"),
        "discussion.lock.changed" => ("Изменён доступ к обсуждению", "Discussion lock changed"),
        "discussion.content.hidden" => ("Модерация обсуждения", "Discussion moderated"),
        "discussion.answer.changed" => ("Изменён выбранный ответ", "Answer updated"),
        "project.created" => ("Создан проект", "Project created"),
        "project.removed" => ("Задача снята с доски", "Issue removed from board"),
        "project.column" => ("Изменена колонка", "Column updated"),
        "label.created" => ("Создана метка", "Label created"),
        "milestone.created" => ("Создан этап", "Milestone created"),
        "milestone.changed" => ("Изменено состояние этапа", "Milestone updated"),
        "release.published" => ("Опубликован релиз", "Release published"),
        "package.published" => ("Опубликован пакет", "Package published"),
        "package.withdrawn" => ("Отозван пакет", "Package withdrawn"),
        "actions.edit" => ("Изменена проверка", "Workflow configured"),
        "actions.run" => ("Запущена проверка", "Workflow run"),
        "actions.deploy_failed" => ("Ошибка публикации", "Deployment failed"),
        "deployment.configured" => ("Настроена автопубликация", "Delivery configured"),
        "deployment.removed" => ("Отключена автопубликация", "Delivery disabled"),
        "dependency.approved" => ("Одобрена версия зависимости", "Dependency version approved"),
        "dependency.removed" => ("Отозвана версия зависимости", "Dependency approval removed"),
        "dependency.prepared" => ("Подготовлено обновление зависимости", "Dependency update prepared"),
        "security.rotate" => ("Заменён ключ отчётов","Report signing key rotated"),
        "security.remove" => ("Отозван ключ отчётов","Report signing key revoked"),
        "webhook.edit" => ("Настроен вебхук","Webhook configured"),
        "webhook.test" => ("Отправлена проверка вебхука","Webhook ping requested"),
        "webhook.retry" => ("Повтор доставки вебхука","Webhook retry requested"),
        "webhook.disable" => ("Вебхук отключён","Webhook paused"),
        "webhook.enable" => ("Вебхук включён","Webhook enabled"),
        "webhook.delete" => ("Вебхук удалён","Webhook removed"),
        "extension.install" => ("Расширение подключено","Extension installed"),
        "extension.remove" => ("Расширение отключено","Extension removed"),
        "extension.edit" => ("Права расширения изменены","Extension permissions updated"),
        "extension.applied" => ("Обновлено расширением","Updated by extension"),
        "git.push" => ("Изменена ветка", "Branch updated"),
        "branch.protect" => ("Установлено правило ветки", "Branch rule set"),
        "branch.unprotect" => ("Снята защита ветки", "Branch rule removed"),
        "organization.created" => ("Создана организация", "Organization created"),
        "organization.updated" => ("Изменена организация", "Organization updated"),
        "pages.build" => ("Собран сайт", "Site built"),
        "pages.publish" => ("Опубликован сайт", "Site published"),
        "pages.unpublish" => ("Сайт снят с публикации", "Site unpublished"),
        "pages.delete" => ("Удалена сборка сайта", "Site build deleted"),
        _ => return kind,
    };
    c.t(ru, en)
}
const FEED: &str = "WITH feed AS (
 SELECT 'event' src,sequence seq,kind,actor,entity subject,created_at stamp,payload detail
 FROM main.forge_events WHERE slug=?1
 UNION ALL SELECT 'work',id,kind,actor,subject,stamp,detail FROM ws.activity WHERE slug=?1
)";
fn cursor(c: &Context) -> Result<(i64, i64)> {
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
pub(super) fn apply(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    let s = c.slug;
    let user = &c.actor.name;
    match act {
        "watch" => {
            let mode = f.take("mode")?;
            if !matches!(mode.as_str(), "all" | "participating" | "off") {
                return Err(Error::Invalid);
            }
            c.exec("INSERT INTO ws.watches VALUES(?1,?2,?3) ON CONFLICT(slug,user) DO UPDATE SET mode=excluded.mode",&[T(s),T(user),T(&mode)])?;
        }
        "read-all" => {
            let e = f.number("events")?;
            let w = f.number("work")?;
            let (events, work) = cursor(c)?;
            if e > events || w > work {
                return Err(Error::Invalid);
            }
            let key = [T(s), T(user), N(e), N(w)];
            c.exec("INSERT INTO ws.cursors VALUES(?1,?2,?3,?4) ON CONFLICT(slug,user) DO UPDATE SET
                 auth_seq=max(auth_seq,excluded.auth_seq),local_seq=max(local_seq,excluded.local_seq)",&key)?;
            c.exec(
                "DELETE FROM ws.receipts WHERE slug=?1 AND user=?2 AND saved=0 AND
                 ((origin='event' AND seq<=?3) OR (origin='work' AND seq<=?4))",
                &key,
            )?;
            c.exec(
                "UPDATE ws.receipts SET read=1 WHERE slug=?1 AND user=?2 AND
                 ((origin='event' AND seq<=?3) OR (origin='work' AND seq<=?4))",
                &key,
            )?;
        }
        "read" | "unread" | "save" | "unsave" => {
            let origin = f.take("origin")?;
            let seq = f.id("seq")?;
            let key = [T(s), T(user), T(&origin), N(seq)];
            let Some([read,saved])=c.get(&format!("{FEED} SELECT coalesce(r.read,f.seq<=CASE WHEN f.src='event' THEN coalesce(t.auth_seq,0) ELSE coalesce(t.local_seq,0) END),coalesce(r.saved,0)
                FROM feed f LEFT JOIN ws.receipts r ON r.slug=?1 AND r.user=?2 AND r.origin=f.src AND r.seq=f.seq
                LEFT JOIN ws.cursors t ON t.slug=?1 AND t.user=?2 WHERE f.src=?3 AND f.seq=?4"),
                &key,1)?.pop()else{return Err(Error::Missing)};
            let read = match act {
                "read" => 1,
                "unread" => 0,
                _ => number(&read)?,
            };
            let saved = match act {
                "save" => 1,
                "unsave" => 0,
                _ => number(&saved)?,
            };
            c.exec("INSERT INTO ws.receipts VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(slug,user,origin,seq)
                DO UPDATE SET read=excluded.read,saved=excluded.saved",&[T(s),T(user),T(&origin),N(seq),N(read),N(saved)])?;
        }
        _ => return Err(Error::Invalid),
    }
    let tab = f.opt("tab");
    let scope = f.opt("scope");
    if !matches!(scope.as_str(), "" | "all") {
        return Err(Error::Invalid);
    }
    if !matches!(tab.as_str(), "" | "unread" | "saved" | "mentions" | "all") {
        return Err(Error::Invalid);
    }
    Ok(if scope == "all" {
        format!("{}?tab={tab}&scope=all", c.base())
    } else if tab.is_empty() {
        c.base()
    } else {
        format!("{}?tab={tab}", c.base())
    })
}

fn mentioned(body: &str, who: &str) -> bool {
    body.match_indices('@').any(|(i, _)| {
        let word = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_');
        !body[..i].chars().next_back().is_some_and(word)
            && body[i + 1..]
                .strip_prefix(who)
                .is_some_and(|tail| !tail.chars().next().is_some_and(word))
    })
}

// Use the same username boundaries for a single repository and the global
// inbox. Filter *before* pagination so a sparse mention is never lost behind
// dozens of unrelated events. The callback holds no connection or user state.
mod mention_sql {
    use super::*;
    use std::ffi::c_void;
    type Ptr = *mut c_void;
    type Callback = unsafe extern "C" fn(Ptr, i32, *mut Ptr);
    unsafe extern "C" {
        fn sqlite3_create_function_v2(
            db: Sqlite,
            name: *const u8,
            args: i32,
            flags: i32,
            data: Ptr,
            call: Option<Callback>,
            step: Option<Callback>,
            finish: Option<unsafe extern "C" fn(Ptr)>,
            drop: Option<unsafe extern "C" fn(Ptr)>,
        ) -> i32;
        fn sqlite3_result_int(ctx: Ptr, n: i32);
        fn sqlite3_value_text(value: Ptr) -> *const u8;
        fn sqlite3_value_bytes(value: Ptr) -> i32;
    }
    unsafe extern "C" fn answer(ctx: Ptr, count: i32, args: *mut Ptr) {
        // Values are borrowed only during this callback. SQLite supplies exactly
        // two arguments to a function registered with a fixed arity.
        let read = |index: usize| -> Option<&str> {
            if count != 2 || args.is_null() || index > 1 {
                return None;
            }
            let arg = unsafe { *args.add(index) };
            let p = unsafe { sqlite3_value_text(arg) };
            let n = unsafe { sqlite3_value_bytes(arg) };
            if p.is_null() || !(0..=32768).contains(&n) {
                return None;
            }
            str::from_utf8(unsafe { std::slice::from_raw_parts(p, n as usize) }).ok()
        };
        let matched = matches!((read(0),read(1)),(Some(body),Some(name)) if !name.is_empty()&&mentioned(body,name));
        unsafe { sqlite3_result_int(ctx, i32::from(matched)) };
    }
    pub(super) fn install(db: &Db) -> Result<()> {
        // UTF-8 | DETERMINISTIC | DIRECTONLY. No use from triggers or views.
        if unsafe {
            sqlite3_create_function_v2(
                db.0,
                c"rv_mentioned".as_ptr().cast(),
                2,
                1 | 0x800 | 0x80000,
                ptr::null_mut(),
                Some(answer),
                None,
                None,
                None,
            )
        } != 0
        {
            return Err(Error::Io);
        }
        Ok(())
    }
}
const DETAILS:&str="WITH accessible AS (SELECT value AS slug FROM json_each(?1)),
feed AS (
 SELECT slug,'event' src,sequence seq,kind,actor,entity subject,created_at stamp,payload detail
 FROM main.forge_events WHERE slug IN accessible
 UNION ALL SELECT slug,'work',id,kind,actor,subject,stamp,detail FROM ws.activity WHERE slug IN accessible
),
items AS (SELECT f.*,CASE substr(f.subject,1,instr(f.subject,':')-1)
   WHEN 'issue' THEN 'issues' WHEN 'topic' THEN 'discussions' WHEN 'reply' THEN 'discussions'
   WHEN 'pr' THEN 'pulls' WHEN 'run' THEN 'actions' ELSE '' END route,
   cast(substr(f.subject,instr(f.subject,':')+1) AS INTEGER) n,
   CASE WHEN f.src='event' AND json_valid(f.detail) THEN json_extract(f.detail,'$.reply') END reply,
   coalesce(r.read,f.seq<=CASE WHEN f.src='event' THEN coalesce(t.auth_seq,0) ELSE coalesce(t.local_seq,0) END) seen,
   coalesce(r.saved,0) saved,coalesce(w.mode,'all') mode
 FROM feed f LEFT JOIN ws.receipts r ON r.slug=f.slug AND r.user=?2 AND r.origin=f.src AND r.seq=f.seq
 LEFT JOIN ws.cursors t ON t.slug=f.slug AND t.user=?2
 LEFT JOIN ws.watches w ON w.slug=f.slug AND w.user=?2
 WHERE (?3!='unread' OR (seen=0 AND f.actor!=?2 AND coalesce(w.mode,'all')!='off')) AND (?3!='saved' OR coalesce(r.saved,0)=1)),
records AS (SELECT k.slug,k.src,k.seq,k.kind,k.actor,k.stamp,k.route,k.n,k.seen,k.saved,k.mode,
 coalesce(i.title,p.title,CASE WHEN d.hidden=0 THEN d.title END,
 CASE WHEN k.kind IN ('project.created','project.column','label.created','milestone.created','release.published','package.published','actions.run','actions.edit','pages.publish','pages.build') THEN k.detail
 WHEN k.kind IN ('git.push','branch.protect','branch.unprotect') THEN k.subject END,'') title,
 CASE WHEN k.kind='issue.assigned' THEN k.detail=?2
 ELSE coalesce(i.author,p.author,CASE WHEN d.hidden=0 THEN d.author END,'')=?2 OR
 (i.number IS NOT NULL AND EXISTS (SELECT 1 FROM main.issue_comments WHERE slug=k.slug AND issue_number=k.n AND author=?2)) OR
 (p.number IS NOT NULL AND EXISTS (SELECT 1 FROM main.pull_request_comments WHERE slug=k.slug AND pr_number=k.n AND author=?2)) OR
 (coalesce(d.hidden,1)=0 AND EXISTS (SELECT 1 FROM main.discussion_replies WHERE slug=k.slug AND topic_number=k.n AND hidden=0 AND author=?2))
 END participates,
 CASE WHEN k.src='work' THEN ''
 WHEN k.kind IN ('issue.reply.created','discussion.reply.created','pr.reply.created') THEN coalesce(ic.body,pc.body,CASE WHEN d.hidden=0 AND dc.hidden=0 THEN dc.body END,'')
 WHEN k.kind IN ('issue.opened','pr.opened','discussion.topic.created') THEN coalesce(i.body,p.body,CASE WHEN d.hidden=0 THEN d.body END,'') ELSE '' END original
FROM items k
LEFT JOIN main.issues i ON k.route='issues' AND i.slug=k.slug AND i.number=k.n
LEFT JOIN main.pull_requests p ON k.route='pulls' AND p.slug=k.slug AND p.number=k.n
LEFT JOIN main.discussion_topics d ON k.route='discussions' AND d.slug=k.slug AND d.number=k.n
LEFT JOIN main.issue_comments ic ON i.slug=ic.slug AND i.number=ic.issue_number AND ic.number=k.reply
LEFT JOIN main.pull_request_comments pc ON p.slug=pc.slug AND p.number=pc.pr_number AND pc.number=k.reply
LEFT JOIN main.discussion_replies dc ON d.slug=dc.slug AND d.number=dc.topic_number AND dc.number=k.reply)
SELECT slug,src,seq,kind,actor,stamp,route,n,seen,saved,title FROM records
 WHERE (?3!='mentions' OR rv_mentioned(original,?2))
   AND (?3!='unread' OR mode!='participating' OR participates OR rv_mentioned(original,?2))
 ORDER BY stamp DESC,src,seq DESC LIMIT 65 OFFSET ?4";
pub(super) fn inbox(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let global = match q.opt("scope").as_str() {
        "" => false,
        "all" => true,
        _ => return Err(Error::Invalid),
    };
    let scope = if global { "&amp;scope=all" } else { "" };
    let mut tab = q.opt("tab");
    if tab.is_empty() {
        tab = "unread".into()
    }
    let offset = q.filter("offset")?;
    q.done()?;
    if !matches!(tab.as_str(), "unread" | "saved" | "mentions" | "all") || offset > 16384 {
        return Err(Error::Invalid);
    }
    let base = c.base();
    let user = &c.actor.name;
    let title = t("Уведомления", "Notifications");
    let (events, work) = cursor(c)?;
    let [mode] = c
        .get::<1>(
            "SELECT coalesce((SELECT mode FROM ws.watches WHERE slug=?1 AND user=?2),'all')",
            &[T(c.slug), T(user)],
            1,
        )?
        .pop()
        .ok_or(Error::Io)?;
    let mut watch = String::new();
    for (key, label) in [
        ("all", t("Все события", "All activity")),
        (
            "participating",
            t("Участие и упоминания", "Participating and mentioned"),
        ),
        ("off", t("Не следить", "Ignore")),
    ] {
        watch.push_str(&option(key, label, mode == key))
    }
    let actions = format!(
        r#"{}<select name="mode" aria-label="{}">{watch}</select>{}</form>{}{}{}{}{}</form>"#,
        c.form("watch"),
        t("Подписка", "Subscription"),
        button(t("Сохранить", "Save"), false),
        c.form("read-all"),
        hidden("events", events),
        hidden("work", work),
        hidden("tab", &tab),
        button(t("Прочитать все", "Mark all as read"), false)
    );
    let mut out = heading(title, if global { "" } else { &actions });
    out.push_str(r#"<div class="ws-split"><nav class="ws-aside">"#);
    for (key, label) in [
        ("unread", t("Непрочитанные", "Unread")),
        ("mentions", t("Упоминания", "Mentions")),
        ("saved", t("Сохранённые", "Saved")),
        ("all", t("Все события", "All activity")),
    ] {
        let _ = write!(
            out,
            r#"<a href="{base}?tab={key}{scope}"{}>{label}</a>"#,
            if tab == key {
                r#" aria-current="page""#
            } else {
                ""
            }
        );
    }
    if c.actor.visible.len() > 1 {
        let _ = write!(out, r#"<h2>{}</h2>"#, t("Репозитории", "Repositories"));
        let _ = write!(
            out,
            r#"<a href="{base}?tab={tab}&amp;scope=all"{}>{}</a>"#,
            if global {
                r#" aria-current="location""#
            } else {
                ""
            },
            t("Все репозитории", "All repositories")
        );
        for slug in &c.actor.visible {
            let _ = write!(
                out,
                r#"<a href="/r/{}/notifications"{}>{}</a>"#,
                e(slug),
                if !global && slug == c.slug {
                    r#" aria-current="location""#
                } else {
                    ""
                },
                e(slug)
            );
        }
    }
    out.push_str(r#"</nav><div class="ws-feed">"#);
    mention_sql::install(c.db)?;
    let quote = |s: &str| {
        let mut out = String::new();
        rv_git::json::escape(&mut out, s);
        out
    };
    let filter = if global {
        c.actor
            .visible
            .iter()
            .map(|s| quote(s))
            .collect::<Vec<_>>()
            .join(",")
    } else {
        quote(c.slug)
    };
    let mut events = c.get::<11>(
        DETAILS,
        &[T(&format!("[{filter}]")), T(user), T(&tab), N(offset)],
        65,
    )?;
    let more = events.len() > 64;
    events.truncate(64);
    let mut count = 0;
    for [slug, origin, seq, kind, actor, time, route, n, seen, saved, title] in events {
        if !c.actor.visible.contains(&slug) {
            return Err(Error::Denied);
        }
        count += 1;
        let action = label(c, &kind);
        let class = if seen == "0" && actor != *user {
            " ws-unread"
        } else {
            ""
        };
        let _ = write!(
            out,
            r#"<article class="ws-item{class}"><div><div class="ws-meta">{} · {} · {}</div>"#,
            e(&actor),
            e(action),
            stamp(&time)
        );
        if global {
            let _ = write!(
                out,
                r#"<a class="ws-meta" href="/r/{slug}/notifications">{slug}</a>"#
            );
        }
        if route == "actions" {
            let _ = write!(
                out,
                r#"<a class="ws-title" href="/r/{slug}/actions?run={n}">{} <span>#{n}</span></a>"#,
                e(&title)
            );
        } else if !route.is_empty() && !title.is_empty() {
            let _ = write!(
                out,
                r#"<a class="ws-title" href="/r/{}/{route}/{n}">{} <span>#{n}</span></a>"#,
                slug,
                e(&title)
            );
        } else {
            let _ = write!(
                out,
                r#"<span class="ws-title">{}</span>"#,
                e(if title.is_empty() { action } else { &title })
            );
        }
        out.push_str(r#"</div><div class="ws-tools">"#);
        for (act, text) in [
            if seen == "1" {
                ("unread", t("Не прочитано", "Mark unread"))
            } else {
                ("read", t("Прочитано", "Mark read"))
            },
            if saved == "1" {
                ("unsave", t("Убрать", "Unsave"))
            } else {
                ("save", t("Сохранить", "Save"))
            },
        ] {
            let _ = write!(
                out,
                "{}{}{}{}{}{}</form>",
                format!(
                    r#"<form method="post" action="/r/{slug}/notifications">{}{}"#,
                    hidden("csrf", &c.actor.csrf),
                    hidden("action", act)
                ),
                if global {
                    hidden("scope", "all")
                } else {
                    String::new()
                },
                hidden("origin", &origin),
                hidden("seq", &seq),
                hidden("tab", &tab),
                button(text, false)
            );
        }
        out.push_str("</div></article>");
    }
    if count == 0 {
        out.push_str(&empty(if !global && mode == "off" && tab == "unread" {
            t(
                "Подписка отключена. История доступна во вкладке «Все события».",
                "Notifications are off. See All activity for the full history.",
            )
        } else if tab == "unread" && !more && offset == 0 {
            t("Непрочитанных уведомлений нет.", "You're all caught up.")
        } else {
            t(
                "На этой странице нет подходящих событий.",
                "No matching events on this page.",
            )
        }));
    }
    if offset > 0 {
        let _ = write!(
            out,
            r#"<a class="btn" href="{base}?tab={tab}{scope}&amp;offset={}">{}</a>"#,
            (offset - 64).max(0),
            t("Назад", "Previous")
        );
    }
    if more {
        let _ = write!(
            out,
            r#"<a class="btn" href="{base}?tab={tab}{scope}&amp;offset={}">{}</a>"#,
            offset + 64,
            t("Далее", "Next")
        );
    }
    out.push_str("</div></div>");
    Ok((title.into(), out))
}

pub(super) fn insights(c: &Context, mut q: Fields, git: Option<&code_insights::BranchReport<'_>>) -> Result<(String, String)> {
    let days = match q.filter("days")? {
        0 | 28 => 28,
        n @ (7 | 90) => n,
        _ => return Err(Error::Invalid),
    };
    q.done()?;
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Активность репозитория", "Repository activity");
    let opts = code_insights::filters(c, git, days);
    let first = (c.now / 86400 - days + 1) * 86400;
    let args = [T(c.slug), N(first), N(c.now)];
    let series=c.get::<2>(&format!("{FEED} SELECT (stamp-?2)/86400,count(*) FROM feed WHERE stamp BETWEEN ?2 AND ?3 GROUP BY 1 ORDER BY 1"),&args,days as usize)?;
    let mut hist = vec![0; days as usize];
    for [day, n] in series {
        *hist.get_mut(number(&day)? as usize).ok_or(Error::Io)? = number(&n)?
    }
    let mut out = heading(title, &opts);
    out.push_str(&code_insights::render(c, git, days, first));
    let total: i64 = hist.iter().sum();
    let max = hist.iter().max().copied().unwrap_or(0).max(1);
    let when = |v: i64| ui::stamp(v).map_or_else(String::new, |(_, s)| s[..10].to_string());
    let _ = write!(
        out,
        r#"<figure class="ws-chart"><figcaption>{} <strong>{total}</strong></figcaption><div class="ws-bars">"#,
        t("События совместной работы", "Collaboration events")
    );
    for (idx, v) in hist.iter().enumerate() {
        let day = when(first + idx as i64 * 86400);
        let _ = write!(
            out,
            r#"<meter min="0" max="{max}" value="{v}" title="{day} · {v}" aria-label="{day}">{v}</meter>"#
        );
    }
    let _ = write!(
        out,
        r#"</div><div class="ws-range"><span>{}</span><span>{} UTC</span></div></figure><div class="ws-insights"><section><h2>{}</h2>"#,
        when(first),
        when(c.now),
        t("Участники обсуждений и задач", "Collaboration contributors")
    );
    let people=c.get::<2>(&format!("{FEED} SELECT actor,count(*) FROM feed WHERE stamp BETWEEN ?2 AND ?3 GROUP BY actor ORDER BY 2 DESC,actor LIMIT 20"),&args,20)?;
    if people.is_empty() {
        out.push_str(&empty(t("Событий пока нет.", "No activity yet.")))
    }
    for [name, n] in people {
        let _ = write!(
            out,
            r#"<div class="ws-rank"><span>{}</span><progress max="{}" value="{n}"></progress><span>{n}</span></div>"#,
            e(&name),
            total.max(1)
        );
    }
    let _ = write!(
        out,
        r#"</section><section><h2>{}</h2>"#,
        t("Работа за период", "Work in this period")
    );
    for (kind, text, url) in [
        (
            "issue.opened",
            t("Создано задач", "Issues opened"),
            "issues",
        ),
        (
            "issue.closed",
            t("Закрыто задач", "Issues closed"),
            "issues",
        ),
        (
            "pr.opened",
            t("Открыто запросов", "Pull requests opened"),
            "pulls",
        ),
        (
            "pr.merged",
            t("Принято запросов", "Pull requests merged"),
            "pulls",
        ),
        (
            "discussion.topic.created",
            t("Начато обсуждений", "Discussions started"),
            "discussions",
        ),
    ] {
        let n=c.n("SELECT count(*) FROM main.forge_events WHERE slug=?1 AND created_at BETWEEN ?2 AND ?3 AND kind=?4",&[T(c.slug),N(first),N(c.now),T(kind)])?;
        let _ = write!(
            out,
            r#"<div class="ws-item"><a href="/r/{}/{url}">{text}</a><span>{n}</span></div>"#,
            c.slug
        );
    }
    out.push_str("</section></div>");
    Ok((title.into(), out))
}

#[cfg(test)]
mod tests {
    #[test]
    fn whole_mentions() {
        for value in ["@alex", "for @alex!", "(@alex)", "Привет, @alex\n"] {
            assert!(super::mentioned(value, "alex"))
        }
        for value in ["alex", "hello@alex", "@alex12", "@alex-t", "@alex_b"] {
            assert!(!super::mentioned(value, "alex"))
        }
    }
}
