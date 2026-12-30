// SPDX-License-Identifier: MIT
//! No recipient list is copied from auth. Read positions and saved flags
//! are joined to the current repository only, inside the active session.
use super::*;

fn label<'a>(c: &Context, kind: &'a str) -> &'a str {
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
    if !matches!(tab.as_str(), "" | "unread" | "saved" | "mentions" | "all") {
        return Err(Error::Invalid);
    }
    Ok(if tab.is_empty() {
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

// Limit each page before resolving titles and thread participants. Neither
// hidden content nor its title is copied into the workspace catalogue.
const DETAILS:&str=",
items AS (SELECT f.*,CASE substr(f.subject,1,instr(f.subject,':')-1)
   WHEN 'issue' THEN 'issues' WHEN 'topic' THEN 'discussions' WHEN 'pr' THEN 'pulls' ELSE '' END route,
   cast(substr(f.subject,instr(f.subject,':')+1) AS INTEGER) n,
   CASE WHEN f.src='event' AND json_valid(f.detail) THEN json_extract(f.detail,'$.reply') END reply,
   coalesce(r.read,f.seq<=CASE WHEN f.src='event' THEN coalesce(t.auth_seq,0) ELSE coalesce(t.local_seq,0) END) seen,
   coalesce(r.saved,0) saved
 FROM feed f LEFT JOIN ws.receipts r ON r.slug=?1 AND r.user=?2 AND r.origin=f.src AND r.seq=f.seq
 LEFT JOIN ws.cursors t ON t.slug=?1 AND t.user=?2
 WHERE (?3!='unread' OR (seen=0 AND f.actor!=?2)) AND (?3!='saved' OR coalesce(r.saved,0)=1)
 ORDER BY f.stamp DESC,f.src,f.seq DESC LIMIT 65 OFFSET ?4)
SELECT k.src,k.seq,k.kind,k.actor,k.stamp,k.route,k.n,k.seen,k.saved,
 coalesce(i.title,p.title,CASE WHEN d.hidden=0 THEN d.title END,
 CASE WHEN k.kind IN ('project.created','project.column','label.created','milestone.created','release.published','package.published') THEN k.detail END,''),
 CASE WHEN k.kind='issue.assigned' THEN k.detail=?2
 ELSE coalesce(i.author,p.author,CASE WHEN d.hidden=0 THEN d.author END,'')=?2 OR
 (i.number IS NOT NULL AND EXISTS (SELECT 1 FROM main.issue_comments WHERE slug=?1 AND issue_number=k.n AND author=?2)) OR
 (p.number IS NOT NULL AND EXISTS (SELECT 1 FROM main.pull_request_comments WHERE slug=?1 AND pr_number=k.n AND author=?2)) OR
 (coalesce(d.hidden,1)=0 AND EXISTS (SELECT 1 FROM main.discussion_replies WHERE slug=?1 AND topic_number=k.n AND hidden=0 AND author=?2))
 END,
 CASE WHEN k.src='work' THEN '' WHEN k.reply IS NOT NULL THEN coalesce(ic.body,pc.body,CASE WHEN d.hidden=0 AND dc.hidden=0 THEN dc.body END,'')
 ELSE coalesce(i.body,p.body,CASE WHEN d.hidden=0 THEN d.body END,'') END
FROM items k
LEFT JOIN main.issues i ON k.route='issues' AND i.slug=?1 AND i.number=k.n
LEFT JOIN main.pull_requests p ON k.route='pulls' AND p.slug=?1 AND p.number=k.n
LEFT JOIN main.discussion_topics d ON k.route='discussions' AND d.slug=?1 AND d.number=k.n
LEFT JOIN main.issue_comments ic ON i.slug=ic.slug AND i.number=ic.issue_number AND ic.number=k.reply
LEFT JOIN main.pull_request_comments pc ON p.slug=pc.slug AND p.number=pc.pr_number AND pc.number=k.reply
LEFT JOIN main.discussion_replies dc ON d.slug=dc.slug AND d.number=dc.topic_number AND dc.number=k.reply
ORDER BY k.stamp DESC,k.src,k.seq DESC";
pub(super) fn inbox(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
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
    let mut out = heading(title, &actions);
    out.push_str(r#"<div class="ws-split"><nav class="ws-aside">"#);
    for (key, label) in [
        ("unread", t("Непрочитанные", "Unread")),
        ("mentions", t("Упоминания", "Mentions")),
        ("saved", t("Сохранённые", "Saved")),
        ("all", t("Все события", "All activity")),
    ] {
        let _ = write!(
            out,
            r#"<a href="{base}?tab={key}"{}>{label}</a>"#,
            if tab == key {
                r#" aria-current="page""#
            } else {
                ""
            }
        );
    }
    if c.actor.visible.len() > 1 {
        let _ = write!(out, r#"<h2>{}</h2>"#, t("Репозитории", "Repositories"));
        for slug in &c.actor.visible {
            let _ = write!(
                out,
                r#"<a href="/r/{}/notifications"{}>{}</a>"#,
                e(slug),
                if slug == c.slug {
                    r#" aria-current="location""#
                } else {
                    ""
                },
                e(slug)
            );
        }
    }
    out.push_str(r#"</nav><div class="ws-feed">"#);
    let mut events = c.get::<12>(
        &format!("{FEED}{DETAILS}"),
        &[T(c.slug), T(user), T(&tab), N(offset)],
        65,
    )?;
    let more = events.len() > 64;
    events.truncate(64);
    let mut count = 0;
    for [origin, seq, kind, actor, time, route, n, seen, saved, title, participates, body] in events
    {
        let mention = mentioned(&body, user);
        if tab == "mentions" && !mention
            || tab == "unread"
                && (mode == "off" || mode == "participating" && participates != "1" && !mention)
        {
            continue;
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
        if !route.is_empty() && !title.is_empty() {
            let _ = write!(
                out,
                r#"<a class="ws-title" href="/r/{}/{route}/{n}">{} <span>#{n}</span></a>"#,
                c.slug,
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
                "{}{}{}{}{}</form>",
                c.form(act),
                hidden("origin", &origin),
                hidden("seq", &seq),
                hidden("tab", &tab),
                button(text, false)
            );
        }
        out.push_str("</div></article>");
    }
    if count == 0 {
        out.push_str(&empty(if mode == "off" && tab == "unread" {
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
            r#"<a class="btn" href="{base}?tab={tab}&amp;offset={}">{}</a>"#,
            (offset - 64).max(0),
            t("Назад", "Previous")
        );
    }
    if more {
        let _ = write!(
            out,
            r#"<a class="btn" href="{base}?tab={tab}&amp;offset={}">{}</a>"#,
            offset + 64,
            t("Далее", "Next")
        );
    }
    out.push_str("</div></div>");
    Ok((title.into(), out))
}

pub(super) fn insights(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let days = match q.filter("days")? {
        0 | 28 => 28,
        n @ (7 | 90) => n,
        _ => return Err(Error::Invalid),
    };
    q.done()?;
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Активность репозитория", "Repository activity");
    let base = c.base();
    let mut opts = String::new();
    for (n, text) in [
        (7, t("Неделя", "Week")),
        (28, t("4 недели", "4 weeks")),
        (90, t("90 дней", "90 days")),
    ] {
        let _ = write!(
            opts,
            r#"<a class="btn" href="{base}?days={n}"{}>{text}</a>"#,
            if n == days {
                r#" aria-current="page""#
            } else {
                ""
            }
        );
    }
    let first = (c.now / 86400 - days + 1) * 86400;
    let args = [T(c.slug), N(first), N(c.now)];
    let series=c.get::<2>(&format!("{FEED} SELECT (stamp-?2)/86400,count(*) FROM feed WHERE stamp BETWEEN ?2 AND ?3 GROUP BY 1 ORDER BY 1"),&args,days as usize)?;
    let mut hist = vec![0; days as usize];
    for [day, n] in series {
        *hist.get_mut(number(&day)? as usize).ok_or(Error::Io)? = number(&n)?
    }
    let mut out = heading(title, &opts);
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
        t("Участники", "Contributors")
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
