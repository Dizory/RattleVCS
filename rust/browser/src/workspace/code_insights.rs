// SPDX-License-Identifier: MIT
//! Branch-specific activity using only the verified reachable Git history.
use super::*;
use rv_git::{BranchPin, HistoryCommit, ReadError};
use std::cmp::Reverse;

const DAY: i64 = 86400;
const RECENT: usize = 20;

pub(super) struct BranchReport<'a> {
    branch: &'a str,
    tip: &'a str,
    links: bool,
    commits: Option<Vec<HistoryCommit>>,
}

pub(super) fn read<'a>(
    repo: &git_session::Repository<'_>,
    branches: &'a [(String, String)],
    requested: &str,
) -> Result<Option<BranchReport<'a>>> {
    let selected = if requested.is_empty() {
        branches
            .iter()
            .find(|(name, _)| name == "main")
            .or_else(|| branches.first())
    } else {
        if !rv_git::valid_branch(requested.as_bytes()) {
            return Err(Error::Invalid);
        }
        Some(
            branches
                .iter()
                .find(|(name, _)| name == requested)
                .ok_or(Error::Missing)?,
        )
    };
    let Some((branch, tip)) = selected else {
        return Ok(None);
    };
    let commits = match repo.history(BranchPin { name: branch, tip }) {
        Ok(history) => Some(history),
        Err(ReadError::Stale) => return Err(Error::Conflict),
        Err(ReadError::Denied) => return Err(Error::Denied),
        Err(_) => None,
    };
    Ok(Some(BranchReport {
        branch,
        tip,
        links: repo.commit_routes(),
        commits,
    }))
}

pub(super) fn filters(c: &Context, report: Option<&BranchReport<'_>>, days: i64) -> String {
    let t = |a, b| c.t(a, b);
    let ranges = [
        (7, t("Неделя", "Week")),
        (28, t("4 недели", "4 weeks")),
        (90, t("90 дней", "90 days")),
    ]
    .into_iter()
    .map(|(n, label)| option(&n.to_string(), label, n == days))
    .collect::<String>();
    let branch = report.map_or_else(String::new, |r| {
        let all: String = c
            .branches
            .iter()
            .map(|(n, _)| option(n, n, n == r.branch))
            .collect();
        let label = t("Ветка", "Branch");
        format!(
            r#"<label>{label}<select name="branch" aria-label="{label}">{all}</select></label>"#
        )
    });
    let period = t("Период", "Period");
    format!(
        r#"<form class="ws-inline" method="get" action="{}">{branch}<label>{period}<select name="days" aria-label="{period}">{ranges}</select></label>{}</form>"#,
        c.base(),
        button(t("Показать", "Apply"), false)
    )
}

struct Summary<'a> {
    authors: Vec<(&'a str, usize)>,
    daily: Vec<usize>,
    recent: Vec<(&'a HistoryCommit, i64)>,
}

fn summary(commits: &[HistoryCommit], days: usize, first: i64, now: i64) -> Summary<'_> {
    let mut daily = vec![0; days];
    let mut authors = BTreeMap::new();
    let mut recent = Vec::new();
    for row in commits {
        let Some(author) = row
            .author
            .as_ref()
            .filter(|a| (first..=now).contains(&a.stamp))
        else {
            continue;
        };
        let idx = ((author.stamp - first) / DAY) as usize;
        if let Some(bucket) = daily.get_mut(idx) {
            *bucket += 1;
        }
        if !author.name.is_empty() {
            *authors.entry(author.name.as_str()).or_insert(0) += 1;
        }
        recent.push((row, author.stamp));
    }
    recent.sort_by_key(|(row, stamp)| (Reverse(*stamp), row.oid.as_str()));
    let mut authors: Vec<_> = authors.into_iter().collect();
    authors.sort_by_key(|(name, n)| (Reverse(*n), *name));
    Summary {
        authors,
        daily,
        recent,
    }
}

pub(super) fn render(
    c: &Context,
    report: Option<&BranchReport<'_>>,
    days: i64,
    first: i64,
) -> String {
    let t = |a, b| c.t(a, b);
    let section = t("История кода", "Code history");
    let mut out =
        format!(r#"<section id="code-insights" aria-label="{section}"><h2>{section}</h2>"#);
    let Some(report) = report else {
        out.push_str(&empty(t(
            "В ветках пока нет коммитов.",
            "No branch has published commits.",
        )));
        out.push_str("</section>");
        return out;
    };
    let Some(commits) = report.commits.as_ref() else {
        out.push_str(&empty(t(
            "Не удалось прочитать историю ветки в пределах лимита.",
            "Could not read the branch history within its scan limits.",
        )));
        out.push_str("</section>");
        return out;
    };
    let summary = summary(commits, days as usize, first, c.now);
    let count = summary.recent.len();
    let max = summary.daily.iter().copied().max().unwrap_or(0).max(1);
    let when =
        |stamp| ui::stamp(stamp).map_or_else(String::new, |(_, label)| label[..10].to_owned());
    let _ = write!(
        out,
        r#"<figure class="ws-chart"><figcaption><code>{}</code> · {} <strong id="git-history-total">{}</strong> · {} <strong id="git-period-total">{count}</strong></figcaption><div class="ws-bars">"#,
        e(report.branch),
        t("Всего коммитов", "Total commits"),
        commits.len(),
        t("За период", "In this period"),
    );
    for (i, n) in summary.daily.iter().enumerate() {
        let day = when(first + i as i64 * DAY);
        let _ = write!(
            out,
            r#"<meter min="0" max="{max}" value="{n}" title="{day} · {n}" aria-label="{day} · {n}">{n}</meter>"#
        );
    }
    let _ = write!(
        out,
        r#"</div><div class="ws-range"><span>{}</span><span>{} UTC</span></div></figure>
        <div class="ws-insights"><section><h3>{} <span class="count" id="git-contributor-count">{}</span></h3>"#,
        when(first),
        when(c.now),
        t("Авторы коммитов", "Commit authors"),
        summary.authors.len()
    );
    if summary.authors.is_empty() {
        out.push_str(&empty(t(
            "Нет данных об авторах за период.",
            "No author data in this period.",
        )));
    }
    for (name, n) in summary.authors.into_iter().take(RECENT) {
        let _ = write!(
            out,
            r#"<div class="ws-rank"><span dir="auto">{}</span><progress max="{}" value="{n}"></progress><span>{n}</span></div>"#,
            e(name),
            count.max(1)
        );
    }
    let _ = write!(
        out,
        r#"</section><section><h3>{}</h3>"#,
        t("Последние коммиты", "Recent commits")
    );
    if summary.recent.is_empty() {
        out.push_str(&empty(t(
            "За этот период коммитов нет.",
            "No commits in this period.",
        )));
    }
    for (commit, stamp) in summary.recent.into_iter().take(RECENT) {
        let oid = &commit.oid[..8];
        let id = if report.links && commit.linkable {
            ui::workspace::commit_link(c.slug, report.branch, report.tip, &commit.oid).map_or_else(
                || format!("<code>{oid}</code>"),
                |url| format!(r#"<a href="{}"><code>{oid}</code></a>"#, e(&url)),
            )
        } else {
            format!("<code>{oid}</code>")
        };
        let author = commit
            .author
            .as_ref()
            .map(|a| a.name.as_str())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| t("Неизвестный автор", "Unknown author"));
        let subject = if commit.subject.is_empty() {
            t("Без темы", "No subject")
        } else {
            &commit.subject
        };
        let _ = write!(
            out,
            r#"<div class="ws-item git-commit"><div><strong dir="auto">{}</strong><br><span class="record-meta" dir="auto">{} · {}</span></div>{id}</div>"#,
            e(subject),
            e(author),
            when(stamp)
        );
    }
    out.push_str("</section></div></section>");
    out
}
