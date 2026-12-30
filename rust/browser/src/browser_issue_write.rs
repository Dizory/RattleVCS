// SPDX-License-Identifier: MIT
//! Human Issue mutations using the canonical issue and comment rows.
use super::{browser_issue::text, owned_fd::Collaboration as Route, repo_collaboration::*, HumanEvent};
use super::Val::{Null, Num as N, Text as T};

struct Issue {
    author: String,
    title: String,
    body: String,
    open: bool,
}

fn issue(tx: &Transaction<'_>, id: i64) -> Result<Issue> {
    tx.row(
        b"SELECT author,title,body,status FROM main.issues WHERE slug=?1 AND number=?2\0",
        &[T(tx.slug), N(id)],
        |s| Some(Issue {
            author: text(s, 0, 64)?,
            title: text(s, 1, 240)?,
            body: text(s, 2, 4096)?,
            open: match text(s, 3, 6)?.as_str() {
                "open" => true,
                "closed" => false,
                _ => return None,
            },
        }),
    )
}

pub(super) fn apply(tx: &Transaction<'_>, route: Route, form: &mut Fields) -> Result<String> {
    let slug = tx.slug;
    let who = tx.actor.name.as_str();
    let now = tx.now;
    if route == Route::IssueCreate {
        tx.role(2)?;
        let title = form.title("title")?;
        let body = form.body("description", 4096, false)?;
        if tx.number(b"SELECT count(*) FROM main.issues WHERE slug=?1\0", &[T(slug)])? >= 512
            || tx.number(b"SELECT count(*) FROM main.issues\0", &[])? >= 4096
        {
            return Err(Error::Full);
        }
        let n = tx.number(b"SELECT coalesce(max(number),0)+1 FROM main.issues WHERE slug=?1\0", &[T(slug)])?;
        if !(1..=i64::from(i32::MAX)).contains(&n) {
            return Err(Error::Full);
        }
        tx.run(
            b"INSERT INTO main.issues(slug,number,title,body,author,status,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,'open',?6,?6)\0",
            &[T(slug), N(n), T(&title), T(&body), T(who), N(now)],
        )?;
        tx.publish(HumanEvent::IssueOpened(n))?;
        return Ok(format!("/r/{slug}/issues/{n}"));
    }

    let n = form.number("id")?;
    let current = issue(tx, n)?;
    let key = [T(slug), N(n)];
    let url = format!("/r/{slug}/issues/{n}");
    match route {
        Route::IssueComment => {
            if !current.open {
                return Err(Error::Conflict);
            }
            let body = form.body("body", 2048, true)?;
            if tx.number(b"SELECT count(*) FROM main.issue_comments WHERE slug=?1 AND issue_number=?2\0", &key)? >= 128
                || tx.number(b"SELECT count(*) FROM main.issue_comments\0", &[])? >= 16384
            {
                return Err(Error::Full);
            }
            let reply = tx.number(
                b"SELECT coalesce(max(number),0)+1 FROM main.issue_comments WHERE slug=?1 AND issue_number=?2\0", &key,
            )?;
            if !(1..=i64::from(i32::MAX)).contains(&reply) {
                return Err(Error::Full);
            }
            tx.run(
                b"INSERT INTO main.issue_comments(slug,issue_number,number,author,body,created_at) VALUES(?1,?2,?3,?4,?5,?6)\0",
                &[T(slug), N(n), N(reply), T(who), T(&body), N(now)],
            )?;
            touch(tx, n)?;
            tx.publish(HumanEvent::IssueReply(n, reply))?;
            Ok(location(slug, "issues", n, "issue-comment", reply))
        }
        Route::IssueClose | Route::IssueReopen => {
            tx.role(2)?;
            let closing = route == Route::IssueClose;
            if current.open != closing {
                return Err(Error::Conflict);
            }
            let (state, closed_by, closed_at, event) = if closing {
                ("closed", T(who), N(now), HumanEvent::IssueClosed(n))
            } else {
                ("open", Null, Null, HumanEvent::IssueReopened(n))
            };
            tx.run(
                b"UPDATE main.issues SET status=?3,closed_by=?4,closed_at=?5,updated_at=max(updated_at,?6) WHERE slug=?1 AND number=?2\0",
                &[T(slug), N(n), T(state), closed_by, closed_at, N(now)],
            )?;
            tx.publish(event)?;
            Ok(url)
        }
        Route::IssueEdit => {
            tx.edits(&current.author)?;
            let version = form.version()?;
            let title = form.title("title")?;
            let body = form.body("description", 4096, false)?;
            check_version(&version, &current.title, &current.body)?;
            tx.run(
                b"UPDATE main.issues SET title=?3,body=?4,updated_at=max(updated_at,?5) WHERE slug=?1 AND number=?2\0",
                &[T(slug), N(n), T(&title), T(&body), N(now)],
            )?;
            Ok(url)
        }
        Route::IssueCommentEdit => {
            let id = form.number("reply")?;
            let version = form.version()?;
            let body = form.body("body", 2048, true)?;
            let (author, previous) = tx.row(
                b"SELECT author,body FROM main.issue_comments WHERE slug=?1 AND issue_number=?2 AND number=?3\0",
                &[T(slug), N(n), N(id)],
                |s| Some((text(s, 0, 64)?, text(s, 1, 2048)?)),
            )?;
            tx.edits(&author)?;
            check_version(&version, "", &previous)?;
            tx.run(
                b"UPDATE main.issue_comments SET body=?4 WHERE slug=?1 AND issue_number=?2 AND number=?3\0",
                &[T(slug), N(n), N(id), T(&body)],
            )?;
            touch(tx, n)?;
            Ok(location(slug, "issues", n, "issue-comment", id))
        }
        _ => Err(Error::Invalid),
    }
}

fn touch(tx: &Transaction<'_>, issue: i64) -> Result<()> {
    tx.run(
        b"UPDATE main.issues SET updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",
        &[T(tx.slug), N(issue), N(tx.now)],
    )
}
