// SPDX-License-Identifier: MIT
//! Browser discussion and resolution of one registered pull request.
//! These are schema-6 collaboration writes. They never touch Git refs.
//! The hot owner gate covers authorization, the row, the event and COMMIT.
use super::*;
use Val::{Num as N, Text as T};
use rv_ui::pr::{self, ThreadAction};

mod decision;
mod recovery;
mod request;

const MAX_COMMENTS: i64 = 128;
const MAX_ALL: i64 = 16_384;
const MAX_NUMBER: i64 = i32::MAX as i64;

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Comment {
        seen: i64,
        body: String,
    },
    Thread {
        seen: i64,
        action: ThreadAction,
        last: u32,
    },
    Review {
        seen: i64,
        action: ReviewAction,
    },
    Close,
}

#[derive(Debug, PartialEq, Eq)]
enum ReviewAction {
    Decision(decision::Decision),
    Request(request::Request),
}

struct Form {
    number: i64,
    csrf: String,
    action: Action,
    review: Option<rv_ui::pr::Line>,
    revision: Option<u32>,
    return_revision: Option<u32>,
}

enum Submission {
    Ready(Form),
    InvalidReview(recovery::Draft),
}

fn submission(slug: &str, op: &str, raw: &[u8]) -> Option<Submission> {
    use browser_issue::unquote;
    let comment = match op {
        "pulls/comment" => true,
        "pulls/close" => false,
        _ => return None,
    };
    let (mut repo, mut id, mut csrf, mut body, mut seen) = (None, None, None, None, None);
    let mut review = None;
    let mut revision = None;
    let mut return_revision = None;
    let mut thread = None;
    let mut last = None;
    let (mut verdict, mut review_version, mut source_oid, mut target_oid) =
        (None, None, None, None);
    let (mut reviewer, mut request) = (None, None);
    for pair in raw.split(|b| *b == b'&') {
        let eq = pair.iter().position(|b| *b == b'=')?;
        let value = &pair[eq + 1..];
        match &pair[..eq] {
            b"csrf" if csrf.is_none() => csrf = Some(unquote(value, 43)?),
            b"slug" if repo.is_none() => repo = Some(unquote(value, 63)?),
            b"id" if id.is_none() => {
                id = Some(i64::try_from(copy_lease::decimal(&unquote(value, 10)?)?).ok()?)
            }
            b"seen" if comment && seen.is_none() => {
                seen = Some(copy_lease::decimal(&unquote(value, 3)?)? as i64)
            }
            b"review" if comment && review.is_none() => {
                review = Some(rv_ui::pr::Line::parse(&unquote(value, 24)?)?);
            }
            b"revision" if comment && revision.is_none() => {
                revision = Some(repo_pull_versions::number(&unquote(value, 2)?)?);
            }
            b"return_revision" if comment && return_revision.is_none() => {
                return_revision = Some(repo_pull_versions::number(&unquote(value, 2)?)?);
            }
            b"thread" if comment && thread.is_none() => {
                thread = Some(match unquote(value, 7)?.as_str() {
                    "resolve" => ThreadAction::Resolve,
                    "reopen" => ThreadAction::Reopen,
                    _ => return None,
                });
            }
            b"last" if comment && last.is_none() => {
                let id = copy_lease::decimal(&unquote(value, 10)?)?;
                last = Some(
                    u32::try_from(id)
                        .ok()
                        .filter(|&n| (1..=i32::MAX as u32).contains(&n))?,
                );
            }
            b"verdict" if comment && verdict.is_none() => {
                verdict = Some(pr::ReviewKind::parse(&unquote(value, 8)?)?);
            }
            b"review_version" if comment && review_version.is_none() => {
                let version = copy_lease::decimal(&unquote(value, 2)?)?;
                review_version = Some(u32::try_from(version).ok().filter(|&n| n <= 32)?);
            }
            b"source_oid" if comment && source_oid.is_none() => {
                source_oid = Some(unquote(value, 40)?);
            }
            b"target_oid" if comment && target_oid.is_none() => {
                target_oid = Some(unquote(value, 40)?);
            }
            b"reviewer" if comment && reviewer.is_none() => {
                reviewer = Some(unquote(value, 32)?);
            }
            b"request" if comment && request.is_none() => {
                request = Some(match unquote(value, 6)?.as_str() {
                    "ask" => false,
                    "cancel" => true,
                    _ => return None,
                });
            }
            b"body" if comment && body.is_none() => {
                body = Some(unquote(value, 3048)?);
            }
            _ => return None,
        }
    }
    let number = id?;
    if repo? != slug
        || !(1..=MAX_NUMBER).contains(&number)
        || (revision.is_some() && review.is_none())
        || (return_revision.is_some() && review.is_some())
    {
        return None;
    }
    let action = if comment {
        let seen = seen?;
        if seen > MAX_COMMENTS {
            return None;
        }
        let is_request = reviewer.is_some() || request.is_some();
        let decision_fields = (verdict, review_version, source_oid, target_oid);
        match decision_fields {
            (Some(kind), Some(version), Some(source), Some(target))
                if !is_request
                    && review.is_none()
                    && return_revision.is_none()
                    && thread.is_none()
                    && last.is_none() =>
            {
                pr::ReviewPin::new(version, &source, &target)?;
                let feedback = body.as_deref().unwrap_or("");
                let Some(decision) =
                    decision::Decision::new(kind, version, source, target, feedback)
                else {
                    if kind == pr::ReviewKind::Withdraw || pr::reserved_reply(feedback) {
                        return None;
                    }
                    // A structurally valid submission may exceed the UTF-8 limit
                    // even when it fits the native textarea's character limit.
                    let text = field(&feedback.replace("\r\n", "\n").replace('\r', "\n"), true)?;
                    return Some(Submission::InvalidReview(recovery::Draft {
                        number,
                        csrf: csrf?,
                        kind,
                        text,
                    }));
                };
                Action::Review {
                    seen,
                    action: ReviewAction::Decision(decision),
                }
            }
            (None, None, None, None)
                if is_request
                    && body.is_none()
                    && review.is_none()
                    && thread.is_none()
                    && last.is_none() =>
            {
                let request = request::Request::new(reviewer?, request?)?;
                Action::Review {
                    seen,
                    action: ReviewAction::Request(request),
                }
            }
            (None, None, None, None) if !is_request => match (body, thread, last) {
                (Some(body), None, None) => {
                    // Native form submission expands LF to CRLF. Count the stored text.
                    let body = body.replace("\r\n", "\n").replace('\r', "\n");
                    if body.len() > 2048
                        || pr::reserved_reply(&body)
                        || body
                            .chars()
                            .all(|c| separator(c) || matches!(c, '\t' | '\n'))
                    {
                        return None;
                    }
                    Action::Comment {
                        seen,
                        body: field(&body, true)?,
                    }
                }
                (None, Some(action), Some(last)) if review.is_some() => {
                    Action::Thread { seen, action, last }
                }
                _ => return None,
            },
            _ => return None,
        }
    } else {
        Action::Close
    };
    Some(Submission::Ready(Form {
        number,
        csrf: csrf?,
        action,
        review,
        revision,
        return_revision,
    }))
}

#[derive(PartialEq, Eq, Debug)]
enum Outcome {
    Archived,
    Commented(i64, Option<u32>),
    Closed,
    Denied,
    Resolved,
    Limit,
    Queue,
}

struct Reviewed {
    prefix: String,
    source: String,
    target: String,
}

fn transition(
    state: &pr::ThreadState<'_>,
    actor: &str,
    can_manage: bool,
    action: ThreadAction,
    last: u32,
) -> Result<Option<i64>, Outcome> {
    if actor != state.starter && !can_manage {
        return Err(Outcome::Denied);
    }
    if state.last_author == actor && state.last_action == Some((action, last)) {
        return Ok(Some(i64::from(state.last)));
    }
    if last != state.last || state.resolved == (action == ThreadAction::Resolve) {
        return Err(Outcome::Resolved);
    }
    Ok(None)
}

fn apply(
    f: &volume::Fence,
    session: &[u8; 32],
    form: &Form,
    reviewed: Option<Reviewed>,
) -> Option<Outcome> {
    let slug = f.slug.as_str();
    let lease = f.maintenance()?;
    let (snapshot, _gate) = if let Action::Review {
        action: ReviewAction::Decision(decision),
        ..
    } = &form.action
    {
        match decision::Snapshot::capture(f, session, form, decision) {
            Ok(snapshot) => (Some(snapshot), None),
            Err(rv_git::ReadError::Denied) => return Some(Outcome::Denied),
            Err(rv_git::ReadError::Stale) => return Some(Outcome::Resolved),
            Err(_) => return None,
        }
    } else {
        (None, Some(lease.hot_gate()??))
    };
    if !lease.pr_open() || lease.agent_grants(slug).is_none() {
        return Some(Outcome::Denied);
    }
    let archived=workspace::repository_archive::read(f,slug)?.archived;
    let db = Db::open(f, true)?;
    db.check_schema(f, true)?;
    let catalog = repo_create::registered(&db)?;
    repo_create::census(lease, &catalog, None, false)?;
    if !catalog.iter().any(|name| name == slug) {
        return Some(Outcome::Denied);
    }
    // As in the original Forge, readers with repository access may comment.
    // Only owners and writers with a contributor grant may close.
    let write = matches!(form.action, Action::Close);
    let authorized = |write| browser_issue::authorize_write(&db, slug, session, &form.csrf, write);
    let Some(actor) = authorized(write)? else {
        return Some(Outcome::Denied);
    };
    if archived { return Some(Outcome::Archived); }
    let n = form.number;
    let key = [T(slug), N(n)];
    // The preview read released its gate. The write transaction must still
    // see the original immutable PR pair, even for a recorded revision.
    if let Some(Reviewed { source, target, .. }) = &reviewed {
        if db.number(b"SELECT count(*) FROM main.pull_requests WHERE slug=?1 AND number=?2 AND source_oid=?3 AND target_oid=?4\0",
            &[T(slug),N(n),T(source),T(target)])?!=1 {
            return Some(Outcome::Resolved)
        }
    }
    let available = db.number(
        b"SELECT count(*) FROM main.pull_requests p WHERE p.slug=?1 AND p.number=?2 \
        AND p.status='open' AND NOT EXISTS (SELECT 1 FROM main.pull_request_merges m \
        WHERE m.slug=p.slug AND m.pr_number=p.number AND (?3=0 OR m.state='pending'))\0",
        &[T(slug), N(n), N(i64::from(write))],
    )?;
    if available != 1 {
        return Some(Outcome::Resolved);
    }
    let mut require_write = write;
    if let Action::Review { action, .. } = &form.action {
        let row = repo_facts::pull_row(&db, slug, n)??;
        match action {
            ReviewAction::Decision(decision) => {
                if !decision.allowed(&actor, &row) {
                    return Some(Outcome::Denied);
                }
                match snapshot.as_ref()?.check(f, &row, decision) {
                    Ok(()) => (),
                    Err(rv_git::ReadError::Stale) => return Some(Outcome::Resolved),
                    Err(_) => return None,
                }
            }
            ReviewAction::Request(request) => {
                require_write = request.requires_write(&actor);
                if require_write && authorized(true)?.as_deref() != Some(actor.as_str()) {
                    return Some(Outcome::Denied);
                }
                if !request.cancel
                    && !repo_facts::reviewers(&db, slug, &actor, &row.author)?
                        .contains(&request.reviewer)
                {
                    return Some(Outcome::Denied);
                }
            }
        }
    }
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    let (event, success) = match &form.action {
        Action::Comment { seen, .. }
        | Action::Thread { seen, .. }
        | Action::Review { seen, .. } => {
            // A conversation reply is shared by every version. Return to the
            // selected comparison only while it is still the latest one.
            let back = if let Action::Review {
                action: ReviewAction::Decision(decision),
                ..
            } = &form.action
            {
                decision.revision()
            } else if let Some(version) = form.return_revision {
                let row = repo_facts::pull_row(&db, slug, n)??;
                repo_pull_versions::history(f, &row)
                    .ok()
                    .and_then(|history| history.last().map(|v| v.number))
                    .filter(|&n| n == version)
            } else {
                None
            };
            let count = db.number(
                b"SELECT count(*) FROM main.pull_request_comments WHERE slug=?1 AND pr_number=?2\0",
                &key,
            )?;
            if *seen > count {
                return Some(Outcome::Resolved);
            }
            let body = match &form.action {
                Action::Comment { body, .. } => {
                    // Deduplicate this actor's identical replies submitted after the form.
                    if *seen < count {
                        let repeated=db.number(b"SELECT coalesce(min(number),0) FROM (SELECT number,author,body \
                    FROM main.pull_request_comments WHERE slug=?1 AND pr_number=?2 ORDER BY number LIMIT -1 OFFSET ?3) \
                    WHERE author=?4 AND body=?5\0",&[T(slug),N(n),N(*seen),T(&actor),T(body)])?;
                        if repeated > 0 {
                            if repeated > MAX_NUMBER {
                                return None;
                            }
                            human_auth::finish(f, db)?;
                            return Some(Outcome::Commented(repeated, back));
                        }
                    }
                    std::borrow::Cow::Borrowed(body.as_str())
                }
                Action::Thread { action, last, .. } => {
                    if count > MAX_COMMENTS {
                        return Some(Outcome::Limit);
                    }
                    let prefix = &reviewed.as_ref()?.prefix;
                    let id = std::num::NonZeroU64::new(n.try_into().ok()?)?;
                    let notes =
                        repo_facts::pull_comments(&db, slug, n, None, MAX_COMMENTS as usize)?;
                    let notes: Vec<_> = notes.iter().map(repo_pages::pull_comment).collect();
                    let slug = rv_ui::Slug::from_catalog(slug)?;
                    let Some(state) =
                        pr::thread_state(slug, id, form.review?, form.revision, &notes)
                    else {
                        return Some(Outcome::Resolved);
                    };
                    require_write = state.starter != actor;
                    let can_manage =
                        require_write && authorized(true)?.as_deref() == Some(actor.as_str());
                    match transition(&state, &actor, can_manage, *action, *last) {
                        Ok(Some(repeated)) => {
                            human_auth::finish(f, db)?;
                            return Some(Outcome::Commented(repeated, back));
                        }
                        Ok(None) => {
                            std::borrow::Cow::Owned(pr::thread_event(prefix, *action, *last))
                        }
                        Err(outcome) => return Some(outcome),
                    }
                }
                Action::Review { action, .. } => {
                    if count > MAX_COMMENTS {
                        return Some(Outcome::Limit);
                    }
                    let notes =
                        repo_facts::pull_comments(&db, slug, n, None, MAX_COMMENTS as usize)?;
                    let seen = usize::try_from(*seen).ok()?;
                    let (result, body) = match action {
                        ReviewAction::Decision(decision) => (
                            decision::transition(&notes, &actor, seen, decision),
                            std::borrow::Cow::Borrowed(decision.body.as_str()),
                        ),
                        ReviewAction::Request(request) => (
                            request::transition(&notes, &actor, seen, request),
                            std::borrow::Cow::Owned(request.body()),
                        ),
                    };
                    match result {
                        Ok(Some(repeated)) => {
                            human_auth::finish(f, db)?;
                            return Some(Outcome::Commented(repeated, back));
                        }
                        Ok(None) => body,
                        Err(outcome) => return Some(outcome),
                    }
                }
                Action::Close => unreachable!(),
            };
            if count >= MAX_COMMENTS
                || db.number(b"SELECT count(*) FROM main.pull_request_comments\0", &[])? >= MAX_ALL
            {
                return Some(Outcome::Limit);
            }
            let number = db
                .number(
                    b"SELECT coalesce(max(number),0) FROM main.pull_request_comments \
                WHERE slug=?1 AND pr_number=?2\0",
                    &key,
                )?
                .checked_add(1)?;
            if !(1..=MAX_NUMBER).contains(&number) {
                return Some(Outcome::Limit);
            }
            db.exec(b"INSERT INTO main.pull_request_comments(slug,pr_number,number,author,body,created_at) \
                VALUES(?1,?2,?3,?4,?5,?6)\0",&[T(slug),N(n),N(number),T(&actor),T(&body),N(now)])?;
            db.exec(
                b"UPDATE main.pull_requests SET updated_at=max(updated_at,?3) \
                WHERE slug=?1 AND number=?2 AND status='open'\0",
                &[T(slug), N(n), N(now)],
            )?;
            (
                HumanEvent::PullReply(n, number),
                Outcome::Commented(number, back),
            )
        }
        Action::Close => {
            db.exec(b"UPDATE main.pull_requests SET status='closed',closed_by=?3,updated_at=max(updated_at,?4) \
                WHERE slug=?1 AND number=?2 AND status='open'\0",&[T(slug),N(n),T(&actor),N(now)])?;
            (HumanEvent::PullClosed(n), Outcome::Closed)
        }
    };
    if db.number(b"SELECT changes()\0", &[])? != 1 {
        return None;
    }
    if !publish(&db, slug, &actor, now, event)? {
        return Some(Outcome::Queue);
    }
    human_auth::check_pages(&db)?;
    if !lease.pr_open() || authorized(require_write)?.as_deref() != Some(actor.as_str()) {
        return Some(Outcome::Denied);
    }
    human_auth::finish(f, db)?;
    Some(success)
}

fn location(slug: &str, number: i64, reply: i64, revision: Option<u32>) -> String {
    let mut path = format!("/r/{slug}/pulls/{number}");
    if let Some(revision) = revision {
        path.push_str(&format!("/revisions/{revision}"));
    }
    if reply > repo_facts::PAGE as i64 {
        // Keep the new comment on screen with the preceding conversation.
        path.push_str(&format!("?after={}", reply - repo_facts::PAGE as i64));
    }
    path + &format!("#pull-comment-{reply}")
}

fn review_location(
    slug: &str,
    number: i64,
    line: rv_ui::pr::Line,
    revision: Option<u32>,
    reply: i64,
) -> String {
    let mut path = format!("/r/{slug}/pulls/{number}");
    if let Some(revision) = revision {
        path.push_str(&format!("/revisions/{revision}"));
    }
    path + &format!("/files?{}#pr-note-{reply}", line.query())
}

pub(super) fn post(f: &volume::Fence, slug: &str, op: &str, raw: &[u8], cookies: &[&str]) -> Reply {
    if slug != f.slug || !f.maintenance().is_some_and(|h| h.pr_open()) {
        return not_found();
    }
    let session = match human_auth::cookie(cookies) {
        Some(Some(digest)) => digest,
        Some(None) => return not_found(),
        None => return bad_head(),
    };
    let l = browser_discussion::locale(cookies);
    let mut form = match submission(slug, op, raw) {
        Some(Submission::Ready(form)) => form,
        Some(Submission::InvalidReview(draft)) => {
            return recovery::show(f, &session, l, &draft, pr::ReviewFailure::Invalid);
        }
        None if raw
            .split(|b| *b == b'&')
            .any(|p| p.starts_with(b"verdict=") || p.starts_with(b"request=")) =>
        {
            return answer(
                400,
                l.t(
                    "Проверьте форму ревью и обновите страницу.",
                    "Check the review form and reload the page.",
                ),
            );
        }
        None => {
            return answer(400,l.t("Проверьте форму. В комментарии должно быть от 1 до 1000 знаков и не более 2048 байт UTF-8.",
            "Check the form. A comment must contain 1 to 1000 characters and at most 2048 UTF-8 bytes."));
        }
    };
    let mut reviewed = None;
    if let Some(line) = form.review {
        use rv_git::ReadError;
        let (prefix, src, dst) =
            match repo_pull_revisions::checked_note(
                f,
                &session,
                &form.csrf,
                form.number,
                line,
                form.revision,
            ) {
                Ok(data) => data,
                Err(ReadError::Denied) => return browser_denied_lang(l),
                Err(ReadError::Unavailable) => return unavailable(),
                Err(ReadError::Invalid) => return bad_view(),
                Err(_) => return answer(
                    409,
                    l.t(
                        "Строка недоступна для обсуждения. Откройте запрос заново.",
                        "This line is no longer available for comments. Reopen the pull request.",
                    ),
                ),
            };
        if let Action::Comment { body, .. } = &mut form.action {
            let text = format!("{prefix}{body}");
            let Some(combined) = field(&text, true).filter(|s| s.len() <= 2048) else {
                return answer(
                    400,
                    l.t(
                        "Сократите комментарий с учётом ссылки на строку.",
                        "Shorten the comment to allow room for the line link.",
                    ),
                );
            };
            *body = combined;
        }
        reviewed = Some(Reviewed {
            prefix,
            source: src,
            target: dst,
        });
    }
    match apply(f, &session, &form, reviewed) {
        Some(Outcome::Commented(reply, back)) => {
            let path = match form.review {
                None => location(slug, form.number, reply, back),
                Some(line) => review_location(slug, form.number, line, form.revision, reply),
            };
            (303, path)
        }
        Some(Outcome::Closed) => (303, format!("/r/{slug}/pulls/{}", form.number)),
        Some(Outcome::Denied) => browser_denied_lang(l),
        Some(Outcome::Archived) => workspace::repository_archive::notice(l),
        Some(Outcome::Resolved) => {
            recovery::rejected(f, &session, l, &form, pr::ReviewFailure::Changed)
        }
        Some(Outcome::Limit) => recovery::rejected(f, &session, l, &form, pr::ReviewFailure::Full),
        Some(Outcome::Queue) => answer(
            503,
            l.t(
                "Очередь событий заполнена. Изменения не сохранены.",
                "The event queue is full. Nothing was saved.",
            ),
        ),
        None => answer(
            503,
            l.t(
                "Не удалось подтвердить сохранение. Проверьте запрос перед повторной отправкой.",
                "Saving could not be confirmed. Check the pull request before submitting again.",
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(slug: &str, op: &str, raw: &[u8]) -> Option<Form> {
        match submission(slug, op, raw)? {
            Submission::Ready(form) => Some(form),
            Submission::InvalidReview(_) => None,
        }
    }

    #[test]
    fn oversized_feedback_is_recoverable_without_ever_becoming_a_write() {
        let source = "1".repeat(40);
        let target = "2".repeat(40);
        let raw = format!(
            "slug=project&id=14&csrf=c&seen=0&review_version=0&source_oid={source}&target_oid={target}&verdict=changes&body=first%0D%0A{}",
            "x".repeat(800)
        );
        let Some(Submission::InvalidReview(draft)) =
            submission("project", "pulls/comment", raw.as_bytes())
        else {
            panic!("expected read-only feedback")
        };
        assert_eq!(draft.text, "first\n".to_owned() + &"x".repeat(800));
        assert_eq!(draft.number, 14);
        assert!(
            submission(
                "project",
                "pulls/comment",
                format!("{raw}&body=again").as_bytes()
            )
            .is_none()
        );
    }

    #[test]
    fn a_reviewer_request_has_only_its_own_fields() {
        let fields = "slug=project&id=14&csrf=c&seen=20";
        let parse = |rest: &str| {
            form(
                "project",
                "pulls/comment",
                format!("{fields}&{rest}").as_bytes(),
            )
        };
        let form = parse("reviewer=someone&request=cancel&return_revision=2").unwrap();
        let Action::Review {
            seen,
            action: ReviewAction::Request(request),
        } = form.action
        else {
            panic!("reviewer request expected");
        };
        assert_eq!(seen, 20);
        assert!(request.cancel);
        assert_eq!(request.reviewer, "someone");
        assert_eq!(form.return_revision, Some(2));
        assert!(parse("reviewer=someone&request=ask").is_some());
        for invalid in [
            "reviewer=someone",
            "request=ask",
            "reviewer=%40someone&request=ask",
            "reviewer=someone&request=invite",
            "reviewer=someone&reviewer=other&request=ask",
            "reviewer=someone&request=ask&request=cancel",
            "reviewer=someone&request=ask&return_revision=01",
            "reviewer=someone&request=ask&body=",
            "reviewer=someone&request=ask&review=file%3D2%26line%3DL18",
            "reviewer=someone&request=ask&revision=2",
            "reviewer=someone&request=ask&verdict=comment",
            "reviewer=someone&request=ask&review_version=2",
            "reviewer=someone&request=ask&thread=resolve&last=4",
        ] {
            assert!(parse(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn a_verdict_has_an_exact_form_with_a_canonical_review_pin() {
        let base = "slug=project&id=14&csrf=c&seen=20";
        let source = "1".repeat(40);
        let target = "2".repeat(40);
        let pins = format!("source_oid={source}&target_oid={target}");
        let parse = |rest: &str| {
            form(
                "project",
                "pulls/comment",
                format!("{base}&{rest}").as_bytes(),
            )
        };
        let vote = |rest: &str| parse(&format!("{pins}&{rest}"));
        let parsed = vote("verdict=approve&review_version=0").unwrap();
        let Action::Review {
            seen,
            action: ReviewAction::Decision(decision),
        } = parsed.action
        else {
            panic!("verdict")
        };
        assert_eq!(seen, 20);
        assert_eq!(decision.revision(), None);
        assert_eq!(decision.kind, pr::ReviewKind::Approve);
        let parsed = vote("verdict=comment&review_version=32&body=first%0D%0Asecond").unwrap();
        let Action::Review {
            action: ReviewAction::Decision(decision),
            ..
        } = parsed.action
        else {
            panic!("verdict")
        };
        assert_eq!(decision.revision(), Some(32));
        assert_eq!(
            pr::review_note(&decision.body).unwrap().text,
            "first\nsecond"
        );
        assert!(vote("verdict=withdraw&review_version=2&body=").is_some());
        assert!(vote("verdict=changes&review_version=2&body=details").is_some());
        for invalid in [
            "review_version=0&body=text",
            "verdict=changes&review_version=2&body=",
            "verdict=comment&review_version=2",
            "verdict=withdraw&review_version=2&body=text",
            "verdict=approve&review_version=00",
            "verdict=approve&review_version=33",
            "verdict=approve&review_version=2&review_version=2",
            "verdict=approve&review_version=2&verdict=changes",
            "verdict=approve&review_version=2&source_oid=1111",
            "verdict=approve&review_version=2&target_oid=2222",
            "verdict=approve&review_version=2&body=&body=",
            "verdict=approve&review_version=2&review=file%3D2%26line%3DL18",
            "verdict=approve&review_version=2&revision=2",
            "verdict=approve&review_version=2&return_revision=2",
            "verdict=approve&review_version=2&thread=resolve&last=5",
            "verdict=approve&review_version=2&body=%3C%21--+rv-thread%3Areview-v1",
        ] {
            assert!(vote(invalid).is_none(), "{invalid}");
        }
        assert!(parse("verdict=approve&review_version=2").is_none());
        assert!(
            parse(&format!(
                "verdict=approve&review_version=2&source_oid={source}"
            ))
            .is_none()
        );
        assert!(
            parse(&format!(
                "verdict=approve&review_version=2&source_oid={}&target_oid={target}",
                "z".repeat(40)
            ))
            .is_none()
        );
    }

    #[test]
    fn a_thread_action_requires_an_exact_inline_form() {
        let fields = "slug=project&id=14&csrf=c&seen=20&review=file%3D2%26line%3DL18";
        let parse = |tail: &str| {
            form(
                "project",
                "pulls/comment",
                format!("{fields}&{tail}").as_bytes(),
            )
        };
        let resolved = parse("thread=resolve&last=10&revision=2").unwrap();
        assert_eq!(resolved.revision, Some(2));
        assert_eq!(
            resolved.action,
            Action::Thread {
                seen: 20,
                action: ThreadAction::Resolve,
                last: 10,
            }
        );
        assert!(parse("thread=reopen&last=1").is_some());
        for invalid in [
            "last=10",
            "thread=resolve",
            "thread=open&last=10",
            "thread=resolve&last=0",
            "thread=resolve&last=01",
            "thread=resolve&last=2147483648",
            "thread=resolve&last=10&last=10",
            "thread=resolve&thread=reopen&last=10",
            "thread=resolve&last=10&body=text",
            "thread=resolve&last=10&return_revision=2",
            "body=%3C%21--+rv-thread%3Aresolve",
        ] {
            assert!(parse(invalid).is_none(), "{invalid}");
        }
        let without_line = b"slug=project&id=14&csrf=c&seen=20&thread=resolve&last=10";
        assert!(form("project", "pulls/comment", without_line).is_none());
        assert!(form("project", "pulls/close", without_line).is_none());
    }

    #[test]
    fn a_thread_transition_requires_the_starter_or_writer_and_current_last_note() {
        let state = |last, resolved, last_author, last_action| pr::ThreadState {
            starter: "reader",
            last,
            resolved,
            last_author,
            last_action,
        };
        let open = state(4, false, "reader", None);
        assert_eq!(
            transition(&open, "reader", false, ThreadAction::Resolve, 4),
            Ok(None)
        );
        assert_eq!(
            transition(&open, "writer", true, ThreadAction::Resolve, 4),
            Ok(None)
        );
        assert_eq!(
            transition(&open, "viewer", false, ThreadAction::Resolve, 4),
            Err(Outcome::Denied)
        );
        assert_eq!(
            transition(&open, "reader", false, ThreadAction::Reopen, 4),
            Err(Outcome::Resolved)
        );
        assert_eq!(
            transition(&open, "reader", false, ThreadAction::Resolve, 3),
            Err(Outcome::Resolved)
        );
        let closed = state(7, true, "writer", Some((ThreadAction::Resolve, 4)));
        assert_eq!(
            transition(&closed, "writer", true, ThreadAction::Resolve, 4),
            Ok(Some(7))
        );
        assert_eq!(
            transition(&closed, "writer", false, ThreadAction::Resolve, 4),
            Err(Outcome::Denied)
        );
        assert_eq!(
            transition(&closed, "reader", false, ThreadAction::Resolve, 4),
            Err(Outcome::Resolved)
        );
        assert_eq!(
            transition(&closed, "reader", false, ThreadAction::Resolve, 7),
            Err(Outcome::Resolved)
        );
        assert_eq!(
            transition(&closed, "reader", false, ThreadAction::Reopen, 7),
            Ok(None)
        );
    }

    #[test]
    fn comment_and_close_have_exact_different_fields_and_scoped_routes() {
        let close = b"slug=project&id=14&csrf=c";
        assert_eq!(
            form("project", "pulls/close", close).unwrap().action,
            Action::Close
        );
        assert!(form("project", "pulls/comment", close).is_none());
        assert!(form("another", "pulls/close", close).is_none());
        let note = "body=text&review=file%3D2%26line%3DL18&seen=0&slug=project&id=14&csrf=c";
        assert_eq!(
            form("project", "pulls/comment", note.as_bytes())
                .unwrap()
                .review
                .unwrap()
                .query(),
            "file=2&line=L18"
        );
        for bad in [
            "&review=file%3D2%26line%3DL18",
            "&path=other",
            "&expected_source=a",
        ] {
            assert!(
                form(
                    "project",
                    "pulls/comment",
                    format!("{note}{bad}").as_bytes()
                )
                .is_none()
            );
        }
        assert!(
            form(
                "project",
                "pulls/close",
                b"slug=project&id=14&csrf=c&review=file%3D2%26line%3DL18"
            )
            .is_none()
        );
        let reply = b"body=first%0D%0Asecond&seen=0&slug=project&id=14&csrf=c";
        assert!(form("project", "pulls/close", reply).is_none());
        assert_eq!(
            form("project", "pulls/comment", reply).unwrap().action,
            Action::Comment {
                seen: 0,
                body: "first\nsecond".into()
            }
        );
        for op in ["pulls/close", "pulls/comment"] {
            let path = format!("/r/project/{op}");
            assert_eq!(
                owned_fd::lane(&path, "POST"),
                Some((owned_fd::Lane::Nested, Some("project")))
            );
            assert!(owned_fd::lane(&format!("{path}?id=4"), "POST").is_none());
            assert!(owned_fd::lane(&path, "GET").is_none());
            assert!(!owned_fd::peer_read(&path, "POST", "project"));
        }
    }

    #[test]
    fn comment_bounds_and_pagination() {
        let parse = |tail: &str| {
            form(
                "project",
                "pulls/comment",
                format!("slug=project&csrf=c&{tail}").as_bytes(),
            )
        };
        for tail in [
            "id=01&seen=0&body=msg",
            "id=2147483648&seen=0&body=msg",
            "id=0&seen=1&body=ok",
            "id=3&seen=0&body=++%0A",
            "id=3&seen=129&body=start",
            "id=3&body=ok",
            "id=3&seen=0&body=%00",
            "id=3&seen=0&body=ok&body=ok",
            "id=3&seen=0&body=ok&actor=writer",
            "id=3&seen=0&body=ok&id=7",
        ] {
            assert!(parse(tail).is_none(), "{tail}");
        }
        let body = |v: &str| parse(&format!("id=3&seen=0&body={v}"));
        assert!(body(&"a".repeat(1000)).is_some());
        assert!(body(&"a".repeat(1001)).is_none());
        assert!(body(&"%E2%9C%93".repeat(682)).is_some());
        assert!(body(&"%E2%9C%93".repeat(683)).is_none());
        assert_eq!(
            location("project", 1, 20, None),
            "/r/project/pulls/1#pull-comment-20"
        );
        assert_eq!(
            location("project", 1, 21, None),
            "/r/project/pulls/1?after=1#pull-comment-21"
        );
        assert_eq!(
            location("project", 1, 128, None),
            "/r/project/pulls/1?after=108#pull-comment-128"
        );
    }

    #[test]
    fn a_conversation_return_keeps_the_version_and_the_comment_cursor() {
        let body = b"slug=project&id=14&csrf=c&seen=20&body=text&return_revision=2";
        let post = form("project", "pulls/comment", body).unwrap();
        assert_eq!(
            (post.review, post.revision, post.return_revision),
            (None, None, Some(2))
        );
        let next = location("project", 14, 21, post.return_revision);
        assert_eq!(
            next,
            "/r/project/pulls/14/revisions/2?after=1#pull-comment-21"
        );
        let path = next.split_once('#').unwrap().0;
        assert_eq!(
            owned_fd::review_path(path),
            Some(("/r/project/pulls/14", 2, Some(1)))
        );
        assert_eq!(
            owned_fd::lane(path, "GET"),
            Some((owned_fd::Lane::Nested, Some("project")))
        );
        assert_eq!(frontend::target(path), path);
        for invalid in [
            "after=0",
            "after=01",
            "after=2147483648",
            "after=1&after=2",
            "file=3",
            "",
        ] {
            let url = format!("/r/project/pulls/14/revisions/2?{invalid}");
            assert!(owned_fd::lane(&url, "GET").is_none());
            assert_eq!(frontend::target(&url), "/");
        }
        assert!(owned_fd::lane(path, "POST").is_none());
        for extra in [
            "&return_revision=2",
            "&review=file%3D2%26line%3DL18",
            "&revision=1",
        ] {
            assert!(
                form(
                    "project",
                    "pulls/comment",
                    &[body.as_slice(), extra.as_bytes()].concat()
                )
                .is_none()
            );
        }
    }

    #[test]
    fn only_inline_comments_accept_a_canonical_revision() {
        let reply = "slug=project&id=14&csrf=c&seen=0&body=text";
        let note = format!("{reply}&review=file%3D2%26line%3DL18");
        let parse = |tail: &str| {
            form(
                "project",
                "pulls/comment",
                format!("{note}{tail}").as_bytes(),
            )
        };
        assert_eq!(parse("").unwrap().revision, None);
        let versioned = parse("&revision=32").unwrap();
        assert_eq!(versioned.revision, Some(32));
        let line = versioned.review.unwrap();
        assert_eq!(
            review_location("project", 14, line, versioned.revision, 20),
            "/r/project/pulls/14/revisions/32/files?file=2&line=L18#pr-note-20"
        );
        assert_eq!(
            review_location("project", 14, line, None, 20),
            "/r/project/pulls/14/files?file=2&line=L18#pr-note-20"
        );
        for tail in [
            "&revision=0",
            "&revision=01",
            "&revision=33",
            "&revision=",
            "&revision=1&revision=2",
        ] {
            assert!(parse(tail).is_none());
        }
        assert!(
            form(
                "project",
                "pulls/comment",
                format!("{reply}&revision=1").as_bytes(),
            )
            .is_none()
        );
        assert!(
            form(
                "project",
                "pulls/close",
                b"slug=project&id=14&csrf=c&revision=1",
            )
            .is_none()
        );
    }
}
