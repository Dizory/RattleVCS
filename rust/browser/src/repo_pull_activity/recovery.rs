// SPDX-License-Identifier: MIT
//! Recover feedback after a changed revision or an invalid message. No
//! submitted text goes into a redirect, a cookie, a GET parameter or a ref.
use super::*;
use pr::{ReviewFailure, ReviewKind};
use rv_git::ReadError;
use rv_ui as ui;

pub(super) struct Draft {
    pub number: i64,
    pub csrf: String,
    pub kind: ReviewKind,
    pub text: String,
}

pub(super) fn rejected(
    f: &volume::Fence,
    session: &[u8; 32],
    l: browser_discussion::Words,
    form: &Form,
    problem: ReviewFailure,
) -> Reply {
    if let Action::Review {
        action: ReviewAction::Decision(decision),
        ..
    } = &form.action
    {
        let Some(note) = pr::review_note(&decision.body) else {
            return unavailable();
        };
        let draft = Draft {
            number: form.number,
            csrf: form.csrf.clone(),
            kind: note.kind,
            text: note.text.to_owned(),
        };
        return show(f, session, l, &draft, problem);
    }
    if problem == ReviewFailure::Full {
        return answer(
            409,
            l.t(
                "Достигнут лимит комментариев.",
                "The comment limit has been reached.",
            ),
        );
    }
    answer(
        409,
        l.t(
            "Состояние запроса изменилось. Обновите страницу.",
            "The pull request has changed. Refresh the page.",
        ),
    )
}

pub(super) fn show(
    f: &volume::Fence,
    session: &[u8; 32],
    l: browser_discussion::Words,
    draft: &Draft,
    problem: ReviewFailure,
) -> Reply {
    // The failed write no longer holds the gate. Obtain a fresh snapshot and
    // verify the actor again before echoing their own text or naming a PR.
    let slug = f.slug.as_str();
    let Some(id) = u32::try_from(draft.number)
        .ok()
        .and_then(std::num::NonZeroU32::new)
    else {
        return not_found();
    };
    let selection = repo_facts::Page::Pulls(Some(id), None, Default::default());
    let (repo, data) = match git_session::Repository::pull_page(f, slug, session, selection) {
        Ok(v) => v,
        Err(ReadError::Denied) => return browser_denied_lang(l),
        Err(_) => return unavailable(),
    };
    let repo_facts::Data::PullDetail(row, _, _) = data else {
        return not_found();
    };
    if !repo_pull_open::csrf_matches(&repo.actor, &draft.csrf) {
        return browser_denied_lang(l);
    }
    if draft.kind != ReviewKind::Comment && repo.actor.name == row.author {
        return if problem == ReviewFailure::Invalid {
            answer(400, l.t("Проверьте форму ревью.", "Check the review form."))
        } else {
            browser_denied_lang(l)
        };
    }
    let Some(visible) = repo
        .actor
        .visible
        .iter()
        .map(|name| ui::Slug::from_catalog(name))
        .collect::<Option<Vec<_>>>()
    else {
        return unavailable();
    };
    let locale = if l.ru { ui::Locale::Ru } else { ui::Locale::En };
    let Some((c, scope)) =
        git_session::chrome(&repo.actor, &visible, slug, "", locale, ui::RepoTab::Pulls)
    else {
        return unavailable();
    };
    let latest = repo_pull_versions::history(f, &row)
        .ok()
        .and_then(|history| history.last().map(|v| v.number));
    let Ok(body) = pr::review_recovery(
        c,
        scope,
        repo_pages::pull(&row),
        latest,
        problem,
        &draft.text,
    ) else {
        return unavailable();
    };
    let status = if problem == ReviewFailure::Invalid {
        400
    } else {
        409
    };
    match repo.authorized() {
        Some(true) if body.len() <= browser_issue::MAX_PAGE => (status, body),
        Some(false) => browser_denied_lang(l),
        _ => unavailable(),
    }
}
