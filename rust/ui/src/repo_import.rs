// SPDX-License-Identifier: MIT
//! Client-side Git import instructions and verified destination status.
use crate::*;

pub enum State<'a> {
    Empty,
    Archived,
    OtherBranches,
    Published(code::Oid<'a>),
}

fn words(l: Locale, en: &'static str, ru: &'static str) -> &'static str {
    match l {
        Locale::En => en,
        Locale::Ru => ru,
    }
}

pub(super) fn entry_link(l: Locale) -> String {
    format!(
        "<a class=\"btn button-neutral\" href=\"/repos/new?import\">{}</a>",
        words(l, "Import repository", "Импорт репозитория")
    )
}

fn instructions(l: Locale, repo: Slug<'_>, origin: &str) -> Option<String> {
    if !code::validate_origin(origin) {
        return None;
    }
    let t = |en, ru| words(l, en, ru);
    let repo_url = repo.url();
    let remote = format!("{origin}/git/{}.git", repo.as_str());
    let commands = format!(
        "git status --short --branch\ngit rev-parse --verify HEAD\ngit push --no-follow-tags \"{remote}\" HEAD:refs/heads/main"
    );
    let query = format!("git ls-remote \"{remote}\" refs/heads/main");
    Some(format!(
        r#"<section class="panel repo-import-card" aria-labelledby="import-local">
        <h2 id="import-local">{}</h2><p>{}</p><p><a class="btn button-neutral" href="{repo_url}/tokens">{}</a></p>
        <pre tabindex="0"><code>{}</code></pre><p>{}</p><p>{}</p>
        <p><a class="btn btn-primary" href="{repo_url}/import">{}</a></p>
        <details><summary>{}</summary><ul><li>{}</li><li>{}</li><li>{}</li></ul>
        <pre tabindex="0"><code>{}</code></pre></details></section>"#,
        t(
            "Push from your local checkout",
            "Отправьте ветку из локальной копии"
        ),
        t(
            "Open a terminal in your existing checkout and select the branch you want to publish.",
            "Откройте терминал в существующей локальной копии и выберите ветку для публикации."
        ),
        t(
            "Create a Git token with Write access",
            "Создать токен Git с правом записи"
        ),
        escape(&commands),
        t(
            "When Git prompts you, enter your Forge username and use the repository's Write token as the password.",
            "По запросу Git укажите имя пользователя Forge и используйте токен записи этого репозитория как пароль."
        ),
        t(
            "The push publishes the checked-out commit and its reachable history as main. Separate branches, tags, issues and LFS file contents need their own transfer.",
            "Git опубликует выбранный коммит и достижимую из него историю в ветке main. Другие ветки, теги, задачи и содержимое файлов LFS переносятся отдельно."
        ),
        t("Check import status", "Проверить импорт"),
        t("If Git refuses the push", "Если Git отклоняет отправку"),
        t(
            "If authentication fails, check the token scope, expiry and your repository access. Use Git's password prompt or a credential helper.",
            "При ошибке входа проверьте права токена, срок его действия и доступ к репозиторию. Используйте запрос пароля Git или менеджер учётных данных."
        ),
        t(
            "For a rejected pack, inspect the server's error and check the source history locally for object, path or size limits.",
            "Если сервер отвергает пакет, проверьте его сообщение и локально проверьте историю на ограничения объектов, путей и размеров."
        ),
        t(
            "Check the destination before retrying. If main is present, compare its commit with git rev-parse HEAD.",
            "Перед повтором проверьте ветку назначения. Если main уже есть, сравните её коммит с выводом git rev-parse HEAD."
        ),
        escape(&query)
    ))
}

pub fn page(c: Chrome<'_>, repo: RepoChrome<'_>, origin: &str, state: State<'_>) -> Option<String> {
    if !c.visible_repos.contains(&repo.slug) {
        return None;
    }
    let l = c.locale;
    let t = |en, ru| words(l, en, ru);
    let title = t("Import repository", "Импорт репозитория");
    let path = repo.slug.url();
    let code_link = t("Open Code", "Открыть код");
    let body = match state {
        State::Empty => instructions(l, repo.slug, origin)?,
        State::Archived => format!(
            "<section class=\"panel repo-import-card\"><p>{}</p><a href=\"{path}\">{code_link}</a></section>",
            t(
                "Restore the archived repository before importing.",
                "Перед импортом восстановите репозиторий из архива."
            )
        ),
        State::OtherBranches => format!(
            "<section class=\"panel repo-import-card\"><p>{}</p><a href=\"{path}\">{code_link}</a></section>",
            t(
                "The repository already has branches. Open Code to review them before publishing main.",
                "В репозитории уже есть ветки. Проверьте их в разделе «Код» перед публикацией main."
            )
        ),
        State::Published(oid) => format!(
            "<section class=\"panel repo-import-card\" id=\"repository-import-result\" role=\"status\">\
            <h2>{}</h2><p><code>{}</code></p><p>{}</p><a class=\"btn btn-primary\" href=\"{path}?branch=main\">{code_link}</a></section>",
            t("Branch main is available", "Ветка main опубликована"),
            oid.as_str(),
            t(
                "Compare this commit with the output of git rev-parse HEAD in your source checkout.",
                "Сравните этот коммит с выводом git rev-parse HEAD в исходной локальной копии."
            )
        ),
    };
    let heading = code::header(l, repo.slug, "repo-import", title, "", "", "", "");
    Some(document(
        l,
        title,
        &shell_at(
            c,
            Active::Repos,
            Some(repo),
            &(heading + &body),
            Some(&format!("{path}/import")),
        ),
    ))
}
