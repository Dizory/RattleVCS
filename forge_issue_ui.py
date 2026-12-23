"""Escaped presentation fragments for the existing repository shell."""
from urllib.parse import quote, urlencode

from forge_issues import (
    MAX_BODY_BYTES, MAX_COMMENT_BYTES, MAX_DISCUSSION_CHARS, MAX_TITLE_BYTES, MAX_TITLE_CHARS,
)
from forge_ui import _csrf, _e, _empty, _icon, _record_time, repo_header


def _url(slug, number=None):
    base = "/r/" + quote(str(slug), safe="") + "/issues"
    return base if number is None else base + "/" + quote(str(number), safe="")


def _number(row):
    return row.get("number", row.get("id"))


def _status(row):
    return row.get("status", row.get("state"))


def _write(ctx):
    return ctx.get("permission") in ("owner", "contributor")


def _state(row, *, detail=False):
    style, title = {
        "open": ("open", "Открыта"),
        "closed": ("closed", "Закрыта"),
    }.get(_status(row), ("unknown", "Статус не определён"))
    identifier = ' id="issue-state"' if detail else ""
    return f'<span class="state-chip {style}"{identifier}>{title}</span>'


def _pager(slug, number, cursor, *, comments=False):
    if type(cursor) is not int or cursor <= 0:
        return ""
    link = _url(slug, number) + "?" + urlencode({"after" if comments else "before": cursor})
    if comments:
        link += "#issue-comments-title"
    nav, label = (
        ("Страницы комментариев", "Более поздние комментарии") if comments
        else ("Страницы задач", "Более ранние задачи")
    )
    return f'''<nav class="pull-pager" aria-label="{nav}">
      <a class="button button-neutral" href="{_e(link)}">{label}{_icon("chevron")}</a>
    </nav>'''


def _create(ctx, slug, has_items):
    if not _write(ctx):
        return ""
    opened = "" if has_items else " open"
    return f'''<details class="panel pull-section pull-create issue-create"{opened}>
      <summary>{_icon("plus")}<span>Новая задача</span>{_icon("down")}</summary>
      <form class="pr-create-form" id="issue-create" action="/issues/create" method="post">
        {_csrf(ctx)}
        <input type="hidden" name="slug" value="{_e(slug)}">
        <label class="pr-wide">Заголовок<input name="title" maxlength="{MAX_TITLE_CHARS}" aria-describedby="issue-title-limit" required>
          <small id="issue-title-limit">До {MAX_TITLE_CHARS} знаков и {MAX_TITLE_BYTES} байт UTF-8.</small></label>
        <label class="pr-wide">Описание<textarea name="description" rows="4" maxlength="{MAX_DISCUSSION_CHARS}" aria-describedby="issue-body-limit"></textarea>
          <small id="issue-body-limit">До {MAX_DISCUSSION_CHARS} знаков и {MAX_BODY_BYTES} байт UTF-8.</small></label>
        <button type="submit" class="button button-primary">Создать задачу</button>
      </form>
    </details>'''


def issue_list(ctx):
    slug = ctx.get("slug", "")
    rows = []
    for issue in ctx.get("issues") or []:
        number = _number(issue)
        when = _record_time(issue.get("created_at"))
        author = issue.get("author")
        count = issue.get("comment_count")
        title = issue.get("title") or "Без заголовка"
        author_label = f'<span class="record-meta">{_e(author)}</span>' if author else ""
        when_label = f'<span class="record-meta">{when}</span>' if when else ""
        count_label = (
            f'<span class="record-meta" aria-label="Комментарии: {count}">{_icon("comment")}{count}</span>'
            if type(count) is int and count > 0 else ""
        )
        rows.append(f'''<li><a class="pull-row issue-row" href="{_e(_url(slug, number))}">
          <span class="pull-id">#{_e(number)}</span>
          <span class="record"><span class="pull-title" dir="auto">{_e(title)}</span>
            <span class="pull-row-meta">{author_label}{when_label}{count_label}</span></span>
          {_state(issue)}<span class="row-arrow">{_icon("chevron")}</span>
        </a></li>''')
    listing = '<ul class="pull-list">' + "".join(rows) + '</ul>' if rows else (
        _empty("issue", "Задач пока нет", "Здесь можно записывать ошибки, идеи и работу по этому репозиторию."))
    counts = ctx.get("issue_counts", ctx.get("counts"))
    count_hint = ""
    if isinstance(counts, dict):
        a, b = counts.get("open"), counts.get("closed")
        if type(a) is int and a >= 0 and type(b) is int and b >= 0:
            count_hint = f'<span class="count">Открыто: {a} · Закрыто: {b}</span>'
    return (
        repo_header(ctx, "issues", "Задачи", subtitle="Записывайте и обсуждайте работу по этому репозиторию.")
        + f'''<section class="panel" aria-labelledby="issues-title">
          <header class="panel-header"><h2 id="issues-title">Список задач</h2>{count_hint}</header>
          {listing}{_pager(slug, None, ctx.get("next_before"))}
        </section>'''
        + _create(ctx, slug, bool(rows))
    )


def _action(ctx, slug, issue, number):
    if not _write(ctx) or _status(issue) not in ("open", "closed"):
        return ""
    operation, label = ("close", "Закрыть задачу") if _status(issue) == "open" else ("reopen", "Открыть снова")
    return f'''<form id="issue-{operation}" action="/issues/{operation}" method="post">
      {_csrf(ctx)}
      <input type="hidden" name="slug" value="{_e(slug)}">
      <input type="hidden" name="id" value="{_e(number)}">
      <button type="submit" class="button button-neutral">{label}</button>
    </form>'''


def _comments(ctx, slug, issue, number):
    from forge_agent_mention_ui import picker, badge
    comments = ctx.get("comments", issue.get("comments")) or []
    rows = [
        f'''<li><div class="comment-meta"><strong>{_e(item.get("author") or "Автор не указан")}</strong>
          {_record_time(item.get("created_at"))}{badge(ctx,item.get("number"))}</div><p class="pr-text" dir="auto">{_e(item.get("body", ""))}</p></li>'''
        for item in comments
    ]
    listing = '<ol class="comment-list">' + "".join(rows) + "</ol>" if rows else (
        _empty("comment", "Комментариев пока нет", "Обсуждение задачи будет видно здесь."))
    form = ""
    if _status(issue) == "open" and ctx.get("permission") in ("owner", "contributor", "viewer"):
        form = f'''<form id="issue-comment" class="pr-comment-form" action="/issues/comment" method="post">
          {_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <input type="hidden" name="id" value="{_e(number)}">
          <label>Комментарий<textarea name="body" rows="3" maxlength="{MAX_DISCUSSION_CHARS}" aria-describedby="issue-comment-limit" required></textarea>
            <small id="issue-comment-limit">До {MAX_DISCUSSION_CHARS} знаков и {MAX_COMMENT_BYTES} байт UTF-8.</small></label>
          {picker(ctx)}
          <button type="submit" class="button button-primary">Добавить комментарий</button>
        </form>'''
    return f'''<section class="panel pull-section" aria-labelledby="issue-comments-title">
      <header class="panel-header"><h2 id="issue-comments-title">Комментарии</h2></header>
      {listing}{_pager(slug, number, ctx.get("next_after", issue.get("next_after")), comments=True)}{form}
    </section>'''


def issue_detail(ctx):
    slug = ctx.get("slug", "")
    issue = ctx.get("issue") or {}
    number = _number(issue)
    title = issue.get("title") or "Задача"
    description = issue.get("body", issue.get("description", ""))
    author = _e(issue.get("author") or "Автор не указан")
    when = _record_time(issue.get("created_at"))
    metadata = f'<div class="comment-meta"><strong>{author}</strong>{when}</div>'
    if description:
        body = f'<p class="pr-text" dir="auto">{_e(description)}</p>'
    else:
        body = '<p>Описание не добавлено.</p>'
    done = ""
    if _status(issue) == "closed" and issue.get("closed_by"):
        done = (f'<p class="record-meta">Задачу закрыл пользователь <strong>{_e(issue["closed_by"])}</strong> '
                f'{_record_time(issue.get("closed_at"))}</p>')
    return (
        repo_header(ctx, "issues", title, item_id=number, heading_extra=_state(issue, detail=True))
        + f'''<section class="panel pull-section" aria-labelledby="issue-description-title">
          <header class="panel-header"><h2 id="issue-description-title">Описание</h2></header>
          <div class="pull-description">{metadata}{body}{done}</div>
          <div class="pull-actions">{_action(ctx, slug, issue, number)}</div>
        </section>'''
        + _comments(ctx, slug, issue, number)
    )
