"""Escaped Issues presentation fragments for the repository shell."""
from urllib.parse import quote, urlencode

from forge_i18n import translate
from forge_issues import (
    MAX_BODY_BYTES, MAX_COMMENT_BYTES, MAX_DISCUSSION_CHARS, MAX_TITLE_BYTES, MAX_TITLE_CHARS,
)
from forge_list_ui import comment_hit, comment_link, earlier_comments, quote_fields, quote_link, record_list
from forge_ui import (
    _comment_markup, _csrf, _draft_actions, _e, _empty, _icon, _page_links, _record_time, _task_summary, _tr, repo_header,
)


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
    style, key = {
        "open": ("open", "issue.state.open"),
        "closed": ("closed", "issue.state.closed"),
    }.get(_status(row), ("unknown", "issue.state.unknown"))
    identifier = ' id="issue-state"' if detail else ""
    return f'<span class="state-chip {style}"{identifier}>{_tr(key)}</span>'


def _pager(slug, number, cursor, *, comments=False):
    if type(cursor) is not int or cursor <= 0:
        return ""
    link = _url(slug, number) + "?" + urlencode({"after" if comments else "before": cursor})
    if comments:
        link += "#issue-comments-title"
    nav, label = (
        ("issue.pager.comments", "issue.pager.newer_comments") if comments
        else ("issue.pager.issues", "issue.pager.older_issues")
    )
    return f'''<nav class="pull-pager" aria-label="{_tr(nav)}">
      <a class="button button-neutral" href="{_e(link)}">{_tr(label)}{_icon("chevron")}</a>
    </nav>'''


def _limit(chars, bytes_):
    return _tr("issue.form.limit", chars=chars, bytes=bytes_)


def _create(ctx, slug, has_items):
    if not _write(ctx):
        return ""
    opened = "" if has_items else " open"
    return f'''<details class="panel pull-section pull-create issue-create collab-create"{opened}>
      <summary class="btn btn-primary">{_icon("plus")}<span>{_tr("issue.create.heading")}</span>{_icon("down")}</summary>
      <form class="pr-create-form" id="issue-create" action="/issues/create" method="post">
        {_csrf(ctx)}
        <input type="hidden" name="slug" value="{_e(slug)}">
        <label class="pr-wide">{_tr("issue.create.title")}<input name="title" maxlength="{MAX_TITLE_CHARS}" aria-describedby="issue-title-limit" required>
          <small id="issue-title-limit">{_limit(MAX_TITLE_CHARS, MAX_TITLE_BYTES)}</small></label>
        <label class="pr-wide">{_tr("issue.create.description")}<textarea name="description" rows="4" maxlength="{MAX_DISCUSSION_CHARS}" aria-describedby="issue-body-limit"></textarea>
          <small id="issue-body-limit">{_limit(MAX_DISCUSSION_CHARS, MAX_BODY_BYTES)}</small></label>
        {_draft_actions("/issues/create", "issue.create.submit")}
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
        title = issue.get("title") or translate("issue.list.untitled")
        author_label = f'<span class="record-meta">{_e(author)}</span>' if author else ""
        when_label = f'<span class="record-meta">{when}</span>' if when else ""
        count_label = (
            f'<span class="record-meta" aria-label="{_tr("issue.list.comment_count", count=count)}">{_icon("comment")}{count}</span>'
            if type(count) is int and count > 0 else ""
        )
        state = _status(issue)
        state = state if state in ("open", "closed") else "unknown"
        rows.append(f'''<li data-state="{state}"><a class="pull-row issue-row forge-record-row" href="{_e(_url(slug, number))}">
          <span class="record-glyph">{_icon('done' if _status(issue) == 'closed' else 'issue')}</span>
          <span class="record"><span class="pull-title" dir="auto">{_e(title)}</span>
            <span class="pull-row-meta"><span class="pull-id">#{_e(number)}</span>{author_label}{when_label}{count_label}{_task_summary(issue.get("body"))}</span></span>
          {_state(issue)}<span class="row-arrow">{_icon("chevron")}</span>
        </a>{comment_hit(ctx, "issues", _url(slug, number), number)}</li>''')
    empty = _empty("issue", translate("issue.list.empty"), translate("issue.list.empty_hint"))
    counts = ctx.get("issue_counts", ctx.get("counts"))
    count_hint = ""
    if isinstance(counts, dict):
        a, b = counts.get("open"), counts.get("closed")
        if type(a) is int and a >= 0 and type(b) is int and b >= 0:
            count_hint = f'<span class="count">{_tr("issue.list.counts", open=a, closed=b)}</span>'
    hint = "" if ctx.get("list_search") else translate("issue.list.lede")
    return (repo_header(ctx, "issues", translate("repo.issues"), subtitle=hint, heading_extra=_create(ctx, slug, True))
            + record_list(ctx, "issues", _url(slug), "issues-title", "issue.list.heading", rows, empty, hint=count_hint))


def _action(ctx, slug, issue, number):
    if not _write(ctx) or _status(issue) not in ("open", "closed"):
        return ""
    operation = "close" if _status(issue) == "open" else "reopen"
    key = "issue.action.close" if operation == "close" else "issue.action.reopen"
    return f'''<form id="issue-{operation}" action="/issues/{operation}" method="post">
      {_csrf(ctx)}
      <input type="hidden" name="slug" value="{_e(slug)}">
      <input type="hidden" name="id" value="{_e(number)}">
      <button type="submit" class="button button-neutral">{_tr(key)}</button>
    </form>'''


def _comments(ctx, slug, issue, number):
    from forge_agent_mention_ui import picker, badge
    comments = ctx.get("comments", issue.get("comments")) or []
    rows = []
    base = _url(slug, number)
    can_reply = _status(issue) == "open" and ctx.get("permission") in ("owner", "contributor", "viewer")
    for item in comments:
        attrs, link = comment_link("issues", base, item.get("number"))
        action = quote_link(base, item.get("number")) if can_reply else ""
        rows.append(f'''<li{attrs}><div class="comment-meta">{link}<strong>{_e(item.get("author") or translate("issue.author.unknown"))}</strong>
          {_record_time(item.get("created_at"))}{badge(ctx,item.get("number"), localized=True)}{action}</div>{_comment_markup(item.get("body"), slug, "issues")}</li>''')
    listing = earlier_comments("issues", base, comments)
    listing += '<ol class="comment-list">' + "".join(rows) + "</ol>" if rows else (
        _empty("comment", translate("issue.comments.empty"), translate("issue.comments.empty_hint")))
    form = ""
    if can_reply:
        note, attrs, value = quote_fields("issues", ctx.get("quote"))
        form = f'''<form id="issue-comment" class="pr-comment-form" action="/issues/comment" method="post">
          {_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <input type="hidden" name="id" value="{_e(number)}">
          {note}<label>{_tr("issue.comments.label")}<textarea name="body" rows="3" maxlength="{MAX_DISCUSSION_CHARS}" aria-describedby="issue-comment-limit" required{attrs}>{value}</textarea>
            <small id="issue-comment-limit">{_limit(MAX_DISCUSSION_CHARS, MAX_COMMENT_BYTES)}</small></label>
          {picker(ctx, localized=True)}
          {_draft_actions("/issues/comment", "issue.comments.submit")}
        </form>'''
    return f'''<section class="panel pull-section" aria-labelledby="issue-comments-title">
      <header class="panel-header"><h2 id="issue-comments-title">{_tr("issue.comments.heading")}</h2></header>
      {listing}{_pager(slug, number, ctx.get("next_after", issue.get("next_after")), comments=True)}{form}
    </section>'''


def _edit_fields(ctx, slug, number):
    return (_csrf(ctx) + f'<input type="hidden" name="slug" value="{_e(slug)}">'
            f'<input type="hidden" name="id" value="{_e(number)}">'
            f'<input type="hidden" name="revision" value="{_e(ctx["issue_revision"])}">')


def _editor(ctx, slug, number, issue):
    fields = _edit_fields(ctx, slug, number)
    return f'''<details class="issue-editor">
      <summary class="button button-neutral"><span>{_tr("wb.edit.edit")}</span><span>{_tr("wb.edit.cancel")}</span></summary>
      <form class="pr-create-form" id="issue-edit" action="/issues/edit" method="post">
        {fields}
        <label class="pr-wide">{_tr("issue.create.title")}<input name="title" value="{_e(issue["title"])}"
          maxlength="{MAX_TITLE_CHARS}" aria-describedby="edit-title-limit" required>
          <small id="edit-title-limit">{_limit(MAX_TITLE_CHARS, MAX_TITLE_BYTES)}</small></label>
        <label class="pr-wide">{_tr("issue.create.description")}<textarea name="description" rows="8"
          maxlength="{MAX_DISCUSSION_CHARS}" aria-describedby="edit-description-limit">
{_e(issue["body"])}</textarea>
          <small id="edit-description-limit">{_limit(MAX_DISCUSSION_CHARS, MAX_BODY_BYTES)}</small></label>
        {_draft_actions("/issues/edit", "wb.edit.save")}
      </form>
    </details>'''


def _task_button(index, checked, text):
    style = "task-checkbox checked" if checked else "task-checkbox"
    label = _tr("wb.edit.task", number=index)
    return (f'<button type="submit" class="{style}" name="task" value="{index}" id="issue-task-{index}"'
            f' role="checkbox" aria-checked="{"true" if checked else "false"}" aria-label="{label} · {_e(text)}"'
            f' title="{_tr("wb.edit.toggle")}">{"☑" if checked else "☐"}</button>')


def _description(ctx, slug, number, text, editable):
    if not text:
        return f'<p>{_tr("issue.detail.no_description")}</p>'
    if not editable:
        return _comment_markup(text, slug, "issues")
    html = _comment_markup(text, slug, "issues", task_button=_task_button)
    if '<button ' not in html:
        return html
    return (f'<form id="issue-checklist" method="post" action="/issues/task">'
            + _edit_fields(ctx, slug, number) + html + "</form>")


def issue_changed(ctx):
    """Preserve the draft on a concurrent edit without offering a blind overwrite."""
    draft = ""
    if ctx["draft_title"] or ctx["draft_body"]:
        draft = (f'<p>{_tr("wb.edit.draft_note")}</p>'
                 f'<label>{_tr("issue.create.title")}<input readonly value="{_e(ctx["draft_title"])}"></label>'
                 f'<label>{_tr("issue.create.description")}<textarea rows="7" readonly>\n{_e(ctx["draft_body"])}</textarea></label>')
    latest = _e(_url(ctx["slug"], ctx["issue_number"]))
    return (repo_header(ctx, "issues", translate("wb.edit.conflict"), subtitle=translate("wb.edit.failed"))
            + f'<div class="panel issue-conflict">{draft}<a class="button button-neutral" href="{latest}">'
            + _tr("wb.edit.latest") + "</a></div>")


def issue_detail(ctx):
    slug = ctx.get("slug", "")
    issue = ctx.get("issue") or {}
    number = _number(issue)
    title = issue.get("title") or translate("repo.issue")
    description = issue.get("body", issue.get("description", ""))
    author = _e(issue.get("author") or translate("issue.author.unknown"))
    when = _record_time(issue.get("created_at"))
    metadata = f'<div class="comment-meta"><strong>{author}</strong>{when}</div>'
    editable = bool(ctx.get("issue_revision") and _write(ctx) and _status(issue) == "open")
    edit = _editor(ctx, slug, number, issue) if editable else ""
    body = _description(ctx, slug, number, description, editable)
    done = ""
    if _status(issue) == "closed" and issue.get("closed_by"):
        done = (f'<p class="record-meta">{_tr("issue.detail.closed_by", author=issue["closed_by"])} '
                f'{_record_time(issue.get("closed_at"))}</p>')
    return (
        repo_header(ctx, "issues", title, item_id=number, heading_extra=_state(issue, detail=True))
        + _page_links([("issue-description-title", "issue.create.description"), ("issue-comments-title", "issue.comments.heading")])
        + f'''<div class="wb-details-workspace"><section class="panel pull-section issue-overview" aria-labelledby="issue-description-title">
          <header class="panel-header"><h2 id="issue-description-title">{_tr("issue.create.description")}</h2></header>
          {edit}<div class="pull-description">{metadata}{body}{done}</div>
          <div class="pull-actions">{_action(ctx, slug, issue, number)}</div>
        </section>'''
        + _comments(ctx, slug, issue, number) + "</div>"
    )
