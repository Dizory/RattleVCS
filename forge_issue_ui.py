"""Escaped Issues presentation fragments for the repository shell."""
from urllib.parse import quote, urlencode

from forge_i18n import translate
from forge_issues import (
    MAX_BODY_BYTES, MAX_COMMENT_BYTES, MAX_DISCUSSION_CHARS, MAX_TITLE_BYTES, MAX_TITLE_CHARS,
)
from forge_ui import _csrf, _e, _empty, _icon, _record_time, _tr, _state_filter, _page_links, repo_header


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
        <button type="submit" class="button button-primary">{_tr("issue.create.submit")}</button>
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
            <span class="pull-row-meta"><span class="pull-id">#{_e(number)}</span>{author_label}{when_label}{count_label}</span></span>
          {_state(issue)}<span class="row-arrow">{_icon("chevron")}</span>
        </a></li>''')
    listing = _state_filter(rows, ("open", "closed"), "issue-page-filter") if rows else (
        _empty("issue", translate("issue.list.empty"), translate("issue.list.empty_hint")))
    counts = ctx.get("issue_counts", ctx.get("counts"))
    count_hint = ""
    if isinstance(counts, dict):
        a, b = counts.get("open"), counts.get("closed")
        if type(a) is int and a >= 0 and type(b) is int and b >= 0:
            count_hint = f'<span class="count">{_tr("issue.list.counts", open=a, closed=b)}</span>'
    return (
        repo_header(ctx, "issues", translate("repo.issues"), subtitle=translate("issue.list.lede"),
                    heading_extra=_create(ctx, slug, True))
        + f'''<section class="panel wb-list-frame" aria-labelledby="issues-title">
          <header class="panel-header"><h2 id="issues-title">{_tr("issue.list.heading")}</h2>{count_hint}</header>
          {listing}{_pager(slug, None, ctx.get("next_before"))}
        </section>'''
    )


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
    rows = [
        f'''<li><div class="comment-meta"><strong>{_e(item.get("author") or translate("issue.author.unknown"))}</strong>
          {_record_time(item.get("created_at"))}{badge(ctx,item.get("number"), localized=True)}</div><p class="pr-text" dir="auto">{_e(item.get("body", ""))}</p></li>'''
        for item in comments
    ]
    listing = '<ol class="comment-list">' + "".join(rows) + "</ol>" if rows else (
        _empty("comment", translate("issue.comments.empty"), translate("issue.comments.empty_hint")))
    form = ""
    if _status(issue) == "open" and ctx.get("permission") in ("owner", "contributor", "viewer"):
        form = f'''<form id="issue-comment" class="pr-comment-form" action="/issues/comment" method="post">
          {_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <input type="hidden" name="id" value="{_e(number)}">
          <label>{_tr("issue.comments.label")}<textarea name="body" rows="3" maxlength="{MAX_DISCUSSION_CHARS}" aria-describedby="issue-comment-limit" required></textarea>
            <small id="issue-comment-limit">{_limit(MAX_DISCUSSION_CHARS, MAX_COMMENT_BYTES)}</small></label>
          {picker(ctx, localized=True)}
          <button type="submit" class="button button-primary">{_tr("issue.comments.submit")}</button>
        </form>'''
    return f'''<section class="panel pull-section" aria-labelledby="issue-comments-title">
      <header class="panel-header"><h2 id="issue-comments-title">{_tr("issue.comments.heading")}</h2></header>
      {listing}{_pager(slug, number, ctx.get("next_after", issue.get("next_after")), comments=True)}{form}
    </section>'''


def issue_detail(ctx):
    slug = ctx.get("slug", "")
    issue = ctx.get("issue") or {}
    number = _number(issue)
    title = issue.get("title") or translate("repo.issue")
    description = issue.get("body", issue.get("description", ""))
    author = _e(issue.get("author") or translate("issue.author.unknown"))
    when = _record_time(issue.get("created_at"))
    metadata = f'<div class="comment-meta"><strong>{author}</strong>{when}</div>'
    if description:
        body = f'<p class="pr-text" dir="auto">{_e(description)}</p>'
    else:
        body = f'<p>{_tr("issue.detail.no_description")}</p>'
    done = ""
    if _status(issue) == "closed" and issue.get("closed_by"):
        done = (f'<p class="record-meta">{_tr("issue.detail.closed_by", author=issue["closed_by"])} '
                f'{_record_time(issue.get("closed_at"))}</p>')
    return (
        repo_header(ctx, "issues", title, item_id=number, heading_extra=_state(issue, detail=True))
        + _page_links([("issue-description-title", "issue.create.description"), ("issue-comments-title", "issue.comments.heading")])
        + f'''<div class="wb-details-workspace"><section class="panel pull-section" aria-labelledby="issue-description-title">
          <header class="panel-header"><h2 id="issue-description-title">{_tr("issue.create.description")}</h2></header>
          <div class="pull-description">{metadata}{body}{done}</div>
          <div class="pull-actions">{_action(ctx, slug, issue, number)}</div>
        </section>'''
        + _comments(ctx, slug, issue, number) + "</div>"
    )
