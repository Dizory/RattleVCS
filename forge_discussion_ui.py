"""Escaped, bilingual HTML for Discussions in the Forge repository shell."""

from urllib.parse import urlencode

from forge_discussion_routes import base_url, reply_url
from forge_discussions import MAX_REPLY_BYTES, MAX_REPLY_DEPTH, MAX_TITLE_BYTES, MAX_TOPIC_BYTES
from forge_i18n import translate as _t
from forge_list_ui import comment_hit, earlier_comments, list_url, quote_fields, quote_link, record_list
from forge_ui import (
    _comment_markup, _csrf, _draft_actions, _e, _empty, _icon, _record_time, _task_summary, _tr, repo_document, repo_header,
)

_AUDIT = {
    "locked": "discussion.audit.locked",
    "unlocked": "discussion.audit.unlocked",
    "topic-hidden": "discussion.hidden.title",
    "reply-hidden": "discussion.audit.reply_hidden",
}


def _admin(ctx):
    return ctx.get("role") == "owner" and ctx.get("permission") == "owner"


def _write(ctx):
    return ctx.get("permission") in ("owner", "contributor")


def _respond(ctx, topic):
    return not topic["hidden"] and not topic["locked"] and ctx.get("permission") in ("owner", "contributor", "viewer")


def _kind(value):
    return _t("discussion.kind.qa" if value == "qa" else "repo.discussions")


def _chip(label):
    return f'<span class="state-chip">{_e(label)}</span>'


def _title(topic):
    return _t("discussion.hidden.title") if topic["hidden"] else topic["title"]


def _state(topic):
    if topic["hidden"]:
        return _chip(_t("discussion.state.hidden"))
    chips = _chip(_t("discussion.state.locked")) if topic["locked"] else ""
    if topic.get("accepted_reply") is not None:
        chips += _chip(_t("discussion.state.answered"))
    return chips


def _hidden_fields(ctx, **names):
    return _csrf(ctx) + "".join(f'<input type="hidden" name="{key}" value="{_e(value)}">'
                                 for key, value in {"slug": ctx["slug"], **names}.items())


def _pager(base, key, cursor, **filters):
    if type(cursor) is not int or cursor < 1:
        return ""
    link = base + "?" + urlencode({**filters, key: cursor})
    if key == "after":
        link += "#discussion-replies-title"
    caption = _tr("discussion.pager.next_replies" if key == "after" else "discussion.pager.earlier")
    return (f'<nav class="pull-pager" aria-label="{_tr("discussion.pager.label")}">'
            f'<a class="button button-neutral" href="{_e(link)}">{caption}{_icon("chevron")}</a></nav>')


def _category_filter(ctx, base):
    current = ctx.get("selected_category")
    query = ctx.get("list_search") or {}
    links = []
    for value, name in [(None, _t("discussion.category.all")),
                        *((item["number"], item["name"]) for item in ctx["categories"])]:
        url = list_url(base, query.get("q", ""), query.get("sort", "newest"), value)
        selected = ' aria-current="page"' if current == value else ""
        links.append(f'<a class="button button-neutral" href="{_e(url)}"{selected} dir="auto">{_e(name)}</a>')
    return (f'<nav class="discussion-filters pull-actions" aria-label="{_tr("discussion.category.label")}">'
            + "".join(links) + "</nav>")


def _new_category(ctx):
    if not _admin(ctx):
        return ""
    optional_open = " open" if not ctx["categories"] else ""
    return f'''<details class="panel pull-section pull-create"{optional_open}>
      <summary>{_icon("plus")}<span>{_tr("discussion.category.new")}</span>{_icon("down")}</summary>
      <form class="pr-create-form" id="discussion-category-create" method="post" action="/discussions/category">
        {_hidden_fields(ctx)}
        <label>{_tr("discussion.category.name")}<input name="name" required maxlength="120"></label>
        <label>{_tr("discussion.category.type")}<select name="kind" required>
          <option value="discussion">{_tr("repo.discussions")}</option><option value="qa">{_tr("discussion.kind.qa")}</option>
        </select></label>
        <button class="button button-neutral" type="submit">{_tr("discussion.category.add")}</button>
      </form>
    </details>'''


def _new_topic(ctx):
    categories = ctx["categories"]
    if not _write(ctx) or not categories:
        return ""
    options = []
    for cat in categories:
        selection = " selected" if ctx.get("selected_category") == cat["number"] else ""
        options.append(f'<option value="{cat["number"]}"{selection}>{_e(cat["name"])} · {_e(_kind(cat["kind"]))}</option>')
    return f'''<details class="panel pull-section pull-create discussion-create collab-create">
      <summary class="btn btn-primary">{_icon("plus")}<span>{_tr("discussion.topic.new")}</span>{_icon("down")}</summary>
      <form class="pr-create-form" id="discussion-create" method="post" action="/discussions/create">
        {_hidden_fields(ctx)}
        <label>{_tr("discussion.category.field")}<select name="category" required>{"".join(options)}</select></label>
        <label class="pr-wide">{_tr("discussion.topic.title")}<input name="title" autocomplete="off" required maxlength="120">
          <small>{_tr("discussion.field.limit", characters=120, bytes=MAX_TITLE_BYTES)}</small></label>
        <label class="pr-wide">{_tr("discussion.topic.body")}<textarea name="body" rows="4" required maxlength="1000"></textarea>
          <small>{_tr("discussion.field.limit", characters=1000, bytes=MAX_TOPIC_BYTES)}</small></label>
        {_draft_actions("/discussions/create", "discussion.topic.create")}
      </form>
    </details>'''


def _list(ctx):
    base = base_url(ctx["slug"])
    rows = []
    for item in ctx["items"]:
        ident = item["number"]
        tasks = "" if item["hidden"] else _task_summary(item.get("body"))
        who = f'<span class="record-meta" dir="auto">{_e(item["author"])}</span>' if item["author"] else ""
        count = (f'<span class="record-meta discussion-reply-count" aria-label="{_tr("discussion.reply.count", count=item["reply_count"])}">'
                 f'{_icon("comment")}{item["reply_count"]}</span>') if not item["hidden"] else ""
        rows.append(f'''<li><a class="pull-row discussion-row" href="{_e(base + "/" + str(ident))}">
          <span class="pull-id">#{ident}</span><span class="record">
          <span class="pull-title" dir="auto">{_e(_title(item))}</span>
          <span class="pull-row-meta"><span class="record-meta" dir="auto">{_e(item["category_name"])}</span>
          {who}{_record_time(item["created_at"])}{count}{tasks}</span></span>
          <span class="discussion-states">{_state(item)}</span><span class="row-arrow">{_icon("chevron")}</span>
        </a>{"" if item["hidden"] else comment_hit(ctx, "discussions", base + "/" + str(ident), ident)}</li>''')
    copy = _t("discussion.empty.need_category" if not ctx["categories"] else "discussion.empty.category")
    empty = _empty("comment", _t("discussion.empty.topics"), copy)
    audit = (f'<a class="button button-neutral" href="{_e(base + "/audit")}">{_tr("discussion.audit.title")}</a>'
             if _admin(ctx) else "")
    toolbar = f'<div class="wb-discussion-toolbar">{_category_filter(ctx, base)}{audit}</div>'
    hint = "" if ctx.get("list_search") else _t("discussion.list.subtitle")
    return (repo_header(ctx, "discussions", _t("repo.discussions"), subtitle=hint, heading_extra=_new_topic(ctx))
            + record_list(ctx, "discussions", base, "discussion-list-title", "discussion.list.topics",
                          rows, empty, extra=toolbar)
            + _new_category(ctx))


def _moderation(ctx, topic, operation, key, *, reply=None):
    if not _admin(ctx) or topic["hidden"]:
        return ""
    args = {"id": topic["number"]}
    if reply is not None:
        args["reply"] = reply
    label = _tr(key)
    return f'''<details class="discussion-action">
      <summary class="button button-neutral">{label}</summary>
      <form class="discussion-inline" method="post" action="/discussions/{operation}">
        {_hidden_fields(ctx, **args)}
        <label>{_tr("discussion.audit.reason")} <input name="reason" maxlength="120"></label>
        <button class="button button-neutral" type="submit">{label}</button>
      </form>
    </details>'''


def _answer(ctx, topic, reply, *, detail=False):
    if not _respond(ctx, topic) or topic["kind"] != "qa" or not (_admin(ctx) or ctx.get("username") == topic["author"]):
        return ""
    if detail:
        value, label = "", _tr("discussion.answer.clear")
    else:
        value, label = reply, _tr("discussion.answer.accept")
    return f'''<form method="post" action="/discussions/answer">
      {_hidden_fields(ctx, id=topic["number"], reply=value)}
      <button class="button button-neutral" type="submit">{label}</button>
    </form>'''


def _reply_form(ctx, topic, parent=None, *, quote=None):
    from forge_agent_mention_ui import picker
    note, attrs, value = quote_fields("discussions", quote)
    controls = {"id": topic["number"]}
    form_id = "discussion-reply"
    if parent is not None:
        controls["parent"] = parent
        form_id += "-to-" + str(parent)
    return f'''<form class="pr-comment-form" id="{form_id}" method="post" action="/discussions/reply">
      {_hidden_fields(ctx, **controls)}
      {note}<label>{_tr("discussion.reply.body")}<textarea name="body" rows="3" maxlength="1000" required{attrs}>{value}</textarea>
        <small>{_tr("discussion.field.limit", characters=1000, bytes=MAX_REPLY_BYTES)}</small></label>
      {picker(ctx, form_id, localized=True)}
      {_draft_actions("/discussions/reply", "discussion.reply.post")}
    </form>'''


def _reply_row(ctx, topic, row, quote=None):
    from forge_agent_mention_ui import badge
    number = row["number"]
    depth = min(row["depth"], 3)
    url = reply_url(ctx["slug"], topic["number"], number)
    parent = row["parent_number"]
    parent_link = (f'<a class="record-meta" href="{_e(reply_url(ctx["slug"], topic["number"], parent))}">'
                   f'{_tr("discussion.reply.parent", number=parent)}</a>') if parent is not None else ""
    accepted = not row["hidden"] and topic["accepted_reply"] == number
    accepted_badge = _chip(_t("discussion.answer.marker")) if accepted else ""
    action = ""
    if not row["hidden"] and _respond(ctx, topic):
        action = quote_link(base_url(ctx["slug"]) + "/" + str(topic["number"]), number)
    metadata = (
        f'<div class="comment-meta"><a class="record-meta" href="{_e(url)}" aria-label="{_tr("discussion.reply.id", number=number)}">#{number}</a>'
        + (f'<strong dir="auto">{_e(row["author"])}</strong>' if row["author"] else "")
        + _record_time(row["created_at"]) + parent_link + accepted_badge + badge(ctx, number, localized=True) + action + "</div>"
    )
    if row["hidden"]:
        content = f'<p class="record-meta">{_tr("discussion.reply.hidden")}</p>'
    else:
        nested = ""
        if _respond(ctx, topic) and row["depth"] < MAX_REPLY_DEPTH:
            opened = " open" if quote else ""
            nested = (f'<details class="discussion-action"{opened}><summary class="button button-neutral">'
                      f'{_tr("discussion.reply.nested", number=number)}</summary>'
                      f'{_reply_form(ctx, topic, number, quote=quote)}</details>')
        answer = "" if accepted else _answer(ctx, topic, number)
        hide = _moderation(ctx, topic, "hide-reply", "discussion.reply.hide", reply=number)
        actions = f'<div class="discussion-actions">{nested}{answer}{hide}</div>' if nested or answer or hide else ""
        content = _comment_markup(row["body"], ctx["slug"], "discussions") + actions
    selected = " discussion-accepted" if accepted else ""
    return (f'<li id="discussion-reply-{number}" class="discussion-reply depth-{depth}{selected}" tabindex="-1">'
            f'{metadata}{content}</li>')


def _detail(ctx):
    topic, slug = ctx["topic"], ctx["slug"]
    header = repo_header(ctx, "discussions", _title(topic), item_id=topic["number"],
                         heading_extra=f'<span class="discussion-states">{_state(topic)}</span>')
    if topic["hidden"]:
        return header + f'<section class="panel pull-section"><p class="pull-description">{_tr("discussion.topic.hidden")}</p></section>'
    base = base_url(slug) + "/" + str(topic["number"])
    lock = (_moderation(ctx, topic, "unlock", "discussion.topic.unlock") if topic["locked"]
            else _moderation(ctx, topic, "lock", "discussion.topic.lock"))
    hide = _moderation(ctx, topic, "hide-topic", "discussion.topic.hide")
    accepted = ""
    if topic["accepted_reply"] is not None:
        ident = topic["accepted_reply"]
        accepted = (f'<a class="button button-neutral" href="{_e(reply_url(slug, topic["number"], ident))}">'
                    f'{_tr("discussion.answer.link", number=ident)}</a>')
        accepted += _answer(ctx, topic, ident, detail=True)
    ops = f'<div class="pull-actions discussion-actions">{accepted}{lock}{hide}</div>' if accepted or lock or hide else ""
    quote = ctx.get("quote")
    target = quote["number"] if quote else None
    nested = any(r["number"] == target and r["depth"] < MAX_REPLY_DEPTH for r in topic["replies"])
    comments = "".join(_reply_row(ctx, topic, row, quote if row["number"] == target else None)
                       for row in topic["replies"])
    replies = ('<ol class="comment-list">' + comments + '</ol>') if comments else (
        _empty("comment", _t("discussion.empty.replies"), _t("discussion.empty.reply_hint")))
    # Replies at the nesting limit may still be quoted in the main editor.
    form = ""
    if _respond(ctx, topic):
        form = _reply_form(ctx, topic, quote=None if nested else quote)
        if nested:
            form = (f'<details class="discussion-other-reply"><summary>{_tr("wb.quote.topic")}</summary>'
                    f'{form}</details>')
    return header + f'''<section class="panel pull-section" aria-labelledby="discussion-body-title">
      <header class="panel-header"><h2 id="discussion-body-title">{_tr("discussion.topic.heading")}</h2>{_chip(_kind(topic["kind"]))}</header>
      <div class="pull-description">
        <div class="comment-meta"><span class="record-meta" dir="auto">{_e(topic["category_name"])}</span>
          <strong dir="auto">{_e(topic["author"])}</strong>{_record_time(topic["created_at"])}
        </div>{_comment_markup(topic["body"], slug, "discussions")}
      </div>{ops}
    </section>
    <section class="panel pull-section" aria-labelledby="discussion-replies-title">
      <header class="panel-header"><h2 id="discussion-replies-title">{_tr("discussion.reply.heading")}</h2><span class="count">{topic["reply_count"]}</span></header>
      {earlier_comments("discussions", base, topic["replies"])}{replies}{_pager(base, "after", topic["next_after"])}{form}
    </section>'''


def _audit(ctx):
    base = base_url(ctx["slug"])
    rows = []
    for item in ctx["items"]:
        reply = item["reply_number"]
        number = item["topic_number"]
        url = reply_url(ctx["slug"], number, reply) if reply is not None else base + "/" + str(number)
        details = f'<p class="pr-text" dir="auto">{_e(item["reason"])}</p>' if item["reason"] else ""
        rows.append(f'''<li><div class="comment-meta"><a href="{_e(url)}">{_tr("discussion.audit.topic", number=number)}</a>
          <strong>{_tr(_AUDIT.get(item["action"], "discussion.audit.generic"))}</strong><span dir="auto">{_e(item["actor"])}</span>
          {_record_time(item["created_at"])}</div>{details}</li>''')
    listing = '<ol class="comment-list">' + "".join(rows) + '</ol>' if rows else (
        _empty("comment", _t("discussion.empty.audit"), _t("discussion.empty.audit_hint")))
    return (repo_header(ctx, "discussions", _t("discussion.audit.title"),
                        heading_extra=f'<a class="button button-neutral" href="{_e(base)}">{_tr("discussion.audit.back")}</a>')
            + f'<section class="panel" aria-label="{_tr("discussion.audit.label")}">'
              f'{listing}{_pager(base + "/audit", "before", ctx["next_before"])}</section>')


def render(view, ctx):
    if view == "discussions":
        title, content = _t("repo.discussions"), _list(ctx)
    elif view == "discussion_audit":
        title, content = _t("discussion.audit.title"), _audit(ctx)
    elif view == "discussion":
        title, content = _title(ctx["topic"]), _detail(ctx)
    else:
        raise ValueError("unknown discussion view")
    return repo_document({**ctx, "_ui_localized": True}, _t("repo.discussions"), title, content, tab="discussions")
