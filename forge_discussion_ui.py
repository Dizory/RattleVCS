"""Escaped HTML for Discussions, sharing the existing Forge repository shell."""

from urllib.parse import urlencode

from forge_discussion_routes import base_url, reply_url
from forge_discussions import MAX_REPLY_BYTES, MAX_REPLY_DEPTH, MAX_TITLE_BYTES, MAX_TOPIC_BYTES
from forge_ui import _csrf, _e, _empty, _icon, _record_time, repo_document, repo_header


def _admin(ctx):
    return ctx.get("role") == "owner" and ctx.get("permission") == "owner"


def _write(ctx):
    return ctx.get("permission") in ("owner", "contributor")


def _respond(ctx, topic):
    return not topic["hidden"] and not topic["locked"] and ctx.get("permission") in ("owner", "contributor", "viewer")


def _kind(value):
    return "Вопросы и ответы" if value == "qa" else "Обсуждения"


def _chip(label):
    return f'<span class="state-chip">{_e(label)}</span>'


def _title(topic):
    return "Тема скрыта" if topic["hidden"] else topic["title"]


def _state(topic):
    if topic["hidden"]:
        return _chip("Скрыта")
    chips = _chip("Закрыта для ответов") if topic["locked"] else ""
    if topic.get("accepted_reply") is not None:
        chips += _chip("Есть принятый ответ")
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
    caption = "Следующие ответы" if key == "after" else "Более ранние записи"
    return f'<nav class="pull-pager" aria-label="Страницы обсуждения"><a class="button button-neutral" href="{_e(link)}">{caption}{_icon("chevron")}</a></nav>'


def _category_filter(ctx, base):
    current = ctx.get("selected_category")
    links = []
    for value, name in [(None, "Все категории"), *((item["number"], item["name"]) for item in ctx["categories"])]:
        url = base if value is None else base + "?" + urlencode({"category": value})
        selected = ' aria-current="page"' if current == value else ""
        links.append(f'<a class="button button-neutral" href="{_e(url)}"{selected} dir="auto">{_e(name)}</a>')
    return '<nav class="discussion-filters pull-actions" aria-label="Категории обсуждений">' + "".join(links) + "</nav>"


def _new_category(ctx):
    if not _admin(ctx):
        return ""
    optional_open = " open" if not ctx["categories"] else ""
    return f'''<details class="panel pull-section pull-create"{optional_open}>
      <summary>{_icon("plus")}<span>Новая категория</span>{_icon("down")}</summary>
      <form class="pr-create-form" id="discussion-category-create" method="post" action="/discussions/category">
        {_hidden_fields(ctx)}
        <label>Название категории<input name="name" required maxlength="120"></label>
        <label>Тип категории<select name="kind" required>
          <option value="discussion">Обсуждения</option><option value="qa">Вопросы и ответы</option>
        </select></label>
        <button class="button button-neutral" type="submit">Добавить категорию</button>
      </form>
    </details>'''


def _new_topic(ctx):
    categories = ctx["categories"]
    if not _write(ctx) or not categories:
        return ""
    optional_open = " open" if not ctx["items"] else ""
    options = []
    for cat in categories:
        selection = " selected" if ctx.get("selected_category") == cat["number"] else ""
        options.append(f'<option value="{cat["number"]}"{selection}>{_e(cat["name"])} · {_kind(cat["kind"])}</option>')
    return f'''<details class="panel pull-section pull-create"{optional_open}>
      <summary>{_icon("plus")}<span>Новая тема</span>{_icon("down")}</summary>
      <form class="pr-create-form" id="discussion-create" method="post" action="/discussions/create">
        {_hidden_fields(ctx)}
        <label>Категория<select name="category" required>{"".join(options)}</select></label>
        <label class="pr-wide">Заголовок<input name="title" autocomplete="off" required maxlength="120">
          <small>До 120 знаков и {MAX_TITLE_BYTES} байт UTF-8.</small></label>
        <label class="pr-wide">Текст темы<textarea name="body" rows="4" required maxlength="1000"></textarea>
          <small>До 1000 знаков и {MAX_TOPIC_BYTES} байт UTF-8.</small></label>
        <button class="button button-primary" type="submit">Начать обсуждение</button>
      </form>
    </details>'''


def _list(ctx):
    base = base_url(ctx["slug"])
    rows = []
    for item in ctx["items"]:
        ident = item["number"]
        who = f'<span class="record-meta" dir="auto">{_e(item["author"])}</span>' if item["author"] else ""
        count = (f'<span class="record-meta discussion-reply-count" aria-label="Ответов: {item["reply_count"]}">'
                 f'{_icon("comment")}{item["reply_count"]}</span>') if not item["hidden"] else ""
        rows.append(f'''<li><a class="pull-row discussion-row" href="{_e(base + "/" + str(ident))}">
          <span class="pull-id">#{ident}</span><span class="record">
          <span class="pull-title" dir="auto">{_e(_title(item))}</span>
          <span class="pull-row-meta"><span class="record-meta" dir="auto">{_e(item["category_name"])}</span>
          {who}{_record_time(item["created_at"])}{count}</span></span>
          <span class="discussion-states">{_state(item)}</span><span class="row-arrow">{_icon("chevron")}</span>
        </a></li>''')
    if rows:
        listing = '<ul class="pull-list">' + "".join(rows) + "</ul>"
    else:
        copy = "Владелец сначала добавляет категорию." if not ctx["categories"] else "Здесь появятся темы выбранной категории."
        listing = _empty("comment", "Тем пока нет", copy)
    audit = (f'<a class="button button-neutral" href="{_e(base + "/audit")}">Журнал модерации</a>') if _admin(ctx) else ""
    category = ctx.get("selected_category")
    filters = {"category": category} if type(category) is int else {}
    return (
        repo_header(ctx, "discussions", "Обсуждения", subtitle="Вопросы, идеи и разговоры о репозитории.",
                    heading_extra=audit)
        + f'''<section class="panel" aria-labelledby="discussion-list-title">
          <header class="panel-header"><h2 id="discussion-list-title">Темы</h2></header>
          {_category_filter(ctx, base)}{listing}{_pager(base, "before", ctx.get("next_before"), **filters)}
        </section>'''
        + _new_topic(ctx) + _new_category(ctx)
    )


def _moderation(ctx, topic, operation, label, *, reply=None):
    if not _admin(ctx) or topic["hidden"]:
        return ""
    args = {"id": topic["number"]}
    if reply is not None:
        args["reply"] = reply
    return f'''<details class="discussion-action">
      <summary class="button button-neutral">{_e(label)}</summary>
      <form class="discussion-inline" method="post" action="/discussions/{operation}">
        {_hidden_fields(ctx, **args)}
        <label>Причина для журнала <input name="reason" maxlength="120"></label>
        <button class="button button-neutral" type="submit">{_e(label)}</button>
      </form>
    </details>'''


def _answer(ctx, topic, reply, *, detail=False):
    if not _respond(ctx, topic) or topic["kind"] != "qa" or not (_admin(ctx) or ctx.get("username") == topic["author"]):
        return ""
    if detail:
        value, label = "", "Снять отметку ответа"
    else:
        value, label = reply, "Принять ответ"
    return f'''<form method="post" action="/discussions/answer">
      {_hidden_fields(ctx, id=topic["number"], reply=value)}
      <button class="button button-neutral" type="submit">{label}</button>
    </form>'''


def _reply_form(ctx, topic, parent=None):
    from forge_agent_mention_ui import picker
    controls = {"id": topic["number"]}
    form_id = "discussion-reply"
    if parent is not None:
        controls["parent"] = parent
        form_id += "-to-" + str(parent)
    return f'''<form class="pr-comment-form" id="{form_id}" method="post" action="/discussions/reply">
      {_hidden_fields(ctx, **controls)}
      <label>Текст ответа<textarea name="body" rows="3" maxlength="1000" required></textarea>
        <small>До 1000 знаков и {MAX_REPLY_BYTES} байт UTF-8.</small></label>
      {picker(ctx, form_id)}
      <button class="button button-primary" type="submit">Опубликовать ответ</button>
    </form>'''


def _reply_row(ctx, topic, row):
    from forge_agent_mention_ui import badge
    number = row["number"]
    depth = min(row["depth"], 3)
    url = reply_url(ctx["slug"], topic["number"], number)
    parent = row["parent_number"]
    parent_link = (f'<a class="record-meta" href="{_e(reply_url(ctx["slug"], topic["number"], parent))}">'
                   f'Ответ на #{parent}</a>') if parent is not None else ""
    accepted = not row["hidden"] and topic["accepted_reply"] == number
    accepted_badge = _chip("Принятый ответ") if accepted else ""
    metadata = (
        f'<div class="comment-meta"><a class="record-meta" href="{_e(url)}" aria-label="Ответ №{number}">#{number}</a>'
        + (f'<strong dir="auto">{_e(row["author"])}</strong>' if row["author"] else "")
        + _record_time(row["created_at"]) + parent_link + accepted_badge + badge(ctx, number) + "</div>"
    )
    if row["hidden"]:
        content = '<p class="record-meta">Ответ скрыт модератором.</p>'
    else:
        nested = ""
        if _respond(ctx, topic) and row["depth"] < MAX_REPLY_DEPTH:
            nested = (f'<details class="discussion-action"><summary class="button button-neutral">Ответить на #{number}</summary>'
                      f'{_reply_form(ctx, topic, number)}</details>')
        answer = "" if accepted else _answer(ctx, topic, number)
        hide = _moderation(ctx, topic, "hide-reply", "Скрыть ответ", reply=number)
        actions = f'<div class="discussion-actions">{nested}{answer}{hide}</div>' if nested or answer or hide else ""
        content = f'<p class="pr-text" dir="auto">{_e(row["body"])}</p>{actions}'
    selected = " discussion-accepted" if accepted else ""
    return (f'<li id="discussion-reply-{number}" class="discussion-reply depth-{depth}{selected}" tabindex="-1">'
            f'{metadata}{content}</li>')


def _detail(ctx):
    topic, slug = ctx["topic"], ctx["slug"]
    header = repo_header(ctx, "discussions", _title(topic), item_id=topic["number"],
                         heading_extra=f'<span class="discussion-states">{_state(topic)}</span>')
    if topic["hidden"]:
        return header + '<section class="panel pull-section"><p class="pull-description">Тема скрыта модератором.</p></section>'
    base = base_url(slug) + "/" + str(topic["number"])
    lock = (_moderation(ctx, topic, "unlock", "Открыть для ответов") if topic["locked"]
            else _moderation(ctx, topic, "lock", "Закрыть для ответов"))
    hide = _moderation(ctx, topic, "hide-topic", "Скрыть тему")
    accepted = ""
    if topic["accepted_reply"] is not None:
        ident = topic["accepted_reply"]
        accepted = f'<a class="button button-neutral" href="{_e(reply_url(slug, topic["number"], ident))}">Принятый ответ #{ident}</a>'
        accepted += _answer(ctx, topic, ident, detail=True)
    ops = f'<div class="pull-actions discussion-actions">{accepted}{lock}{hide}</div>' if accepted or lock or hide else ""
    comments = "".join(_reply_row(ctx, topic, row) for row in topic["replies"])
    replies = ('<ol class="comment-list">' + comments + '</ol>') if comments else (
        _empty("comment", "Ответов пока нет", "В этой теме ещё никто не ответил."))
    form = _reply_form(ctx, topic) if _respond(ctx, topic) else ""
    return header + f'''<section class="panel pull-section" aria-labelledby="discussion-body-title">
      <header class="panel-header"><h2 id="discussion-body-title">Тема</h2>{_chip(_kind(topic["kind"]))}</header>
      <div class="pull-description">
        <div class="comment-meta"><span class="record-meta" dir="auto">{_e(topic["category_name"])}</span>
          <strong dir="auto">{_e(topic["author"])}</strong>{_record_time(topic["created_at"])}
        </div><p class="pr-text" dir="auto">{_e(topic["body"])}</p>
      </div>{ops}
    </section>
    <section class="panel pull-section" aria-labelledby="discussion-replies-title">
      <header class="panel-header"><h2 id="discussion-replies-title">Ответы</h2><span class="count">{topic["reply_count"]}</span></header>
      {replies}{_pager(base, "after", topic["next_after"])}{form}
    </section>'''


def _audit(ctx):
    base = base_url(ctx["slug"])
    kinds = {"locked": "Тема закрыта для ответов", "unlocked": "Тема открыта для ответов",
             "topic-hidden": "Тема скрыта", "reply-hidden": "Ответ скрыт"}
    rows = []
    for item in ctx["items"]:
        reply = item["reply_number"]
        url = reply_url(ctx["slug"], item["topic_number"], reply) if reply is not None else base + "/" + str(item["topic_number"])
        details = f'<p class="pr-text" dir="auto">{_e(item["reason"])}</p>' if item["reason"] else ""
        rows.append(f'''<li><div class="comment-meta"><a href="{_e(url)}">Тема #{item["topic_number"]}</a>
          <strong>{_e(kinds.get(item["action"], "Модерация"))}</strong><span dir="auto">{_e(item["actor"])}</span>
          {_record_time(item["created_at"])}</div>{details}</li>''')
    listing = '<ol class="comment-list">' + "".join(rows) + '</ol>' if rows else (
        _empty("comment", "Записей пока нет", "Действия по модерации сохраняются в этом журнале."))
    return (repo_header(ctx, "discussions", "Журнал модерации",
                        heading_extra=f'<a class="button button-neutral" href="{_e(base)}">К обсуждениям</a>')
            + f'<section class="panel" aria-label="Действия модерации">{listing}{_pager(base + "/audit", "before", ctx["next_before"])}</section>')


def render(view, ctx):
    if view == "discussions":
        title, content = "Обсуждения", _list(ctx)
    elif view == "discussion_audit":
        title, content = "Журнал модерации", _audit(ctx)
    elif view == "discussion":
        title, content = _title(ctx["topic"]), _detail(ctx)
    else:
        raise ValueError("unknown discussion view")
    return repo_document(ctx, "Обсуждения", title, content)
