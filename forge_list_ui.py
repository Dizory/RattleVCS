"""Repository issue, pull request and discussion lists. All queries are GET links."""
from urllib.parse import urlencode

from forge_i18n import translate
from forge_thread import comment_suffix
from forge_ui import _e, _empty, _icon, _tr

_LABELS = {
    "all": "wb.filter.all", "open": "wb.filter.open", "closed": "wb.filter.closed",
    "merged": "wb.filter.merged", "answered": "wb.filter.answered",
    "unanswered": "wb.filter.unanswered", "locked": "wb.filter.locked",
}
_STATES = {
    "issues": ("all", "open", "closed"),
    "pulls": ("all", "open", "merged", "closed"),
    "discussions": ("all", "answered", "unanswered", "locked"),
}
_SEARCH = {
    "issues": "wb.filter.search_issues", "pulls": "wb.filter.search_pulls",
    "discussions": "wb.filter.search_discussions",
}


def list_url(base, q="", sort="newest", category=None, before=None):
    """Only paging links preserve a cursor. Changing a filter starts a fresh page."""
    args = {}
    if category is not None:
        args["category"] = category
    if q:
        args["q"] = q
    if sort != "newest":
        args["sort"] = sort
    if before is not None:
        args["before"] = before
    return base + ("?" + urlencode(args) if args else "")


def _comment_target(kind, base, n):
    suffix = comment_suffix(kind, n)
    return suffix.partition("#")[2], _e(base + suffix)


def comment_link(kind, base, n):
    if type(n) is not int or n <= 0:
        return "", ""
    anchor, href = _comment_target(kind, base, n)
    label = _tr("wb.filter.comment", number=n)
    return (f' id="{anchor}" tabindex="-1"',
            f'<a class="record-meta comment-link" href="{href}" title="{label}" aria-label="{label}">#{n}</a>')


def quote_link(base, n):
    if type(n) is not int or n <= 0:
        return ""
    label = _tr("wb.quote.action", number=n)
    return (f'<a class="comment-quote" href="{_e(base)}?quote={n}#quote-reply" target="_blank" '
            f'rel="noopener" title="{label}" aria-label="{label}">{_icon("quote")}'
            f'<span>{_tr("wb.quote.button")}</span></a>')


def quote_fields(kind, quote):
    """Note, textarea attributes and escaped contents for just the selected form."""
    if not quote:
        return "", "", ""
    number = quote["number"]
    # Stay on the draft page so going back to the source preserves typed text.
    anchor, _ = _comment_target(kind, "", number)
    text = _tr("wb.quote.source", number=number)
    note = f'<p class="quote-source">{_icon("quote")}<a href="#{anchor}">{text}</a>'
    if quote["clipped"]:
        note += f'<span>{_tr("wb.quote.clipped")}</span>'
    return note + "</p>", ' id="quote-reply"', _e(quote["body"])


def earlier_comments(kind, base, rows):
    first = rows[0].get("number") if rows else None
    if type(first) is not int or first <= 1:
        return ""
    target = {"issues": "issue-comments-title", "pulls": "pull-comments-title",
              "discussions": "discussion-replies-title"}[kind]
    url = base + (f"?after={first - 21}" if first > 21 else "") + "#" + target
    caption = _tr("wb.filter.earlier_replies" if kind == "discussions" else "wb.filter.earlier")
    return f'<a class="earlier-comments" href="{_e(url)}">{_icon("back")}{caption}</a>'


def comment_hit(ctx, kind, base, number):
    hit = (ctx.get("list_search") or {}).get("comment_hits", {}).get(number)
    if not hit:
        return ""
    n, author, text = hit
    start, end = ctx["list_search"].get("comment_marks", {}).get(number, (0, 0))
    snippet = _e(text)
    if 0 <= start < end <= len(text):
        snippet = _e(text[:start]) + "<mark>" + _e(text[start:end]) + "</mark>" + _e(text[end:])
    _, href = _comment_target(kind, base, n)
    label = _tr("wb.filter.reply" if kind == "discussions" else "wb.filter.comment", number=n)
    return (f'<a class="record-hit" href="{href}"><span>{_icon("comment")}{label}'
            f' <bdi>{_e(author)}</bdi></span><bdi dir="auto">{snippet}</bdi></a>')


def _tips(kind):
    examples = [
        ("wb.filter.number", "#42"), ("wb.filter.author", "author:@me"),
        ("wb.filter.scope", "in:title · in:body · in:comments"),
        ("wb.filter.commenter", "commenter:@me"), ("wb.filter.amount", "comments:0 · comments:>=3"),
        ("wb.filter.exclude", "-author:@me · -commenter:alex"),
    ]
    if kind == "discussions":
        examples.extend((("wb.filter.qa", "is:answered · is:unanswered"), ("wb.filter.status", "is:locked")))
    else:
        examples.append(("wb.filter.status", " · ".join("is:" + v for v in _STATES[kind][1:])))
    if kind == "pulls":
        examples.append(("wb.filter.branch", "base:main head:fix"))
    hint = "".join(f'<div><dt>{_tr(key)}</dt><dd><code>{_e(value)}</code></dd></div>' for key, value in examples)
    return (f'<details class="record-tips" name="record-menu">'
            f'<summary class="button button-neutral" aria-label="{_tr("wb.filter.tips")}">'
            f'{_icon("info")}<span>{_tr("wb.filter.tips")}</span></summary>'
            f'<div class="record-popover"><p>{_tr("wb.filter.terms")}</p><dl>{hint}</dl><small>{_tr("wb.filter.limit")}</small></div></details>')


def _tools(base, kind, query, category):
    q, sort = query["q"], query["sort"]
    hidden = f'<input type="hidden" name="category" value="{_e(category)}">' if category is not None else ""
    if sort != "newest":
        hidden += f'<input type="hidden" name="sort" value="{_e(sort)}">'
    mine = ""
    if query["mine_q"] is not None:
        link = list_url(base, query["mine_q"], sort, category)
        current = ' aria-current="page"' if query["mine"] else ""
        mine = (f'<a class="button button-neutral record-mine" href="{_e(link)}"{current}>'
                f'{_icon("account")}{_tr("wb.filter.mine")}</a>')
    reset = ""
    if q or sort != "newest" or query["has_previous"]:
        reset = (f'<a class="record-reset" href="{_e(list_url(base, category=category))}"'
                 f' aria-label="{_tr("wb.filter.reset")}" title="{_tr("wb.filter.reset")}">{_icon("close")}</a>')
    label = _tr(_SEARCH[kind])
    return f'''<div class="record-tools">
      <form class="record-query" action="{_e(base)}" method="get" role="search" aria-label="{label}">
        {hidden}<div class="record-field">{_icon("search")}<input type="search" name="q" dir="auto"
          maxlength="512" autocomplete="off" spellcheck="false" aria-label="{label}" placeholder="{_tr("wb.filter.query")}" value="{_e(q)}">{reset}</div>
        <button class="button button-neutral" type="submit">{_icon("search")}<span>{_tr("wb.filter.find")}</span></button>
      </form>{mine}{_tips(kind)}
    </div>'''


def _results_bar(base, kind, query, category):
    sort = query["sort"]
    states = []
    for state in _STATES[kind]:
        value = query["state_q"].get(state)
        if value is None:
            continue
        selected = ' aria-current="page"' if query["state"] == state else ""
        url = list_url(base, value, sort, category)
        count = query["counts"].get(state, 0)
        states.append(f'<a href="{_e(url)}" data-state="{state}"{selected}>{_tr(_LABELS[state])}'
                      f'<span class="record-count">{_e(count)}</span></a>')
    orders = {
        "newest": "wb.filter.newest", "oldest": "wb.filter.oldest",
        "comments": "wb.filter.more_replies" if kind == "discussions" else "wb.filter.comments",
        "fewest": "wb.filter.fewer_replies" if kind == "discussions" else "wb.filter.fewest",
    }
    options = []
    for value, key in orders.items():
        selected = ' aria-current="page"' if value == sort else ""
        url = list_url(base, query["q"], value, category)
        options.append(f'<a href="{_e(url)}" data-sort="{value}"{selected}>{_icon("done")}{_tr(key)}</a>')
    return f'''<div class="record-bar">
      <nav class="record-states" aria-label="{_tr("wb.filter.page")}">{"".join(states)}</nav>
      <details class="record-sort" name="record-menu"><summary title="{_tr(orders[sort])}"><span class="sr-only">{_tr("wb.filter.sort")} </span><span class="record-order">{_tr(orders[sort])}</span>{_icon("down")}</summary>
        <nav class="record-popover" aria-label="{_tr("wb.filter.sort")}">{"".join(options)}</nav></details>
    </div>'''


def _pages(base, query, category, next_before):
    links = []
    q, sort = query.get("q", ""), query.get("sort", "newest")
    if query.get("has_previous"):
        url = list_url(base, q, sort, category, query["prev_before"])
        links.append(f'<a rel="prev" href="{_e(url)}">{_icon("back")}{_tr("wb.filter.previous")}</a>')
    if type(next_before) is int and next_before > 0:
        url = list_url(base, q, sort, category, next_before)
        links.append(f'<a rel="next" href="{_e(url)}">{_tr("wb.filter.next")}{_icon("arrow")}</a>')
    return (f'<nav class="pull-pager record-pages" aria-label="{_tr("wb.filter.navigation")}">'
            + "".join(links) + "</nav>") if links else ""


def record_list(ctx, kind, base, title_id, title, rows, empty, *, extra="", hint=""):
    query = ctx.get("list_search") or {}
    category = ctx.get("selected_category")
    heading = f'<h2 id="{title_id}">{_tr(title)}</h2>'
    tools = ""
    header = f'<header class="panel-header">{heading}{hint}</header>{extra}'
    if query:
        tools = _tools(base, kind, query, category)
        header = f'<div class="sr-only">{heading}</div>{extra}' + _results_bar(base, kind, query, category)
        if not rows and (query["q"] or query["has_previous"]):
            empty = _empty("search", translate("wb.filter.none"), translate("wb.filter.none_hint"))
    items = '<ul class="pull-list">' + "".join(rows) + "</ul>" if rows else empty
    pages = _pages(base, query, category, ctx.get("next_before"))
    return (tools + f'<section class="panel wb-list-frame record-list" aria-labelledby="{title_id}">'
            + header + items + pages + "</section>")
