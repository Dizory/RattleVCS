"""Compact, escaped, server-rendered search using Forge's repository shell."""
from forge_i18n import translate as t
from forge_repo_search import MAX_FILE_BYTES, MAX_QUERY_BYTES, MAX_QUERY_CHARS, MAX_TEXT_BYTES
from forge_repo_search_routes import base, result_href
from forge_ui import MAX_LINE_LINKS, _csrf, _e, _empty, _icon, _tr, repo_document, repo_header

_REASONS = {
    "entries": "search.stop_entries", "objects": "search.stop_objects",
    "read-bytes": "search.stop_read", "text-bytes": "search.stop_text",
    "time": "search.stop_time", "results": "search.stop_results", "output": "search.stop_output",
}
_SKIPPED = {"binary": "search.skip_binary", "lfs": "search.skip_lfs",
            "oversized": "search.skip_oversized", "path_encoding": "search.skip_path"}


def _select(ctx, path):
    heads = ctx["heads"]
    if not heads:
        return ""
    options = "".join(
        f'<option value="{_e(name)}"{" selected" if name == ctx["branch"] else ""}>{_e(name)}</option>'
        for name in sorted(heads))
    path_input = f'<input type="hidden" name="path" value="{_e(path)}">' if path else ""
    return f'''<form class="pr-create-form" id="repo-search-branch" action="{_e(base(ctx["slug"]))}" method="get">
      {path_input}<label>{_tr("search.branch")}<select name="branch">{options}</select></label>
      <button class="button button-neutral" type="submit">{_tr("search.pick_branch")}</button>
    </form>'''


def _form(ctx, path, term, mode):
    tip = ctx["heads"].get(ctx["branch"])
    if tip is None:
        return _empty("search", t("search.empty"), t("search.empty_hint"))
    return f'''<form class="pr-create-form" id="repo-search-form" method="post" action="{_e(base(ctx["slug"]))}">
      {_csrf(ctx)}
      <input type="hidden" name="branch" value="{_e(ctx["branch"])}">
      <input type="hidden" name="expected_tip" value="{_e(tip)}">
      <label class="pr-wide">{_tr("search.query")}<input name="query" value="{_e(term)}" maxlength="{MAX_QUERY_CHARS}"
        required autocomplete="off" spellcheck="false" aria-describedby="repo-search-literal">
        <small id="repo-search-literal">{_tr("search.literal", bytes=MAX_QUERY_BYTES)}</small>
      </label>
      <label>{_tr("search.where")}<select name="mode">
        <option value="content"{" selected" if mode == "content" else ""}>{_tr("search.content")}</option>
        <option value="path"{" selected" if mode == "path" else ""}>{_tr("search.path")}</option>
      </select></label>
      <label>{_tr("search.folder")}<input name="path" maxlength="4094" value="{_e(path)}"
        autocomplete="off" spellcheck="false" placeholder="{_tr("search.whole")}"></label>
      <button class="button button-primary" type="submit">{_icon("search")}{_tr("search.submit")}</button>
    </form>'''


def _markup(row):
    snippet, span = row["snippet"], row["span"]
    if not snippet:
        return ""
    if (not isinstance(span, (list, tuple)) or len(span) != 2 or not all(type(p) is int for p in span)
            or not 0 <= span[0] < span[1] <= len(snippet)):
        return _e(snippet)
    start, end = span
    return _e(snippet[:start]) + '<mark class="repo-search-match">' + _e(snippet[start:end]) + "</mark>" + _e(snippet[end:])


def _summary(result):
    stat = result["stats"]
    skipped = result["skipped"]
    note = ""
    if result["truncated"]:
        reason = _tr(_REASONS.get(result.get("stop_reason"), "search.stop_default"))
        note = (f'<p id="repo-search-incomplete"><strong>{_tr("search.incomplete")}</strong> {reason}. '
                f'{_tr("search.refine")}</p>')
    missed = ""
    if any(skipped.values()):
        details = " · ".join(f"{t(_SKIPPED[k])}: {v}" for k, v in skipped.items() if k in _SKIPPED and v)
        missed = f'<p class="record-meta">{_tr("search.skipped", details=details)}</p>'
    extra = f' · {_tr("search.text_files", count=stat["text_files"])}' if result["mode"] == "content" else ""
    return (f'<div class="pull-description">{note}{missed}'
            f'<p class="record-meta">{_tr("search.entries", count=stat["entries"])}{extra}.</p></div>')


def _results(ctx, result):
    rows = []
    for row in result["results"]:
        # Preserve the snapshot and path chosen by the authorized search.
        href = result_href(ctx, row, result["tip"])
        if type(row["line"]) is int and 1 <= row["line"] <= MAX_LINE_LINKS:
            href += f'#L{row["line"]}'
        line = f'<span class="record-meta">{_tr("search.line", line=row["line"])}</span>' if row["line"] is not None else ""
        sample = f'<p class="pr-text" dir="auto"><code>{_markup(row)}</code></p>' if row["snippet"] is not None else ""
        rows.append(f'''<li><div class="comment-meta"><a class="pull-title pr-text"
          href="{_e(href)}" dir="auto">{_e(row["path"])}</a>{line}</div>{sample}</li>''')
    if rows:
        listing = '<ol id="repo-search-results" class="comment-list">' + "".join(rows) + "</ol>"
    else:
        listing = _empty("search", t("search.none"), t("search.none_hint"))
    return f'''<section class="panel pull-section" aria-labelledby="repo-search-results-title">
      <header class="panel-header"><h2 id="repo-search-results-title">{_tr("search.matches")}</h2>
        <span class="count">{len(rows)}</span></header>{_summary(result)}{listing}
    </section>'''


def render(ctx, *, path="", term="", mode="content", result=None, stale=False):
    tip = ctx["heads"].get(ctx["branch"])
    pin = (f'<span class="state-chip"><code title="{_e(tip)}">{_e(tip[:12])}</code></span>' if tip else "")
    title = t("repo.search")
    header = repo_header(ctx, "search", title, subtitle=t("search.subtitle"), heading_extra=pin)
    message = f'<p class="comparison-note" role="status">{_tr("search.stale")}</p>' if stale else ""
    controls = f'''<section class="panel pull-section" aria-labelledby="repo-search-title">
      <header class="panel-header"><h2 id="repo-search-title">{_tr("search.scope")}</h2></header>
      {message}{_select(ctx,path)}{_form(ctx,path,term,mode)}
    </section>'''
    limits = (f'<p class="record-meta repo-search-limits">'
              f'{_tr("search.limits", total=MAX_TEXT_BYTES // (1024*1024), file=MAX_FILE_BYTES // 1024)}</p>')
    return repo_document({**ctx, "_ui_localized": True}, title, title,
                         header + controls + (_results(ctx, result) if result is not None else "") + limits, tab="search")
