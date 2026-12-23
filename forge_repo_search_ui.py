"""Compact, escaped, server-rendered search using Forge's repository shell."""
from urllib.parse import urlencode

from forge_repo_search import MAX_FILE_BYTES, MAX_QUERY_BYTES, MAX_QUERY_CHARS, MAX_TEXT_BYTES
from forge_repo_search_routes import base, result_href
from forge_ui import _csrf, _e, _empty, _icon, repo_document, repo_header

_REASONS = {
    "entries": "исчерпан лимит путей",
    "objects": "исчерпан лимит чтения объектов Git",
    "read-bytes": "исчерпан лимит чтения данных Git",
    "text-bytes": "исчерпан лимит объёма текста",
    "time": "исчерпано время поиска",
    "results": "достигнут лимит совпадений",
    "output": "достигнут лимит размера результата",
}


def _select(ctx, path):
    heads = ctx["heads"]
    if not heads:
        return ""
    options = "".join(
        f'<option value="{_e(name)}"{" selected" if name == ctx["branch"] else ""}>{_e(name)}</option>'
        for name in sorted(heads))
    path_input = f'<input type="hidden" name="path" value="{_e(path)}">' if path else ""
    return f'''<form class="pr-create-form" id="repo-search-branch" action="{_e(base(ctx["slug"]))}" method="get">
      {path_input}<label>Ветка<select name="branch">{options}</select></label>
      <button class="button button-neutral" type="submit">Выбрать ветку</button>
    </form>'''


def _form(ctx, path, term, mode):
    tip = ctx["heads"].get(ctx["branch"])
    if tip is None:
        return _empty("search", "Нет файлов для поиска", "После первого коммита можно искать по выбранной ветке.")
    return f'''<form class="pr-create-form" id="repo-search-form" method="post" action="{_e(base(ctx["slug"]))}">
      {_csrf(ctx)}
      <input type="hidden" name="branch" value="{_e(ctx["branch"])}">
      <input type="hidden" name="expected_tip" value="{_e(tip)}">
      <label class="pr-wide">Что найти<input name="query" value="{_e(term)}" maxlength="{MAX_QUERY_CHARS}"
        required autocomplete="off" spellcheck="false" aria-describedby="repo-search-literal">
        <small id="repo-search-literal">Дословное совпадение с учётом регистра. До {MAX_QUERY_BYTES} байт UTF-8.</small>
      </label>
      <label>Где искать<select name="mode">
        <option value="content"{" selected" if mode == "content" else ""}>В тексте файлов</option>
        <option value="path"{" selected" if mode == "path" else ""}>По путям файлов</option>
      </select></label>
      <label>Папка в репозитории<input name="path" maxlength="4094" value="{_e(path)}"
        autocomplete="off" spellcheck="false" placeholder="Весь репозиторий"></label>
      <button class="button button-primary" type="submit">{_icon("search")}Найти совпадения</button>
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
        reason = _REASONS.get(result.get("stop_reason"), "достигнут предел поиска")
        note = ('<p id="repo-search-incomplete"><strong>Результат неполный:</strong> ' + _e(reason)
                + ". Чтобы уточнить результат, выберите папку или более точный запрос.</p>")
    missed = ""
    if any(skipped.values()):
        labels = {"binary": "бинарных или не UTF-8", "lfs": "указателей Git LFS", "oversized": "слишком больших",
                  "path_encoding": "неподдерживаемых путей"}
        details = " · ".join(f"{labels[k]}: {v}" for k, v in skipped.items() if k in labels and v)
        missed = f'<p class="record-meta">Пропущено: {_e(details)}.</p>'
    extra = f' · файлов просмотрено: {stat["text_files"]}' if result["mode"] == "content" else ""
    return (f'<div class="pull-description">{note}{missed}'
            f'<p class="record-meta">Путей проверено: {stat["entries"]}{_e(extra)}.</p></div>')


def _results(ctx, result):
    rows = []
    for row in result["results"]:
        line = f'<span class="record-meta">Строка {row["line"]}</span>' if row["line"] is not None else ""
        sample = f'<p class="pr-text" dir="auto"><code>{_markup(row)}</code></p>' if row["snippet"] is not None else ""
        rows.append(f'''<li><div class="comment-meta"><a class="pull-title pr-text"
          href="{_e(result_href(ctx,row,result["tip"]))}" dir="auto">{_e(row["path"])}</a>{line}</div>{sample}</li>''')
    if rows:
        listing = '<ol id="repo-search-results" class="comment-list">' + "".join(rows) + "</ol>"
    else:
        listing = _empty("search", "Совпадений нет в проверенных данных",
                         "Проверьте регистр букв, режим поиска и выбранную папку.")
    return f'''<section class="panel pull-section" aria-labelledby="repo-search-results-title">
      <header class="panel-header"><h2 id="repo-search-results-title">Совпадения</h2>
        <span class="count">{len(rows)}</span></header>{_summary(result)}{listing}
    </section>'''


def render(ctx, *, path="", term="", mode="content", result=None, stale=False):
    tip = ctx["heads"].get(ctx["branch"])
    pin = (f'<span class="state-chip"><code title="{_e(tip)}">{_e(tip[:12])}</code></span>' if tip else "")
    header = repo_header(ctx, "search", "Поиск по коду",
                         subtitle="Ищет имена файлов или текст в одном коммите выбранной ветки.", heading_extra=pin)
    message = ('<p class="comparison-note" role="status">Ветка изменилась. Показан новый коммит. '
               'Чтобы проверить его, повторите поиск.</p>') if stale else ""
    controls = f'''<section class="panel pull-section" aria-labelledby="repo-search-title">
      <header class="panel-header"><h2 id="repo-search-title">Область поиска</h2></header>
      {message}{_select(ctx,path)}{_form(ctx,path,term,mode)}
    </section>'''
    limits = (f'<p class="record-meta repo-search-limits">Поиск читает до {MAX_TEXT_BYTES // (1024*1024)} МиБ текста, '
              f'до {MAX_FILE_BYTES // 1024} КиБ на файл. Двоичные файлы и указатели Git LFS '
              'не анализируются. Поиск по путям не читает содержимое файлов.</p>')
    return repo_document(ctx, "Поиск по коду", "Поиск по коду",
                         header + controls + (_results(ctx, result) if result is not None else "") + limits)
