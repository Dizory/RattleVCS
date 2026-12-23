"""Server-rendered UI for a Forge repository in the opt-in large-file pilot."""

import re
from unicodedata import category
from urllib.parse import urlencode

from forge_auth import good_slug
from forge_refs import good_branch
from forge_ui import (_clone_endpoint, _commits, _csrf, _e, _empty, _error, _icon,
                      _readme_text, _locale_attr, _tr, _repo_breadcrumb, _repo_can_admin, _repo_section_url,
                      repo_document, repo_header)


_ALLOWED = ("owner", "contributor", "viewer")
_OID = re.compile(r"[0-9a-f]{40}")
_PREVIEW_BYTES = 16 * 1024
_PATH_BYTES = 4094
_DEPTH = 64
_MAX_ROWS = 256
_MAX_HISTORY = 20
_MAX_BRANCHES = 16


def _tabs(ctx):
    slug = ctx["slug"]
    tabs = [('code', 'file', 'Код', ' aria-current="location"')]
    if ctx.get("repo_search_enabled") is True:
        tabs.append(("search", "search", "Поиск по коду", ""))
    if ctx.get("large_mode_issues") is True:
        tabs.append(('issues', 'issue', 'Задачи', ''))
    if ctx.get("large_pr_enabled") is True:
        tabs.append(('pulls', 'pull', 'Запросы на слияние', ''))
    if ctx.get("large_tags_enabled") is True:
        tabs.append(('large_tags', 'tag', 'Теги', ''))
    if _repo_can_admin(ctx):
        tabs.append(('settings', 'settings', 'Настройки', ''))
    links = []
    for page, icon, label, current in tabs:
        branch = ctx.get("_branch_name")
        target = (_browse_url(slug, ctx["_branch_heads"][branch], "tree", branch=branch)
                  if page == "code" and branch in ctx.get("_branch_heads", {}) else _repo_section_url(slug, page))
        if page == "search" and good_branch(branch):
            target += "?" + urlencode({"branch": branch})
        links.append(f'<a href="{_e(target)}"{current}>{_icon(icon)}{_tr("repo." + page)}</a>')
    return f'<nav class="repo-subnav"{_locale_attr()} aria-label="{_tr("repo.sections")}">' + "".join(links) + "</nav>"


def _heading(ctx):
    slug = ctx["slug"]
    return f'''<header class="page-heading repo-page-heading code">
      <div class="repo-local-identity">
        {_repo_breadcrumb(slug)}
        <span class="private-mark">{_icon("lock")}<span{_locale_attr()}>{_tr("repo.private")}</span></span>
      </div>
      {_tabs(ctx)}
      <div class="repo-heading-row"><h1>{_e(slug)}</h1></div>
      <p class="lede">Пилотный режим Git для крупных файлов без LFS.</p>
      {_branch_tools(ctx)}
    </header>'''


def _main(ctx):
    tip = ctx.get("tip")
    if tip is None:
        story = _empty("branch", "Ветка main пока пуста", "Она появится после отправки первого коммита.")
    elif isinstance(tip, str) and _OID.fullmatch(tip) and tip != "0" * 40:
        story = (f'<p class="panel-note">Текущий коммит <code id="stream-main-oid" '
                 f'title="{_e(tip)}">{_e(tip[:12])}</code></p>')
    else:
        story = '<p class="panel-note">Не удалось определить текущий коммит.</p>'
    return f'''<section class="panel" aria-labelledby="stream-main-title">
      <header class="panel-header"><h2 id="stream-main-title">Ветка <code>main</code></h2></header>
      {story}
    </section>'''


def _git(ctx, *, sidebar=False):
    clone_url = _clone_endpoint(ctx, ctx["slug"])
    prefix = "Добавьте перед путём HTTPS-адрес этого сервера. " if clone_url.startswith("/") else ""
    writable = ctx.get("permission") in ("owner", "contributor")
    unborn = ctx.get("tip") is None
    deltas = ctx.get("large_delta_enabled") is True
    branch = ctx.get("_branch_name") or "main"
    dest = "refs/heads/" + branch if ctx.get("large_branches_enabled") is True else "main"
    push_help = ""
    if writable:
        if unborn:
            setup = ("Для первого push из нового локального репозитория настройте "
                     "<code>origin</code> на указанный выше адрес и отправьте коммит в <code>main</code>:")
            caption = "Команда для первого push"
        else:
            setup = ("Если <code>origin</code> указывает на этот репозиторий, отправляйте изменения "
                     f"в <code>{_e(branch)}</code>:")
            caption = "Команда для push"
        command = f"git push origin HEAD:{dest}" if deltas else f"git -c pack.window=0 push origin HEAD:{dest}"
        if deltas:
            caveat = f'''<details class="repo-disclosure" id="large-delta-fallback">
              <summary>Если Git-пакет отклонён</summary>
              <p>Если пакет не принят из-за дельт, попробуйте:</p>
              <pre class="git-import-commands readme-source" tabindex="0"><code>git -c pack.window=0 push origin HEAD:{_e(dest)}</code></pre>
              <p>Git всё равно может переиспользовать дельты из существующих пакетов.</p>
            </details>'''
        else:
            caveat = ("<p>Существующий локальный пакет может уже содержать дельты. "
                      "Эта настройка не гарантирует, что Git не переиспользует их.</p>")
        push_help = f'''<p class="record-meta">{setup}</p>
          <pre class="git-import-commands readme-source" tabindex="0" aria-label="{caption}"><code>{command}</code></pre>
          {caveat}'''
    classes = "panel" if sidebar else "panel pull-section"
    return f'''<section class="{classes}" aria-labelledby="stream-transport-title">
      <header class="panel-header"><h2 id="stream-transport-title">Доступ по Git</h2></header>
      <div class="git-import-body">
        <pre class="git-import-commands readme-source" tabindex="0" aria-label="HTTPS-адрес репозитория"><code id="clone-url">{_e(clone_url)}</code></pre>
        <p>{prefix}Используйте имя пользователя Forge. Вместо пароля подойдёт
          <a href="/tokens">токен Git</a> для этого репозитория.</p>
        {push_help}
      </div>
    </section>'''


def _incoming_object_cap(ctx):
    """The larger incoming object budget applies only to the extended profile."""
    return 512 if (ctx.get("large_history_extended") is True
                   and ctx.get("import_512_enabled") is True) else 128


def _limits(ctx):
    deltas = ctx.get("large_delta_enabled") is True
    thin = (deltas and ctx.get("large_mode_enabled") is True and ctx.get("large_thin_enabled") is True)
    extended = ctx.get("large_history_extended") is True
    object_cap, history_cap, fetch_cap = (512, 192, 196) if extended else (128, 56, 57)
    incoming_objects = _incoming_object_cap(ctx)
    profile = ("extended", "Расширенная история") if extended else ("standard", "Стандартная история")
    transfer = ""
    if thin:
        mode = "reachable-thin"
        delta = ("Входящий <code>push</code> принимает дельты <code>OFS_DELTA</code> и <code>REF_DELTA</code>. "
                 "В тонком пакете база вне пакета должна быть достижима из текущей истории этого "
                 "репозитория. Базы из другого репозитория не используются. "
                 "Цепочка до 8 дельт; до 16 внешних баз, до 64 МиБ уникальных данных "
                 "и до 128 МиБ с учётом повторных чтений.")
    else:
        if deltas:
            mode = "pack-local"
            delta = ("Разрешены дельты <code>OFS_DELTA</code> и <code>REF_DELTA</code>, "
                     "если все базовые объекты находятся в том же пакете. "
                     "Длина цепочки до 8 дельт.")
        else:
            mode = "full-only"
            delta = "Дельты выключены. Принимаются только полные объекты."
        delta += " Тонкие пакеты (thin packs) с базой вне пакета не принимаются."
    if thin or extended:
        transfer = ('<p id="stream-export-status"><code>git clone</code> и <code>git fetch</code> '
                    f'по-прежнему получают полный пакет объектов, до {fetch_cap} МиБ. '
                    'Сервер не отправляет тонкие пакеты.</p>')
    pack_limit = "на входящий Git-пакет" if thin or extended else "на Git-пакет"
    multibranch = ctx.get("large_branches_enabled") is True
    roots = "всех веток вместе" if multibranch else "<code>main</code>"
    footprint = (f'<p id="large-history-profile" data-profile="{profile[0]}"><strong>{profile[1]}:</strong> '
                 f'до {object_cap} уникальных объектов и {history_cap} МиБ данных, достижимых из {roots}.</p>')
    tags = ctx.get("large_tags_enabled") is True
    refs = ("До 16 веток; при обычном клонировании открывается <code>main</code>. "
            if multibranch else "Только ветка <code>main</code>. ")
    if tags:
        refs += ("Доступны неизменяемые лёгкие теги. Аннотированные теги, "
                 "удаление веток и принудительная отправка недоступны.")
    elif multibranch:
        refs += "Теги, удаление веток и принудительная отправка недоступны."
    else:
        refs = "Только <code>main</code>. Теги и другие ветки не принимаются."
    attachments = ""
    pulls = ("Запросы на слияние поддерживают только fast-forward, без создания нового коммита."
             if ctx.get("large_pr_enabled") is True else "Запросы на слияние недоступны.")
    if ctx.get("large_downloads_enabled") is True:
        gaps = pulls
        attachments = ('<p id="stream-attachment-limits">Файл до 32 МиБ. ZIP без истории: '
                       'до 56 МиБ содержимого, 64 МиБ на архив, 1024 файла и 2048 записей с папками. '
                       'Указатели Git LFS остаются указателями.</p>')
    else:
        gaps = (pulls + " ZIP и скачивание отдельных файлов из браузера недоступны."
                if ctx.get("large_pr_enabled") is True
                else "Запросы на слияние, ZIP и скачивание отдельных файлов из браузера недоступны.")
    return f'''<section class="panel pull-section" aria-labelledby="stream-limits-title">
      <header class="panel-header"><h2 id="stream-limits-title">Границы пилота</h2></header>
      <div class="git-import-body">
        <p id="stream-incoming-limits" data-objects="{incoming_objects}">До 32 МиБ на один файл, до 40 МиБ {pack_limit}.
          На один push не более {incoming_objects} объектов и 48 МиБ распакованных данных.</p>
        {footprint}
        <p id="stream-delta-status" data-mode="{mode}">{delta}</p>
        {transfer}{attachments}
        <p>{refs} {gaps}</p>
      </div>
    </section>'''


def _valid_oid(oid):
    return isinstance(oid, str) and _OID.fullmatch(oid) is not None and oid != "0" * 40


def _branch_state(ctx):
    if ctx.get("large_branches_enabled") is not True:
        return "", {}
    heads = ctx.get("branch_heads")
    branch = ctx.get("branch", "main")
    if (not good_branch(branch) or not isinstance(heads, dict) or len(heads) > _MAX_BRANCHES
            or any(not good_branch(name) or not _valid_oid(oid) for name, oid in heads.items())
            or (heads and ("main" not in heads or branch not in heads))
            or (not heads and branch != "main")
            or ("tip" in ctx and heads.get(branch) != ctx["tip"])):
        return None, {}
    return branch, heads


def _branch_tools(ctx):
    branch = ctx.get("_branch_name")
    heads = ctx.get("_branch_heads", {})
    if not branch or branch not in heads:
        return ""
    slug, tip = ctx["slug"], heads[branch]
    choices = []
    for name in sorted(heads, key=lambda value: (value != "main", value.casefold(), value)):
        href = _e(_browse_url(slug, heads[name], "tree", branch=name))
        state = ' aria-current="true"' if name == branch else ""
        choices.append(f'<li><a class="file-row" href="{href}"{state}>{_icon("branch")}'
                       f'<span class="file-name">{_e(name)}</span>'
                       f'<span class="row-arrow">{_icon("chevron")}</span></a></li>')
    picker = f'''<details class="repo-disclosure" id="large-branch-picker">
      <summary>{_icon("branch")}<span>Ветка:</span>
        <span class="branch-current long"><code>{_e(branch)}</code></span>{_icon("down")}</summary>
      <div class="branch-details">
        <nav aria-label="Ветки репозитория"><ul class="file-list">{"".join(choices)}</ul></nav>
      </div>
    </details>'''
    control = ""
    if ctx.get("permission") in ("owner", "contributor"):
        if len(heads) >= _MAX_BRANCHES:
            control = '<p class="panel-note">Достигнут лимит в 16 веток.</p>'
        else:
            control = f'''<details class="repo-disclosure branch-create" id="large-branch-create">
              <summary>{_icon("plus")}<span>Новая ветка</span>{_icon("down")}</summary>
              <div class="branch-details">
                <p id="large-branch-source-note" class="record-meta">Новая ветка начнётся с показанного коммита
                  ветки <code>{_e(branch)}</code>: <code>{_e(tip[:12])}</code>.</p>
                <form id="large-branch-form" class="inline-create" method="post" action="/large/branches"
                      aria-describedby="large-branch-source-note">
                  {_csrf(ctx)}
                  <input type="hidden" name="slug" value="{_e(slug)}">
                  <input type="hidden" name="source" value="{_e(branch)}">
                  <input type="hidden" name="tip" value="{_e(tip)}">
                  <label>Имя ветки<input name="name" required maxlength="192"
                    pattern="(?!HEAD$)[A-Za-z0-9](?:[A-Za-z0-9_]|-){{0,63}}(?:/[A-Za-z0-9](?:[A-Za-z0-9_]|-){{0,63}}){{0,7}}"
                    aria-describedby="large-branch-name-hint" placeholder="feature/setup"
                    autocapitalize="none" spellcheck="false"></label>
                  <button type="submit" class="button button-primary">Создать ветку</button>
                </form>
                <p id="large-branch-name-hint">До 8 частей через «/». Каждую начните с латинской буквы
                  или цифры. Допустимы дефис и подчёркивание. До 64 знаков в части и 192 всего.</p>
              </div>
            </details>'''
    return '<div class="repo-actions">' + picker + control + '</div>'


def _parts(value):
    """Path comes from the guarded reader; independently bound generated hrefs."""
    if not isinstance(value, (tuple, list)) or len(value) > _DEPTH:
        return None
    if any(not isinstance(part, str) or not 1 <= len(part) <= 255
           or part.casefold() in (".", "..", ".git") or "/" in part or "\\" in part
           or any(category(char) in ("Cc", "Cf", "Cs") for char in part) for part in value):
        return None
    try:
        if any(len(part.encode("utf-8")) > 255 for part in value):
            return None
        if len("/".join(value).encode("utf-8")) > _PATH_BYTES:
            return None
    except UnicodeEncodeError:
        return None
    return tuple(value)


def _browse_url(slug, tip, section, path=(), *, branch=""):
    query = [("branch", branch)] if branch else []
    query.extend((("view", section), ("tip", tip)))
    if path:
        query.append(("path", "/".join(path)))
    return _repo_section_url(slug, "code") + "/large?" + urlencode(query)


def _browse_breadcrumbs(slug, tip, path, branch):
    root = ('<a href="' + _e(_browse_url(slug, tip, "tree", branch=branch)) + '">Корень</a>'
            if path else '<span aria-current="page">Корень</span>')
    rows = [f'<li>{root}</li>']
    for i, part in enumerate(path):
        crumb = (f'<span aria-current="page">{_e(part)}</span>' if i == len(path) - 1 else
                 f'<a href="{_e(_browse_url(slug, tip, "tree", path[:i + 1], branch=branch))}">{_e(part)}</a>')
        rows.append(f'<li>{_icon("chevron")}{crumb}</li>')
    return ('<nav class="breadcrumbs" id="large-breadcrumbs" aria-label="Путь в репозитории"><ol>'
            + "".join(rows) + '</ol></nav>')


def _browse_head(slug, tip, section, branch):
    if section == "history":
        href, caption, icon, key = _browse_url(slug, tip, "tree", branch=branch), "К файлам", "folder", "large-code-link"
    else:
        href, caption, icon, key = (_browse_url(slug, tip, "history", branch=branch),
                                   "История коммитов", "commit", "large-history-link")
    link = (f'<a class="button button-neutral" id="{key}" href="{_e(href)}">'
            f'{_icon(icon)}{caption}</a>')
    return link


def _browse_pin(tip, branch):
    return (f'<p class="panel-note record-meta">Снимок <code id="large-snapshot-branch">{_e(branch or "main")}</code>: <code id="stream-main-oid" '
            f'title="{_e(tip)}">{_e(tip[:12])}</code></p>')



def _download_actions(ctx, tip, section, path, branch, browse):
    if ctx.get("large_downloads_enabled") is not True:
        return ""
    endpoint = _repo_section_url(ctx["slug"], "code") + "/large/"
    pin = [("branch", branch or "main"), ("tip", tip)]
    zip_url = _e(endpoint + "archive.zip?" + urlencode(pin))
    zip_link = (f'<a class="button button-neutral" id="large-archive-link" aria-describedby="large-archive-note" '
                f'href="{zip_url}">{_icon("archive")}Скачать ZIP</a>')
    file_link = ""
    if section == "file" and path and browse.get("kind") in ("text", "binary", "large"):
        file_url = _e(endpoint + "raw?" + urlencode((*pin, ("path", "/".join(path)))))
        file_link = (f'<a class="button button-primary" id="large-raw-link" aria-describedby="large-raw-note" '
                     f'href="{file_url}">{_icon("file")}Скачать файл</a>'
                     '<span id="large-raw-note" class="sr-only">Исходные байты файла из показанного коммита.</span>')
    return f'''<div class="pull-actions" id="large-download-actions" role="group" aria-label="Скачать из репозитория">
      {file_link}{zip_link}
      <p class="record-meta" id="large-archive-note">ZIP всей ветки на показанном коммите, без истории Git.</p>
    </div>'''


def _tree_rows(slug, tip, path, browse, branch):
    entries = browse.get("entries")
    if not isinstance(entries, (list, tuple)):
        return '<p class="panel-note">Список файлов недоступен.</p>'
    omitted = bool(browse.get("entries_truncated") is True or browse.get("entries_omitted") is True
                   or len(entries) > _MAX_ROWS)
    records = []
    for item in entries[:_MAX_ROWS]:
        name = item.get("name") if isinstance(item, dict) else None
        entry_path = _parts((*path, name))
        kind = item.get("kind") if isinstance(item, dict) else None
        if entry_path is None or kind not in ("tree", "blob"):
            omitted = True
            continue
        records.append((kind != "tree", name, entry_path))
    rows = []
    for is_file, name, entry_path in sorted(records, key=lambda row: (row[0], row[1].casefold(), row[1])):
        href = _e(_browse_url(slug, tip, "file" if is_file else "tree", entry_path, branch=branch))
        icon = "file" if is_file else "folder"
        rows.append(f'<li><a class="file-row" href="{href}">{_icon(icon)}'
                    f'<span class="file-name">{_e(name)}</span>'
                    f'<span class="row-arrow">{_icon("chevron")}</span></a></li>')
    warning = '<p class="panel-note">Некоторые записи не показаны. Они доступны в локальной копии.</p>' if omitted else ""
    if not rows:
        return warning if omitted else _empty("folder", "Нет файлов", "Эта папка пуста.")
    return warning + '<ul class="file-list">' + "".join(rows) + '</ul>'


def _bounded_preview(text):
    if not isinstance(text, str):
        return None, False
    # Cap the initial slice too: UTF-8 conversion never allocates for a huge str.
    encoded = text[:_PREVIEW_BYTES].encode("utf-8", errors="replace")
    clipped = len(text) > _PREVIEW_BYTES or len(encoded) > _PREVIEW_BYTES
    return encoded[:_PREVIEW_BYTES].decode("utf-8", errors="ignore"), clipped


def _file_metadata(view):
    size = view.get("size")
    count = (f'<span id="large-file-size">{format(size, ",").replace(",", chr(8239))} байт</span>'
             if type(size) is int and 0 <= size <= 32 * 1024 * 1024 else "")
    type_label = {"text": "Текстовый файл", "binary": "Бинарный файл", "large": "Большой файл"}.get(view.get("kind"))
    label = type_label or "Тип предпросмотра недоступен"
    return f'<p class="panel-note">{label}{" · " + count if count else ""}</p>'


def _file_content(view, *, downloadable=False):
    kind = view.get("kind")
    if kind == "text":
        text, clipped = _bounded_preview(view.get("text"))
        if text == "":
            return '<p class="panel-note">Файл пуст.</p>'
        if text is not None:
            notice = ('<p class="panel-note">Показаны только первые 16 КиБ текста.</p>'
                      if clipped or view.get("preview_truncated") is True else "")
            return notice + ('<pre class="source readme-source" id="large-file-preview" tabindex="0" aria-label="Содержимое файла">'
                             f'<code>{_e(text)}</code></pre>')
    explanation = {
        "binary": "Бинарный файл нельзя прочитать в браузере.",
        "large": "Для браузера доступны только текстовые файлы не больше 16 КиБ.",
    }.get(kind, "Предпросмотр файла недоступен.")
    next_step = (" Скачайте файл или откройте его в локальной копии Git." if downloadable
                 else " Используйте локальную копию Git.")
    return _empty("file", "Без предпросмотра", explanation + next_step)


def _browse_readme(slug, tip, readme, branch):
    if not isinstance(readme, dict):
        return ""
    name = readme.get("name") or readme.get("path")
    if isinstance(name, (tuple, list)) and len(name) == 1:
        name = name[0]
    path = _parts((name,))
    if path is None:
        return ""
    text, clipped = _bounded_preview(readme.get("text"))
    kind = readme.get("kind")
    if kind == "text" and text is not None:
        note = ('<p class="panel-note">Показаны только первые 16 КиБ текста README.</p>'
                if clipped or readme.get("preview_truncated") is True else "")
        body = note + _readme_text(text, name)
    else:
        label = {"binary": "README хранится в бинарном формате.",
                 "large": "README больше 16 КиБ; откройте его в локальной копии.",
                 "too-large": "README больше 16 КиБ; откройте его в локальной копии."}
        body = f'<p class="panel-note">{label.get(kind, "Предпросмотр README недоступен.")}</p>'
    href = _e(_browse_url(slug, tip, "file", path, branch=branch))
    return f'''<section class="panel readme-panel" id="large-readme" aria-labelledby="large-readme-title">
      <header class="panel-header"><h2 id="large-readme-title">{_e(name)}</h2>
      <a href="{href}" class="button button-neutral">{_icon("file")}Открыть файл</a></header>
      {body}
    </section>'''


def _history_rows(browse):
    items = browse.get("commits")
    rows = []
    if isinstance(items, (list, tuple)):
        for item in items[:_MAX_HISTORY]:
            if isinstance(item, dict) and _valid_oid(item.get("oid")):
                subject = item.get("subject")
                rows.append(dict(oid=item["oid"], subject=subject[:1024] if isinstance(subject, str) else ""))
    if not rows:
        return '<p class="panel-note">История этого снимка недоступна.</p>'
    omitted = len(items) != len(rows) or browse.get("commits_truncated") is True or browse.get("history_truncated") is True
    label = "Показана часть истории по первому родителю." if omitted else "Коммиты по первому родителю."
    return '<p class="history-note">' + label + '</p>' + _commits(rows)


def _explorer(ctx, browse):
    slug = ctx["slug"]
    if isinstance(browse, dict):
        tip, section = browse.get("tip"), browse.get("section")
        path = _parts(browse.get("path", ()))
    else:
        tip, section, path = None, None, None
    branch = ctx.get("_branch_name")
    heads = ctx.get("_branch_heads", {})
    if (branch is None or (branch and (heads.get(branch) != tip or (isinstance(browse, dict) and browse.get("branch", branch) != branch)))
            or not _valid_oid(tip) or ("tip" in ctx and ctx["tip"] != tip) or path is None
            or section not in ("tree", "file", "history")
            or (section == "history" and path) or (section == "file" and not path)):
        href = _e(_repo_section_url(slug, "code"))
        return f'''<section class="panel" aria-labelledby="large-invalid-title">
          <header class="panel-header"><h2 id="large-invalid-title">Снимок недоступен</h2></header>
          <div class="git-import-body"><a class="button button-neutral" href="{href}">Открыть текущую ветку</a></div>
        </section>'''
    header_action = _browse_head(slug, tip, section, branch)
    pin = _browse_pin(tip, branch)
    downloads = _download_actions(ctx, tip, section, path, branch, browse)
    if section == "history":
        primary = f'''<section class="panel" id="large-history" aria-labelledby="large-history-title">
          <header class="panel-header"><h2 id="large-history-title">История коммитов</h2>{header_action}</header>
          {pin}{downloads}{_history_rows(browse)}
        </section>'''
    else:
        index = section == "tree"
        key, title = ("large-tree", "Файлы") if index else ("large-file", "Файл")
        if index:
            content = _tree_rows(slug, tip, path, browse, branch)
        else:
            downloadable = bool(downloads and browse.get("kind") in ("text", "binary", "large"))
            content = _file_metadata(browse) + _file_content(browse, downloadable=downloadable)
        primary = f'''<section class="panel" id="{key}" aria-labelledby="{key}-title">
          <header class="panel-header"><h2 id="{key}-title">{title}</h2>{header_action}</header>
          {pin}{downloads}{_browse_breadcrumbs(slug, tip, path, branch)}{content}
        </section>'''
        if index and not path:
            primary += _browse_readme(slug, tip, browse.get("readme"), branch)
    return f'''<div class="repo-workspace">
      <div class="repo-file-column">{primary}</div>
      <div class="repo-history-column">{_git({**ctx, "tip": tip}, sidebar=True)}{_limits(ctx)}</div>
    </div>'''

def render_repo(context):
    """Full Code page. HTTP authorization and a trusted main-tip read are external."""
    ctx = dict(context)
    if ctx.get("permission") not in _ALLOWED or not good_slug(ctx.get("slug")):
        return repo_document(ctx, "Репозиторий", "Репозиторий",
                             _error("Репозиторий недоступен."))
    ctx["_branch_name"], ctx["_branch_heads"] = _branch_state(ctx)
    browse = ctx.get("browse")
    if ctx["_branch_name"] is None:
        content = _explorer(ctx, browse)
    elif browse is None:
        # Compatible with the 0.14 empty page/context. There is no tree or
        # history link until the read-side supplies an actual pinned snapshot.
        content = _main(ctx) + _git(ctx) + _limits(ctx)
    elif (isinstance(browse, dict) and browse.get("section") == "tree"
          and browse.get("tip") is None and _parts(browse.get("path")) == ()
          and ("tip" not in ctx or ctx.get("tip") is None)):
        content = _main({**ctx, "tip": None}) + _git({**ctx, "tip": None}) + _limits(ctx)
    else:
        content = _explorer(ctx, browse)
    return repo_document(ctx, "Репозиторий", ctx["slug"], _heading(ctx) + content)


def _history_settings(ctx):
    """Owner-only status/consent for a persistent, optional Large Git profile."""
    if ctx.get("large_mode_enabled") is not True:
        return ""
    available = ctx.get("large_history_available") is True
    extended = ctx.get("large_history_extended") is True
    if not extended and ctx.get("large_tags_active") is True and ctx.get("large_tags_enabled") is not True:
        return ""  # A paused tag profile also blocks history activation.
    if extended:
        if available:
            state = "extended"
            incoming_objects = _incoming_object_cap(ctx)
            body = f'''<p id="large-history-status">Расширенная история включена: до 512 достижимых объектов,
              192 МиБ истории и 196 МиБ исходящего Git-пакета. Вернуть стандартный профиль в Forge нельзя.</p>
              <p id="large-history-incoming-limit" data-objects="{incoming_objects}">
                До {incoming_objects} объектов во входящем пакете за один push.</p>'''
        else:
            state = "paused"
            body = '''<p id="large-history-status">Профиль сохранён, но поддержка расширенной истории
              на этом сервере выключена. Данные не удалены.</p>
              <p>Чтобы снова открыть код и операции Git, запустите совместимую версию Forge
              с <code>RV_HISTORY020=1</code> или параметром <code>--history-large</code>.
              Для этого также должна быть включена поддержка веток Large Git.</p>'''
    elif available:
        state = "standard"
        change = ("После включения профиля входящий пакет сможет содержать до 512 объектов за один push. "
                  "Лимиты в байтах для входящего пакета, файла и ZIP не меняются."
                  if ctx.get("import_512_enabled") is True
                  else "Ограничения на один push, файл и ZIP не меняются.")
        body = f'''<p id="large-history-status">Сейчас действует стандартный профиль:
          до 128 достижимых объектов и 56 МиБ истории.</p>
          <p id="large-history-incoming-limit" data-objects="128">
            До 128 объектов во входящем пакете за один push.</p>
          <p>Расширенный профиль поднимает предел истории до 512 объектов и 192 МиБ.
          Исходящий Git-пакет может достигать 196 МиБ. {change}</p>
          <p id="large-history-warning">Старые версии Forge не смогут обслуживать репозиторий
          после включения профиля. Выключить профиль в веб-интерфейсе нельзя.</p>
          <form id="large-history-form" method="post" action="/large/history/enable"
                aria-describedby="large-history-warning">
            {_csrf(ctx)}
            <input type="hidden" name="slug" value="{_e(ctx["slug"])}">
            <label class="role-form"><input type="checkbox" name="confirm" value="extended" required>
              <span>Я понимаю, что старые версии Forge не смогут обслуживать этот репозиторий</span></label>
            <div class="repo-actions"><button class="button button-primary" type="submit">
              Включить расширенную историю</button></div>
          </form>'''
    else:
        return ""
    return f'''<section class="panel access-panel" id="large-history-settings" data-profile="{state}"
      aria-labelledby="large-history-settings-title">
      <header class="panel-header"><h2 id="large-history-settings-title">Профиль истории Large Git</h2></header>
      <div class="git-import-body">{body}</div>
    </section>'''


def _tags_list(ctx):
    """Render only listed release tags; no OID browsing or web mutation."""
    source = ctx.get("tags")
    if not isinstance(source, (list, tuple)):
        return '<p class="panel-note">Не удалось получить список тегов.</p>', None, False
    rows = []
    known = set()
    for item in source[:128]:  # defensive template bound; the server owns the actual quota
        name, oid = (item.get("name"), item.get("oid")) if isinstance(item, dict) else (None, None)
        if (not isinstance(name, str) or not name or len(name) > 255 or name in known
                or any(category(char) in ("Cc", "Cf", "Cs") for char in name) or not _valid_oid(oid)):
            continue
        known.add(name)
        rows.append((name, oid))
    partial = len(rows) != len(source)
    hint = '<p class="panel-note">Некоторые теги не показаны.</p>' if partial else ""
    if not rows:
        return (hint if partial else _empty("tag", "Тегов пока нет", "Опубликованные теги появятся здесь."),
                None if partial else 0, False)
    listing = []
    for name, oid in sorted(rows, key=lambda row: (row[0].casefold(), row[0])):
        listing.append(f'<li>{_icon("tag")}<code>{_e(name)}</code>'
                       f'<code class="tag-oid" title="{_e(oid)}">{_e(oid[:12])}</code></li>')
    return (hint + '<ul class="tag-list" aria-label="Опубликованные теги">' + "".join(listing) + '</ul>',
            None if partial else len(rows), True)


def _tag_publish_help(ctx, has_tags):
    if ctx.get("permission") not in ("owner", "contributor"):
        return ""
    # Missing branch inventory is not proof of an unborn repo. In that case
    # show conditional Git help, never a fake branch or a contradictory tip.
    if "branch_heads" in ctx and isinstance(ctx["branch_heads"], dict):
        available = any(good_branch(name) and _valid_oid(oid) for name, oid in ctx["branch_heads"].items())
    elif "branches" in ctx and isinstance(ctx["branches"], (list, tuple)):
        available = any(good_branch(name) for name in ctx["branches"])
    else:
        available = True
    if not has_tags and not available:
        return '''<section class="panel pull-section" aria-labelledby="large-tag-help-title">
          <header class="panel-header"><h2 id="large-tag-help-title">Публикация через Git</h2></header>
          <p class="panel-note">Сначала отправьте коммит в <code>main</code>. Тегу нужна существующая ветка.</p>
        </section>'''
    return '''<section class="panel pull-section" aria-labelledby="large-tag-help-title">
      <header class="panel-header"><h2 id="large-tag-help-title">Публикация через Git</h2></header>
      <div class="git-import-body">
        <p>Если <code>origin</code> указывает на этот репозиторий, создайте лёгкий тег на коммите
          из уже отправленной истории ветки. Для её вершины укажите имя ветки, например <code>main</code>.
          Если репозиторий пуст, сначала отправьте коммит в <code>main</code>.</p>
        <pre class="git-import-commands readme-source" tabindex="0" aria-label="Команды публикации тега"><code>git tag v1.0 main
git push origin refs/tags/v1.0</code></pre>
        <p><code>v1.0</code> — пример имени. Если оно занято, выберите свободное и замените его в обеих
          командах. Опубликованный тег нельзя переместить или удалить. Аннотированные теги не поддерживаются.</p>
      </div>
    </section>'''


def render_tags(context):
    """Full Large Git tag listing using an authorized, already validated inventory."""
    ctx = dict(context)
    if (ctx.get("large_mode_enabled") is not True or ctx.get("large_tags_enabled") is not True
            or ctx.get("permission") not in _ALLOWED or not good_slug(ctx.get("slug"))):
        return repo_document(ctx, "Теги", "Теги", _error("Теги недоступны."))
    listing, count, has_tags = _tags_list(ctx)
    badge = f'<span class="count">{count}</span>' if count is not None else ""
    heading = repo_header(ctx, "large_tags", "Теги",
                          subtitle="Лёгкие теги отмечают коммиты. Опубликованные теги неизменяемы.")
    content = f'''<section class="panel" id="large-tags-list" aria-labelledby="large-tags-list-title">
      <header class="panel-header"><h2 id="large-tags-list-title">Теги репозитория</h2>{badge}</header>
      {listing}
    </section>'''
    return repo_document(ctx, "Теги", "Теги", heading + content + _tag_publish_help(ctx, has_tags))


def _tag_settings(ctx):
    if ctx.get("large_mode_enabled") is not True:
        return ""
    capable = ctx.get("large_tags_available") is True
    marked = ctx.get("large_tags_active") is True
    enabled = ctx.get("large_tags_enabled") is True
    if enabled:
        state = "enabled"
        href = _e(_repo_section_url(ctx["slug"], "large_tags"))
        body = f'''<p id="large-tags-status">Лёгкие теги включены для этого репозитория.
          Опубликованные теги неизменяемы. Вернуть прежний профиль в Forge нельзя.</p>
          <div class="repo-actions"><a class="button button-neutral" href="{href}">{_icon("tag")}Открыть теги</a></div>'''
    elif marked:
        state = "paused"
        body = '''<p id="large-tags-status">Профиль сохранён, но поддержка тегов на сервере выключена.
          Данные и теги не удалены.</p>
          <p>Для восстановления запустите совместимую версию Forge с <code>RV_LARGETAGS022=1</code>
          и включённой поддержкой веток Large Git.</p>'''
    elif capable:
        state = "available"
        body = f'''<p id="large-tags-status">Публиковать лёгкие теги можно будет через обычный Git.
          Перемещать и удалять отправленные теги, а также создавать аннотированные теги нельзя.</p>
          <p id="large-tags-warning">Старые версии Forge не смогут обслуживать репозиторий
          после включения. Выключить профиль в веб-интерфейсе нельзя.</p>
          <form id="large-tags-enable-form" method="post" action="/large/tags/enable"
                aria-describedby="large-tags-warning">
            {_csrf(ctx)}
            <input type="hidden" name="slug" value="{_e(ctx["slug"])}">
            <label class="role-form"><input type="checkbox" name="confirm" value="tags" required>
              <span>Я понимаю, что старые версии Forge не смогут обслуживать этот репозиторий</span></label>
            <div class="repo-actions"><button type="submit" class="button button-primary">Включить лёгкие теги</button></div>
          </form>'''
    else:
        return ""
    return f'''<section class="panel access-panel" id="large-tags-settings" data-state="{state}"
      aria-labelledby="large-tags-settings-title">
      <header class="panel-header"><h2 id="large-tags-settings-title">Лёгкие теги Large Git</h2></header>
      <div class="git-import-body">{body}</div>
    </section>'''


def settings_panel(ctx):
    """Append to existing Settings after calculating guarded eligibility."""
    if not _repo_can_admin(ctx) or not good_slug(ctx.get("slug")):
        return ""
    if ctx.get("large_mode_enabled") is True:
        body = '''<p>Режим включён. Стандартный режим для этого репозитория
          нельзя вернуть из Forge.</p>'''
    elif ctx.get("large_mode_eligible") is True:
        refs = ("Первый push создаёт <code>main</code>, затем можно создать другие ветки."
                if ctx.get("large_branches_enabled") is True else "Доступна одна ветка <code>main</code>.")
        body = f'''<p id="stream-enable-note">Только для пустого репозитория. {refs}
          Запросы на слияние и ZIP недоступны. Вернуть стандартный режим из Forge нельзя.</p>
        <form id="stream-enable-form" method="post" action="/stream/enable" class="repo-actions">
          {_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(ctx["slug"])}">
          <button class="button button-neutral" type="submit"
                  aria-describedby="stream-enable-note">Включить пилотный режим</button>
        </form>'''
    else:
        return ""
    return f'''<section class="panel access-panel" aria-labelledby="stream-mode-title">
      <header class="panel-header"><h2 id="stream-mode-title">Крупные файлы Git без LFS</h2></header>
      <div class="git-import-body">{body}</div>
    </section>''' + _history_settings(ctx) + _tag_settings(ctx)
