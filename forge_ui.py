"""No-script HTML views for the private Forge console."""

import re
from datetime import datetime, timezone
from html import escape
from urllib.parse import quote, urlencode, urlsplit

import forge_i18n as i18n
from forge_ui_i18n_notes import message_copy, section_copy

from forge_auth import good_slug
from forge_readme import MAX_SOURCE_BYTES as _README_LIMIT, render_markdown

_ROLES = {"owner": "Владелец", "writer": "Запись", "reader": "Чтение"}
_ACCESS = {"viewer": "Просмотр", "contributor": "Участник"}
_SCOPES = {"read": "Чтение", "write": "Чтение и запись"}
_PULL_STATES = {"open": "Открыт", "merged": "Слит", "closed": "Закрыт"}
_MERGE_STATES = {
    "ready": ("Готов к слиянию", "Изменения можно перенести без создания отдельного коммита слияния.", "ready"),
    "mergeable3": ("Можно создать коммит слияния", "Ветки разошлись. Forge не нашёл конфликтов при сравнении. Forge создаст коммит с двумя родителями: целевым, затем исходным.", "ready"),
    "conflicted": ("Обнаружены конфликты", "Forge не будет менять целевую ветку автоматически. Проверьте конфликты перед новым запросом.", "blocked"),
    "ambiguous": ("Общий предок неоднозначен", "Есть несколько возможных общих предков. Forge не выбирает одного автоматически.", "blocked"),
    "unrelated": ("Нет общего предка", "У веток нет общей истории, поэтому Forge не выполняет слияние автоматически.", "blocked"),
    "unsupported": ("Автоматическое слияние недоступно", "Для этого запроса Forge не может безопасно подготовить коммит слияния.", "blocked"),
    "stale": ("Сравнение устарело", "Одна из веток изменилась. Проверьте текущие версии веток перед слиянием.", "blocked"),
    "diverged": ("Ветки разошлись", "В целевой ветке есть свои изменения. Перенос без отдельного коммита слияния здесь невозможен.", "blocked"),
    "already_merged": ("Изменения уже в целевой ветке", "Целевая ветка уже содержит исходный коммит. Повторно переносить его не нужно.", "ready"),
    "closed": ("Запрос закрыт", "Из закрытого запроса нельзя выполнить слияние.", "closed"),
    "merged": ("Слияние выполнено", "Изменения перенесены в целевую ветку.", "ready"),
    "unavailable": ("Слияние недоступно", "Не удалось подтвердить, что ветки можно слить.", "closed"),
    "pending": ("Слияние подтверждается", "Пока результат не подтверждён, запрос нельзя изменить.", "blocked"),
    "blocked": ("Результат слияния не подтверждён", "Проверьте целевую ветку. Повторное слияние из этого запроса недоступно.", "blocked"),
}
_CONFLICT_REASONS = {
    "overlap": "Пересекающиеся правки",
    "binary": "Изменения бинарного файла",
    "mode": "Несовместимые режимы файла",
    "add-add": "Файл добавлен по-разному",
    "modify-delete": "Файл изменён в одной ветке и удалён в другой",
    "file-directory": "По одному пути находятся файл и папка",
    "too-large": "Файл слишком большой для автоматического слияния",
    "unsafe-path": "Путь нельзя безопасно обработать",
    "attributes": "Могут действовать отдельные правила слияния файла",
}
_MAX_CONFLICTS_SHOWN = 32
_CHANGE_STATES = {
    "added": ("Добавлен", "added"), "modified": ("Изменён", "modified"), "deleted": ("Удалён", "deleted"),
}
_OID = re.compile(r"[0-9a-f]{40}")
# Small, non-extension canonical Git LFS v1 pointers. Zero bytes are
# represented by the empty blob, not a three-line pointer.
_LFS_POINTER = re.compile(
    r"version https://git-lfs\.github\.com/spec/v1\n"
    r"oid sha256:([0-9a-f]{64})\n"
    r"size ([1-9][0-9]{0,18})\n",
    re.ASCII,
)
_MAX_LFS_POINTER_SIZE = (1 << 63) - 1
# Only a credential-free, shell-safe clone URL from the current repo may be
# interpolated into the copyable Git command. IPv6 literals are quoted.
_IMPORT_URL = re.compile(
    r"https://(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?"
    r"/git/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.git",
    re.ASCII,
)
_PR_TITLE_LIMIT = 120
_PR_DESCRIPTION_LIMIT = 1000
_PR_COMMENT_LIMIT = 1000
_ICONS = {
    "repo": '<rect x="4" y="3" width="15" height="17" rx="2"/><path d="M7 16h12M8 7h6"/>',
    "users": '<path d="M3 20v-2a4 4 0 0 1 4-4h5a4 4 0 0 1 4 4v2m1-6a4 4 0 0 1 4 4v2"/><circle cx="9.5" cy="7" r="3"/><path d="M16 4a3 3 0 0 1 0 6"/>',
    "logout": '<path d="M12 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h7m3-5 4-4-4-4m-6 4h10"/>',
    "arrow": '<path d="M5 12h14m-5-5 5 5-5 5"/>',
    "chevron": '<path d="m9 6 6 6-6 6"/>',
    "down": '<path d="m6 9 6 6 6-6"/>',
    "branch": '<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="5" r="2"/><path d="M6 7v10m12-10v1a5 5 0 0 1-5 5H6"/>',
    "commit": '<circle cx="12" cy="12" r="3"/><path d="M3 12h6m6 0h6"/>',
    "folder": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "file": '<path d="M6 3h7l5 5v13H6zM13 3v5h5m-9 5h6m-6 4h6"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "search": '<circle cx="10.5" cy="10.5" r="5.75"/><path d="m15 15 4.5 4.5"/>',
    "lock": '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/>',
    "tag": '<path d="M3 4h8l10 10-7 7L4 11z"/><circle cx="8" cy="8" r="1"/>',
    "archive": '<path d="M4 8h16v12H4zM3 4h18v4H3zM9 12h6"/>',
    "key": '<circle cx="7.5" cy="14.5" r="3.5"/><path d="m10 12 7-7h4v4l-2 2h-3v3h-3l-1 1"/>',
    "issue": '<circle cx="12" cy="12" r="8"/><path d="M12 8v4m0 4h.01"/>',
    "settings": '<path d="M4 6h16M4 12h16M4 18h16"/><circle cx="9" cy="6" r="2" fill="var(--paper)"/><circle cx="15" cy="12" r="2" fill="var(--paper)"/><circle cx="10" cy="18" r="2" fill="var(--paper)"/>',
    "pull": '<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="19" r="2"/><path d="M6 7v10m12 0V9a4 4 0 0 0-4-4h-3m3-3-3 3 3 3"/>',
    "comment": '<path d="M5 4h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9l-5 3v-3a2 2 0 0 1-1-2V6a2 2 0 0 1 2-2zM7 9h10M7 13h7"/>',
    "menu": '<path d="M4 6h16M4 12h16M4 18h16"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8h.01"/>',
}
_MARK = ('<svg class="brand-mark" width="36" height="36" viewBox="0 0 36 36" aria-hidden="true">'
         '<rect width="36" height="36" rx="9" fill="currentColor"/><path d="M11 25V11h6.3a4 4 0 0 1 0 8H11m6.3 0 7 6"'
         ' fill="none" stroke="var(--mark-ink)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>'
         '<circle cx="25" cy="11" r="2" fill="var(--mark-dot)"/></svg>')


def _e(value):
    return escape(str(value), quote=True)


def _tr(key, **values):
    """Translate text and escape the final output, including all substitutions."""
    return _e(i18n.translate(key, **values))


def _locale_attr():
    return f' lang="{i18n.locale()}"' if i18n.enabled() else ""


def _language_picker(ctx):
    if not i18n.enabled():
        return ""
    names = {"en": "English", "ru": "Русский"}
    active = i18n.locale()
    options = "".join(
        f'<option value="{tag}" lang="{tag}"{" selected" if active == tag else ""}>{name}</option>'
        for tag, name in names.items())
    csrf = _csrf(ctx) if ctx.get("username") and ctx.get("csrf") else ""
    return f'''<form class="language-picker" method="post" action="/locale">
      {csrf}<input type="hidden" name="return_to" value="{_e(i18n.return_to())}">
      <label>{_tr("chrome.language")}<select name="locale">{options}</select></label>
      <button type="submit" class="button button-neutral" aria-label="{_tr("chrome.apply_language")}">{_tr("chrome.apply")}</button>
    </form>'''


def _icon(name):
    return ('<svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none"'
            ' stroke="currentColor" stroke-width="1.7" stroke-linecap="round"'
            ' stroke-linejoin="round" aria-hidden="true">' + _ICONS[name] + '</svg>')


def _repo_url(slug, *, branch="", path=""):
    query = [(key, str(val)) for key, val in (("branch", branch), ("path", path)) if val]
    return "/r/" + quote(str(slug), safe="") + (("?" + urlencode(query)) if query else "")


def _role(role):
    return _tr({"owner": "chrome.role_owner", "writer": "chrome.role_writer", "reader": "chrome.role_reader"}.get(role, "chrome.role_unknown"))


def _brand():
    return f'<a class="brand" href="/">{_MARK}<span>RattleVCS <strong>Forge</strong></span></a>'


def _csrf(ctx):
    return f'<input type="hidden" name="csrf" value="{_e(ctx.get("csrf", ""))}">'


def _notice(message):
    if not message:
        return ""
    copy, fallback = message_copy(message)
    language = ' lang="ru"' if fallback else ""
    return f'<p class="notice" role="status"{language}>{_icon("info")}<span>{_e(copy)}</span></p>'


def _document(title, body):
    return f"""<!doctype html>
<html lang="{i18n.locale()}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{_e(title)} | RattleVCS Forge</title>
<link rel="stylesheet" href="/assets/forge.css">
</head>
<body>
<a class="skip" href="#content">{_tr("chrome.skip")}</a>
{body}
</body>
</html>"""


def _nav(active, ctx):
    links = [("repos", "/", "repo", "nav.repos"), ("tokens", "/tokens", "key", "nav.tokens")]
    if ctx.get("role") == "owner":
        links.append(("settings", "/settings", "users", "nav.access"))
    out = [f'<nav class="navigation" aria-label="{_tr("chrome.nav")}">']
    for page, href, icon, label in links:
        current = ' aria-current="location"' if page == active == "repos" and ctx.get("_in_repo") else (
            ' aria-current="page"' if page == active else "")
        out.append(f'<a href="{href}"{current}>{_icon(icon)}<span>{_tr(label)}</span></a>')
    out.append("</nav>")
    return "".join(out)


def _signout(ctx):
    return (f'<form method="post" action="/logout">{_csrf(ctx)}'
            f'<button type="submit" class="button button-quiet" aria-label="{_tr("chrome.signout_label")}">{_icon("logout")}<span>{_tr("chrome.signout")}</span></button></form>')


def _global_search(query):
    return f'''<form class="global-search" role="search" method="get" action="/">
      <label class="sr-only" for="global-q">{_tr("chrome.global_search")}</label>
      <input id="global-q" type="search" name="q" value="{_e(query or "")}" placeholder="{_tr("chrome.global_search")}"
        maxlength="64" autocapitalize="none" spellcheck="false">
      <button class="button button-neutral" type="submit">{_icon("search")}{_tr("chrome.find")}</button>
    </form>'''


def _shell(active, section, body, ctx):
    username = str(ctx.get("username") or "")
    person = (
        f'<div class="account"><div class="avatar" aria-hidden="true">{_e(username[:1].upper() or "·")}</div>'
        f'<div class="identity"><span class="account-name">{_e(username)}</span>'
        f'<span class="account-role">{_role(ctx.get("role"))}</span></div></div>'
    )
    nav, logout, picker = _nav(active, ctx), _signout(ctx), _language_picker(ctx)
    mobile_picker = f'<div class="mobile-language">{picker}</div>' if picker else ""
    if i18n.locale() == "en" and ctx.get("_ui_localized") is not True:
        # This notice and the translated chrome stay in the chosen language.
        # Don't route it through the legacy-message helper (which marks RU).
        fallback = (f'<p class="notice" role="status" data-ui-partial>{_icon("info")}'
                    f'<span>{_tr("chrome.partial")}</span></p>')
        body = fallback + '<div class="language-fallback" lang="ru">' + body + '</div>'
    surface = " repo-content" if ctx.get("_in_repo") else ""
    return f"""<div class="layout">
<aside class="sidebar">
  <div class="side-brand">{_brand()}</div>
  {nav}
  <div class="side-bottom">{person}{picker}{logout}</div>
</aside>
<header class="mobile">
  <div class="mobile-head">{_brand()}</div>
  <details class="mobile-menu"><summary>{_icon("menu")}<span>{_tr("chrome.menu")}</span></summary>
    <div class="mobile-content">{nav}{mobile_picker}<div class="mobile-account">{person}{logout}</div></div>
  </details>
</header>
<div class="workbench">
  <div class="topbar"><div class="topbar-trail">{_e(section_copy(section))}</div>
    {_global_search(ctx.get("q"))}
  </div>
  <main class="content{surface}" id="content" tabindex="-1">
    {_notice(ctx.get("message"))}
    {body}
  </main>
</div>
</div>"""


def _login(ctx):
    return f'''<div class="auth">
<section class="auth-reel" aria-label="RattleVCS Forge">
  {_brand()}
  <div class="reel-content">
    <svg class="reel-graph" viewBox="0 0 420 184" fill="none" aria-hidden="true">
      <path d="M20 124h380M20 60h380" class="graph-guide"/>
      <path d="M40 124h340M144 124c54 0 56-64 110-64h80" class="graph-line"/>
      <path d="M254 60h80" class="graph-tip"/>
      <circle cx="40" cy="124" r="8" class="graph-node"/>
      <circle cx="144" cy="124" r="8" class="graph-node"/>
      <circle cx="254" cy="124" r="8" class="graph-node"/>
      <circle cx="380" cy="124" r="8" class="graph-node"/>
      <circle cx="334" cy="60" r="8" class="graph-node-bright"/>
    </svg>
    <p class="reel-title">{_tr("login.tagline") if i18n.enabled() else "Код под вашим<br>контролем"}</p>
    <p class="reel-note">{_icon("lock")}<span>{_tr("login.private")}</span></p>
  </div>
</section>
<main id="content" class="auth-content" tabindex="-1">
  <div class="auth-card">
    <div class="auth-mobile-brand">{_brand()}</div>
    <h1>{_tr("login.heading")}</h1>
    <p class="lede">{_tr("login.lede")}</p>
    {_notice(ctx.get("message"))}
    <form class="stack" action="/login" method="post">
      <label>{_tr("login.username")}<input name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>
      <label>{_tr("login.password")}<input name="password" type="password" autocomplete="current-password" required></label>
      <button class="button button-primary" type="submit">{_tr("login.submit")}{_icon("arrow")}</button>
    </form>
    {_language_picker(ctx)}
  </div>
</main>
</div>'''


def _empty(icon, title, description):
    return (f'<div class="empty"><span class="empty-icon">{_icon(icon)}</span>'
            f'<strong>{_e(title)}</strong><p>{_e(description)}</p></div>')


def _repos(ctx):
    rows = []
    query = ctx.get("q") or ""
    for slug in ctx.get("repos") or []:
        rows.append(f'<li><a class="repo-row" href="{_e(_repo_url(slug))}">'
                    f'<span class="repo-icon">{_icon("repo")}</span><span class="repo-name">{_e(slug)}</span>'
                    f'<span class="row-arrow">{_icon("chevron")}</span></a></li>')
    owner = ctx.get("role") == "owner"
    if rows:
        listing = '<ul class="repo-list">' + "".join(rows) + '</ul>'
    elif query:
        listing = _empty("search", i18n.translate("repos.empty_search"), i18n.translate("repos.empty_search_hint"))
    else:
        listing = _empty("repo", i18n.translate("repos.empty"),
                         i18n.translate("repos.empty_owner_hint") if owner else
                         i18n.translate("repos.empty_reader_hint"))
    create = f'''<section class="panel create" aria-labelledby="create-title">
      <div class="create-copy"><h2 id="create-title">{_tr("repos.new")}</h2>
      <p>{_tr("repos.create_lede")}</p></div>
      <form class="inline-create" action="/repos" method="post">
        {_csrf(ctx)}
        <label><span>{_tr("repos.create_name")}</span><input name="slug" required maxlength="63"
          pattern="[a-z0-9](?:(?:[a-z0-9]|-){{0,61}}[a-z0-9])?" title="{_tr("repos.create_tip")}"
          autocapitalize="none" spellcheck="false"></label>
        <button type="submit" class="button button-primary">{_icon("plus")}{_tr("repos.create")}</button>
      </form>
    </section>''' if owner else ""
    results = (f'<div class="search-result-note"><p>{_tr("repos.query")}: <strong>{_e(query)}</strong></p>'
               f'<a href="/">{_tr("repos.reset")}</a></div>' if query else "")
    heading = i18n.translate("repos.results") if query else i18n.translate("repos.available")
    return f'''<header class="page-heading"><h1>{_tr("nav.repos")}</h1>
      <p class="lede">{_tr("repos.lede")}</p></header>
      <section class="panel" aria-labelledby="repos-title">
        <header class="panel-header"><h2 id="repos-title">{_e(heading)}</h2><span class="count">{len(rows)}</span></header>
        {results}{listing}
      </section>
      {create}'''


def _part_breadcrumbs(slug, branch, path):
    parts = str(path).split("/") if path else []
    root = '<span aria-current="page">Корень</span>' if not parts else (
        f'<a href="{_e(_repo_url(slug, branch=branch))}">Корень</a>')
    result = [f'<li>{root}</li>']
    for index, part in enumerate(parts):
        if index == len(parts) - 1:
            crumb = f'<span aria-current="page">{_e(part)}</span>'
        else:
            href = _e(_repo_url(slug, branch=branch, path="/".join(parts[:index + 1])))
            crumb = f'<a href="{href}">{_e(part)}</a>'
        result.append(f'<li>{_icon("chevron")}{crumb}</li>')
    return '<nav class="breadcrumbs" aria-label="Путь в репозитории"><ol>' + "".join(result) + '</ol></nav>'


def _branch_picker(slug, branch, branches):
    if not branches:
        return ""
    options = []
    for item in branches:
        selected = ' selected' if item == branch else ''
        options.append(f'<option value="{_e(item)}"{selected}>{_e(item)}</option>')
    if branch and branch not in branches:
        options.insert(0, f'<option value="{_e(branch)}" selected>{_e(branch)}</option>')
    active = ""
    if branch and ("/" in branch or len(branch) > 24):
        long = " long" if len(branch) > 24 else ""
        active = (f'<span class="branch-current{long}"><span class="sr-only">Текущая ветка: </span>'
                  f'<code>{_e(branch)}</code></span>')
    return (
        f'<form class="branch-form" action="{_e(_repo_url(slug))}" method="get">'
        f'<label for="branch">{_icon("branch")}<span class="sr-only">Ветка</span></label>'
        f'<select id="branch" name="branch" title="{_e(branch)}">{"".join(options)}</select>'
        f'<button class="button button-neutral" type="submit">Открыть ветку</button>{active}</form>'
    )


def _commits(items):
    if not items:
        return _empty("commit", "Коммитов пока нет", "История появится после отправки первого коммита.")
    rows = []
    for item in items:
        oid = str(item.get("oid") or "")
        subject = item.get("subject") or "Без сообщения"
        rows.append(f'<li><span class="timeline-node">{_icon("commit")}</span>'
                    f'<div><span class="commit-subject">{_e(subject)}</span>'
                    f'<code title="{_e(oid)}">{_e(oid[:12])}</code></div></li>')
    return '<ol class="timeline">' + "".join(rows) + '</ol>'


def _tree(slug, branch, entries):
    if not entries:
        return _empty("folder", "Нет файлов", "В этой папке пока ничего нет.")
    rows = []
    for item in entries:
        is_tree = item.get("kind") == "tree"
        href = _e(_repo_url(slug, branch=branch, path=item.get("path", "")))
        rows.append(f'<li><a class="file-row" href="{href}">{_icon("folder" if is_tree else "file")}'
                    f'<span class="file-name">{_e(item.get("name", ""))}</span>'
                    f'<span class="row-arrow">{_icon("chevron")}</span></a></li>')
    return '<ul class="file-list">' + "".join(rows) + '</ul>'


def _repo_access(ctx, slug):
    if ctx.get("role") != "owner":
        return ""
    users = [user for user in (ctx.get("users") or []) if user.get("role") in ("reader", "writer")]
    grants = [(grant.get("username", ""), grant.get("level")) for grant in (ctx.get("grants") or [])]
    role_by_name = {user.get("username"): user.get("role") for user in users}
    rows = []
    for username, level in grants:
        if level not in _ACCESS:
            continue
        capped = level == "contributor" and role_by_name.get(username) == "reader"
        grant_label = _ACCESS[level] + (" (только чтение)" if capped else "")
        rows.append(f'''<li>
          <div class="record"><span class="member-name">{_e(username)}</span>
            <span class="record-meta">{grant_label}</span></div>
          <form method="post" action="/access">{_csrf(ctx)}
            <input type="hidden" name="slug" value="{_e(slug)}">
            <input type="hidden" name="username" value="{_e(username)}">
            <input type="hidden" name="level" value="none">
            <button type="submit" class="button button-neutral" aria-label="Отозвать доступ: {_e(username)}" aria-describedby="acl-effects">Отозвать</button>
          </form>
        </li>''')
    listing = '<ul class="member-list">' + "".join(rows) + '</ul>' if rows else (
        _empty("users", "Выданных доступов нет", "Пока репозиторий доступен только владельцу."))
    if users:
        names = "".join(
            f'<option value="{_e(user.get("username", ""))}">{_e(user.get("username", ""))}'
            f' ({_role(user.get("role"))})</option>'
            for user in users
        )
        controls = f'''<form class="acl-form" method="post" action="/access">{_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <label>Пользователь<select name="username" required>
            <option value="" selected disabled>Выберите пользователя</option>{names}
          </select></label>
          <label>Уровень доступа<select name="level">
            <option value="viewer">Просмотр</option><option value="contributor">Участник</option>
          </select></label>
          <button type="submit" class="button button-primary" aria-describedby="acl-effects">Сохранить доступ</button>
        </form>'''
    else:
        controls = '<p class="panel-note">Сначала <a href="/settings">добавьте пользователя</a> в Forge.</p>'
    return f'''<section class="panel access-panel" aria-labelledby="access-title">
      <header class="panel-header"><h2 id="access-title">Доступ к репозиторию</h2><span class="count">{len(rows)}</span></header>
      <p class="panel-note">«Просмотр» разрешает читать код. «Участник» может также отправлять изменения, если у его учётной записи есть роль «Запись». Роль «Чтение» не разрешает отправлять изменения.</p>
      <p class="panel-note acl-effects" id="acl-effects">При смене уровня на «Просмотр» токены с записью отзываются. При отзыве доступа перестают работать все токены пользователя для этого репозитория.</p>
      {listing}{controls}
    </section>'''


def _new_branch(ctx, slug, branch, branches):
    if ctx.get("named_branches") is not True or ctx.get("permission") not in ("owner", "contributor") or not branches:
        return ""
    source = branch if branch in branches else branches[0]
    options = "".join(
        f'<option value="{_e(name)}"{" selected" if name == source else ""}>{_e(name)}</option>'
        for name in branches
    )
    return f'''<details class="repo-disclosure branch-create">
      <summary>{_icon("plus")}<span>Новая ветка</span>{_icon("down")}</summary>
      <div class="branch-details">
        <p id="branch-name-hint">До 8 частей через «/», например feature/setup. Начните каждую часть с латинской буквы или цифры. Допустимы дефис и подчёркивание. До 64 знаков в части и 192 всего.</p>
        <form class="branch-create-form" method="post" action="/branches">
          {_csrf(ctx)}<input type="hidden" name="slug" value="{_e(slug)}">
          <label>Имя ветки<input name="new" required maxlength="192"
            pattern="(?!HEAD$)[A-Za-z0-9](?:[A-Za-z0-9_]|-){{0,63}}(?:/[A-Za-z0-9](?:[A-Za-z0-9_]|-){{0,63}}){{0,7}}"
            aria-describedby="branch-name-hint"
            autocapitalize="none" spellcheck="false"></label>
          <label>Исходная ветка<select name="source" required>{options}</select></label>
          <button type="submit" class="button button-primary">Создать ветку</button>
        </form>
      </div>
    </details>'''


def _clone_endpoint(ctx, slug):
    path = "/git/" + quote(str(slug), safe="") + ".git"
    candidate = ctx.get("clone_url")
    if isinstance(candidate, str):
        try:
            url = urlsplit(candidate)
            if (url.scheme == "https" and url.hostname and url.username is None and url.password is None
                    and url.path == path and not url.query and not url.fragment):
                return candidate
        except ValueError:
            pass
    return path


def _readme_text(text, name):
    if not text.strip():
        return '<p class="panel-note">README пуст.</p>'
    markdown = name.lower().endswith((".md", ".markdown", ".mdown"))
    preview = render_markdown(text) if markdown else None
    if preview:
        return f'<article class="readme-markdown" aria-label="Содержимое README">{preview}</article>'
    source = text[:_README_LIMIT].encode("utf-8", errors="replace")
    clipped = len(text) > _README_LIMIT or len(source) > _README_LIMIT
    shown = source[:_README_LIMIT].decode("utf-8", errors="ignore")
    note = ('<p class="panel-note">Показана только часть исходного текста README.</p>' if clipped else
            '<p class="panel-note">README показан как исходный текст.</p>' if markdown else "")
    return note + f'<pre class="source readme-source" tabindex="0" aria-label="Исходный текст README"><code>{_e(shown)}</code></pre>'


def _lfs_pointer_data(text):
    if not isinstance(text, str) or len(text) >= 1024:
        return None
    match = _LFS_POINTER.fullmatch(text)
    if not match:
        return None
    size = int(match[2])
    if size > _MAX_LFS_POINTER_SIZE:
        return None
    return match[1], size


def _lfs_code_help(ctx):
    if ctx.get("lfs_enabled") is not True:
        return ""
    track = ""
    if _can_write(ctx):
        track = '''<div class="lfs-track">
          <p>Пример для новых файлов STEP. В локальной копии задайте шаблон и добавьте правила в Git:</p>
          <pre class="lfs-cli" tabindex="0"><code>git lfs track '*.step'
git add .gitattributes</code></pre>
          <p>Добавьте нужный STEP-файл, включите его и <code>.gitattributes</code> в коммит, затем отправьте ветку. Это не меняет историю ранее сохранённых файлов.</p>
        </div>'''
    return f'''<details class="repo-disclosure lfs-help" id="lfs-help">
      <summary>{_icon("archive")}<span>Git LFS</span>{_icon("down")}</summary>
      <div class="lfs-details">
        <p>Git LFS хранит содержимое больших файлов отдельно. В истории Git остаётся небольшой указатель.</p>
        <p>Установите Git LFS и один раз запустите настройку перед клонированием:</p>
        <pre class="lfs-cli" tabindex="0"><code>git lfs install</code></pre>
        <p>Если в клоне остались указатели, на нужной ветке выполните <code>git lfs pull</code>.</p>
        {track}
      </div>
    </details>'''


def _source_preview(ctx, text):
    source = '<pre class="source" tabindex="0" aria-label="Содержимое файла"><code>' + _e(text) + '</code></pre>'
    pointer = _lfs_pointer_data(text) if ctx.get("lfs_enabled") is True else None
    if pointer is None:
        return source
    oid, size = pointer
    byte_count = format(size, ",").replace(",", "\u202f")
    return f'''<section class="lfs-pointer" id="lfs-pointer" aria-labelledby="lfs-pointer-title">
      <h3 id="lfs-pointer-title">{_icon("archive")}Указатель Git LFS</h3>
      <dl class="lfs-meta">
        <div><dt>Размер по указателю</dt><dd id="lfs-pointer-size">{byte_count} байт</dd></div>
        <div><dt>SHA-256 по указателю</dt><dd><code id="lfs-pointer-oid">{_e(oid)}</code></dd></div>
      </dl>
      <p>Чтобы получить содержимое, откройте нужную ветку в локальной копии и выполните:</p>
      <pre class="lfs-cli" tabindex="0"><code>git lfs pull</code></pre>
      <p class="lfs-unchecked">Наличие объекта в хранилище не проверялось.</p>
    </section>
    <p class="lfs-raw-label">Исходный указатель</p>{source}'''


def _readme(ctx, slug, branch):
    obj = ctx.get("readme")
    if not obj:
        return '''<section class="panel readme-panel" id="readme" aria-labelledby="readme-title">
          <header class="panel-header"><h2 id="readme-title">README</h2></header>
          <p class="panel-note">В корне этой ветки нет README.</p>
        </section>'''
    path = obj.get("path") or "README"
    name = str(path).rsplit("/", 1)[-1]
    command = _repo_url(slug, branch=branch, path=path)
    text = obj.get("text")
    if obj.get("kind") == "text" and isinstance(text, str):
        if ctx.get("lfs_enabled") is True and _lfs_pointer_data(text):
            content = _source_preview(ctx, text)
        else:
            content = _readme_text(text, name)
    else:
        note = {"binary": "README хранится в бинарном формате.", "too-large": "README слишком большой для просмотра в браузере."}
        content = f'<p class="panel-note">{note.get(obj.get("kind"), "Предпросмотр README недоступен.")}</p>'
    return f'''<section class="panel readme-panel" id="readme" aria-labelledby="readme-title">
      <header class="panel-header"><h2 id="readme-title">{_e(name)}</h2>
        <a href="{_e(command)}" class="button button-neutral">{_icon("file")}Открыть файл</a></header>
      {content}
    </section>'''


def _tag_panel(ctx, *, has_branches):
    if "tags" not in ctx:
        return ""
    records = ctx.get("tags") or []
    rows = []
    for name, oid in records:
        if not isinstance(name, str) or not _commit_oid(oid):
            continue
        rows.append(f'<li>{_icon("tag")}<code>{_e(name)}</code><code class="tag-oid" title="{_e(oid)}">{_e(oid[:12])}</code></li>')
    listing = ('<ul class="tag-list">' + "".join(rows) + '</ul>' if rows else
               '<p class="panel-note">В репозитории пока нет тегов.</p>')
    tip = ""
    if _can_write(ctx) and has_branches:
        tip = f'''<details class="repo-disclosure tag-help">
          <summary>{_icon("info")}Как создать тег{_icon("down")}</summary>
          <p>В локальной копии выберите уже отправленную вершину ветки. Создайте лёгкий тег и отправьте его в Forge.</p>
          <pre tabindex="0"><code>git tag v1.0
git push origin refs/tags/v1.0</code></pre>
          <p>Отправленный тег нельзя переместить или удалить.</p>
        </details>'''
    return f'''<section class="panel tag-panel" id="repo-tags" aria-labelledby="repo-tags-title">
      <header class="panel-header"><h2 id="repo-tags-title">Теги</h2><span class="count">{len(rows)}</span></header>
      {listing}{tip}
    </section>'''


def _empty_repo_import(ctx, clone_url):
    if not _can_write(ctx):
        return ""
    push = "git push rattle HEAD:refs/heads/main"
    if _IMPORT_URL.fullmatch(clone_url):
        url_arg = f"'{clone_url}'" if "[" in clone_url else clone_url
        intro = "В локальном репозитории выберите ветку, которую хотите перенести, и выполните:"
        commands = f"git remote add rattle {url_arg}\n{push}"
    else:
        intro = ("В локальном репозитории выберите исходную ветку. Добавьте HTTPS-адрес из блока "
                 "«Доступ по Git» как удалённый репозиторий с именем rattle, затем выполните:")
        commands = push
    return f'''<section class="panel git-import-help" id="git-import-help" aria-labelledby="git-import-title">
      <header class="panel-header"><h2 id="git-import-title">Перенести существующую ветку</h2></header>
      <div class="git-import-body">
        <p>{intro}</p>
        <pre class="git-import-commands" tabindex="0"><code>{_e(commands)}</code></pre>
        <p>Эти команды отправляют выбранную ветку в пустую ветку <code>main</code> в Forge и не меняют <code>origin</code>. Если имя <code>rattle</code> уже занято, выберите другое и используйте его в обеих командах.</p>
        <p>Остальные поддерживаемые ветки отправляйте по одной. Если в целевой ветке уже есть коммиты и push отклонён, проверьте её историю и не отправляйте изменения принудительно.</p>
      </div>
    </section>'''


def _source_archive_help(ctx, slug, snap):
    if (ctx.get("source_archive") is not True
            or ctx.get("permission") not in ("owner", "contributor", "viewer")):
        return ""
    branch = snap.get("branch")
    commits = snap.get("commits") or ()
    oid = commits[0].get("oid") if commits else None
    if not isinstance(branch, str) or not branch or not _commit_oid(oid):
        return ""
    query = urlencode((("branch", branch), ("oid", oid)))
    href = _repo_url(slug) + "/archive.zip?" + query
    return f'''<details class="repo-disclosure source-archive" id="source-archive">
      <summary>{_icon("archive")}<span>Архив исходников</span>{_icon("down")}</summary>
      <div class="archive-details">
        <p>ZIP выбранной ветки на коммите <code title="{_e(oid)}">{_e(oid[:12])}</code>, без истории Git.</p>
        <p id="source-archive-note">Файлы Git LFS остаются указателями. Если ветка обновилась, откройте её заново.</p>
        <a class="button button-neutral" id="source-archive-link" aria-describedby="source-archive-note" href="{_e(href)}">Скачать ZIP</a>
      </div>
    </details>'''


def _repo(ctx):
    snap = ctx.get("snap") or {}
    slug = ctx.get("slug", "")
    branch = snap.get("branch") or ""
    branches = snap.get("branches") or []
    path = snap.get("path") or ""
    text = snap.get("text")
    binary = snap.get("binary", False)
    preview_limited = snap.get("preview_limited", False)
    entries_omitted = snap.get("entries_omitted", False)
    picker = _branch_picker(slug, branch, branches)
    clone_url = _clone_endpoint(ctx, slug)
    prefix = "Добавьте перед путём HTTPS-адрес этого сервера. " if clone_url.startswith("/") else ""
    lfs_clone = ('<p class="lfs-clone-note">Если используете файлы Git LFS, установите расширение и '
                 'выполните <code>git lfs install</code> до клонирования.</p>'
                 if ctx.get("lfs_enabled") is True else "")
    tools = f'''<div class="repo-actions">
        <details class="repo-disclosure git-access">
          <summary>{_icon("lock")}<span>Доступ по Git</span>{_icon("down")}</summary>
          <div class="git-details"><code id="clone-url">{_e(clone_url)}</code>
            <p>{prefix}Используйте имя пользователя Forge. Вместо пароля можно указать <a href="/tokens">токен Git</a> для этого репозитория.</p>
            {lfs_clone}
          </div>
        </details>
        {_new_branch(ctx, slug, branch, branches)}
        {_lfs_code_help(ctx)}
        {_source_archive_help(ctx, slug, snap)}
      </div>'''
    heading = repo_header(ctx, "code", slug, after_heading=tools, heading_extra=picker)
    tag_panel = _tag_panel(ctx, has_branches=bool(branches))
    if not branches and not (snap.get("commits") or path):
        return heading + f'''<section class="panel" aria-labelledby="files-title">
          <header class="panel-header"><h2 id="files-title">Файлы</h2></header>
          {_empty("branch", "Веток пока нет", "Файлы появятся, когда вы отправите первый коммит.")}
        </section>{_empty_repo_import(ctx, clone_url)}{tag_panel}'''
    if preview_limited:
        content = _empty("file", "Файл слишком большой", "Откройте его в локальной копии репозитория.")
    elif binary:
        content = _empty("file", "Бинарный файл", "Предпросмотр недоступен для этого формата.")
    elif text is not None:
        content = _source_preview(ctx, text)
    elif snap.get("kind") == "blob":
        content = _empty("file", "Файл не показан", "Предпросмотр этого файла недоступен.")
    else:
        entries = snap.get("entries") or []
        omitted = '<p class="panel-note">Некоторые имена или пути нельзя открыть в браузере. Они доступны через Git.</p>' if entries_omitted else ""
        content = omitted + (_tree(slug, branch, entries) if entries or not entries_omitted else "")
    is_file = text is not None or binary or preview_limited or snap.get("kind") == "blob"
    readme = _readme(ctx, slug, branch) if not path and not is_file and "readme" in ctx else ""
    return heading + f'''<div class="repo-workspace">
      <div class="repo-file-column">
      <section class="panel files" aria-labelledby="files-title">
        <header class="panel-header"><h2 id="files-title">{"Файл" if is_file else "Файлы"}</h2></header>
        {_part_breadcrumbs(slug, branch, path)}
        {content}
      </section>{readme}</div>
      <div class="repo-history-column">
        <section class="panel history" aria-labelledby="commits-title">
          <header class="panel-header"><h2 id="commits-title">История</h2></header>
          <p class="history-note">Последние коммиты по первому родителю</p>
          {_commits(snap.get("commits") or [])}
        </section>{tag_panel}
      </div>
    </div>'''


def _can_write(ctx):
    return ctx.get("permission") in ("owner", "contributor")


def _pull_url(slug, pr_id=None):
    base = _repo_url(slug) + "/pulls"
    return base if pr_id is None else base + "/" + quote(str(pr_id), safe="")


_REPO_SECTIONS = {
    "code": ("repo.code", "file", ""),
    "search": ("repo.search", "search", "/search"),
    "issues": ("repo.issues", "issue", "/issues"),
    "discussions": ("repo.discussions", "comment", "/discussions"),
    "pulls": ("repo.pulls", "pull", "/pulls"),
    "large_tags": ("repo.large_tags", "tag", "/large-tags"),
    "settings": ("repo.settings", "settings", "/settings"),
}


def _repo_can_admin(ctx):
    return ctx.get("role") == "owner" and ctx.get("permission") == "owner"


def _repo_section_url(slug, section):
    return _repo_url(slug) + _REPO_SECTIONS[section][2]


def _repo_breadcrumb(slug, section="code", item_id=None):
    items = [f'<a href="/">{_tr("nav.repos")}</a>']
    if section == "code":
        items.append(f'<span aria-current="page">{_e(slug)}</span>')
    else:
        items.append(f'<a href="{_e(_repo_url(slug))}">{_e(slug)}</a>')
        name = _tr(_REPO_SECTIONS[section][0])
        if item_id is None:
            items.append(f'<span aria-current="page">{name}</span>')
        else:
            items.append(f'<a href="{_e(_repo_section_url(slug, section))}">{name}</a>')
            items.append(f'<span aria-current="page">#{_e(item_id)}</span>')
    divider = _icon("chevron")
    trail = "<li>" + items[0] + "</li>" + "".join(f"<li>{divider}{item}</li>" for item in items[1:])
    return f'<nav class="repo-crumb"{_locale_attr()} aria-label="{_tr("repo.breadcrumb")}"><ol>{trail}</ol></nav>'


def _repo_subnav(ctx, active="code", detail=False):
    slug = ctx.get("slug", "")
    links = []
    for section, (name, icon, _) in _REPO_SECTIONS.items():
        if section == "search" and (ctx.get("repo_search_enabled") is not True
                                    or ctx.get("permission") not in ("viewer","contributor","owner")):
            continue
        if section == "discussions" and (ctx.get("discussions_enabled") is not True
                                          or ctx.get("permission") not in ("viewer", "contributor", "owner")):
            continue
        if section == "pulls" and ctx.get("large_mode_enabled") is True and ctx.get("large_pr_enabled") is not True:
            continue
        if section == "large_tags" and (ctx.get("large_mode_enabled") is not True
                                        or ctx.get("large_tags_enabled") is not True):
            continue
        if section == "settings" and not _repo_can_admin(ctx):
            continue
        current = (' aria-current="location"' if detail or section == "code" else ' aria-current="page"') if section == active else ""
        href = _repo_section_url(slug, section)
        if section == "search":
            branch = ctx.get("branch") or (ctx.get("snap") or {}).get("branch")
            if isinstance(branch, str) and branch:
                href += "?" + urlencode({"branch": branch})
        links.append(f'<a href="{_e(href)}"{current}>{_icon(icon)}{_tr(name)}</a>')
    return f'<nav class="repo-subnav"{_locale_attr()} aria-label="{_tr("repo.sections")}">' + "".join(links) + "</nav>"


def repo_header(ctx, active, title, *, subtitle="", item_id=None, after_heading="", heading_extra=""):
    """Render repository navigation; after_heading/heading_extra are trusted rendered fragments."""
    slug = ctx.get("slug", "")
    lede = f'<p class="lede">{_e(subtitle)}</p>' if subtitle else ""
    return f'''<header class="page-heading repo-page-heading {active}">
      <div class="repo-local-identity">
        {_repo_breadcrumb(slug, active, item_id)}
        <span class="private-mark">{_icon("lock")}<span{_locale_attr()}>{_tr("repo.private")}</span></span>
      </div>
      {_repo_subnav(ctx, active, item_id is not None)}
      <div class="repo-heading-row"><h1>{_e(title)}</h1>{heading_extra}</div>
      {lede}{after_heading}
    </header>'''


def repo_document(ctx, section, title, content):
    view_ctx = {**ctx, "_in_repo": True}
    # Titles can contain untrusted issue/discussion text: neither translate nor interpret it.
    return _document(title, _shell("repos", section, content, view_ctx))


def _pull_pager(base, cursor_key, cursor, *, comments=False):
    if type(cursor) is not int or cursor <= 0:
        return ""
    link = base + "?" + urlencode({cursor_key: cursor})
    if comments:
        link += "#pull-comments-title"
    heading = "Страницы комментариев" if comments else "Страницы запросов"
    caption = "Более поздние комментарии" if comments else "Более ранние запросы"
    return f'''<nav class="pull-pager" aria-label="{heading}">
      <a class="button button-neutral" href="{_e(link)}">{caption}{_icon("chevron")}</a>
    </nav>'''


def _record_time(epoch):
    if not isinstance(epoch, (int, float)):
        return ""
    try:
        when = datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        return ""
    return f'<time datetime="{when.isoformat()}">{when:%d.%m.%Y, %H:%M} UTC</time>'


def _pull_state(state, *, detail=False):
    title = _PULL_STATES.get(state, "Неизвестный статус")
    style = {"open": "open", "merged": "merged", "closed": "closed"}.get(state, "unknown")
    identifier = ' id="pull-state"' if detail else ""
    return f'<span class="state-chip {style}"{identifier}>{title}</span>'


def _branches_line(source, target):
    return (f'<span class="refs-line"><code>{_e(source)}</code>{_icon("arrow")}'
            f'<span class="sr-only"> в </span><code>{_e(target)}</code></span>')


def _pull_enabled(ctx):
    return ctx.get("large_mode_enabled") is not True or ctx.get("large_pr_enabled") is True


def _pull_create(ctx, slug, has_items):
    if not _pull_enabled(ctx) or not _can_write(ctx):
        return ""
    branches = list(dict.fromkeys(ctx.get("branches") or []))
    if len(branches) < 2:
        return '''<section class="panel pull-section" aria-labelledby="create-pull-title">
          <header class="panel-header"><h2 id="create-pull-title">Новый запрос</h2></header>
          <p class="panel-note">Чтобы открыть запрос на слияние, нужны две разные ветки.</p>
        </section>'''
    target = "main" if "main" in branches else branches[0]
    source = next(name for name in branches if name != target)

    def options(default):
        return "".join(f'<option value="{_e(name)}"{" selected" if name == default else ""}>{_e(name)}</option>'
                       for name in branches)

    expanded = "" if has_items else " open"
    return f'''<details class="panel pull-section pull-create"{expanded}>
      <summary>{_icon("plus")}<span>Новый запрос</span>{_icon("down")}</summary>
      <form class="pr-create-form" id="pull-create" action="/pulls/create" method="post">
        {_csrf(ctx)}
        <input type="hidden" name="slug" value="{_e(slug)}">
        <label>Исходная ветка<select name="source" required>{options(source)}</select></label>
        <label>Целевая ветка<select name="target" required>{options(target)}</select></label>
        <label class="pr-wide">Заголовок<input name="title" maxlength="{_PR_TITLE_LIMIT}" aria-describedby="pr-title-limit" required>
          <small id="pr-title-limit">До 120 знаков и 240 байт UTF-8.</small></label>
        <label class="pr-wide">Описание<textarea name="description" rows="4" maxlength="{_PR_DESCRIPTION_LIMIT}" aria-describedby="pr-body-limit"></textarea>
          <small id="pr-body-limit">До 1000 знаков и 4096 байт UTF-8.</small></label>
        <button type="submit" class="button button-primary">Открыть запрос</button>
      </form>
    </details>'''


def _large_pr_policy(ctx):
    if ctx.get("large_mode_enabled") is not True or ctx.get("large_pr_enabled") is not True:
        return ""
    return ('<p class="lede" id="large-pr-policy">В Large Git доступно только слияние '
            '<code>fast-forward</code>: целевая ветка перемещается вперёд без нового коммита.</p>')


def _pull_list(ctx):
    slug = ctx.get("slug", "")
    rows = []
    for item in ctx.get("pulls") or []:
        pr_id = item.get("id")
        author = item.get("author")
        who = f'<span class="record-meta">{_e(author)}</span>' if author else ""
        when = _record_time(item.get("created_at"))
        if when:
            when = f'<span class="record-meta">{when}</span>'
        rows.append(f'''<li><a class="pull-row" href="{_e(_pull_url(slug, pr_id))}">
          <span class="pull-id">#{_e(pr_id)}</span>
          <span class="record"><span class="pull-title">{_e(item.get("title", ""))}</span>
            <span class="pull-row-meta">{_branches_line(item.get("source", ""), item.get("target", ""))}{who}{when}</span></span>
          {_pull_state(item.get("state"))}
          <span class="row-arrow">{_icon("chevron")}</span>
        </a></li>''')
    listing = '<ul class="pull-list">' + "".join(rows) + '</ul>' if rows else (
        _empty("pull", "Запросов пока нет", "Здесь появятся запросы на слияние для этого репозитория."))
    pager = _pull_pager(_pull_url(slug), "before", ctx.get("next_before"))
    truncated = ('<p class="panel-note">Показана часть запросов.</p>'
                 if ctx.get("pulls_truncated") and not pager else "")
    heading = repo_header(ctx, "pulls", "Запросы на слияние",
                          subtitle="Сравнивайте ветки и обсуждайте изменения перед слиянием.",
                          after_heading=_large_pr_policy(ctx))
    return heading + f'''    <section class="panel" aria-labelledby="pulls-title">
      <header class="panel-header"><h2 id="pulls-title">Запросы</h2></header>
      {truncated}{listing}{pager}
    </section>
    {_pull_create(ctx, slug, bool(rows))}'''


def _pull_ref(label, branch, oid, key, current=None):
    before = f'<code id="pull-{key}-oid">{_e(oid)}</code>' if oid else '<span>Не указан</span>'
    # The reviewed values are the ones submitted by the merge form. Keep them
    # distinct from the current tips if an update made the request stale.
    active = (f'<span class="pull-ref-current">Сейчас: <code>{_e(current)}</code></span>'
              if current and current != oid else "")
    return f'''<div class="pull-ref">
      <dt>{label}</dt>
      <dd><code class="pull-ref-branch" id="pull-{key}">{_e(branch)}</code>{before}{active}</dd>
    </div>'''


def _diff_lines(diff):
    lines = []
    in_hunk = False
    for line in diff.split("\n"):
        if line.startswith("@@"):
            kind = "hunk"
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            kind = "addition"
        elif in_hunk and line.startswith("-"):
            kind = "deletion"
        elif in_hunk and line.startswith(" "):
            kind = "context"
        else:
            kind = "metadata"
        lines.append(f'<span class="diff-line {kind}">{_e(line)}</span>')
    return "\n".join(lines)


def _pull_changes(ctx):
    clipped = bool(ctx.get("changes_truncated"))
    if ctx.get("changes") is None and not clipped:
        return ""
    rows = []
    preview_notes = {
        "mode-only": "Изменился режим файла, а его текст остался прежним.",
        "binary": "Бинарный файл: текстовое сравнение недоступно.",
        "too-large": "Файл слишком большой для текстового сравнения.",
        "not-previewed": ("Построчное сравнение не рассчитано для этого файла."
                          if ctx.get("large_mode_enabled") is True
                          else "Текстовое сравнение этого файла не показывается из-за ограничения объёма."),
    }
    for change in ctx.get("changes") or []:
        label, style = _CHANGE_STATES.get(change.get("status"), ("Статус не определён", "unknown"))
        path = _e(change.get("path", ""))
        header = f'<code>{path}</code><span class="change-state {style}">{label}</span>'
        diff = change.get("diff")
        kind = change.get("diff_kind")
        mode_note = ""
        if ctx.get("large_mode_enabled") is True:
            modes = (change.get("old_mode"), change.get("new_mode"))
            if modes == ("100644", "100755"):
                mode_note = "Файл стал исполняемым (100644 → 100755)."
            elif modes == ("100755", "100644"):
                mode_note = "Файл больше не исполняемый (100755 → 100644)."
        if kind == "text" and isinstance(diff, str) and diff:
            line_view = _diff_lines(diff.rstrip("\n"))
            mode_line = f'<p class="pr-file-note">{mode_note}</p>' if mode_note else ""
            row = f'''<details class="pr-diff">
              <summary>{header}{_icon("down")}</summary>
              {mode_line}<pre class="diff-content" tabindex="0" aria-label="Текстовое сравнение: {path}"><code>{line_view}</code></pre>
            </details>'''
        else:
            note = preview_notes.get(kind)
            if mode_note and kind == "mode-only":
                note = "Содержимое файла не изменилось."
            elif kind == "mode-only" and ctx.get("large_mode_enabled") is True:
                note = "Изменился режим файла, а содержимое осталось прежним."
            note = " ".join(part for part in (mode_note, note) if part)
            line = f'<p class="diff-unavailable">{note}</p>' if note else ""
            row = f'<div class="change-row">{header}{line}</div>'
        rows.append(f"<li>{row}</li>")
    if not rows and not clipped:
        return '<p class="pr-file-note">Изменённых файлов нет.</p>'
    listing = '<ul class="changes-list" aria-label="Изменённые файлы">' + "".join(rows) + '</ul>' if rows else ""
    note = ('<p class="pr-file-note">Показана только часть файлов. Полный список можно посмотреть в локальной копии репозитория.</p>'
            if clipped else "")
    return listing + note


def _pull_metrics(ctx):
    counts = []
    for key, label in (("ahead", "Уникальных коммитов в исходной ветке"), ("behind", "В целевой ветке")):
        value = ctx.get(key)
        if type(value) is int and value >= 0:
            counts.append(f'<div><dt>{label}</dt><dd>{value}</dd></div>')
    if not counts:
        return ""
    return '<dl class="pull-metrics" aria-label="Уникальные коммиты по веткам">' + "".join(counts) + "</dl>"


def _commit_oid(value):
    return isinstance(value, str) and bool(_OID.fullmatch(value)) and value != "0" * 40


def _merge_evidence(ctx):
    base = ctx.get("merge_base")
    base_line = (f'<p class="merge-base">Общий предок: <code>{_e(base)}</code></p>' if _commit_oid(base) else "")
    conflicts = ctx.get("conflicts") or ctx.get("conflict_paths") or ()
    if not isinstance(conflicts, (tuple, list)):
        conflicts = ()
    rows = []
    for item in conflicts[:_MAX_CONFLICTS_SHOWN]:
        path = item.get("path") if isinstance(item, dict) else item
        reason = item.get("reason") if isinstance(item, dict) else None
        if not isinstance(path, str) or not path:
            continue
        label = _CONFLICT_REASONS.get(reason, "Конфликт изменений") if isinstance(reason, str) else "Конфликт изменений"
        rows.append(f'<li><code>{_e(path)}</code><span>{label}</span></li>')
    reported = ctx.get("conflict_count")
    explicit_count = type(reported) is int and reported >= len(conflicts)
    count = reported if explicit_count else len(conflicts)
    clipped = bool(ctx.get("conflicts_truncated")) or count > len(rows)
    reason = ctx.get("conflict_reason")
    general = f'<p class="conflict-summary">{_CONFLICT_REASONS[reason]}</p>' if isinstance(reason, str) and reason in _CONFLICT_REASONS and not rows else ""
    if not (base_line or rows or general or clipped):
        return ""
    listing = f'<ul class="conflict-list" aria-label="Конфликтующие пути">{"".join(rows)}</ul>' if rows else ""
    if clipped:
        note = '<p class="conflict-summary">Показаны не все конфликтующие пути.</p>'
    else:
        note = ""
    if ctx.get("conflicts_truncated") and not explicit_count:
        count_label = f'<p class="conflict-summary">Показано конфликтующих путей: {len(rows)}</p>' if rows else ""
    else:
        count_label = f'<p class="conflict-summary">Конфликтующих путей: {count}</p>' if count else ""
    return f'<div class="merge-evidence">{base_line}{general}{count_label}{listing}{note}</div>'


def _pull_compare(ctx, pull, slug):
    large = ctx.get("large_mode_enabled") is True
    enabled = _pull_enabled(ctx)
    state = pull.get("state")
    publication = pull.get("merge_state", "none")
    if state in ("closed", "merged"):
        status = state
    elif publication in ("pending", "blocked"):
        status = publication
    else:
        status = ctx.get("merge_state")
    if large and status in ("mergeable3", "conflicted", "ambiguous", "unrelated"):
        status = "diverged"  # This engine does not create a merge commit.
    if not enabled and status in ("ready", "mergeable3"):
        status = "unavailable"
    expected_source = pull.get("source_oid")
    expected_target = pull.get("target_oid")
    still_reviewed = (ctx.get("current_source_oid", None if large else expected_source) == expected_source
                      and ctx.get("current_target_oid", None if large else expected_target) == expected_target)
    if status in ("ready", "mergeable3") and not still_reviewed:
        status = "stale"
    title, description, variant = _MERGE_STATES.get(status, _MERGE_STATES["unavailable"])
    merged = pull.get("merged_oid")
    if large:
        if status == "ready":
            description = "Целевая ветка переместится на показанный исходный коммит, без создания нового коммита."
        elif status == "diverged":
            description = ("Large Git выполняет только fast-forward. Разошедшиеся ветки здесь не сливаются. "
                           "Согласуйте ветки в локальной копии и откройте новый запрос.")
        elif status == "stale":
            description = "Одна из веток уже изменилась. Откройте новый запрос с актуальными коммитами."
        elif status == "merged" and _commit_oid(merged) and merged == expected_source:
            description = "Целевая ветка перенесена на исходный коммит. Новый коммит не создан."
    elif status == "merged" and _commit_oid(merged) and _commit_oid(expected_source) and merged != expected_source:
        description = "Forge создал коммит слияния с двумя родителями: целевым, затем исходным."
    merge = ""
    close = ""
    if (enabled and state == "open" and publication == "none" and status in ("ready", "mergeable3") and _can_write(ctx)
            and _commit_oid(expected_source) and _commit_oid(expected_target) and still_reviewed):
        merge_label = "Создать коммит слияния" if status == "mergeable3" else "Слить изменения"
        merge = f'''<form id="pull-merge" class="pull-merge" action="/pulls/merge" method="post">
          {_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <input type="hidden" name="id" value="{_e(pull.get("id", ""))}">
          <input type="hidden" name="expected_source" value="{_e(expected_source)}">
          <input type="hidden" name="expected_target" value="{_e(expected_target)}">
          <button type="submit" class="button button-primary">{_icon("pull")}{merge_label}</button>
        </form>'''
    if enabled and state == "open" and publication != "pending" and _can_write(ctx):
        close = f'''<form id="pull-close" action="/pulls/close" method="post">
          {_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <input type="hidden" name="id" value="{_e(pull.get("id", ""))}">
          <button type="submit" class="button button-neutral">Закрыть запрос</button>
        </form>'''
    actions = f'<div class="pull-actions">{merge}{close}</div>' if merge or close else ""
    metrics = _pull_metrics(ctx)
    file_changes = _pull_changes(ctx)
    commits = ctx.get("commits") or []
    commit_note = '<p class="panel-note">Показана только часть коммитов.</p>' if ctx.get("commits_truncated") else ""
    commit_view = _commits(commits) if commits else ""
    commit_panel = (f'''<section class="panel pull-section" aria-labelledby="pr-commits-title">
      <header class="panel-header"><h2 id="pr-commits-title">Коммиты в исходной ветке</h2></header>
      {commit_note}{commit_view}
    </section>''' if commit_view or commit_note else "")
    has_previews = any(row.get("diff_kind") == "text" and isinstance(row.get("diff"), str) and row["diff"]
                       for row in (ctx.get("changes") or ()))
    summary = ""
    if file_changes:
        plain = "от целевого коммита к исходному."
        instructions = "Раскройте строку файла, чтобы увидеть строки, если их сравнение доступно." if has_previews else "Список показан без построчного сравнения."
        note = (" Это сравнение веток, а не содержимое будущего коммита слияния."
                if status == "mergeable3" or (large and status == "diverged") else "")
        summary = f'<p class="pr-file-note">Сравнение файлов {plain} {instructions}{note}</p>'
    patch_note = ('<p class="pr-file-note">Построчное сравнение показано не для всех файлов. '
                  'Полное сравнение доступно в локальной копии репозитория.</p>' if ctx.get("patches_truncated") else "")
    return f'''<section class="panel pull-section" aria-labelledby="pull-comparison-title">
      <header class="panel-header"><h2 id="pull-comparison-title">Сравнение</h2></header>
      <div class="comparison-note {variant}">
        <strong id="pull-comparison-state">{title}</strong><p>{description}</p>
      </div>
      {("" if large else _merge_evidence(ctx))}{metrics}{summary}{file_changes}{patch_note}{actions}
    </section>{commit_panel}'''


def _pull_comments(ctx, pull, slug):
    from forge_agent_mention_ui import picker, badge
    rows = []
    for comment in ctx.get("comments") or []:
        when = _record_time(comment.get("created_at"))
        rows.append(f'''<li>
          <div class="comment-meta"><strong>{_e(comment.get("author") or "Автор не указан")}</strong>{when}{badge(ctx,comment.get("number"))}</div>
          <p class="pr-text" dir="auto">{_e(comment.get("body", ""))}</p>
        </li>''')
    listing = ('<ol class="comment-list">' + "".join(rows) + "</ol>" if rows else
               _empty("comment", "Комментариев пока нет", "Обсуждение запроса будет видно здесь."))
    pager = _pull_pager(_pull_url(slug, pull.get("id")), "after", ctx.get("next_after"), comments=True)
    clipped = ('<p class="panel-note">Показана только часть комментариев.</p>'
               if ctx.get("comments_truncated") and not pager else "")
    comment_form = ""
    if (_pull_enabled(ctx) and pull.get("state") == "open" and pull.get("merge_state", "none") == "none"
            and ctx.get("permission") in ("owner", "contributor", "viewer")):
        comment_form = f'''<form id="pull-comment" class="pr-comment-form" action="/pulls/comment" method="post">
          {_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <input type="hidden" name="id" value="{_e(pull.get("id", ""))}">
          <label>Комментарий<textarea name="body" rows="3" maxlength="{_PR_COMMENT_LIMIT}" aria-describedby="pr-comment-limit" required></textarea>
            <small id="pr-comment-limit">До 1000 знаков и 2048 байт UTF-8.</small></label>
          {picker(ctx)}
          <button type="submit" class="button button-neutral">Добавить комментарий</button>
        </form>'''
    return f'''<section class="panel pull-section" aria-labelledby="pull-comments-title">
      <header class="panel-header"><h2 id="pull-comments-title">Обсуждение</h2></header>
      {clipped}{listing}{pager}{comment_form}
    </section>'''


def _pull_detail(ctx):
    slug = ctx.get("slug", "")
    pull = ctx.get("pull") or {}
    pr_id = pull.get("id", "")
    author = pull.get("author")
    who = f'<span>Автор: {_e(author)}</span>' if author else ""
    when = _record_time(pull.get("created_at"))
    description = pull.get("description")
    body = f'<p class="pr-text pull-description" dir="auto">{_e(description)}</p>' if description else ""
    refs = (
        _pull_ref("Исходная ветка", pull.get("source", ""), pull.get("source_oid"), "source",
                  ctx.get("current_source_oid"))
        + _pull_ref("Целевая ветка", pull.get("target", ""), pull.get("target_oid"), "target",
                    ctx.get("current_target_oid"))
    )
    merged = pull.get("merged_oid")
    merged_line = f'<div class="pull-merged-head">Коммит после слияния: <code>{_e(merged)}</code></div>' if merged else ""
    status = _pull_state(pull.get("state"), detail=True)
    byline = f'<p class="pull-byline"><span class="pull-id">#{_e(pr_id)}</span>{who}{when}</p>'
    heading = repo_header(ctx, "pulls", pull.get("title") or "Запрос на слияние",
                          item_id=pr_id, after_heading=byline + _large_pr_policy(ctx), heading_extra=status)
    return heading + f'''    <section class="panel" aria-labelledby="pr-overview-title">
      <header class="panel-header"><h2 id="pr-overview-title">Запрос</h2></header>
      <dl class="pull-refs">{refs}</dl>{merged_line}{body}
    </section>
    {_pull_compare(ctx, pull, slug)}
    {_pull_comments(ctx, pull, slug)}'''


def _repo_settings(ctx):
    if not _repo_can_admin(ctx):
        return _error("Настройки репозитория доступны только владельцу.")
    slug = ctx.get("slug", "")
    return (repo_header(ctx, "settings", "Настройки репозитория",
                        subtitle="Управляйте правами пользователей в этом репозитории.")
            + _repo_access(ctx, slug))


def _role_options(selected="reader"):
    return "".join(
        f'<option value="{role}"{" selected" if selected == role else ""}>{_ROLES[role]}</option>'
        for role in ("reader", "writer")
    )


def _settings(ctx):
    if ctx.get("role") != "owner":
        return _error("Управлять пользователями может только владелец.")
    rows = []
    for user in ctx.get("users") or []:
        name, role = str(user.get("username") or ""), user.get("role")
        if role in ("reader", "writer"):
            control = f'''<form class="role-form" method="post" action="/roles">
              {_csrf(ctx)}<input type="hidden" name="username" value="{_e(name)}">
              <select name="role" aria-label="Роль: {_e(name)}">{_role_options(role)}</select>
              <button type="submit" class="button button-neutral" aria-label="Сохранить роль: {_e(name)}">Сохранить</button>
            </form>'''
        else:
            control = f'<span class="role-tag">{_role(role)}</span>'
        rows.append(f'<li><span class="member-name">{_e(name)}</span>{control}</li>')
    listing = '<ul class="member-list">' + "".join(rows) + '</ul>' if rows else (
        _empty("users", "Список пуст", "Создайте учётную запись, чтобы выдать доступ."))
    return f'''<header class="page-heading">
      <h1>Доступ</h1><p class="lede">Учётные записи и права в этом пространстве.</p>
    </header>
    <section class="panel" aria-labelledby="users-title"><header class="panel-header">
      <h2 id="users-title">Пользователи</h2><span class="count">{len(rows)}</span>
    </header>{listing}</section>
    <section class="panel create invite" aria-labelledby="invite-title">
      <div class="create-copy"><h2 id="invite-title">Новый пользователь</h2>
        <p>«Чтение» не позволяет отправлять изменения. «Запись» позволяет это только в репозиториях, где у пользователя есть уровень «Участник».</p>
        <p>Доступ к каждому репозиторию выдаётся отдельно на его странице.</p>
      </div>
      <form class="invite-form" action="/users" method="post" autocomplete="off">
        {_csrf(ctx)}
        <label>Имя пользователя<input name="username" autocapitalize="none" spellcheck="false" required maxlength="32"
          pattern="[a-z](?:(?:[a-z0-9._]|-)){{0,31}}" title="Начните со строчной латинской буквы. Можно добавить цифры, точку, дефис или подчёркивание"></label>
        <label>Пароль<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="512"></label>
        <label>Роль<select name="role">{_role_options()}</select></label>
        <button type="submit" class="button button-primary">{_icon("plus")}Добавить</button>
      </form>
    </section>'''


def _expiry(value):
    try:
        until = datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        return "Срок не указан"
    expired = '<span class="record-meta expired">Срок истёк</span>' if until <= datetime.now(timezone.utc) else ""
    return f'<time datetime="{until.isoformat()}">{until:%d.%m.%Y, %H:%M} UTC</time>{expired}'


def _token_reveal(raw):
    if not raw:
        return ""
    return f'''<section class="panel secret-panel" aria-labelledby="secret-title">
      <header class="panel-header"><h2 id="secret-title">Токен выпущен</h2>{_icon("key")}</header>
      <div class="secret-content">
        <p id="secret-note">Скопируйте токен сейчас. Forge не покажет его в списке.</p>
        <code class="token-secret" tabindex="0" aria-describedby="secret-note">{_e(raw)}</code>
        <p>Храните его как пароль. Не добавляйте токен в URL или файлы проекта.</p>
        <a class="button button-neutral" href="/tokens">Вернуться к токенам</a>
      </div>
    </section>'''


def _issue_form(ctx, repos, scope):
    options = "".join(f'<option value="{_e(slug)}">{_e(slug)}</option>' for slug in repos)
    if scope == "both":
        scope_field = ('<label>Доступ<select name="scope"><option value="read">Чтение</option>'
                       '<option value="write">Чтение и запись</option></select></label>')
    else:
        scope_field = f'<input type="hidden" name="scope" value="{scope}">'
    name = {"read": "Выпустить токен для чтения", "write": "Выпустить токен с записью",
            "both": "Выпустить токен"}[scope]
    layout = " scoped" if scope != "both" else ""
    return f'''<form class="token-form{layout}" action="/tokens/issue" method="post">{_csrf(ctx)}
      <label>Репозиторий<select name="slug" required>
         <option value="" selected disabled>Выберите репозиторий</option>{options}
      </select></label>
      {scope_field}
      <label>Срок, дней<input type="number" name="days" required min="1" max="90" step="1" value="30"></label>
      <label>Название<input name="label" maxlength="64" autocomplete="off" required></label>
      <button type="submit" class="button button-primary">{_icon("plus")}{name}</button>
    </form>'''


def _token_issue(ctx):
    repos = ctx.get("repos") or []
    if not repos:
        return '<p class="panel-note token-unavailable">Нет доступных репозиториев для выпуска токена.</p>'
    role = ctx.get("role")
    writable = set(ctx.get("writable_repos", repos if role == "owner" else ()) or ())
    can_write = [slug for slug in repos if slug in writable] if role in ("owner", "writer") else []
    if len(can_write) == len(repos):
        return _issue_form(ctx, repos, "both")
    scoped_read = _issue_form(ctx, repos, "read")
    if not can_write:
        return scoped_read
    return f'''<div class="token-issue-choices">
      {scoped_read}
      <details class="repo-disclosure token-extra">
        <summary>{_icon("key")}<span>Токен с записью</span>{_icon("down")}</summary>
        <div class="token-extra-content">
          <p>В списке только репозитории, куда вы можете отправлять изменения.</p>
          {_issue_form(ctx, can_write, "write")}
        </div>
      </details>
    </div>'''


def _tokens(ctx):
    rows = []
    for token in ctx.get("tokens") or []:
        label = token.get("label") or "Без названия"
        slug = token.get("slug") or ""
        scope = _SCOPES.get(token.get("scope"), "Неизвестный доступ")
        expiry = _expiry(token.get("expires_at"))
        rows.append(f'''<li>
          <div class="record"><span class="member-name">{_e(label)}</span>
            <span class="record-meta"><code>{_e(slug)}</code></span></div>
          <div class="token-scope">{scope}</div>
          <span class="token-expiry"><span class="record-meta">До</span> {expiry}</span>
          <form method="post" action="/tokens/revoke">{_csrf(ctx)}
            <input type="hidden" name="id" value="{_e(token.get("id", ""))}">
            <button type="submit" class="button button-neutral" aria-label="Отозвать токен: {_e(label)}">Отозвать</button>
          </form>
        </li>''')
    listing = '<ul class="token-list">' + "".join(rows) + '</ul>' if rows else (
        _empty("key", "Токенов пока нет", "Выпустите токен для репозитория, если хотите использовать его вместо пароля."))
    return f'''<header class="page-heading"><h1>Токены Git</h1>
      <p class="lede">Используйте имя пользователя Forge и вводите токен вместо пароля при запросе Git по HTTPS. Каждый токен подходит только для одного репозитория и не расширяет ваши права.</p>
    </header>
    {_token_reveal(ctx.get("issued"))}
    <section class="panel" aria-labelledby="tokens-title">
      <header class="panel-header"><h2 id="tokens-title">Мои токены</h2><span class="count">{len(rows)}</span></header>
      {listing}
    </section>
    <section class="panel create invite" aria-labelledby="issue-title">
      <div class="create-copy"><h2 id="issue-title">Выпустить токен</h2>
      <p>Токен с записью можно выпустить только для репозитория, где вы вправе отправлять изменения. Любой токен можно отозвать в списке.</p></div>
      {_token_issue(ctx)}
    </section>'''


def _error(message, logged_in=True, *, history_paused_settings=None):
    home = (f'<a class="button button-neutral" href="/">{_icon("repo")}'
            + _tr("error.home" if logged_in else "error.login") + '</a>')
    actions = home
    if logged_in and good_slug(history_paused_settings):
        href = _e(_repo_section_url(history_paused_settings, "settings"))
        settings = (f'<a class="button button-primary" id="history-paused-settings" href="{href}">'
                    f'{_icon("settings")}{_tr("repo.settings_title")}</a>')
        actions = '<div class="repo-actions">' + settings + home + '</div>'
    return (f'<header class="page-heading"><h1>{_tr("error.heading")}</h1></header>'
            f'{_notice(message)}{actions}')


def render(page, context):
    """Render one complete page. Mutations and authorization are server-side."""
    ctx = dict(context)
    if page == "login":
        return _document(i18n.translate("login.title"), _login(ctx))
    if page == "repos":
        return _document(i18n.translate("nav.repos"), _shell("repos", "Репозитории", _repos(ctx), {**ctx, "_ui_localized": True}))
    if page == "repo":
        ctx["_in_repo"] = True
        title = ctx.get("slug", "Репозиторий")
        return _document(title, _shell("repos", "Репозиторий", _repo(ctx), ctx))
    if page == "large_repo":
        from forge_large_ui import render_repo
        return render_repo(ctx)
    if page == "large_tags":
        from forge_large_ui import render_tags
        return render_tags(ctx)
    if page == "repo_settings":
        title = "Настройки репозитория"
        from forge_large_ui import settings_panel
        agent_panel=""
        if ctx.get("discussions_enabled") and ctx.get("permission")=="owner" and good_slug(ctx.get("slug")):
            home="/r/"+ctx["slug"]
            import forge_wake_ui
            wake_link=forge_wake_ui.settings_link(ctx)
            wake=(" · "+wake_link) if wake_link else ""
            hook=(f' · <a href="{home}/webhooks">Вебхуки</a>' if ctx.get("webhook_settings_available") else '')
            agent_panel=(f'<section class="panel"><h2>Интеграции</h2><p><a href="{home}/settings/agents">Доступ для агентов (MCP и API)</a>{wake}{hook}</p>'
                         f'<p>Адрес MCP: <code>/repos/{ctx["slug"]}/mcp</code></p></section>')
        return repo_document(ctx, title, title, _repo_settings(ctx)+settings_panel(ctx)+agent_panel)
    if page == "pulls":
        ctx["_in_repo"] = True
        title = "Запросы на слияние"
        return _document(title, _shell("repos", title, _pull_list(ctx), ctx))
    if page == "pull":
        ctx["_in_repo"] = True
        title = (ctx.get("pull") or {}).get("title") or "Запрос на слияние"
        return _document(title, _shell("repos", "Запрос на слияние", _pull_detail(ctx), ctx))
    if page in ("discussions", "discussion", "discussion_audit") and ctx.get("discussions_enabled") is True:
        from forge_discussion_ui import render as render_discussion
        return render_discussion(page, ctx)
    if page in ("issues", "issue"):
        from forge_issue_ui import issue_detail, issue_list
        title = "Задачи" if page == "issues" else (ctx.get("issue") or {}).get("title") or "Задача"
        return repo_document(ctx, "Задачи", title, issue_list(ctx) if page == "issues" else issue_detail(ctx))
    if page == "settings":
        return _document("Доступ", _shell("settings", "Доступ", _settings(ctx), ctx))
    if page == "tokens":
        return _document("Токены Git", _shell("tokens", "Токены Git", _tokens(ctx), ctx))
    message = ctx.pop("message", None) or "Вернитесь на главную и попробуйте ещё раз."
    if ctx.get("username"):
        paused = ctx.get("history_paused_settings") if ctx.get("role") == "owner" else None
        return _document(i18n.translate("error.title"), _shell("", "Ошибка", _error(message, history_paused_settings=paused), {**ctx, "_ui_localized": True}))
    return _document(i18n.translate("error.title"), f'<main class="standalone" id="content" tabindex="-1">{_brand()}{_error(message, False)}</main>')
