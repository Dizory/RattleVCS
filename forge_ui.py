"""Server-rendered views for the private Forge console."""

import re
from datetime import datetime, timezone
from html import escape
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

import forge_i18n as i18n
from forge_ui_i18n_notes import message_copy, section_copy

from forge_auth import good_slug
from forge_readme import MAX_SOURCE_BYTES as _README_LIMIT, render_markdown
from forge_octicons import PATHS as _ICONS
from forge_comment_markdown import render_comment, task_progress

_ROLES = {"owner": "Владелец", "writer": "Запись", "reader": "Чтение"}
_ACCESS = {"viewer": "Просмотр", "contributor": "Участник"}
_SCOPES = {"read": "Чтение", "write": "Чтение и запись"}
_PULL_STATES = {"open": 'pull.status_open', "merged": 'pull.status_merged', "closed": 'pull.status_closed'}
_MERGE_STATES = {
    "ready": ('pull.ready', 'pull.ff_detail', "ready"),
    "mergeable3": ('pull.three_way', 'pull.three_way_detail', "ready"),
    "conflicted": ('pull.conflicted', 'pull.conflict_instructions', "blocked"),
    "ambiguous": ('pull.ambiguous', 'pull.ambiguous_detail', "blocked"),
    "unrelated": ('pull.unrelated', 'pull.unrelated_detail', "blocked"),
    "unsupported": ('pull.unsupported', 'pull.unsupported_detail', "blocked"),
    "stale": ('pull.stale', 'pull.stale_detail', "blocked"),
    "diverged": ('pull.diverged', 'pull.diverged_detail', "blocked"),
    "already_merged": ('pull.already_merged', 'pull.already_merged_detail', "ready"),
    "closed": ('pull.closed', 'pull.closed_detail', "closed"),
    "merged": ('pull.merged', 'pull.merged_detail', "ready"),
    "unavailable": ('pull.unavailable', 'pull.cannot_verify', "closed"),
    "pending": ('pull.pending', 'pull.pending_detail', "blocked"),
    "blocked": ('pull.blocked', 'pull.blocked_detail', "blocked"),
}
_CONFLICT_REASONS = {
    "overlap": 'pull.conflict_overlap',
    "binary": 'pull.conflict_binary',
    "mode": 'pull.conflict_modes',
    "add-add": 'pull.conflict_added_twice',
    "modify-delete": 'pull.conflict_modify_delete',
    "file-directory": 'pull.conflict_file_directory',
    "too-large": 'pull.conflict_large',
    "unsafe-path": 'pull.conflict_unsafe_path',
    "attributes": 'pull.conflict_attributes',
}
_MAX_CONFLICTS_SHOWN = 32
_CHANGE_STATES = {
    "added": ('pull.added', "added"), "modified": ('pull.modified', "modified"), "deleted": ('pull.deleted', "deleted"),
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
_MARK = ('<svg class="brand-mark" width="36" height="36" viewBox="0 0 36 36" aria-hidden="true">'
         '<rect width="36" height="36" rx="9" fill="currentColor"/><path d="M11 25V11h6.3a4 4 0 0 1 0 8H11m6.3 0 7 6"'
         ' fill="none" stroke="var(--mark-ink)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>'
         '<circle cx="25" cy="11" r="2" fill="var(--mark-dot)"/></svg>')

# The browser tab does not inherit the workbench palette. Use the same
# geometry with a thin edge that stays visible on dark browser chrome.
FAVICON = (_MARK.replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ')
           .replace('fill="currentColor"', 'fill="#252525" stroke="#848d97"')
           .replace("var(--mark-ink)", "#fff")
           .replace("var(--mark-dot)", "#bdbdbd").encode("ascii"))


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
    if name == "more":
        # Three ordinary dots; no SVG title is necessary on the labelled button.
        return ('<svg class="icon" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" '
                'focusable="false" fill="currentColor"><circle cx="3" cy="8" r="1.15"/>'
                '<circle cx="8" cy="8" r="1.15"/><circle cx="13" cy="8" r="1.15"/></svg>')
    if name == "quote":
        return ('<svg class="icon" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false">'
                '<path d="M2 4h9M2 8h6M2 12h4M10 11h4V7m-2 2-2 2 2 2" fill="none" stroke="currentColor" '
                'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>')
    if name == "close":
        return ('<svg class="icon" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false">'
                '<path d="m4 4 8 8m0-8-8 8" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>')
    return ('<svg class="icon octicon" width="16" height="16" viewBox="0 0 16 16" '
            'fill="currentColor" aria-hidden="true" focusable="false">' + _ICONS[name] + '</svg>')


def _repo_url(slug, *, branch="", path=""):
    query = [(key, str(val)) for key, val in (("branch", branch), ("path", path)) if val]
    return "/r/" + quote(str(slug), safe="") + (("?" + urlencode(query)) if query else "")


def _role(role):
    return _tr({"owner": "chrome.role_owner", "writer": "chrome.role_writer", "reader": "chrome.role_reader"}.get(role, "chrome.role_unknown"))


def _brand():
    return f'<a class="brand" href="/" aria-label="RattleVCS Forge">{_MARK}<span>RattleVCS <strong>Forge</strong></span></a>'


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
<link rel="icon" type="image/svg+xml" href="/assets/forge-mark.svg">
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


def _global_search(query, identifier="global-q"):
    return f'''<form class="global-search" role="search" method="get" action="/">
      <label class="sr-only" for="{_e(identifier)}">{_tr("chrome.global_search")}</label>
      <input id="{_e(identifier)}" type="search" name="q" value="{_e(query or "")}" placeholder="{_tr("chrome.find_repo_placeholder")}"
        maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false">
      <button class="btn search-submit" type="submit" aria-label="{_tr("chrome.find")}">{_icon("search")}</button>
    </form>'''


def _workspace_account(active, ctx):
    username = str(ctx.get("username") or "")
    avatar = f'<span class="avatar" aria-hidden="true">{_e(username[:1].upper() or "·")}</span>'
    owner = ""
    if ctx.get("role") == "owner":
        current = ' aria-current="page"' if active == "settings" else ""
        owner = f'<a href="/settings"{current}>{_icon("users")}{_tr("nav.access")}</a>'
    current = ' aria-current="page"' if active == "tokens" else ""
    return f'''<details class="forge-account wb-profile">
      <summary class="account-trigger" aria-label="{_tr('wb.profile',username=username)}">{avatar}<span class="wb-account-lines"><strong translate="no">{_e(username)}</strong>
        <small>{_role(ctx.get("role"))}</small></span><span class="wb-profile-chevron">{_icon("down")}</span></summary>
      <div class="menu-surface side-bottom wb-profile-menu">
        <nav class="navigation" aria-label="{_tr("chrome.account_menu")}">
          <a href="/tokens"{current}>{_icon("key")}{_tr("nav.tokens")}</a>{owner}</nav>
        {_language_picker(ctx)}{_signout(ctx)}
      </div></details>'''


def _workspace_menu(ctx):
    slug = ctx.get("slug") if ctx.get("_in_repo") else None
    names = [name for name in (ctx.get("workspace_repos") or []) if good_slug(name)]
    links = []
    for name in names:
        marker = ' aria-current="location"' if slug == name else ""
        links.append(f'<li><a href="{_e(_repo_url(name))}"{marker}>{_icon("repo")}<span translate="no">{_e(name)}</span></a></li>')
    choices = (f'<div class="gh-menu-repos"><h2>{_tr("wb.workspace_repos")}</h2><ul>{"".join(links)}</ul></div>'
               if links else "")
    return (f'<nav class="gh-menu-nav" aria-label="{_tr("wb.workspace")}">'
            f'<a href="/">{_icon("folder")}<span>{_tr("nav.repos")}</span></a>{choices}</nav>')


def _shell(active, section, body, ctx):
    if i18n.locale() == "en" and ctx.get("_ui_localized") is not True:
        fallback = (f'<p class="notice" role="status" data-ui-partial>{_icon("info")}'
                    f'<span>{_tr("chrome.partial")}</span></p>')
        body = fallback + '<div class="language-fallback" lang="ru">' + body + '</div>'
    is_repo = ctx.get("_in_repo") and good_slug(ctx.get("slug"))
    slug = ctx.get("slug") if is_repo else None
    crumb = (f'<nav aria-label="{_tr("repo.breadcrumb")}" class="gh-global-crumb"><a href="/">{_tr("nav.repos")}</a>'
             f'<span aria-hidden="true">/</span><a href="{_e(_repo_url(slug))}" translate="no">{_e(slug)}</a></nav>'
             if slug else f'<a class="gh-global-context" href="/">{_tr("nav.repos")}</a>')
    tab = ctx.get("_repo_tab")
    tabs = _repo_subnav(ctx, tab, bool(ctx.get("pull") or ctx.get("issue") or ctx.get("topic"))) if is_repo and tab else ""
    shell_class = " gh-repo-content" if is_repo else ""
    profile = _workspace_account(active, ctx)
    return f'''<div class="forge-workbench gh-app">
      <header class="forge-appbar gh-appbar">
        <div class="gh-appbar-inner">
          <button type="button" class="btn gh-menu-button" popovertarget="workspace-drawer" aria-label="{_tr("wb.open_menu")}"
            aria-controls="workspace-drawer">{_icon("menu")}</button>
          {_brand()}{crumb}
          {_global_search(ctx.get("q"))}{profile}
        </div>{tabs}
      </header>
      <aside id="workspace-drawer" class="gh-drawer" popover="auto" aria-label="{_tr("wb.workspace")}">
        <header><strong>{_tr("wb.workspace")}</strong><button type="button" class="btn" popovertarget="workspace-drawer"
          popovertargetaction="hide" aria-label="{_tr("wb.close_menu")}">{_icon("close")}</button></header>
        {_global_search(ctx.get("q"), "drawer-repo-query")}
        {_workspace_menu(ctx)}
      </aside>
      <main class="content forge-main{shell_class}" id="content" tabindex="-1">{_notice(ctx.get("message"))}{body}</main>
    </div>'''


# A fixed, hash-pinned enhancement. No request or translation data enters
# the script. Without it the regular password field and form still work.
SIGNIN_SCRIPT = r"""// SPDX-License-Identifier: MIT
(() => {
  const field = document.getElementById("signin-password");
  const button = document.getElementById("signin-reveal");
  const showLabel = button.getAttribute("aria-label");
  const hideLabel = button.dataset.hide;

  function reveal(visible) {
    field.type = visible ? "text" : "password";
    button.title = visible ? hideLabel : showLabel;
    button.setAttribute("aria-label", button.title);
  }

  function conceal() {
    if (field.type !== "password") reveal(false);
  }

  button.addEventListener("mousedown", event => {
    if (document.activeElement === field) event.preventDefault();
  });
  button.addEventListener("click", () => reveal(field.type === "password"));
  field.form.addEventListener("keydown", event => {
    if (event.key === "Escape") conceal();
  });
  field.form.addEventListener("submit", conceal);
  field.form.addEventListener("reset", conceal);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) conceal();
  });
  window.addEventListener("pagehide", conceal);
  window.addEventListener("pageshow", conceal);
  reveal(false);
  button.hidden = false;
})();
"""


def _login(ctx):
    message = _notice(ctx.get("message"))
    notice = f'<div class="signin-feedback" id="signin-feedback">{message}</div>' if message else ""
    described = ' aria-describedby="signin-feedback"' if message else ""
    return f'''<div class="forge-signin">
<main id="content" class="auth-card signin-wrap" tabindex="-1">
  <header class="signin-header">
    {_MARK}
    <h1 id="signin-title">{_tr("login.heading")}</h1>
  </header>
  <form id="signin-form" class="signin-form" action="/login" method="post" aria-labelledby="signin-title"{described}>
    {notice}
    <div class="signin-field">
      <label for="signin-username">{_tr("login.username")}</label>
      <input id="signin-username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required>
    </div>
    <div class="signin-field">
      <label for="signin-password">{_tr("login.password")}</label>
      <div class="signin-secret">
        <input id="signin-password" name="password" type="password" autocomplete="current-password" autocapitalize="none" autocorrect="off" spellcheck="false" required>
        <button id="signin-reveal" type="button" aria-controls="signin-password" aria-label="{_tr("login.show_password")}" data-hide="{_tr("login.hide_password")}" hidden>
          <svg class="eye" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
            <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>
          </svg>
          <svg class="eye-off" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
            <path d="m3 3 18 18M9.6 5.3A10 10 0 0 1 12 5c6.5 0 10 7 10 7a19 19 0 0 1-3.1 4M6.1 6.8A18 18 0 0 0 2 12s3.5 7 10 7c1.9 0 3.6-.6 5-1.4M9.9 9.9a3 3 0 0 0 4.2 4.2"/>
          </svg>
        </button>
      </div>
    </div>
    <button class="button button-primary signin-submit" type="submit">{_tr("login.submit")}</button>
  </form>
  <footer class="signin-tail">
    <p>{_icon("lock")}<span>{_tr("login.private")}</span></p>
    {_language_picker(ctx)}
  </footer>
</main>
</div>
<script>{SIGNIN_SCRIPT}</script>'''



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
    create = f'''<details class="panel collab-create create-repo">
      <summary class="btn btn-primary">{_icon("plus")}{_tr("repos.new")}</summary>
      <form class="inline-create pr-create-form" action="/repos" method="post">
        <p class="pr-wide">{_tr("repos.create_lede")}</p>
        {_csrf(ctx)}
        <label><span>{_tr("repos.create_name")}</span><input name="slug" required maxlength="63"
          pattern="[a-z0-9](?:(?:[a-z0-9]|-){{0,61}}[a-z0-9])?" title="{_tr("repos.create_tip")}"
          autocapitalize="none" spellcheck="false"></label>
        <button type="submit" class="button button-primary">{_icon("plus")}{_tr("repos.create")}</button>
      </form>
    </details>''' if owner else ""
    results = (f'<div class="search-result-note"><p>{_tr("repos.query")}: <strong>{_e(query)}</strong></p>'
               f'<a href="/">{_tr("repos.reset")}</a></div>' if query else "")
    heading = i18n.translate("repos.results") if query else i18n.translate("repos.available")
    return f'''<header class="page-heading"><div class="repo-heading-row"><h1>{_tr("nav.repos")}</h1>{create}</div>
      <p class="lede">{_tr("repos.lede")}</p></header>
      <section class="panel" aria-labelledby="repos-title">
        <header class="panel-header"><h2 id="repos-title">{_e(heading)}</h2><span class="count">{len(rows)}</span></header>
        {results}{listing}
      </section>'''


def _part_breadcrumbs(slug, branch, path):
    parts = str(path).split("/") if path else []
    root = f"""<span aria-current="page">{_tr('code.root')}</span>""" if not parts else (
        f'''<a href="{_e(_repo_url(slug, branch=branch))}">{_tr('code.root')}</a>''')
    result = [f'<li>{root}</li>']
    for index, part in enumerate(parts):
        if index == len(parts) - 1:
            crumb = f'<span aria-current="page">{_e(part)}</span>'
        else:
            href = _e(_repo_url(slug, branch=branch, path="/".join(parts[:index + 1])))
            crumb = f'<a href="{href}">{_e(part)}</a>'
        result.append(f'<li>{_icon("chevron")}{crumb}</li>')
    return f'''<nav class="breadcrumbs" aria-label="{_tr('code.repo_path')}"><ol>''' + "".join(result) + '</ol></nav>'


def _branch_picker(slug, branch, branches):
    if not branches:
        return ""
    links = []
    for name in branches:
        where = ' aria-current="location"' if name == branch else ""
        href = _e(_repo_url(slug, branch=name))
        links.append(f'<li><a href="{href}"{where}>{_icon("branch")}<code translate="no">{_e(name)}</code></a></li>')
    return f'''<details class="branch-form branch-switcher" id="branch">
      <summary class="btn branch-trigger" aria-label="{_tr("code.switch_branch", branch=branch)}">
        {_icon("branch")}<code translate="no">{_e(branch)}</code>{_icon("down")}
      </summary>
      <div class="menu-surface branch-options">
        <ul aria-label="{_tr("code.choose_branch")}">{''.join(links)}</ul>
      </div>
    </details>'''


def _commit_details(value):
    oid = str(value or "")
    revision = f'<code title="{_e(oid)}">{_e(oid[:12])}</code>'
    if isinstance(value, str) and _commit_oid(oid):
        revision = f'''<details class="commit-details">
          <summary aria-label="{_tr('code.commit_details', oid=oid[:12])}">{revision}{_icon("down")}</summary>
          <dl class="commit-details-data">
            <div><dt>{_tr('code.full_commit_id')}</dt><dd><code translate="no">{oid}</code></dd></div>
            <div><dt>{_tr('code.show_in_clone')}</dt><dd><code translate="no">git show {oid}</code></dd></div>
          </dl>
        </details>'''
    return revision


def _commits(items):
    if not items:
        return _empty("commit", i18n.translate('code.no_commits'), i18n.translate('code.history_after_push'))
    rows = []
    for item in items:
        subject = item.get("subject") or i18n.translate('code.no_commit_subject')
        revision = _commit_details(item.get("oid"))
        rows.append(f'<li><span class="timeline-node">{_icon("commit")}</span>'
                    f'<div><span class="commit-subject">{_e(subject)}</span>{revision}</div></li>')
    return '<ol class="timeline">' + "".join(rows) + '</ol>'


def _versions_url(slug, tip, branch, path, *, large=False):
    if large:
        from forge_large_ui import _browse_url
        return _browse_url(slug, tip, "versions", path.split("/"), branch=branch)
    return _repo_url(slug) + "/history?" + urlencode(
        {"branch": branch, "path": path, "expected_tip": tip})


def _blame_available(text, large):
    return (isinstance(text, str) and bool(text)
            and len(text.encode()) <= (16 if large else 128) * 1024
            and _line_count(text) <= MAX_LINE_LINKS and "\r" not in text.replace("\r\n", "")
            and not _lfs_pointer_data(text))


def _blame_link(base, oid, text, *, large):
    if not _blame_available(text, large):
        return ""
    target = _e(base + "&rev=" + oid + "&blame=1")
    return (f'<a class="blame-link" href="{target}" title="{_tr("history.blame")}">'
            f'{_icon("code")}<span>{_tr("history.blame_action")}</span></a>')


def _versions_link(slug, tip, branch, path, *, large=False, text=None):
    target = _versions_url(slug, tip, branch, path, large=large)
    history = (f'<a class="gh-history-link file-history-link" href="{_e(target)}">'
               f'{_icon("commit")}<span>{_tr("history.file")}</span></a>')
    blame = _blame_link(target, tip, text, large=large)
    return f'<span class="file-actions">{blame}{history}</span>' if blame else history


def _version_fields(target):
    # A GET form replaces the action query. Preserve every field in the
    # canonical history URL, including the Large Git profile and branch pin.
    url = urlsplit(target)
    fields = "".join(f'<input type="hidden" name="{_e(k)}" value="{_e(v)}">'
                     for k, v in parse_qsl(url.query, keep_blank_values=True))
    return _e(url.path), fields


def _version_prefix(choices):
    # Keep visible labels distinct. The corresponding links always use full IDs.
    return next(n for n in range(7, 41) if len({key[:n] for key in choices}) == len(choices))


def _blame_pages(source, start, end, size, total):
    if start == 1 and end == total:
        return ""

    def step(n, label, glyph):
        if 1 <= n <= total:
            target = _e(source + "&blame=" + str(n))
            return f'<a class="review-step" href="{target}" title="{label}" aria-label="{label}">{glyph}</a>'
        return f'<span class="review-step" aria-hidden="true">{glyph}</span>'

    previous = max(1, start - size) if start > 1 else 0
    action, fields = _version_fields(source)
    label = _tr("history.blame_jump")
    return f'''<div class="blame-pages">
      <nav aria-label="{_tr('history.blame')}">
        {step(previous, _tr("history.blame_previous"), "‹")}
        <span>{start}–{end} / {total}</span>
        {step(end + 1, _tr("history.blame_next"), "›")}
      </nav>
      <form method="get" action="{action}" aria-label="{label}">{fields}
        <input name="blame" type="number" min="1" max="{total}" required inputmode="numeric" placeholder="{label}" aria-label="{label}">
        <button class="btn" type="submit" title="{label}" aria-label="{label}">{_icon("arrow")}</button>
      </form></div>'''


def _blame_code(data, base, source, *, large):
    text = data["version"].get("text")
    start, owners = data["blame_start"], data.get("blame")

    def note(message):
        return f'<p class="review-note">{message}</p>', False

    if data["version"].get("kind") == "binary":
        return note(_tr("code.binary"))
    if text == "":
        return note(_tr("code.file_empty"))
    if _lfs_pointer_data(text):
        return note(_tr("history.lfs"))
    if not _blame_available(text, large) or not isinstance(owners, list) or len(owners) != _line_count(text):
        return note(_tr("history.blame_unavailable"))
    if start > len(owners):
        first = _e(source + "&blame=1")
        return note(f'{_tr("history.blame_range")} <a href="{first}">{_tr("history.blame_restart")}</a>')

    # Preserve the source's logical line breaks. Only LF is a Git delimiter.
    lines = text.replace("\r\n", "\n").removesuffix("\n").split("\n")
    # Leave room for escaped source and repeated, percent-encoded paths.
    size = max(1, min(100, 160 * 1024 // (len(source) + 1200)))
    end = min(start + size - 1, len(lines))
    subjects = {c["oid"]: c.get("subject") for c in data["changes"] if c.get("after")}
    prefix = _version_prefix(subjects)
    rows = []
    previous = None
    for n in range(start, end + 1):
        item = owners[n - 1]
        if item is None:
            token = None
            repeat = previous is None
            info = f'<span class="blame-origin earlier">{_tr("history.blame_earlier")}</span>'
        else:
            if (not isinstance(item, dict) or not _commit_oid(item.get("oid"))
                    or item["oid"] not in subjects or type(item.get("line")) is not int
                    or not 1 <= item["line"] <= MAX_LINE_LINKS):
                return note(_tr("history.blame_unavailable"))
            oid, line = item["oid"], item["line"]
            token = (oid, line)
            repeat = previous == (oid, line - 1)
            target = _e(base + "&rev=" + oid) + f"#L{line}"
            title = _tr("history.at", oid=oid[:12]) + " · " + _tr("search.line", line=line)
            subject = _e(subjects[oid][:112]) if subjects[oid] else _tr("code.no_commit_subject")
            tab = ' tabindex="-1"' if repeat else ""
            info = (f'<a class="blame-origin" href="{target}" title="{title}"{tab}>'
                    f'<code>{oid[:prefix]}</code><bdi>{subject}</bdi></a>')
        more = " blame-repeat" if n > start and repeat else ""
        previous = token
        line_label = _tr("search.line", line=n)
        code = escape(lines[n - 1], quote=False)
        rows.append(f'<div class="blame-row{more}" id="L{n}">{info}'
                    f'<a class="blame-number" href="#L{n}" tabindex="-1" aria-label="{line_label}">{n}</a>'
                    f'<code class="blame-text" translate="no">{code}</code></div>')
    help_text = _tr("history.blame_help")
    if None in owners:
        help_text += " " + _tr("history.blame_boundary")
    pages = _blame_pages(source, start, end, size, len(lines))
    more = ""
    if end < len(lines):
        target = _e(source + "&blame=" + str(end + 1))
        more = f'<a class="blame-next" href="{target}">{_tr("history.blame_next")}{_icon("arrow")}</a>'
    return f'''{pages}<div class="blame-scroll" tabindex="0" role="region" aria-label="{_tr('code.file_content')}">
      <div class="blame-list">{"".join(rows)}</div></div>{more}
      <p class="version-limit">{_icon("info")}{help_text}</p>''', True


def _blame_panel(data, base, *, large):
    oid = data["version"]["oid"]
    source = base + "&rev=" + oid
    title = _tr("history.at", oid=oid[:12])
    content, has_lines = _blame_code(data, base, source, large=large)
    wrap = (f'<label><input id="blame-wrap" type="checkbox"> {_tr("history.wrap")}</label>'
            if has_lines else "")
    return f'''<section class="panel versions blame-panel" aria-labelledby="blame-title">
      <header class="panel-header"><h2 id="blame-title">{_icon("code")}{_tr("history.blame")}</h2>
      <a class="blame-source" href="{_e(source)}" aria-label="{title}" title="{title}">{_icon("file")}<code>{oid[:12]}</code></a>
      {wrap}</header>{content}</section>'''


def _compare_versions_url(base, old, new):
    return base + "&base=" + old + "&rev=" + new


def _version_picker(data, base):
    choices = {row["oid"]: row.get("subject") for row in data["changes"] if row.get("after")}
    if data.get("base"):
        old, new = data["base"]["oid"], data["version"]["oid"]
        # A pinned request may also specify a commit that did not touch this file.
        choices.setdefault(old, None)
        choices.setdefault(new, None)
    elif len(choices) >= 2:
        new, old = list(choices)[:2]
    else:
        return ""

    prefix = _version_prefix(choices)

    def selector(name, label, selected):
        options = []
        for oid, subject in choices.items():
            caption = oid[:prefix] + (" · " + subject if subject else "")
            mark = " selected" if oid == selected else ""
            options.append(f'<option value="{oid}"{mark}>{_e(caption)}</option>')
        return (f'<label><span>{_tr(label)}</span><select name="{name}">'
                f'{"".join(options)}</select></label>')

    action, fields = _version_fields(base)
    return f'''<form class="version-picker" action="{action}" method="get" aria-label="{_tr('history.comparison')}">
      {fields}{selector("base", "history.before", old)}
      {_icon("arrow")}{selector("rev", "history.after", new)}
      <button class="btn" type="submit">{_tr("history.compare")}</button>
    </form>'''


def _version_diff(old, new, left, right, *, large):
    """Render a complete bounded preview, or explain why none can be shown."""
    from forge_compare import version_hunks

    def note(key):
        return "", f'<p class="review-note">{_tr(key)}</p>'

    before, after = old.get("text"), new.get("text")
    if "binary" in (old.get("kind"), new.get("kind")):
        return note("history.binary")
    limit = (16 if large else 128) * 1024
    if any(v.get("kind") != "text" or not isinstance(v.get("text"), str)
           or len(v["text"].encode()) > limit for v in (old, new)):
        return note("history.diff_limit")
    if _lfs_pointer_data(before) or _lfs_pointer_data(after):
        return note("history.lfs")
    if before == after:
        return note("history.mode" if old["mode"] != new["mode"] else "history.same")
    hunks = version_hunks(before, after)
    if hunks is None:
        return note("history.diff_limit")

    def number(target, line, side, focusable):
        # The source view counts standalone CR as a line break. A Git patch
        # only splits at LF, so avoid an inaccurate fragment in that case.
        if not target or line > MAX_LINE_LINKS:
            return str(line)
        title = _tr(side) + " · " + _tr("search.line", line=line)
        tab = "" if focusable else ' tabindex="-1"'
        return f'<a href="{target}#L{line}"{tab} aria-label="{title}">{line}</a>'

    left = "" if "\r" in before.replace("\r\n", "") else left
    right = "" if "\r" in after.replace("\r\n", "") else right
    chunks, used, added, removed = [], 0, 0, 0
    for header, lines in hunks:
        block = [f'<div class="review-hunk">{header}</div>']
        # One keyboard stop per side in each hunk, even for long changes.
        first_add = first_delete = True
        for op, first, last, text in lines:
            a, b = first or "", last or ""
            if op == "+":
                added += 1
                b = number(right, last, "history.after", first_add)
                first_add = False
                style = "plus"
            elif op == "-":
                removed += 1
                a = number(left, first, "history.before", first_delete)
                first_delete = False
                style = "minus"
            else:
                style = "context"
            code = escape(text.removesuffix("\n"), quote=False).replace("\r", "␍")
            row = (f'<div class="review-row {style}"><span class="review-nums"><i>{a}</i><i>{b}</i></span>'
                   f'<code>{op}{code}</code></div>')
            if not text.endswith("\n"):
                row += f'<div class="review-eof">\\ {_tr("history.no_newline")}</div>'
            used += len(row.encode())
            if used > 480 * 1024:
                return note("history.diff_limit")
            block.append(row)
        chunks.extend(block)
    counts = (f'<span class="review-counts"><b class="review-A">+{added}</b> '
              f'<b class="review-D">−{removed}</b></span>')
    return counts, (f'<div class="review-scroll" role="region" aria-label="{_tr("history.comparison")}" '
                    f'tabindex="0"><div class="review-code">{"".join(chunks)}</div></div>')


def _version_comparison(data, base, *, large):
    old, new = data["base"], data["version"]
    left, right = (_e(base + "&rev=" + v["oid"]) for v in (old, new))
    swap = _e(_compare_versions_url(base, new["oid"], old["oid"]))
    label = _tr("history.swap")
    counts, preview = _version_diff(old, new, left, right, large=large)
    mode = ""
    if old["mode"] != new["mode"]:
        mode = f'<code>{_e(old["mode"])} → {_e(new["mode"])}</code>'
    wrap = (f'<label><input id="review-wrap" type="checkbox"> {_tr("history.wrap")}</label>'
            if counts else "")
    return f'''<section class="panel versions version-comparison" aria-labelledby="comparison-title">
      <header class="panel-header"><h2 id="comparison-title">{_icon("commit")} {_tr("history.comparison")}</h2>{counts}</header>
      {_version_picker(data, base)}
      <div class="review-tools">
        <a class="version-before" href="{left}">{_tr("history.before")} <code>{old["oid"][:12]}</code></a>
        <a class="version-swap" href="{swap}" title="{label}" aria-label="{label}">{_icon("arrow")}{_icon("back")}</a>
        <a class="version-after" href="{right}">{_tr("history.after")} <code>{new["oid"][:12]}</code></a>
        {mode}{wrap}
      </div>
      {preview}</section>'''


def _versions_timeline(data, base, current):
    rows = []
    for change in data["changes"]:
        oid = change["oid"]
        before, after = change.get("before"), change.get("after")
        state = "added" if not before else "deleted" if not after else "modified"
        caption = _tr(_CHANGE_STATES[state][0])
        subject = _e(change.get("subject") or i18n.translate("code.no_commit_subject"))
        target = _e(base + "&rev=" + oid)
        action = mode = ""
        if after:
            title = _tr("history.at", oid=oid[:12])
            action = (f'<a class="version-open" href="{target}" title="{title}" aria-label="{title}">'
                      f'{_icon("file")}<span>{_tr("history.open")}</span></a>')
            subject = f'<a class="version-change" href="{target}"><bdi>{subject}</bdi></a>'
        else:
            subject = f'<bdi class="version-change">{subject}</bdi>'
        if before and after and before != after:
            mode = f'<code>{_e(before)} → {_e(after)}</code>'
        rows.append(f'''<li class="version-{state}">
          <span class="version-mark" aria-hidden="true">{_icon("commit")}</span>
          <div class="version-text">{subject}
            <div class="version-meta"><span>{caption}</span>{_commit_details(oid)}{mode}</div>
          </div>{action}</li>''')
    latest = ""
    if data.get("at_tip") is True:
        title = _tr("history.current")
        latest = (f'<a class="version-current" href="{_e(current)}" title="{title}">'
                  f'{_icon("file")}<span>{title}</span></a>')
    listing = ('<ol class="version-list">' + "".join(rows) + '</ol>' if rows else
               f'<p class="panel-note">{_tr("history.empty")}</p>')
    note = _tr("history.limit" if data.get("limited") else "code.first_parent")
    return f'''<section class="panel versions" aria-labelledby="versions-title">
      <header class="panel-header"><h2 id="versions-title">{_icon("commit")}{_tr("history.file")}</h2>
      <span class="count">{len(rows)}</span>{latest}</header>
      {_version_picker(data, base)}{listing}<p class="version-limit">{_icon("info")}{note}</p></section>'''


def _version_source(ctx, data, base, *, large):
    version = data["version"]
    oid = version["oid"]
    rows = [c for c in data["changes"] if c.get("after")]
    index = next((i for i, change in enumerate(rows) if change["oid"] == oid), None)
    blame = _blame_link(base, oid, version.get("text"), large=large) if version.get("kind") == "text" else ""
    pager = caption = ""
    if index is not None:
        subject = rows[index].get("subject")
        previous = ""
        if index + 1 < len(rows):
            href = _e(_compare_versions_url(base, rows[index + 1]["oid"], oid))
            previous = f'<a class="version-previous" href="{href}">{_tr("history.previous_diff")}</a>'
        if subject or previous or blame:
            caption = f'<div class="version-caption"><bdi>{_e(subject or "")}</bdi>{blame}{previous}</div>'
        if len(rows) > 1:
            links = []
            for n, label, glyph in ((index + 1, "history.older", "‹"), (index - 1, "history.newer", "›")):
                if 0 <= n < len(rows):
                    url = _e(base + "&rev=" + rows[n]["oid"])
                    title = _tr(label)
                    links.append(f'<a href="{url}" title="{title}" aria-label="{title}">{glyph}</a>')
                else:
                    links.append(f'<span aria-hidden="true">{glyph}</span>')
            pager = f'<nav class="version-pager" aria-label="{_tr("history.versions")}">{"".join(links)}</nav>'
    elif blame:
        caption = f'<div class="version-caption">{blame}</div>'
    stats = ""
    kind, text = version.get("kind"), version.get("text")
    if kind == "text" and isinstance(text, str) and len(text.encode()) <= (16 if large else 128) * 1024:
        content = _source_preview(ctx, text)
        stats = f'<span class="wb-file-kind">{_file_stats(text)}</span>'
    elif kind == "binary":
        content = _empty("file", i18n.translate("code.binary"), i18n.translate("code.file_format_unavailable"))
    else:
        content = _empty("file", i18n.translate("code.file_oversized"), i18n.translate("code.open_file_locally"))
    mode = '<code>100755</code>' if version.get("mode") == "100755" else ""
    return f'''<section class="panel source-tree version-source" aria-labelledby="snapshot-title">
      <header class="panel-header"><h2 id="snapshot-title">{_tr("history.version")}</h2>
      {_commit_details(oid)}{mode}{stats}{pager}</header>
      {caption}{content}</section>'''


def _versions_panel(ctx, data, branch, path, *, large=False):
    slug = ctx["slug"]
    tip = data.get("tip")
    rows = data.get("changes")
    file, old = data.get("version"), data.get("base")
    start = data.get("blame_start")
    if (not _commit_oid(tip) or not path or not isinstance(rows, list) or len(rows) > 20
            or any(not isinstance(c, dict) or not _commit_oid(c.get("oid")) for c in rows)
            or (old is not None and file is None)
            or ("blame_start" in data and (type(start) is not int or not 1 <= start <= MAX_LINE_LINKS
                                            or file is None or old is not None))
            or any(not isinstance(v, dict) or not _commit_oid(v.get("oid"))
                   for v in (old, file) if v is not None)):
        return _empty("file", i18n.translate("code.snapshot_unavailable"), i18n.translate("code.open_current"))
    base = _versions_url(slug, tip, branch, path, large=large)
    if file is not None:
        link, label = base, _tr("history.file")
        if start is not None:
            content = _blame_panel(data, base, large=large)
        elif old is not None:
            content = _version_comparison(data, base, large=large)
        else:
            content = _version_source(ctx, data, base, large=large)
    else:
        label = _tr("repo.code")
        if large:
            from forge_large_ui import _browse_url
            link = _browse_url(slug, tip, "tree", branch=branch)
            current = _browse_url(slug, tip, "file", path.split("/"), branch=branch)
        else:
            link = _repo_url(slug, branch=branch)
            if ctx.get("repo_search_enabled"):
                current = _repo_url(slug, branch=branch, path=path) + "&expected_tip=" + tip
            else:
                current = base + "&rev=" + tip
        content = _versions_timeline(data, base, current)
    return f'''<div class="version-heading">
      <a class="version-back" href="{_e(link)}">{_icon("branch")}{label} <code>{_e(branch or "main")}</code></a>
      <h2><bdi translate="no">{_e(path)}</bdi></h2></div>{content}'''


def _tree(slug, branch, entries):
    if not entries:
        return _empty("folder", i18n.translate('code.no_files'), i18n.translate('code.empty_dir'))
    rows = []
    for entry in sorted(entries, key=lambda item: item.get("kind") != "tree"):
        href = _e(_repo_url(slug, branch=branch, path=entry.get("path", "")))
        name = str(entry.get("name", ""))
        is_tree = entry.get("kind") == "tree"
        suffix = re.search(r"\.[A-Za-z0-9_-]{1,12}$", name) if not is_tree else None
        file_type = (_tr("code.type_directory") if is_tree else
                     f'<code translate="no">{_e(suffix.group(0))}</code>' if suffix else _tr("code.type_file"))
        rows.append(f'<tr class="gh-file-record"><th scope="row"><a class="file-row" href="{href}">'
                    f'<span class="file-row-name {"gh-directory" if is_tree else "gh-file"}">'
                    f'{_icon("folder" if is_tree else "file")}<span class="file-name" translate="no">{_e(name)}</span>'
                    f'</span></a></th><td class="file-type">{file_type}</td></tr>')
    labels = (f'<thead class="file-columns"><tr><th scope="col">{_tr("code.name_column")}</th>'
              f'<th scope="col">{_tr("code.type_column")}</th></tr></thead>')
    return f'<table class="file-list gh-files" aria-labelledby="files-title">{labels}<tbody>{"".join(rows)}</tbody></table>'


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
        grant_label = _tr("owner.access." + level) + (" (" + _tr("owner.access.read_only") + ")" if capped else "")
        rows.append(f'''<li>
          <div class="record"><span class="member-name">{_e(username)}</span>
            <span class="record-meta">{grant_label}</span></div>
          <form method="post" action="/access">{_csrf(ctx)}
            <input type="hidden" name="slug" value="{_e(slug)}">
            <input type="hidden" name="username" value="{_e(username)}">
            <input type="hidden" name="level" value="none">
            <button type="submit" class="button button-neutral" aria-label="{_tr("owner.access.revoke_named", username=username)}" aria-describedby="acl-effects">{_tr("owner.access.revoke")}</button>
          </form>
        </li>''')
    listing = '<ul class="member-list">' + "".join(rows) + '</ul>' if rows else (
        _empty("users", i18n.translate("owner.access.empty"), i18n.translate("owner.access.empty_hint")))
    if users:
        names = "".join(
            f'<option value="{_e(user.get("username", ""))}">{_e(user.get("username", ""))}'
            f' ({_role(user.get("role"))})</option>'
            for user in users
        )
        controls = f'''<form class="acl-form" method="post" action="/access">{_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <label>{_tr("owner.access.user")}<select name="username" required>
            <option value="" selected disabled>{_tr("owner.access.choose_user")}</option>{names}
          </select></label>
          <label>{_tr("owner.access.level")}<select name="level">
            <option value="viewer">{_tr("owner.access.viewer")}</option><option value="contributor">{_tr("owner.access.contributor")}</option>
          </select></label>
          <button type="submit" class="button button-primary" aria-describedby="acl-effects">{_tr("owner.access.save")}</button>
        </form>'''
    else:
        controls = (f'<p class="panel-note">{_tr("owner.access.start")} '
                    f'<a href="/settings">{_tr("owner.access.add_user")}</a> {_tr("owner.access.in_forge")}</p>')
    return f'''<section class="panel access-panel" aria-labelledby="access-title">
      <header class="panel-header"><h2 id="access-title">{_tr("owner.access.title")}</h2><span class="count">{len(rows)}</span></header>
      <p class="panel-note">{_tr("owner.access.rules")}</p>
      <p class="panel-note acl-effects" id="acl-effects">{_tr("owner.access.effects")}</p>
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
      <summary>{_icon('plus')}<span>{_tr('code.new_branch')}</span>{_icon('down')}</summary>
      <div class="branch-details">
        <p id="branch-name-hint">{_tr('code.branch_name_help')}</p>
        <form class="branch-create-form" method="post" action="/branches">
          {_csrf(ctx)}<input type="hidden" name="slug" value="{_e(slug)}">
          <label>{_tr('code.branch_name')}<input name="new" required maxlength="192"
            pattern="(?!HEAD$)[A-Za-z0-9](?:[A-Za-z0-9_]|-){{0,63}}(?:/[A-Za-z0-9](?:[A-Za-z0-9_]|-){{0,63}}){{0,7}}"
            aria-describedby="branch-name-hint"
            autocapitalize="none" spellcheck="false"></label>
          <label>{_tr('code.source_branch')}<select name="source" required>{options}</select></label>
          <button type="submit" class="button button-primary">{_tr('code.create_branch')}</button>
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
        return f"""<p class="panel-note">{_tr('code.readme_empty')}</p>"""
    markdown = name.lower().endswith((".md", ".markdown", ".mdown"))
    preview = render_markdown(text) if markdown else None
    if preview:
        return f'''<article class="readme-markdown" aria-label="{_tr('code.readme_content')}">{preview}</article>'''
    source = text[:_README_LIMIT].encode("utf-8", errors="replace")
    clipped = len(text) > _README_LIMIT or len(source) > _README_LIMIT
    shown = source[:_README_LIMIT].decode("utf-8", errors="ignore")
    note = (f"""<p class="panel-note">{_tr('code.readme_source_partial')}</p>""" if clipped else
            f"""<p class="panel-note">{_tr('code.readme_raw')}</p>""" if markdown else "")
    return note + f'''<pre class="source readme-source" tabindex="0" aria-label="{_tr('code.readme_source')}"><code>{_e(shown)}</code></pre>'''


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
        track = f'''<div class="lfs-track">
          <p>{_tr('code.lfs_track_example')}</p>
          <pre class="lfs-cli" tabindex="0"><code>git lfs track '*.step'
git add .gitattributes</code></pre>
          <p>{_tr('code.lfs_stage_file')} <code>.gitattributes</code> {_tr('code.lfs_commit_push')}</p>
        </div>'''
    return f'''<details class="repo-disclosure lfs-help" id="lfs-help">
      <summary>{_icon('archive')}<span>Git LFS</span>{_icon('down')}</summary>
      <div class="lfs-details">
        <p>{_tr('code.lfs_description')}</p>
        <p>{_tr('code.lfs_install_help')}</p>
        <pre class="lfs-cli" tabindex="0"><code>git lfs install</code></pre>
        <p>{_tr('code.lfs_pull_help')} <code>git lfs pull</code>.</p>
        {track}
      </div>
    </details>'''


# Limit extra markup even for a file consisting entirely of newlines. The
# source itself stays in a single escaped text node for selection and copying.
MAX_LINE_LINKS = 4096


def _line_count(text):
    # HTML normalizes CRLF and bare CR to LF. A final separator ends the
    # last line and does not create another numbered, empty line.
    return (text.count("\n") + text.count("\r") - text.count("\r\n")
            + int(bool(text) and not text.endswith(("\n", "\r"))))


def _file_stats(text):
    n = _line_count(text)
    if i18n.locale() == "ru" and not 11 <= n % 100 <= 14:
        key = ("code.lines_one" if n % 10 == 1 else
               "code.lines_few" if 2 <= n % 10 <= 4 else "code.lines_other")
    else:
        key = "code.lines_one" if n == 1 else "code.lines_other"
    return _tr(key, count=n, size=format(len(text.encode("utf-8")), ",").replace(",", "\u202f"))


def _numbered_source(text, *, large=False):
    count = min(_line_count(text), MAX_LINE_LINKS)
    gutter = "".join(
        f'<span id="L{i}"><a href="#L{i}" tabindex="-1" aria-label="{_tr("search.line", line=i)}"></a></span>'
        for i in range(1, count + 1))
    attrs = 'class="source readme-source numbered" id="large-file-preview"' if large else 'class="source numbered"'
    # A final HTML break keeps a trailing LF when Chromium copies a selection.
    end = '<br aria-hidden="true">' if text.endswith(("\n", "\r")) else ""
    return (f'<pre {attrs} tabindex="0" aria-label="{_tr("code.file_content")}">'
            f'<span class="source-lines">{gutter}</span><code>{_e(text)}{end}</code></pre>')


def _source_preview(ctx, text):
    pointer = _lfs_pointer_data(text) if ctx.get("lfs_enabled") is True else None
    if pointer is None:
        return _numbered_source(text) if text else f'<p class="panel-note">{_tr("code.file_empty")}</p>'
    source = f'''<pre class="source" tabindex="0" aria-label="{_tr('code.file_content')}"><code>''' + _e(text) + '</code></pre>'
    oid, size = pointer
    byte_count = format(size, ",").replace(",", "\u202f")
    return f'''<section class="lfs-pointer" id="lfs-pointer" aria-labelledby="lfs-pointer-title">
      <h3 id="lfs-pointer-title">{_icon('archive')}{_tr('code.lfs_pointer')}</h3>
      <dl class="lfs-meta">
        <div><dt>{_tr('code.lfs_size')}</dt><dd id="lfs-pointer-size">{byte_count} {_tr('code.bytes_suffix')}</dd></div>
        <div><dt>{_tr('code.lfs_hash')}</dt><dd><code id="lfs-pointer-oid">{_e(oid)}</code></dd></div>
      </dl>
      <p>{_tr('code.lfs_download_explanation')}</p>
      <pre class="lfs-cli" tabindex="0"><code>git lfs pull</code></pre>
      <p class="lfs-unchecked">{_tr('code.lfs_unverified')}</p>
    </section>
    <p class="lfs-raw-label">{_tr('code.lfs_raw')}</p>{source}'''


def _readme(ctx, slug, branch):
    obj = ctx.get("readme")
    if not obj:
        return f'''<section class="panel readme-panel" id="readme" aria-labelledby="readme-title">
          <header class="panel-header"><h2 id="readme-title">README</h2></header>
          <p class="panel-note">{_tr('code.readme_missing')}</p>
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
        note = {"binary": _tr('code.readme_binary'), "too-large": _tr('code.readme_oversized')}
        content = f"""<p class="panel-note">{note.get(obj.get('kind'), _tr('code.readme_preview_unavailable'))}</p>"""
    return f'''<section class="panel readme-panel" id="readme" aria-labelledby="readme-title">
      <header class="panel-header"><h2 id="readme-title">{_icon("readme")}<span translate="no">{_e(name)}</span></h2>
        <a href="{_e(command)}" class="button button-neutral">{_icon('file')}{_tr('code.open_file')}</a></header>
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
               f"""<p class="panel-note">{_tr('code.no_tags')}</p>""")
    tip = ""
    if _can_write(ctx) and has_branches:
        tip = f'''<details class="repo-disclosure tag-help">
          <summary>{_icon('info')}{_tr('code.tag_help')}{_icon('down')}</summary>
          <p>{_tr('code.tag_help_text')}</p>
          <pre tabindex="0"><code>git tag v1.0
git push origin refs/tags/v1.0</code></pre>
          <p>{_tr('code.tag_immutable')}</p>
        </details>'''
    return f'''<section class="panel tag-panel" id="repo-tags" aria-labelledby="repo-tags-title">
      <header class="panel-header"><h2 id="repo-tags-title">{_tr('code.tags')}</h2><span class="count">{len(rows)}</span></header>
      {listing}{tip}
    </section>'''


def _empty_repo_import(ctx, clone_url):
    if not _can_write(ctx):
        return ""
    push = "git push rattle HEAD:refs/heads/main"
    if _IMPORT_URL.fullmatch(clone_url):
        url_arg = f"'{clone_url}'" if "[" in clone_url else clone_url
        intro = _tr('code.import_intro')
        commands = f"git remote add rattle {url_arg}\n{push}"
    else:
        intro = (_tr('code.import_without_host'))
        commands = push
    return f'''<section class="panel git-import-help" id="git-import-help" aria-labelledby="git-import-title">
      <header class="panel-header"><h2 id="git-import-title">{_tr('code.import_branch')}</h2></header>
      <div class="git-import-body">
        <p>{intro}</p>
        <pre class="git-import-commands" tabindex="0"><code>{_e(commands)}</code></pre>
        <p>{_tr('code.import_effect')} <code>main</code> {_tr('code.import_in_forge')} <code>origin</code>{_tr('code.import_if_taken')} <code>rattle</code> {_tr('code.import_choose_other')}</p>
        <p>{_tr('code.import_more')}</p>
      </div>
    </section>'''


def _source_archive_help(ctx, slug, snap, *, in_menu=False):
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
    if in_menu:
        return f'''<div class="gh-zip-action" id="source-archive">
          <a id="source-archive-link" href="{_e(href)}" aria-describedby="source-archive-note">{_icon("archive")}{_tr("code.zip_download")}</a>
          <p id="source-archive-note">{_tr('code.zip_at_commit')} <code>{_e(oid[:12])}</code>{_tr('code.zip_no_history')} {_tr('code.zip_lfs')}</p></div>'''
    return f'''<details class="repo-disclosure source-archive" id="source-archive">
      <summary>{_icon('archive')}<span>{_tr('code.archive')}</span>{_icon('down')}</summary>
      <div class="archive-details">
        <p>{_tr('code.zip_at_commit')} <code title="{_e(oid)}">{_e(oid[:12])}</code>{_tr('code.zip_no_history')}</p>
        <p id="source-archive-note">{_tr('code.zip_lfs')}</p>
        <a class="button button-neutral" id="source-archive-link" aria-describedby="source-archive-note" href="{_e(href)}">{_tr('code.zip_download')}</a>
      </div>
    </details>'''


def _code_search_link(ctx, branch):
    if ctx.get("repo_search_enabled") is not True or ctx.get("permission") not in ("owner", "contributor", "viewer"):
        return ""
    href = _repo_section_url(ctx.get("slug", ""), "search")
    if isinstance(branch, str) and branch:
        href += "?" + urlencode({"branch": branch})
    return f'<a class="btn code-search-link" href="{_e(href)}">{_icon("search")}<span>{_tr("code.find_code")}</span></a>'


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
    prefix = f"{_tr('code.git_address_prefix')} " if clone_url.startswith("/") else ""
    lfs_clone = (f"""<p class="lfs-clone-note">{_tr('code.lfs_before_command')} <code>git lfs install</code> {_tr('code.lfs_before_clone')}</p>"""
                 if ctx.get("lfs_enabled") is True else "")
    find_code = _code_search_link(ctx, branch)
    extra = _new_branch(ctx, slug, branch, branches) + _lfs_code_help(ctx)
    archive = _source_archive_help(ctx, slug, snap, in_menu=True)
    tag_panel = _tag_panel(ctx, has_branches=bool(branches))
    tag_link = f'<a class="btn gh-flat-btn" href="#repo-tags">{_icon("tag")}{_tr("code.tags")}</a>' if tag_panel and branches else ""
    code_menu = f'''<details class="repo-disclosure git-access gh-code-menu">
      <summary class="btn btn-primary">{_icon('code')}<span>{_tr('repo.code')}</span>{_icon('down')}</summary>
      <div class="git-details"><div class="gh-clone-heading">{_icon('terminal')}<strong>{_tr('code.clone_action')}</strong></div>
        <div class="gh-https">{_tr("wb.https")}</div>
        <label class="wb-clone-field"><span class="sr-only">{_tr("code.git_address")}</span>
          <input type="text" readonly value="{_e(clone_url)}" aria-describedby="clone-hint" spellcheck="false" autocapitalize="none">
          <code id="clone-url" class="sr-only">{_e(clone_url)}</code></label>
        <p id="clone-hint">{prefix}{_tr('code.git_login_before_token')} <a href="/tokens">{_tr('code.git_token')}</a> {_tr('code.git_token_scope')}</p>
        {lfs_clone}{archive}{f'<div class="gh-extra-actions">{extra}</div>' if extra else ""}
      </div>
    </details>'''
    tools = f'''<div class="code-toolbar gh-code-tools" role="group" aria-label="{_tr("code.tools")}">
      <div class="gh-refs-tools">{picker}{tag_link}</div>
      <div class="gh-code-primary">{find_code}{code_menu}</div>
    </div>'''
    heading = repo_header(ctx, "code", slug, after_heading=tools)
    if not branches and not (snap.get("commits") or path):
        return heading + f'''<section class="panel" aria-labelledby="files-title">
          <header class="panel-header"><h2 id="files-title">{_tr('code.files')}</h2></header>
          {_empty('branch', i18n.translate('code.no_branches'), i18n.translate('code.files_after_push'))}
        </section>{_empty_repo_import(ctx, clone_url)}{tag_panel}'''
    if preview_limited:
        content = _empty("file", i18n.translate('code.file_oversized'), i18n.translate('code.open_file_locally'))
    elif binary:
        content = _empty("file", i18n.translate('code.binary'), i18n.translate('code.file_format_unavailable'))
    elif text is not None:
        content = _source_preview(ctx, text)
    elif snap.get("kind") == "blob":
        content = _empty("file", i18n.translate('code.file_not_shown'), i18n.translate('code.no_preview_file'))
    else:
        entries = snap.get("entries") or []
        omitted = f"""<p class="panel-note">{_tr('code.paths_omitted')}</p>""" if entries_omitted else ""
        content = omitted + (_tree(slug, branch, entries) if entries or not entries_omitted else "")
    is_file = text is not None or binary or preview_limited or snap.get("kind") == "blob"
    readme = _readme(ctx, slug, branch) if not path and not is_file and "readme" in ctx else ""
    title = _tr("code.file" if is_file else "code.files")
    tip, subject = _snapshot_head(ctx)
    history = (f'<a class="gh-history-link" href="#commits-title">{_icon("commit")}<span>{_tr("wb.branch_history")}</span></a>'
               if branches and snap.get("commits") else "")
    crumbs = _part_breadcrumbs(slug, branch, path) if path else ""
    if is_file:
        if path and branch and _commit_oid(tip):
            history = _versions_link(slug, tip, branch, path,
                                     text=None if binary or preview_limited else text)
        node_name = path.rsplit("/", 1)[-1] if path else ""
        summary = (_file_stats(text) if isinstance(text, str) and not (binary or preview_limited)
                   else _tr("wb.preview"))
        file_context = (f'<header class="panel-header wb-file-head"><h2 id="files-title" dir="auto">{_e(node_name) if node_name else title}</h2>'
                        f'<span class="wb-file-kind">{summary}</span>{history}</header>')
    elif tip:
        file_context = (f'<div class="revision-strip">{_icon("commit")}<h2 id="files-title" class="sr-only">{title}</h2>'
                        f'<span class="revision-subject">{_e(subject) if subject else _tr("code.current_commit")}</span>'
                        f'<code class="short-oid" title="{_e(tip)}" translate="no">{_e(tip[:8])}</code>{history}</div>')
    else:
        file_context = f'<header class="panel-header"><h2 id="files-title">{title}</h2></header>'
    resources = []
    if readme and ctx.get("readme"):
        resources.append(f'<a href="#readme">{_icon("readme")}README</a>')
    if not path and not is_file:
        for entry in snap.get("entries") or ():
            name = entry.get("name")
            if entry.get("kind") != "tree" and name in ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"):
                href = _e(_repo_url(slug, branch=branch, path=entry.get("path", "")))
                resources.append(f'<a href="{href}">{_icon("file")}<span translate="no">{_e(name)}</span></a>')
                break
    about = (f'<aside class="gh-repo-resources" aria-labelledby="gh-resources-title">'
             f'<h2 id="gh-resources-title">{_tr("wb.resources")}</h2><ul>'
             + "".join(f'<li>{item}</li>' for item in resources) + "</ul></aside>") if resources else ""
    branch_history = f'''<section class="panel history gh-branch-history" aria-labelledby="commits-title">
      <header class="panel-header"><h2 id="commits-title">{_tr('wb.branch_history')}</h2></header>
      <p class="history-note">{_tr('code.recent_first_parent')}</p>{_commits(snap.get('commits') or [])}
    </section>'''
    return heading + f'''<div class="repo-workspace gh-code-layout{(" with-resources" if about else "")}">
      <div class="repo-file-column">
        {crumbs}
        <section class="panel Box files source-tree" aria-labelledby="files-title">{file_context}{content}</section>
        {readme}{branch_history}{tag_panel}
      </div>{about}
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
    "pulls": ("repo.pulls", "pull", "/pulls"),
    "discussions": ("repo.discussions", "comment", "/discussions"),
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
    all_links = []
    for section, (name, icon, _) in _REPO_SECTIONS.items():
        if section == "search" and (active != "search" or ctx.get("repo_search_enabled") is not True
                                    or ctx.get("permission") not in ("viewer", "contributor", "owner")):
            continue
        if section == "discussions" and (ctx.get("discussions_enabled") is not True
                                          or ctx.get("permission") not in ("viewer", "contributor", "owner")):
            continue
        if section == "issues" and ctx.get("large_mode_enabled") is True and ctx.get("large_mode_issues") is False:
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
        if section == active == "code" and ctx.get("large_mode_enabled") is True:
            from forge_large_ui import tree_tab_url
            href = tree_tab_url(ctx)
        if section == "search":
            branch = ctx.get("branch") or (ctx.get("snap") or {}).get("branch")
            if isinstance(branch, str) and branch:
                href += "?" + urlencode({"branch": branch})
        icon = "code" if section == "code" else icon
        label = _tr(name)
        short = _tr("repo.pulls_short") if section == "pulls" else label
        all_links.append(f'<a href="{_e(href)}"{current} aria-label="{label}">{_icon(icon)}'
                         f'<span class="wb-tab-long">{label}</span><span class="wb-tab-short">{short}</span></a>')
    return (f'<nav class="repo-subnav wb-repo-tabs"{_locale_attr()} aria-label="{_tr("repo.sections")}">'
            f'<div class="wb-tab-strip">{"".join(all_links)}</div></nav>')


def _snapshot_head(ctx):
    snap = ctx.get("snap") or {}
    commits = snap.get("commits") or []
    tip = ctx.get("tip") or ((commits[0].get("oid") or "") if commits else "")
    if not isinstance(tip, str) or not _OID.fullmatch(tip):
        return "", ""
    subject = commits[0].get("subject") if commits and commits[0].get("oid") == tip else ""
    return tip, subject or ""


def repo_header(ctx, active, title, *, subtitle="", item_id=None, after_heading="", heading_extra=""):
    """Shared server-rendered repo shell. Section actions are trusted fragments."""
    slug = ctx.get("slug", "")
    is_code = active == "code" and title == slug
    privacy = f'<span class="private-mark Label">{_tr("repo.private")}</span>'
    lede = f'<p class="lede">{_e(subtitle)}</p>' if subtitle else ""
    if is_code:
        heading = (f'<div class="gh-repo-identity">{_icon("repo")}<h1 translate="no">{_e(slug)}</h1>{privacy}</div>'
                   + heading_extra + lede)
        trail = ""
    else:
        heading = (f'<div class="repo-heading-row"><h1 dir="auto">{_e(title)}</h1>{heading_extra}</div>{lede}')
        trail = _repo_breadcrumb(slug, active, item_id) if item_id is not None else ""
    return f'''<header class="page-heading repo-page-heading {active}">
      {trail}{heading}{after_heading}
    </header>'''


def repo_document(ctx, section, title, content, *, tab="code"):
    view_ctx = {**ctx, "_in_repo": True, "_repo_tab": tab}
    # Titles can contain untrusted issue/discussion text: neither translate nor interpret it.
    return _document(title, _shell("repos", section, content, view_ctx))


def _pull_pager(base, cursor_key, cursor, *, comments=False):
    if type(cursor) is not int or cursor <= 0:
        return ""
    link = base + "?" + urlencode({cursor_key: cursor})
    if comments:
        link += "#pull-comments-title"
    heading = _tr('pull.comment_pagination') if comments else _tr('pull.pagination')
    caption = _tr('pull.next_comments') if comments else _tr('pull.older_pulls')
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
    title = _tr(_PULL_STATES.get(state, 'pull.unknown_state'))
    style = {"open": "open", "merged": "merged", "closed": "closed"}.get(state, "unknown")
    identifier = ' id="pull-state"' if detail else ""
    return f'<span class="state-chip {style}"{identifier}>{title}</span>'


def _branches_line(source, target):
    return (f"""<span class="refs-line"><code>{_e(source)}</code>{_icon('arrow')}<span class="sr-only"> {_tr('pull.direction')} </span><code>{_e(target)}</code></span>""")


def _pull_enabled(ctx):
    return ctx.get("large_mode_enabled") is not True or ctx.get("large_pr_enabled") is True


def _pull_create(ctx, slug, has_items):
    if not _pull_enabled(ctx) or not _can_write(ctx):
        return ""
    branches = list(dict.fromkeys(ctx.get("branches") or []))
    if len(branches) < 2:
        return f'''<section class="panel pull-section" aria-labelledby="create-pull-title">
          <header class="panel-header"><h2 id="create-pull-title">{_tr('pull.new')}</h2></header>
          <p class="panel-note">{_tr('pull.two_branches')}</p>
        </section>'''
    target = "main" if "main" in branches else branches[0]
    source = next(name for name in branches if name != target)

    def options(default):
        return "".join(f'<option value="{_e(name)}"{" selected" if name == default else ""}>{_e(name)}</option>'
                       for name in branches)

    expanded = "" if has_items else " open"
    return f'''<details class="panel pull-section pull-create collab-create"{expanded}>
      <summary class="btn btn-primary">{_icon('plus')}<span>{_tr('pull.new')}</span>{_icon('down')}</summary>
      <form class="pr-create-form" id="pull-create" action="/pulls/create" method="post">
        {_csrf(ctx)}
        <input type="hidden" name="slug" value="{_e(slug)}">
        <label>{_tr('code.source_branch')}<select name="source" required>{options(source)}</select></label>
        <label>{_tr('pull.target_branch')}<select name="target" required>{options(target)}</select></label>
        <label class="pr-wide">{_tr('pull.title')}<input name="title" maxlength="{_PR_TITLE_LIMIT}" aria-describedby="pr-title-limit" required>
          <small id="pr-title-limit">{_tr('pull.title_limit')}</small></label>
        <label class="pr-wide">{_tr('pull.description')}<textarea name="description" rows="4" maxlength="{_PR_DESCRIPTION_LIMIT}" aria-describedby="pr-body-limit"></textarea>
          <small id="pr-body-limit">{_tr('pull.body_limit')}</small></label>
        {_draft_actions("/pulls/create", "pull.open")}
      </form>
    </details>'''


def _large_pr_policy(ctx):
    if ctx.get("large_mode_enabled") is not True or ctx.get("large_pr_enabled") is not True:
        return ""
    return (f"""<p class="lede" id="large-pr-policy">{_tr('pull.large_policy')} <code>fast-forward</code>{_tr('pull.large_policy_cont')}</p>""")


def _task_summary(body):
    done, total = task_progress(body or "")
    if not total:
        return ""
    label = _tr("wb.filter.tasks", done=done, total=total)
    return (f'<span class="record-tasks" title="{label}"><progress max="{total}" value="{done}"'
            f' aria-label="{label}"></progress><span aria-hidden="true">{done}/{total}</span></span>')


_ALERT_TITLES = {
    "caution": "wb.alert.caution",
    "important": "wb.alert.important",
    "note": "wb.alert.note",
    "tip": "wb.alert.tip",
    "warning": "wb.alert.warning",
}


def _comment_markup(body, slug, kind, *, description=False, task_button=None):
    style = "pr-text comment-markdown" + (" pull-description" if description else "")
    html = render_comment(body or "", slug, kind, task_button=task_button,
                          alert_title=lambda level: i18n.translate(_ALERT_TITLES[level]))
    return f'<div class="{style}" dir="auto">{html}</div>'


def _draft_actions(action, key, *, primary=True):
    style = "button-primary" if primary else "button-neutral"
    return (f'<div class="pr-wide draft-actions"><button type="submit" class="button {style}">{_tr(key)}</button>'
            f'<button type="submit" class="button button-neutral draft-preview" formaction="/preview{action}"'
            f' formtarget="_blank" formnovalidate title="{_tr("wb.preview.tab")}">'
            f'{_icon("readme")}{_tr("wb.preview.open")}<span class="sr-only"> {_tr("wb.preview.tab")}</span></button>'
            f'<span class="draft-format">Markdown</span></div>')


def _draft_preview(ctx):
    section = ctx["draft_section"]
    text = ctx["draft_body"]
    label = i18n.translate("wb.preview.title")
    title = _e(ctx["draft_title"]) if ctx.get("draft_title") else _tr("wb.preview.draft")
    markup = (_comment_markup(text, ctx["slug"], section) if text.strip() else
              f'<p class="record-meta">{_tr("wb.preview.empty")}</p>')
    heading = repo_header(ctx, section, label, subtitle=i18n.translate("wb.preview.note"))
    panel = (f'<section class="panel draft-panel" aria-labelledby="draft-title">'
             f'<header class="panel-header"><h2 dir="auto" id="draft-title">{title}</h2>{_task_summary(text)}</header>'
             f'<div class="draft-content">{markup}</div></section>')
    return repo_document({**ctx, "_ui_localized": True}, label, label, heading + panel, tab=section)


def _page_links(items, label="wb.detail.sections"):
    if not items:
        return ""
    links = "".join(f'<a href="#{anchor}">{_tr(key)}</a>' for anchor,key in items)
    return f'<nav class="wb-anchor-nav" aria-label="{_tr(label)}">{links}</nav>'


def _pull_list(ctx):
    from forge_list_ui import comment_hit, record_list
    slug = ctx.get("slug", "")
    rows = []
    for item in ctx.get("pulls") or []:
        pr_id = item.get("id")
        author = item.get("author")
        who = f'<span class="record-meta">{_e(author)}</span>' if author else ""
        when = _record_time(item.get("created_at"))
        if when:
            when = f'<span class="record-meta">{when}</span>'
        count = item.get("comment_count")
        comments = (f'<span class="record-meta" aria-label="{_tr("issue.list.comment_count", count=count)}">'
                    f'{_icon("comment")}{count}</span>') if type(count) is int and count > 0 else ""
        tasks = _task_summary(item.get("description"))
        state = item.get("state")
        state = state if state in ("open", "closed", "merged") else "unknown"
        rows.append(f'''<li data-state="{state}"><a class="pull-row forge-record-row" href="{_e(_pull_url(slug, pr_id))}">
          <span class="record-glyph">{_icon('merged' if item.get('state') == 'merged' else 'pull')}</span>
          <span class="record"><span class="pull-title" dir="auto">{_e(item.get("title", ""))}</span>
            <span class="pull-row-meta"><span class="pull-id">#{_e(pr_id)}</span>{_branches_line(item.get("source", ""), item.get("target", ""))}{who}{when}{comments}{tasks}</span></span>
          {_pull_state(item.get("state"))}
          <span class="row-arrow">{_icon("chevron")}</span>
        </a>{comment_hit(ctx, "pulls", _pull_url(slug, pr_id), pr_id)}</li>''')
    empty = _empty("pull", i18n.translate('pull.none'), i18n.translate('pull.list_empty'))
    truncated = (f"""<p class="panel-note">{_tr('pull.pulls_truncated')}</p>"""
                 if ctx.get("pulls_truncated") and not ctx.get("next_before") else "")
    create = _pull_create(ctx, slug, True)
    in_toolbar = create if create.startswith("<details") else ""
    hint = "" if ctx.get("list_search") else i18n.translate("pull.list_hint")
    heading = repo_header(ctx, "pulls", i18n.translate('pull.list_title'), subtitle=hint,
                          heading_extra=in_toolbar, after_heading=_large_pr_policy(ctx))
    listing = record_list(ctx, "pulls", _pull_url(slug), "pulls-title", "pull.list", rows, empty, extra=truncated)
    return heading + listing + (create if not in_toolbar else "")


def _pull_ref(label, branch, oid, key, current=None):
    before = f'<code id="pull-{key}-oid">{_e(oid)}</code>' if oid else f"<span>{_tr('pull.not_set')}</span>"
    # The reviewed values are the ones submitted by the merge form. Keep them
    # distinct from the current tips if an update made the request stale.
    active = (f"""<span class="pull-ref-current">{_tr('pull.current_tip')} <code>{_e(current)}</code></span>"""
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
        "mode-only": _tr('pull.mode_text_same'),
        "binary": _tr('pull.binary_diff'),
        "too-large": _tr('pull.diff_too_large'),
        "not-previewed": (_tr('pull.diff_uncomputed')
                          if ctx.get("large_mode_enabled") is True
                          else _tr('pull.diff_not_shown')),
    }
    for change in ctx.get("changes") or []:
        label, style = _CHANGE_STATES.get(change.get("status"), ('pull.unknown_change', "unknown"))
        path = _e(change.get("path", ""))
        header = f'<code>{path}</code><span class="change-state {style}">{_tr(label)}</span>'
        diff = change.get("diff")
        kind = change.get("diff_kind")
        mode_note = ""
        if ctx.get("large_mode_enabled") is True:
            modes = (change.get("old_mode"), change.get("new_mode"))
            if modes == ("100644", "100755"):
                mode_note = _tr('pull.mode_exec')
            elif modes == ("100755", "100644"):
                mode_note = _tr('pull.mode_no_exec')
        if kind == "text" and isinstance(diff, str) and diff:
            line_view = _diff_lines(diff.rstrip("\n"))
            mode_line = f'<p class="pr-file-note">{mode_note}</p>' if mode_note else ""
            row = f'''<details class="pr-diff">
              <summary>{header}{_icon('down')}</summary>
              {mode_line}<pre class="diff-content" tabindex="0" aria-label="{_tr('pull.diff_label')} {path}"><code>{line_view}</code></pre>
            </details>'''
        else:
            note = preview_notes.get(kind)
            if mode_note and kind == "mode-only":
                note = _tr('pull.contents_unchanged')
            elif kind == "mode-only" and ctx.get("large_mode_enabled") is True:
                note = _tr('pull.mode_contents_same')
            note = " ".join(part for part in (mode_note, note) if part)
            line = f'<p class="diff-unavailable">{note}</p>' if note else ""
            row = f'<div class="change-row">{header}{line}</div>'
        rows.append(f"<li>{row}</li>")
    if not rows and not clipped:
        return f"""<p class="pr-file-note">{_tr('pull.no_file_changes')}</p>"""
    listing = f'''<ul class="changes-list" aria-label="{_tr('pull.changed_files')}">''' + "".join(rows) + '</ul>' if rows else ""
    note = (f"""<p class="pr-file-note">{_tr('pull.files_truncated')}</p>"""
            if clipped else "")
    return listing + note


def _pull_metrics(ctx):
    counts = []
    for key, label in (("ahead", _tr('pull.ahead')), ("behind", _tr('pull.behind'))):
        value = ctx.get(key)
        if type(value) is int and value >= 0:
            counts.append(f'<div><dt>{label}</dt><dd>{value}</dd></div>')
    if not counts:
        return ""
    return f'''<dl class="pull-metrics" aria-label="{_tr('pull.counts')}">''' + "".join(counts) + "</dl>"


def _commit_oid(value):
    return isinstance(value, str) and bool(_OID.fullmatch(value)) and value != "0" * 40


def _merge_evidence(ctx):
    base = ctx.get("merge_base")
    base_line = (f"""<p class="merge-base">{_tr('pull.merge_base')} <code>{_e(base)}</code></p>""" if _commit_oid(base) else "")
    conflicts = ctx.get("conflicts") or ctx.get("conflict_paths") or ()
    if not isinstance(conflicts, (tuple, list)):
        conflicts = ()
    rows = []
    for item in conflicts[:_MAX_CONFLICTS_SHOWN]:
        path = item.get("path") if isinstance(item, dict) else item
        reason = item.get("reason") if isinstance(item, dict) else None
        if not isinstance(path, str) or not path:
            continue
        label = _tr(_CONFLICT_REASONS.get(reason, 'pull.conflict_generic')) if isinstance(reason, str) else _tr('pull.conflict_generic')
        rows.append(f'<li><code>{_e(path)}</code><span>{label}</span></li>')
    reported = ctx.get("conflict_count")
    explicit_count = type(reported) is int and reported >= len(conflicts)
    count = reported if explicit_count else len(conflicts)
    clipped = bool(ctx.get("conflicts_truncated")) or count > len(rows)
    reason = ctx.get("conflict_reason")
    general = f'<p class="conflict-summary">{_tr(_CONFLICT_REASONS[reason])}</p>' if isinstance(reason, str) and reason in _CONFLICT_REASONS and not rows else ""
    if not (base_line or rows or general or clipped):
        return ""
    listing = f'''<ul class="conflict-list" aria-label="{_tr('pull.conflict_paths')}">{''.join(rows)}</ul>''' if rows else ""
    if clipped:
        note = f"""<p class="conflict-summary">{_tr('pull.conflict_truncated')}</p>"""
    else:
        note = ""
    if ctx.get("conflicts_truncated") and not explicit_count:
        count_label = f"""<p class="conflict-summary">{_tr('pull.conflict_shown_count')} {len(rows)}</p>""" if rows else ""
    else:
        count_label = f"""<p class="conflict-summary">{_tr('pull.conflict_count')} {count}</p>""" if count else ""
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
    title_key, description_key, variant = _MERGE_STATES.get(status, _MERGE_STATES["unavailable"])
    title, description = _tr(title_key), _tr(description_key)
    merged = pull.get("merged_oid")
    if large:
        if status == "ready":
            description = _tr('pull.ff_large')
        elif status == "diverged":
            description = (_tr('pull.large_diverged'))
        elif status == "stale":
            description = _tr('pull.stale_large')
        elif status == "merged" and _commit_oid(merged) and merged == expected_source:
            description = _tr('pull.ff_large_finished')
    elif status == "merged" and _commit_oid(merged) and _commit_oid(expected_source) and merged != expected_source:
        description = _tr('pull.three_way_finished')
    merge = ""
    close = ""
    if (enabled and state == "open" and publication == "none" and status in ("ready", "mergeable3") and _can_write(ctx)
            and _commit_oid(expected_source) and _commit_oid(expected_target) and still_reviewed):
        merge_label = _tr('pull.merge_commit') if status == "mergeable3" else _tr('pull.merge')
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
          <input type="hidden" name="id" value="{_e(pull.get('id', ''))}">
          <button type="submit" class="button button-neutral">{_tr('pull.close')}</button>
        </form>'''
    actions = f'<div class="pull-actions">{merge}{close}</div>' if merge or close else ""
    metrics = _pull_metrics(ctx)
    file_changes = _pull_changes(ctx)
    commits = ctx.get("commits") or []
    commit_note = f"""<p class="panel-note">{_tr('pull.commits_truncated')}</p>""" if ctx.get("commits_truncated") else ""
    commit_view = _commits(commits) if commits else ""
    commit_panel = (f'''<section class="panel pull-section" aria-labelledby="pr-commits-title">
      <header class="panel-header"><h2 id="pr-commits-title">{_tr('pull.source_commits')}</h2></header>
      {commit_note}{commit_view}
    </section>''' if commit_view or commit_note else "")
    has_previews = any(row.get("diff_kind") == "text" and isinstance(row.get("diff"), str) and row["diff"]
                       for row in (ctx.get("changes") or ()))
    summary = ""
    if file_changes:
        plain = _tr('pull.diff_direction')
        instructions = _tr('pull.diff_open_details') if has_previews else _tr('pull.diff_summary_only')
        note = (f" {_tr('pull.compare_not_merge')}"
                if status == "mergeable3" or (large and status == "diverged") else "")
        summary = f"""<p class="pr-file-note">{_tr('pull.compare_files')} {plain} {instructions}{note}</p>"""
    patch_note = (f"""<p class="pr-file-note">{_tr('pull.diff_truncated')}</p>""" if ctx.get("patches_truncated") else "")
    return f'''<section class="panel pull-section" aria-labelledby="pull-comparison-title">
      <header class="panel-header"><h2 id="pull-comparison-title">{_tr('pull.compare')}</h2></header>
      <div class="comparison-note {variant}">
        <strong id="pull-comparison-state">{title}</strong><p>{description}</p>
      </div>
      {('' if large else _merge_evidence(ctx))}{metrics}{summary}{file_changes}{patch_note}{actions}
    </section>{commit_panel}'''


def _pull_comments(ctx, pull, slug):
    from forge_agent_mention_ui import picker, badge
    from forge_list_ui import comment_link, earlier_comments, quote_fields, quote_link
    rows = []
    base = _pull_url(slug, pull.get("id"))
    comments = ctx.get("comments") or []
    can_reply = (_pull_enabled(ctx) and pull.get("state") == "open" and pull.get("merge_state", "none") == "none"
                 and ctx.get("permission") in ("owner", "contributor", "viewer"))
    for comment in comments:
        when = _record_time(comment.get("created_at"))
        attrs, link = comment_link("pulls", base, comment.get("number"))
        action = quote_link(base, comment.get("number")) if can_reply else ""
        rows.append(f'''<li{attrs}>
          <div class="comment-meta">{link}<strong>{_e(comment.get('author') or i18n.translate('pull.no_author'))}</strong>{when}{badge(ctx, comment.get('number'), localized=True)}{action}</div>
          {_comment_markup(comment.get("body"), slug, "pulls")}
        </li>''')
    listing = earlier_comments("pulls", base, comments)
    listing += ('<ol class="comment-list">' + "".join(rows) + "</ol>" if rows else
                _empty("comment", i18n.translate('pull.comments_empty'), i18n.translate('pull.comments_empty_hint')))
    pager = _pull_pager(_pull_url(slug, pull.get("id")), "after", ctx.get("next_after"), comments=True)
    clipped = (f"""<p class="panel-note">{_tr('pull.comments_truncated')}</p>"""
               if ctx.get("comments_truncated") and not pager else "")
    comment_form = ""
    if can_reply:
        note, attrs, value = quote_fields("pulls", ctx.get("quote"))
        comment_form = f'''<form id="pull-comment" class="pr-comment-form" action="/pulls/comment" method="post">
          {_csrf(ctx)}
          <input type="hidden" name="slug" value="{_e(slug)}">
          <input type="hidden" name="id" value="{_e(pull.get('id', ''))}">
          {note}<label>{_tr('pull.comment')}<textarea name="body" rows="3" maxlength="{_PR_COMMENT_LIMIT}" aria-describedby="pr-comment-limit" required{attrs}>{value}</textarea>
            <small id="pr-comment-limit">{_tr('pull.comment_limit')}</small></label>
          {picker(ctx, localized=True)}
          {_draft_actions("/pulls/comment", "pull.add_comment", primary=False)}
        </form>'''
    return f'''<section class="panel pull-section" aria-labelledby="pull-comments-title">
      <header class="panel-header"><h2 id="pull-comments-title">{_tr('pull.comments')}</h2></header>
      {clipped}{listing}{pager}{comment_form}
    </section>'''


def _pull_detail(ctx):
    slug = ctx.get("slug", "")
    pull = ctx.get("pull") or {}
    pr_id = pull.get("id", "")
    author = pull.get("author")
    who = f"<span>{_tr('pull.author')} {_e(author)}</span>" if author else ""
    when = _record_time(pull.get("created_at"))
    description = pull.get("description")
    body = _comment_markup(description, slug, "pulls", description=True) if description else ""
    refs = (
        _pull_ref(_tr('code.source_branch'), pull.get("source", ""), pull.get("source_oid"), "source",
                  ctx.get("current_source_oid"))
        + _pull_ref(_tr('pull.target_branch'), pull.get("target", ""), pull.get("target_oid"), "target",
                    ctx.get("current_target_oid"))
    )
    merged = pull.get("merged_oid")
    merged_line = f"""<div class="pull-merged-head">{_tr('pull.resulting_commit')} <code>{_e(merged)}</code></div>""" if merged else ""
    status = _pull_state(pull.get("state"), detail=True)
    byline = f'<p class="pull-byline"><span class="pull-id">#{_e(pr_id)}</span>{who}{when}</p>'
    heading = repo_header(ctx, "pulls", pull.get("title") or i18n.translate('pull.single'),
                          item_id=pr_id, after_heading=byline + _large_pr_policy(ctx), heading_extra=status)
    outline = _page_links([("pr-overview-title", "pull.overview"), ("pull-comparison-title", "pull.compare"),
                           ("pull-comments-title", "pull.comments")])
    return heading + outline + f'''<div class="wb-details-workspace">
    <section class="panel pull-section" aria-labelledby="pr-overview-title">
      <header class="panel-header"><h2 id="pr-overview-title">{_tr('pull.overview')}</h2></header>
      <dl class="pull-refs">{refs}</dl>{merged_line}{body}
    </section>
    {_pull_compare(ctx, pull, slug)}
    {_pull_comments(ctx, pull, slug)}</div>'''


def _repo_settings(ctx, *, index="", extra=""):
    if not _repo_can_admin(ctx):
        return _error("Настройки репозитория доступны только владельцу.")
    slug = ctx.get("slug", "")
    content = _repo_access(ctx, slug) + extra
    sections = (f'<div class="gh-settings-layout"><aside>{index}</aside>'
                f'<div class="gh-settings-sections">{content}</div></div>' if index else content)
    return repo_header(ctx, "settings", i18n.translate("repo.settings_title"), subtitle=i18n.translate("owner.repo.lede")) + sections


def _role_options(selected="reader"):
    return "".join(
        f'<option value="{role}"{" selected" if selected == role else ""}>{_role(role)}</option>'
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
              <select name="role" aria-label="{_tr("owner.accounts.role_named", username=name)}">{_role_options(role)}</select>
              <button type="submit" class="button button-neutral" aria-label="{_tr("owner.accounts.save_role_named", username=name)}">{_tr("owner.accounts.save")}</button>
            </form>'''
        else:
            control = f'<span class="role-tag">{_role(role)}</span>'
        rows.append(f'<li><span class="member-name">{_e(name)}</span>{control}</li>')
    listing = '<ul class="member-list">' + "".join(rows) + '</ul>' if rows else (
        _empty("users", i18n.translate("owner.accounts.empty"), i18n.translate("owner.accounts.empty_hint")))
    return f'''<header class="page-heading">
      <h1>{_tr("nav.access")}</h1><p class="lede">{_tr("owner.accounts.lede")}</p>
    </header>
    <section class="panel" aria-labelledby="users-title"><header class="panel-header">
      <h2 id="users-title">{_tr("owner.accounts.users")}</h2><span class="count">{len(rows)}</span>
    </header>{listing}</section>
    <section class="panel create invite" aria-labelledby="invite-title">
      <div class="create-copy"><h2 id="invite-title">{_tr("owner.accounts.new")}</h2>
        <p>{_tr("owner.accounts.rules")}</p>
        <p>{_tr("owner.accounts.each_repo")}</p>
      </div>
      <form class="invite-form" action="/users" method="post" autocomplete="off">
        {_csrf(ctx)}
        <label>{_tr("login.username")}<input name="username" autocapitalize="none" spellcheck="false" required maxlength="32"
          pattern="[a-z](?:(?:[a-z0-9._]|-)){{0,31}}" title="{_tr("owner.accounts.username_rule")}"></label>
        <label>{_tr("login.password")}<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="512"></label>
        <label>{_tr("owner.accounts.role")}<select name="role">{_role_options()}</select></label>
        <button type="submit" class="button button-primary">{_icon("plus")}{_tr("owner.accounts.add")}</button>
      </form>
    </section>'''


def _expiry(value):
    try:
        until = datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        return _tr("owner.pat.expiry_missing")
    expired = f'<span class="record-meta expired">{_tr("owner.pat.expired")}</span>' if until <= datetime.now(timezone.utc) else ""
    return f'<time datetime="{until.isoformat()}">{until:%d.%m.%Y, %H:%M} UTC</time>{expired}'


def _token_reveal(raw):
    if not raw:
        return ""
    return f'''<section class="panel secret-panel" aria-labelledby="secret-title">
      <header class="panel-header"><h2 id="secret-title">{_tr("owner.pat.created")}</h2>{_icon("key")}</header>
      <div class="secret-content">
        <p id="secret-note">{_tr("owner.pat.copy")}</p>
        <code class="token-secret" tabindex="0" aria-describedby="secret-note">{_e(raw)}</code>
        <p>{_tr("owner.pat.keep")}</p>
        <a class="button button-neutral" href="/tokens">{_tr("owner.pat.back")}</a>
      </div>
    </section>'''


def _issue_form(ctx, repos, scope):
    options = "".join(f'<option value="{_e(slug)}">{_e(slug)}</option>' for slug in repos)
    if scope == "both":
        scope_field = (f'<label>{_tr("owner.pat.access")}<select name="scope"><option value="read">{_tr("owner.pat.read")}</option>'
                       f'<option value="write">{_tr("owner.pat.write")}</option></select></label>')
    else:
        scope_field = f'<input type="hidden" name="scope" value="{scope}">'
    name = _tr({"read": "owner.pat.issue_read", "write": "owner.pat.issue_write",
                "both": "owner.pat.issue"}[scope])
    layout = " scoped" if scope != "both" else ""
    return f'''<form class="token-form{layout}" action="/tokens/issue" method="post">{_csrf(ctx)}
      <label>{_tr("nav.repository")}<select name="slug" required>
         <option value="" selected disabled>{_tr("owner.pat.choose_repo")}</option>{options}
      </select></label>
      {scope_field}
      <label>{_tr("owner.pat.days")}<input type="number" name="days" required min="1" max="90" step="1" value="30"></label>
      <label>{_tr("owner.pat.label")}<input name="label" maxlength="64" autocomplete="off" required></label>
      <button type="submit" class="button button-primary">{_icon("plus")}{name}</button>
    </form>'''


def _token_issue(ctx):
    repos = ctx.get("repos") or []
    if not repos:
        return f'<p class="panel-note token-unavailable">{_tr("owner.pat.no_repos")}</p>'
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
        <summary>{_icon("key")}<span>{_tr("owner.pat.write_token")}</span>{_icon("down")}</summary>
        <div class="token-extra-content">
          <p>{_tr("owner.pat.write_repos")}</p>
          {_issue_form(ctx, can_write, "write")}
        </div>
      </details>
    </div>'''


def _tokens(ctx):
    rows = []
    for token in ctx.get("tokens") or []:
        label = token.get("label") or i18n.translate("owner.pat.no_label")
        slug = token.get("slug") or ""
        scope = _tr({"read": "owner.pat.read", "write": "owner.pat.write"}.get(token.get("scope"), "owner.pat.unknown_access"))
        expiry = _expiry(token.get("expires_at"))
        rows.append(f'''<li>
          <div class="record"><span class="member-name">{_e(label)}</span>
            <span class="record-meta"><code>{_e(slug)}</code></span></div>
          <div class="token-scope">{scope}</div>
          <span class="token-expiry"><span class="record-meta">{_tr("owner.pat.until")}</span> {expiry}</span>
          <form method="post" action="/tokens/revoke">{_csrf(ctx)}
            <input type="hidden" name="id" value="{_e(token.get("id", ""))}">
            <button type="submit" class="button button-neutral" aria-label="{_tr("owner.pat.revoke_named", label=label)}">{_tr("owner.access.revoke")}</button>
          </form>
        </li>''')
    listing = '<ul class="token-list">' + "".join(rows) + '</ul>' if rows else (
        _empty("key", i18n.translate("owner.pat.empty"), i18n.translate("owner.pat.empty_hint")))
    return f'''<header class="page-heading"><h1>{_tr("nav.tokens")}</h1>
      <p class="lede">{_tr("owner.pat.lede")}</p>
    </header>
    {_token_reveal(ctx.get("issued"))}
    <section class="panel" aria-labelledby="tokens-title">
      <header class="panel-header"><h2 id="tokens-title">{_tr("owner.pat.mine")}</h2><span class="count">{len(rows)}</span></header>
      {listing}
    </section>
    <section class="panel create invite" aria-labelledby="issue-title">
      <div class="create-copy"><h2 id="issue-title">{_tr("owner.pat.issue")}</h2>
      <p>{_tr("owner.pat.issue_note")}</p></div>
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
        title = ctx.get("slug") or i18n.translate("nav.repository")
        return repo_document({**ctx, "_ui_localized": True}, "Репозиторий", title, _repo(ctx))
    if page == "file_history":
        key = ("history.blame" if "blame_start" in ctx["versions"] else
               "history.comparison" if ctx["versions"].get("base") else "history.file")
        title = i18n.translate(key) + " · " + ctx["path"]
        panel = _versions_panel(ctx, ctx["versions"], ctx["branch"], ctx["path"])
        return repo_document({**ctx, "_ui_localized": True}, "Репозиторий", title,
                             repo_header(ctx, "code", ctx["slug"]) + panel)
    if page == "large_repo":
        from forge_large_ui import render_repo
        return render_repo(ctx)
    if page == "large_tags":
        from forge_large_ui import render_tags
        return render_tags(ctx)
    if page == "repo_settings":
        title = i18n.translate("repo.settings_title")
        from forge_large_ui import settings_panel
        agent_panel=""
        if ctx.get("discussions_enabled") and ctx.get("permission")=="owner" and good_slug(ctx.get("slug")):
            home="/r/"+ctx["slug"]
            import forge_wake_ui
            wake_link=forge_wake_ui.settings_link(ctx)
            wake=(" · "+wake_link) if wake_link else ""
            hook=(f' · <a href="{home}/webhooks">{_tr("owner.hooks.title")}</a>' if ctx.get("webhook_settings_available") else '')
            agent_panel=(f'<section class="panel integration-panel" aria-labelledby="integration-title">'
                         f'<header class="panel-header"><h2 id="integration-title">{_tr("owner.repo.integrations")}</h2></header>'
                         f'<div class="integration-copy"><p><a href="{home}/settings/agents">{_tr("owner.repo.agents")}</a>{wake}{hook}</p>'
                         f'<p>{_tr("owner.repo.mcp_address")} <code>/repos/{ctx["slug"]}/mcp</code></p></div></section>')
        advanced = settings_panel(ctx)
        if advanced and i18n.locale() == "en":
            advanced = (f'<p class="notice" role="status" data-owner-partial>{_tr("owner.repo.large_fallback")}</p>'
                        f'<div class="language-fallback" lang="ru">{advanced}</div>')
        sections = [("access-title","owner.access.title")]
        if agent_panel:
            sections.append(("integration-title","owner.repo.integrations"))
        if advanced:
            sections.append(("wb-advanced","code.limits_heading"))
            advanced = f'<div id="wb-advanced" class="wb-advanced-settings">{advanced}</div>'
        index = _page_links(sections, "wb.settings.sections") if len(sections) > 1 else ""
        settings = _repo_settings(ctx, index=index, extra=agent_panel+advanced)
        return repo_document({**ctx, "_ui_localized": True}, title, title, settings, tab="settings")
    if page == "issue_changed":
        from forge_issue_ui import issue_changed
        title = i18n.translate("wb.edit.conflict")
        return repo_document({**ctx, "_ui_localized": True}, title, title, issue_changed(ctx), tab="issues")
    if page == "markdown_preview":
        return _draft_preview(ctx)
    if page == "pulls":
        title = i18n.translate("repo.pulls")
        return repo_document({**ctx, "_ui_localized": True}, title, title, _pull_list(ctx), tab="pulls")
    if page == "pull":
        view = i18n.translate("repo.pull")
        title = (ctx.get("pull") or {}).get("title") or view
        return repo_document({**ctx, "_ui_localized": True}, view, title, _pull_detail(ctx), tab="pulls")
    if page in ("discussions", "discussion", "discussion_audit") and ctx.get("discussions_enabled") is True:
        from forge_discussion_ui import render as render_discussion
        return render_discussion(page, ctx)
    if page in ("issues", "issue"):
        from forge_issue_ui import issue_detail, issue_list
        title = i18n.translate("repo.issues") if page == "issues" else (
            (ctx.get("issue") or {}).get("title") or i18n.translate("repo.issue"))
        return repo_document({**ctx, "_ui_localized": True}, i18n.translate("repo.issues"), title,
                             issue_list(ctx) if page == "issues" else issue_detail(ctx), tab="issues")
    if page == "settings":
        return _document(i18n.translate("nav.access"), _shell("settings", "Доступ", _settings(ctx), {**ctx, "_ui_localized": True}))
    if page == "tokens":
        return _document(i18n.translate("nav.tokens"), _shell("tokens", "Токены Git", _tokens(ctx), {**ctx, "_ui_localized": True}))
    message = ctx.pop("message", None) or "Вернитесь на главную и попробуйте ещё раз."
    if ctx.get("username"):
        paused = ctx.get("history_paused_settings") if ctx.get("role") == "owner" else None
        return _document(i18n.translate("error.title"), _shell("", "Ошибка", _error(message, history_paused_settings=paused), {**ctx, "_ui_localized": True}))
    return _document(i18n.translate("error.title"), f'<main class="standalone" id="content" tabindex="-1">{_brand()}{_error(message, False)}</main>')
