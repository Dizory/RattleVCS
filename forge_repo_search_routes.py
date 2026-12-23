"""Browser and scoped service adapters for the same private repo search."""
import hmac
import re
import time
from urllib.parse import urlencode

import forge_auth as auth
import forge_git as git
from forge_repo_search import (SearchBusy, SearchError, SearchStale, SearchUnavailable,
                               MAX_RESULTS)


ROUTE = re.compile(r"/r/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)/search", re.ASCII)
_PAGE_TITLE = "Поиск по коду"


def base(slug):
    return "/r/" + slug + "/search"


def _live(service, slug, session, token, *, csrf=None):
    digest = auth._token_digest(token)
    if not digest or not session:
        raise auth.ActorDenied("current browser session required")
    with service.store._connection(snapshot=True) as conn:
        row = auth._session_row(conn, digest, int(time.time()))
        if row is None or row[0] != session[0]:
            raise auth.ActorDenied("current browser session required")
        access = auth._access(conn, row[0], slug)
        if csrf is not None and (auth._token_digest(csrf) is None or not hmac.compare_digest(row[2], csrf)):
            raise auth.ActorDenied("current browser CSRF required")
    if access == "none":
        raise FileNotFoundError()
    return access


def _context(service, slug, session, token, *, listed, branch):
    access = _live(service, slug, session, token)
    ctx = dict(slug=slug, username=session[0], role=session[1], csrf=session[2], permission=access,
               repo_search_enabled=True, discussions_enabled=getattr(service, "discussions_enabled", False),
               large_mode_enabled=listed["large"], large_branches_enabled=listed["named"], branch=branch,
               heads=listed["heads"])
    if listed["large"]:
        repo = git.repo_path(service.root, slug)
        from forge_pull_routes import large_available
        ctx["large_pr_enabled"] = bool(large_available(service, repo))
        if getattr(service, "large_tags_enabled", False):
            from forge_large_tag_routes import flags
            ctx.update(flags(service, repo))
    return ctx


def serve(handler, slug, query, session, token):
    service = handler.server
    search = getattr(service, "repo_search", None)
    if search is None or not auth.good_slug(slug):
        raise FileNotFoundError()
    authorize = lambda: _live(service, slug, session, token)
    authorize()
    from forge_repo_search_ui import render
    if handler.command in ("GET", "HEAD"):
        if set(query) - {"branch", "path"}:
            raise ValueError("invalid search view")
        branch = query.get("branch")
        try:
            path = query.get("path", "")
            git._path_parts(path)
            listed = search.branch_choices(slug, authorize)
            heads = listed["heads"]
            branch = branch or ("main" if "main" in heads or not heads else sorted(heads)[0])
            if not git.forge_refs.good_branch(branch) or (branch not in heads and (heads or branch != "main")):
                raise FileNotFoundError()
            ctx = _context(service, slug, session, token, listed=listed, branch=branch)
            return handler.reply(200, render(ctx, path=path).encode(), "text/html; charset=utf-8")
        except SearchUnavailable:
            return handler.page("error", session, status=503, message="Не удалось проверить ветки репозитория.")
        except SearchBusy:
            return handler.page("error", session, status=429, message="Поиск занят. Попробуйте ещё раз.")
    if handler.command != "POST" or query:
        raise FileNotFoundError()
    fields = handler.form(16384)
    if handler.headers.get_all("Authorization", []) or handler.headers.get_all("Content-Encoding", []):
        raise ValueError("invalid browser search form")
    if set(fields) != {"csrf", "branch", "expected_tip", "query", "path", "mode"}:
        raise ValueError("invalid browser search form")
    verify = lambda: _live(service, slug, session, token, csrf=fields["csrf"])
    verify()
    wanted = {name: value for name, value in fields.items() if name != "csrf"}
    branch = wanted["branch"]
    stale = False
    try:
        try:
            result = search.search(slug, verify, **wanted)
        except SearchStale:
            stale, result = True, None
        # Recheck again before returning an HTML page. Another Large Git
        # request can now own the reader slot; return the same transient
        # status even if the first scan already succeeded.
        listed = search.branch_choices(slug, verify)
    except SearchBusy:
        return handler.page("error", session, status=429, message="Поиск занят. Подождите секунду и повторите.")
    except SearchUnavailable:
        return handler.page("error", session, status=503, message="Не удалось проверить содержимое репозитория.")
    heads = listed["heads"]
    if stale:
        # Do not rerun an old query without the human seeing the new pin.
        branch = branch if branch in heads else ("main" if "main" in heads or not heads else sorted(heads)[0])
        ctx = _context(service, slug, session, token, listed=listed, branch=branch)
        return handler.reply(409, render(ctx, path=wanted["path"], term=wanted["query"], mode=wanted["mode"],
                                       stale=True).encode(), "text/html; charset=utf-8")
    if heads.get(branch) != result["tip"]:
        return handler.page("error", session, status=409, message="Ветка изменилась. Откройте поиск заново.")
    ctx = _context(service, slug, session, token, listed=listed, branch=branch)
    return handler.reply(200, render(ctx, path=wanted["path"], term=wanted["query"], mode=wanted["mode"],
                                     result=result).encode(), "text/html; charset=utf-8")


def search_agent(domain, token, audience, params):
    from forge_agent_domain import BadRequest, Denied, Unavailable
    service = domain.server
    search = getattr(service, "repo_search", None)
    if search is None:
        raise Unavailable("repository search unavailable")

    def authorize():
        if domain.principal(token, audience, scope="repo.read") is None:
            raise Denied("not permitted")

    try:
        return search.search(domain.slug, authorize, **params)
    except SearchStale:
        from forge_agent_domain import Stale
        raise Stale("selected branch tip changed") from None
    except (SearchBusy, SearchUnavailable):
        raise Unavailable("repository search temporarily unavailable") from None
    except PermissionError:
        raise Denied("not permitted") from None
    except (ValueError, FileNotFoundError, TypeError):
        raise BadRequest("invalid or unavailable search scope") from None


def result_href(ctx, row, tip):
    from forge_ui import _repo_url
    slug, branch = ctx["slug"], ctx["branch"]
    item = row["path"]
    home = _repo_url(slug)
    if ctx["large_mode_enabled"]:
        parameters = {"view": "file", "tip": tip, "path": item}
        if ctx["large_branches_enabled"]:
            parameters["branch"] = branch
        return home + "/large?" + urlencode(parameters)
    return home + "?" + urlencode({"branch": branch, "expected_tip": tip, "path": item})
