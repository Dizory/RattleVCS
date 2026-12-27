"""Private, read-only browser routes for an explicitly marked Large Git repo.

The router passes a strict, once-decoded query dictionary. URLs select a view
and a tree path from a pinned branch tip. A file version can select a revision
within that path's visible history window. The renderer escapes all values.
"""

import re
import time
import unicodedata
from urllib.parse import urlencode

import forge_large_multi as multi
import forge_refs as refs

import forge_auth as auth
import forge_git as git
import forge_large_browse as browse
import forge_large_graph as graph
import forge_large_mode as mode

OID = re.compile(r"[0-9a-f]{40}", re.ASCII)
BLAME_START = re.compile(r"[1-9][0-9]{0,3}", re.ASCII)
ZERO = "0" * 40
READ_PERMISSIONS = frozenset(("owner", "contributor", "viewer"))
SECTIONS = frozenset(("tree", "file", "history", "versions"))
class TagsPaused(mode.LargeModeError):
    """Tagged profile paused; keep entire repository intact."""

class HistoryPaused(mode.LargeModeError):
    """Known profile with its server switch disabled; keep data intact."""


UNSUPPORTED_NAME_CATEGORIES = frozenset(("Cc", "Cf", "Cs"))


def _selection(query, *, branch_enabled=False):
    if not isinstance(query,dict):
        raise ValueError("Invalid Large Git view")
    branch = query.get("branch","main")
    if "branch" in query:
        if not branch_enabled or not refs.good_branch(branch):
            raise ValueError("Invalid Large Git branch")
        query={k:v for k,v in query.items() if k!="branch"}
    keys = set(query)
    if not {"view", "tip"} <= keys:
        raise ValueError("Invalid Large Git view")
    section, pin, raw_path = query["view"], query["tip"], query.get("path", "")
    if (not isinstance(section, str) or section not in SECTIONS
            or not isinstance(pin, str) or not OID.fullmatch(pin) or pin == ZERO):
        raise ValueError("Invalid Large Git view")
    blame = None
    if section == "versions":
        if keys not in ({"view", "tip", "path"}, {"view", "tip", "path", "rev"},
                        {"view", "tip", "path", "rev", "base"}, {"view", "tip", "path", "rev", "blame"}):
            raise ValueError("Invalid Large Git view")
        for key in keys & {"rev", "base"}:
            revision = query[key]
            if not isinstance(revision, str) or not OID.fullmatch(revision) or revision == ZERO:
                raise ValueError("Invalid file revision")
        if "blame" in query:
            value = query["blame"]
            if (not isinstance(value, str) or not BLAME_START.fullmatch(value)
                    or (blame := int(value)) > browse.MAX_BLAME_LINES):
                raise ValueError("Invalid file line history start")
    elif keys not in ({"view", "tip"}, {"view", "tip", "path"}):
        raise ValueError("Invalid Large Git view")
    # Same 4094-byte total, 64-segment and 255-byte component limits used by the
    # standard Forge browser; rejects empty/dot and reserved .git components,
    # delimiter characters and control bytes. No normalizing or double-decode.
    path = tuple(item.decode("utf-8", "strict") for item in git._path_parts(raw_path))
    if any(unicodedata.category(char) in UNSUPPORTED_NAME_CATEGORIES for item in path for char in item):
        raise ValueError("Invalid Large Git path encoding")
    if (section == "history" and "path" in query) or (section in ("file", "versions") and not path):
        raise ValueError("Path does not match Large Git view")
    return section, pin, path, blame


def _name(slug, session):
    if not auth.good_slug(slug):
        raise FileNotFoundError()
    if not isinstance(session, tuple) or len(session) != 3 or not auth.good_username(session[0]):
        raise PermissionError()
    return session[0]


def _live(svc, slug, name, token):
    # Read session and grant on the SAME committed SQLite snapshot. A supplied
    # session tuple or a user's role alone is not a usable grant witness.
    digest = auth._token_digest(token)
    if digest is None:
        raise PermissionError()
    with svc.store._connection(snapshot=True) as conn:
        session = auth._session_row(conn, digest, int(time.time()))
        permission = auth._access(conn, name, slug) if session and session[0] == name else "none"
    if not session or session[0] != name:
        raise PermissionError()
    if permission not in READ_PERMISSIONS:
        raise FileNotFoundError()
    return session, permission


def _repository(svc, slug):
    if not svc.stream_enabled:
        raise FileNotFoundError()
    path = git.repo_path(svc.root, slug)
    if not mode.mode(path):
        raise FileNotFoundError()
    import forge_history_profile as history
    import forge_large_tag_profile as tags
    if not getattr(svc,"large_tags_enabled",False) and tags.tags_enabled(path):raise TagsPaused("Large tag profile is disabled")
    if not getattr(svc,"history_enabled",False) and history.is_extended(path):raise HistoryPaused("Extended history is disabled")
    return path


def _error(handler, session, status, message):
    return handler.page("error", session, status=status, message=message)


def _matches_version(value, oid):
    if oid is None:
        return value is None
    return isinstance(value, dict) and value.get("oid") == oid


def _matches_blame(content, start):
    if start is None:
        return "blame" not in content and "blame_start" not in content
    returned = content.get("blame_start")
    return (type(returned) is int and returned == start and "blame" in content
            and browse.valid_blame(content["blame"], content.get("version")))


def _serve(handler, slug, section, expected_tip, path, name, token, branch="main", *,
           revision=None, base=None, blame=None):
    svc = handler.server
    enabled = bool(getattr(svc,"branch_enabled",False))
    if not refs.good_branch(branch) or (not enabled and branch!="main"):
        raise FileNotFoundError()
    def snapshot(repo):
        if not enabled:
            return {},graph.tip(repo)
        lookup=multi.heads(repo)
        if branch not in lookup and (lookup or branch!="main"):
            raise FileNotFoundError()
        return lookup,lookup.get(branch)
    slots = svc.stream_slots
    outcome = None
    content = None
    work_slot = False

    try:
        try:
            with svc.transaction(slug, name, session_token=token):
                _live(svc, slug, name, token)
                repo = _repository(svc, slug)
                choices,pinned = snapshot(repo)
                if expected_tip is not None and pinned != expected_tip:
                    outcome = "stale"
                elif pinned is None:  # The root landing is the only allowed unpinned view.
                    outcome = "unborn"
                elif not slots.acquire(False):
                    outcome = "busy"
                else:
                    work_slot = True
                    try:
                        options = {"branch": branch, "multiref": True} if enabled else {}
                        if revision is not None:
                            options["revision"] = revision
                        if base is not None:
                            options["base"] = base
                        if blame is not None:
                            options["blame"] = blame
                        content = browse.view(repo, expected_tip=pinned, section=section, path=path,
                                              deadline=time.monotonic() + browse.READ_SECONDS,
                                              **options)
                        if (not isinstance(content, dict) or content.get("tip") != pinned
                                or content.get("section") != section or content.get("path") != path
                                or not _matches_blame(content, blame)):
                            outcome = "invalid"
                        elif section == "versions":
                            if (not _matches_version(content.get("version"), revision)
                                    or (base is None and "base" in content)
                                    or not _matches_version(content.get("base"), base)):
                                outcome = "invalid"
                    except browse.BrowseStale:
                        outcome = "stale"
                    except FileNotFoundError:
                        outcome = "missing"
                    except browse.BrowseError:
                        outcome = "invalid"

            # A repo guard protects the snapshot while reading; do not hold it
            # while formatting or writing to the client's socket. Revalidate
            # even failure answers after work so a revoked reader gets no hints.
            with svc.transaction(slug, name, session_token=token):
                _live(svc, slug, name, token)
                verified=_repository(svc, slug)
                choices,current = snapshot(verified)
                import forge_history_profile as history
                extended = bool(getattr(svc,"history_enabled",False) and history.is_extended(verified))
                import forge_large_tag_routes as tag_routes
                tag_flags=tag_routes.flags(svc,verified) if getattr(svc,"large_tags_enabled",False) else {}
                live, permission = _live(svc, slug, name, token)
                if current != pinned:
                    outcome = "stale"
        except TagsPaused:
            live, permission = _live(svc, slug, name, token)
            outcome = "tags_paused"
        except HistoryPaused:
            live, permission = _live(svc, slug, name, token)
            outcome = "history_paused"
        except (mode.LargeModeError, graph.GraphError):
            live, _ = _live(svc, slug, name, token)
            outcome = "unavailable"
    finally:
        if work_slot:
            slots.release()

    if outcome == "stale":
        return _error(handler, live, 409, "Ветка изменилась. Откройте репозиторий заново.")
    if outcome == "missing":
        raise FileNotFoundError()
    if outcome == "tags_paused":
        return handler.page("error",live,status=503,message="Поддержка тегов Large Git на сервере выключена. Данные репозитория сохранены.",
                            **({"history_paused_settings":slug} if permission=="owner" else {}))
    if outcome == "history_paused":
        return handler.page("error",live,status=503,message="Расширенная история на сервере выключена. Данные репозитория сохранены.",
                            **({"history_paused_settings":slug} if permission=="owner" else {}))
    if outcome == "unavailable":
        return _error(handler, live, 503, "Не удалось открыть репозиторий. Попробуйте снова позже.")
    if outcome == "invalid":
        return _error(handler, live, 503, "Не удалось открыть этот раздел. Попробуйте снова позже.")
    if outcome == "busy":
        return handler.reply(429, b"Try again later", extra=[("Retry-After", "30")])
    origin = svc.origin
    return handler.page("large_repo", live, slug=slug, tip=pinned, browse=content,
                        permission=permission, large_mode_enabled=True, large_mode_issues=True, **tag_flags, large_downloads_enabled=True,
                        large_delta_enabled=bool(getattr(svc,"delta_enabled",False)),
                        origin=origin, clone_url=origin + "/git/" + slug + ".git",
                        **({"large_history_extended":True} if extended else {}),
                        **({"import_512_enabled":True} if getattr(svc,"import_512_enabled",False) else {}),
                        **({"large_pr_enabled":True} if getattr(svc,"large_pr_enabled",False) and enabled else {}),
                        **({"large_thin_enabled":True} if getattr(svc,"thin_enabled",False) else {}),
                        **({"large_branches_enabled":True,"branch_heads":choices,"branch":branch,
                            "branches":list(choices)} if enabled else {}))


def get(handler, slug, query_dict, session, token):
    """GET/HEAD /r/<slug>/large: a current commit pin is required."""
    name = _name(slug, session)
    _live(handler.server, slug, name, token)
    section, pinned, path, blame = _selection(
        query_dict, branch_enabled=bool(getattr(handler.server,"branch_enabled",False)))
    return _serve(handler, slug, section, pinned, path, name, token, query_dict.get("branch", "main"),
                  revision=query_dict.get("rev"), base=query_dict.get("base"), blame=blame)


def landing(handler, slug, session, token, *, branch="main"):
    """Repository landing: choose the current main root, or show unborn main."""
    name = _name(slug, session)
    _live(handler.server, slug, name, token)
    return _serve(handler, slug, "tree", None, (), name, token,branch)

def create(handler,data,session,token):
    """Authenticated mutation; dispatcher checked CSRF and same-origin form."""
    svc=handler.server
    if not getattr(svc,"branch_enabled",False):
        raise FileNotFoundError()
    if set(data)!={"slug","source","tip","name","csrf"}:
        raise ValueError("Invalid branch form")
    slug,source,tip,new=data["slug"],data["source"],data["tip"],data["name"]
    identity=_name(slug,session)
    if not refs.good_branch(source) or not refs.good_branch(new) or not OID.fullmatch(tip) or tip==ZERO:
        raise ValueError("Invalid branch request")
    outcome=None
    with svc.transaction(slug,identity,write=True,session_token=token):
        def allowed():
            _,permission=_live(svc,slug,identity,token)
            if permission not in ("contributor","owner"):raise PermissionError()
            return True
        allowed()
        repo=_repository(svc,slug)
        if not svc.stream_slots.acquire(False):
            outcome="busy"
        else:
            try:
                until=time.monotonic()+graph.MAX_SECONDS
                current=multi.heads(repo,deadline=until)
                if current.get(source)!=tip or new in current:
                    outcome="stale"
                else:
                    multi.receive_branch(repo,new,ZERO,tip,{},deadline=until,authorize=allowed)
            except graph.PublicationUncertain:
                outcome="uncertain"
            except graph.GraphError:
                outcome="refused"
            finally:
                svc.stream_slots.release()
    if outcome=="busy":return handler.reply(429,b"Try again later",extra=[("Retry-After","30")])
    if outcome=="uncertain":return _error(handler,session,503,"Не удалось подтвердить запись. Проверьте ветки перед повтором.")
    if outcome:return _error(handler,session,409,"Ветка не создана. Проверьте имя, текущий коммит и лимит веток.")
    return handler.redirect("/r/"+slug+"/large?"+urlencode({"branch":new,"view":"tree","tip":tip}))
