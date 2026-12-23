"""Private, pinned HTTP attachments for explicitly marked Large Git repos.

Only an already decoded exact route is passed in. The request names a branch
and displayed tip (and a tree path for raw); it cannot address a loose object.
"""
import os
import re
import stat
import time
import unicodedata
from contextlib import ExitStack
from urllib.parse import quote_from_bytes

import forge_git as git
import forge_large_browse_routes as browse
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_multi as multi
import forge_refs as refs
import forge_source_archive as archives

WORK_SECONDS = 60
RECHECK_SECONDS = 5
TRANSFER_SECONDS = 180
IDLE_SECONDS = 12
CHUNK = 128 * 1024
UNSAFE_NAME = frozenset(("Cc", "Cf", "Cs"))
SNAPSHOT = (409, "Ветка изменилась. Откройте репозиторий заново.")
UNSUPPORTED = (409, "Этот файл или архив нельзя безопасно скачать через браузер. Используйте git clone.")
LIMIT = (413, "Загрузка превышает лимит. Используйте git clone.")
MISSING = (404, "Файл или ветка не найдены.")
UNAVAILABLE = (503, "Не удалось подготовить загрузку. Попробуйте позже.")
BUSY = (429, "Загрузка занята. Попробуйте позже.")
RANGE = (416, "Загрузка по частям не поддерживается.")
MEDIA = {"raw": "application/octet-stream", "zip": "application/zip"}


def _selection(kind, query):
    wanted = {"branch", "tip", "path"} if kind == "raw" else {"branch", "tip"}
    if type(query) is not dict or set(query) != wanted:
        raise ValueError("Invalid Large Git download query")
    branch, pin = query["branch"], query["tip"]
    if not refs.good_branch(branch):
        raise ValueError("Invalid Large Git download branch")
    graph._oid(pin)
    if kind == "zip":
        return branch, pin, ()
    path = tuple(item.decode("utf-8", "strict") for item in git._path_parts(query["path"]))
    if not path or any(unicodedata.category(char) in UNSAFE_NAME for part in path for char in part):
        raise ValueError("Invalid Large Git download path")
    return branch, pin, path


def _snapshot(repo, branch, enabled, deadline):
    graph._check_time(deadline)
    try:
        with graph._repo(repo, multiref=enabled) as state:
            binding = (state.mount, refs.identity(os.fstat(state.root)), refs.identity(os.fstat(state.heads)))
            tip = multi._snapshot(state, deadline)[0].get(branch) if enabled else graph._tip(state)
        return binding, tip
    except OSError:
        raise graph.GraphError("Large Git download snapshot unavailable") from None


def _attachment(name):
    if (not isinstance(name, str) or not name or name in (".", "..") or "/" in name or "\\" in name
            or any(unicodedata.category(char) in UNSAFE_NAME for char in name)):
        raise ValueError("Invalid attachment name")
    raw = name.encode("utf-8", "strict")
    if len(raw) > 255:
        raise ValueError("Invalid attachment name")
    # Keep a quoted, conservative ASCII fallback. A strict UTF-8 RFC 5987
    # value preserves the user's basename, escaping %, ', spaces and quotes.
    fallback = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(" ._-")
    if not fallback or len(fallback) > 128:
        fallback = "download"
    return 'attachment; filename="' + fallback + '"; filename*=UTF-8\'\'' + quote_from_bytes(raw, safe="")


def _headers(kind, payload, expected_name, pin):
    from forge_large_download import RAW, ARCHIVE

    size = payload.size
    if (type(size) is not int or size < (0 if kind == "raw" else 1)
            or payload.filename != expected_name or payload.oid != pin):
        raise ValueError("Invalid prepared download")
    if size > (RAW if kind == "raw" else ARCHIVE):
        raise archives.ArchiveLimit("Prepared download exceeds limit")
    info = os.fstat(payload.file.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 0 or info.st_mode & 0o077 or info.st_size != size or payload.file.tell() != 0):
        raise ValueError("Invalid sealed download")
    return (
        ("Content-Type", MEDIA[kind]), ("Content-Length", str(size)),
        ("Content-Disposition", _attachment(payload.filename)), ("Connection", "close"),
        ("Cache-Control", "private, no-store"), ("X-Accel-Buffering", "no"),
        ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
        ("Cross-Origin-Resource-Policy", "same-origin"), ("X-Frame-Options", "DENY"),
        ("Content-Security-Policy", "default-src 'none'; sandbox"), ("Accept-Ranges", "none"),
    )


def _send(handler, payload, headers):
    deadline = time.monotonic() + TRANSFER_SECONDS
    handler.close_connection = True

    def timeout():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Download transfer deadline")
        handler.connection.settimeout(min(IDLE_SECONDS, remaining))

    # From here, headers may already be visible. Never append an HTTP error
    # or alternative body after a blocking writer, disconnect or short stream.
    try:
        timeout()
        handler.send_response(200)
        for key, value in headers:
            handler.send_header(key, value)
        handler.end_headers()
        left = 0 if handler.command == "HEAD" else payload.size
        while left:
            timeout()
            count = min(CHUNK, left)
            block = payload.file.read(count)
            if not isinstance(block, bytes) or not block or len(block) > count:
                return
            timeout()
            if handler.wfile.write(block) != len(block):
                return
            left -= len(block)
        timeout()
        handler.wfile.flush()
    except (OSError, ValueError):
        return


def _reply(handler, outcome):
    code, message = outcome
    extra = (("Retry-After", "30"),) if code == 429 else (("Accept-Ranges", "none"),) if code == 416 else ()
    return handler.reply(code, message.encode("utf-8"), extra=extra)


def _prepare(kind, repo, slug, branch, pin, path, enabled, deadline, stack):
    from forge_large_download import prepare_raw, prepare_zip

    args = dict(slug=slug, branch=branch, expected_tip=pin, multiref=enabled, deadline=deadline)
    if kind == "raw":
        prepared = prepare_raw(repo, path=path, **args)
        expected = path[-1]
    else:
        prepared = prepare_zip(repo, **args)
        expected = f"{slug}-{pin[:12]}.zip"
    prepared = stack.enter_context(prepared)
    return prepared, _headers(kind, prepared, expected, pin)


def serve(handler, kind, slug, query_dict, session, token):
    """Serve a verified attachment after a second live ACL and exact tip check."""
    if kind not in MEDIA or handler.command not in ("GET", "HEAD"):
        raise FileNotFoundError()
    svc = handler.server
    name = browse._name(slug, session)
    # Derive the principal/grant from the same SQLite snapshot, not the role
    # supplied by the prior dispatcher lookup. Unauthorized callers never
    # inspect repository layout, private paths, branch tips or file metadata.
    browse._live(svc, slug, name, token)
    branch, pin, path = _selection(kind, query_dict)
    if (handler.headers.get_all("Content-Length", []) not in ([], ["0"])
            or handler.headers.get_all("Transfer-Encoding", [])):
        raise ValueError("Download requests cannot include a body")
    ranged = bool(handler.headers.get_all("Range", []) or handler.headers.get_all("If-Range", []))
    deadline = time.monotonic() + WORK_SECONDS
    slot = False
    stack = ExitStack()
    try:
        try:
            with svc.transaction(slug, name, session_token=token):
                browse._live(svc, slug, name, token)
                repo = browse._repository(svc, slug)
                enabled = bool(getattr(svc, "branch_enabled", False))
                if not enabled and branch != "main":
                    outcome = UNSUPPORTED
                else:
                    binding, current = _snapshot(repo, branch, enabled, deadline)
                    if current is None:
                        outcome = MISSING
                    elif current != pin:
                        outcome = SNAPSHOT
                    elif ranged:
                        outcome = RANGE
                    elif not svc.stream_slots.acquire(False):
                        outcome = BUSY
                    else:
                        slot = True
                        try:
                            prepared, headers = _prepare(kind, repo, slug, branch, pin, path, enabled, deadline, stack)
                            outcome = None
                        except archives.ArchiveConflict:
                            outcome = SNAPSHOT
                        except archives.ArchiveUnsupported:
                            outcome = UNSUPPORTED
                        except archives.ArchiveLimit:
                            outcome = LIMIT
                        except FileNotFoundError:
                            outcome = MISSING
                        except (archives.ArchiveError, OSError, ValueError):
                            outcome = UNAVAILABLE

            if slot:
                # Final verification on a freshly opened namespace, even on
                # preparation errors. A grant revoked during costly work gets
                # the ordinary 403/404 rather than a file size/status oracle.
                with svc.transaction(slug, name, session_token=token):
                    browse._live(svc, slug, name, token)
                    latest_repo = browse._repository(svc, slug)
                    if (bool(getattr(svc, "branch_enabled", False)) != enabled
                            or _snapshot(latest_repo, branch, enabled, time.monotonic() + RECHECK_SECONDS)
                            != (binding, pin)):
                        outcome = SNAPSHOT
                    browse._live(svc, slug, name, token)
        except (graph.GraphError, mode.LargeModeError):
            browse._live(svc, slug, name, token)
            outcome = UNAVAILABLE
        if outcome is not None:
            return _reply(handler, outcome)
        # Keep the heavy-stream slot through socket completion, but not the
        # repo/SQLite/native locks. Only the completed sealed file is sent.
        return _send(handler, prepared, headers)
    finally:
        try:
            stack.close()
        except (OSError, ValueError):
            pass  # Closing a discarded spool cannot emit a second response.
        finally:
            if slot:
                svc.stream_slots.release()
