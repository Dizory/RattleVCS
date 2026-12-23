"""Owner-only Forge service credential settings controller for the lab.

Runtime integration may dispatch ROUTE.fullmatch(raw_path) here using the same
trusted server/session helpers as Forge settings. Never accept a bearer as an
owner session. Render one-time plaintext only after the management transaction
has committed and never include it in a redirect, URL, header, or listing.
"""
from datetime import datetime, timezone
from html import escape
import re
import time
from urllib.parse import parse_qsl

import forge_agent_identity as agent
import forge_auth as auth


ROUTE = re.compile(r"/r/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)/settings/agents(?:/(create|revoke|rotate))?", re.ASCII)
_FORM_BYTES = 4096
_FORM_SECONDS = 10
_SCOPE_NAMES = {
    "repo.read": "Чтение репозитория",
    "discussion.read": "Чтение обсуждений",
    "discussion.write": "Запись в обсуждения",
    "discussion.moderate": "Модерация обсуждений",
    "wake.consume": "Приём событий для привязанного агента",
    "issue.read": "Чтение задач",
    "issue.write": "Запись в задачи",
    "pr.read": "Чтение запросов на слияние",
    "pr.write": "Запись в запросы на слияние",
    "pr.merge": "Слияние: разрешение само по себе не включает слияние",
}
_SCOPE_FIELDS = {"scope_" + scope.replace(".", "_"): scope for scope in sorted(agent.SCOPES)}


def _base(slug):
    return "/r/" + slug + "/settings/agents"


def _session(conn, session, token):
    if (not isinstance(session, tuple) or len(session) != 3
            or not auth.good_username(session[0]) or auth._token_digest(token) is None):
        raise auth.ActorDenied("Current owner session required")
    current = auth._session_row(conn, auth._token_digest(token), int(time.time()))
    if current is None or current[0] != session[0] or current[1] != "owner":
        raise auth.ActorDenied("Current owner session required")
    return current


def _read_form(handler):
    headers = handler.headers
    if headers.get_all("Origin", []) != [handler.server.origin]:
        raise auth.ActorDenied("Current owner origin required")
    lengths = headers.get_all("Content-Length", [])
    if (headers.get_all("Content-Type", []) != ["application/x-www-form-urlencoded"]
            or headers.get_all("Transfer-Encoding", []) or headers.get_all("Content-Encoding", [])
            or len(lengths) != 1 or not re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0], re.ASCII)):
        raise ValueError("Invalid service credential form")
    size = int(lengths[0])
    if size > _FORM_BYTES:
        raise ValueError("Invalid service credential form")
    data = bytearray()
    stop = time.monotonic() + _FORM_SECONDS
    original = handler.connection.gettimeout()
    try:
        while len(data) < size:
            left = stop - time.monotonic()
            if left <= 0:
                raise TimeoutError("Service credential form deadline")
            handler.connection.settimeout(min(5, left))
            chunk = handler.rfile.read1(size - len(data))
            if not chunk:
                raise ValueError("Invalid service credential form")
            data.extend(chunk)
    finally:
        handler.connection.settimeout(original)
    raw = data.decode("ascii", "strict")
    if re.search(r"%(?![0-9a-fA-F]{2})", raw):
        raise ValueError("Invalid service credential form")
    pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True, errors="strict",
                    max_num_fields=4+len(_SCOPE_FIELDS))
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Invalid service credential form")
    return fields


def _days(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]?", value, re.ASCII):
        raise ValueError("Invalid service credential lifetime")
    return int(value)


def _html(title, content):
    return ("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>" + escape(title) + "</title></head><body><main><h1>" + escape(title)
            + "</h1>" + content + "</main></body></html>").encode("utf-8")


def _hidden(name, value):
    return '<input type="hidden" name="' + escape(name) + '" value="' + escape(value) + '">'


def _listing(slug, csrf, records):
    base = _base(slug)
    csrf_field = _hidden("csrf", csrf)
    rows = []
    for record in records:
        principal = record.principal
        identifier = _hidden("credential_id", principal.credential_id)
        scope_names = ", ".join(sorted(principal.scopes))
        label = "Активен" if record.active else "Недействителен"
        until = datetime.fromtimestamp(principal.expires_at, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        rows.append(
            "<li><strong>" + escape(record.label) + "</strong> <code>" + escape(principal.author)
            + "</code> <span>" + escape(label) + "</span>"
            + "<p><code>" + escape(principal.audience) + "</code> · <code>" + escape(scope_names) + "</code>"
            + " · до " + escape(until) + "</p>"
            + '<form method="post" action="' + base + '/rotate">' + csrf_field + identifier
            + '<label>Срок замены, дней <input type="number" name="days" min="1" max="90" value="30" required></label> '
            + '<button type="submit">Заменить токен</button></form>'
            + '<form method="post" action="' + base + '/revoke">' + csrf_field + identifier
            + '<button type="submit">Отозвать токен</button></form></li>')
    checkboxes = "".join(
        '<label><input type="checkbox" name="' + escape(field) + '" value="1"> '
        + escape(_SCOPE_NAMES[scope]) + ' (<code>' + escape(scope) + '</code>)</label><br>'
        for field, scope in _SCOPE_FIELDS.items())
    form = ('<form method="post" action="' + base + '/create">' + csrf_field
            + '<label>Название без секретов <input type="text" name="label" maxlength="80" required></label><br>'
            + '<label>Кому предназначен токен <select name="audience" required>'
            + '<option value="" selected disabled>Выберите интерфейс</option>'
            + '<option value="forge-api">Forge API</option><option value="forge-mcp">Forge MCP</option>'
            + '</select></label><br>'
            + '<label>Срок, дней <input type="number" name="days" min="1" max="90" value="30" required></label>'
            + '<fieldset><legend>Разрешённые действия</legend>' + checkboxes + '</fieldset>'
            + '<button type="submit">Выпустить токен</button></form>')
    return _html("Сервисные токены · " + slug,
                 "<p>Каждый токен действует только в этом репозитории и в выбранном интерфейсе. "
                 "Разрешения задаются отдельно.</p><h2>Выпустить токен</h2>" + form
                 + "<h2>Выданные токены</h2>" + ("<ul>" + "".join(rows) + "</ul>" if rows else "<p>Токенов нет.</p>"))


def _one_time(slug, result, raw):
    return _html("Сохраните токен · " + slug,
                 "<p>Репозиторий: <code>" + escape(slug) + "</code>. Интерфейс: <code>"
                 + escape(result.principal.audience) + "</code>.</p>"
                 + '<p><code id="service-token">' + escape(raw) + '</code></p>'
                 + "<p>Этот токен показывается один раз. Если не успели его сохранить, замените токен.</p>"
                 + '<p><a href="' + _base(slug) + '">Вернуться к токенам</a></p>')


def _error(text):
    return _html("Сервисные токены", "<p>" + escape(text) + "</p>")


def _response(handler, status, body, *, location=None, allow=None):
    handler.close_connection = True
    try:
        handler.send_response(status)
        for key, value in (
            ("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body))),
            ("Cache-Control", "private, no-store"), ("Pragma", "no-cache"), ("Expires", "0"),
            ("Connection", "close"), ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "same-origin"), ("X-Frame-Options", "DENY"), ("X-Robots-Tag", "noindex, nofollow"),
            ("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
        ):
            handler.send_header(key, value)
        if location is not None:
            handler.send_header("Location", location)
        if allow is not None:
            handler.send_header("Allow", allow)
        handler.end_headers()
        if handler.command != "HEAD" and body:
            handler.wfile.write(body)
    except OSError:
        # Never retry/append after headers, including a failed one-time view.
        pass
    return status


def _operation(handler, slug, action, session, token):
    store = handler.server.store
    if action is None:
        if handler.command not in ("GET", "HEAD"):
            return 405, _error("Метод запроса не поддерживается."), None
        if handler.headers.get_all("Content-Length", []) not in ([], ["0"]) or handler.headers.get_all("Transfer-Encoding", []):
            raise ValueError("Unexpected settings request body")
        with store._connection(snapshot=True) as conn:
            current = _session(conn, session, token)
            records = agent.list_credentials(conn, actor=(token, current[2]), slug=slug)
        return 200, _listing(slug, current[2], records), None
    if handler.command != "POST":
        return 405, _error("Метод запроса не поддерживается."), None
    if not isinstance(session, tuple) or len(session) != 3 or auth._token_digest(token) is None:
        raise auth.ActorDenied("Current owner session required")
    fields = _read_form(handler)
    with store._connection(write=True) as conn:
        _session(conn, session, token)
        actor = token, fields.get("csrf")
        if action == "create":
            required = {"audience", "label", "days", "csrf"}
            if not required <= fields.keys() or set(fields) - required - _SCOPE_FIELDS.keys():
                raise ValueError("Invalid service credential form")
            if any(fields[field] != "1" for field in _SCOPE_FIELDS.keys() & fields.keys()):
                raise ValueError("Invalid service credential scope selection")
            result = agent.issue(conn, actor=actor, audience=fields["audience"], slug=slug, label=fields["label"],
                                 scopes=tuple(scope for field, scope in _SCOPE_FIELDS.items() if field in fields),
                                 days=_days(fields["days"]))
        elif action == "rotate":
            if set(fields) != {"credential_id", "days", "csrf"}:
                raise ValueError("Invalid service credential form")
            result = agent.rotate(conn, actor=actor, slug=slug, credential_id=fields["credential_id"],
                                   days=_days(fields["days"]))
        else:
            if set(fields) != {"credential_id", "csrf"}:
                raise ValueError("Invalid service credential form")
            agent.revoke(conn, actor=actor, slug=slug, credential_id=fields["credential_id"])
            return 303, b"", _base(slug)

    # Store._connection has committed. An interrupted or repeated GET does not
    # retain or re-display this bearer. Rotate if the one response was missed.
    return (201 if action == "create" else 200), _one_time(slug, result, result.take_token()), None


def serve(handler, slug, action, session, token):
    """Serve one exact owner-only route from ROUTE; no bearer-auth substitute."""
    parts = getattr(handler, "requestline", "").split()
    match = ROUTE.fullmatch(handler.path)
    if match is None or match.groups() != (slug, action) or len(parts) < 2 or parts[1] != handler.path:
        return _response(handler, 404, _error("Страница не найдена."))
    try:
        status, body, location = _operation(handler, slug, action, session, token)
    except PermissionError:
        status, body, location = 403, _error("Нужна действующая сессия владельца."), None
    except (ValueError, TypeError):
        status, body, location = 400, _error("Проверьте параметры запроса."), None
    except TimeoutError:
        status, body, location = 408, _error("Время ожидания истекло."), None
    except (auth.StoreError, OSError):
        status, body, location = 503, _error("Хранилище сервисных токенов временно недоступно."), None
    allow = ("GET, HEAD" if action is None else "POST") if status == 405 else None
    return _response(handler, status, body, location=location, allow=allow)
