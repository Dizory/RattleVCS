"""Opt-in, single-repository ASGI wake routes; no background tasks or executor.

Mount only after explicit configuration of one repository and the serving
origin. Every SQLite operation checks fresh authorization. The app does not
listen, use a network client, start commands, or act on wake payloads.
"""
import json
import re
from urllib.parse import urlsplit

import forge_auth as auth
import forge_events as events


MAX_BODY = 4096
MAX_HEADERS = 8192
_COOKIE = b"__Host-rvsession"
_BROWSER_TOKEN = re.compile(rb"[A-Za-z0-9_-]{43}", re.ASCII)
_BEARER = re.compile(rb"Bearer rva_api_[A-Za-z0-9_-]{43}", re.ASCII)
_MACHINE = {
    "claim": ({"agent_id"}, {"lease_seconds"}),
    "status": ({"agent_id", "job_id"}, set()),
    "finish": ({"agent_id", "job_id", "lease_token", "outcome"}, set()),
}
_ADMIN = {
    "subscriptions/create": ({"agent_id", "kinds"}, {"entity", "audience"}),
    "subscriptions/cancel": ({"subscription_id"}, set()),
    "jobs/cancel": ({"job_id"}, set()),
}
# Public owner-facing choices exactly match deployed transactional emitters.
# Internal event kinds remain available to bounded domain tests and future
# publishers, not to an owner selecting a trigger that cannot currently fire.
SUPPORTED_SUBSCRIPTION_KINDS = frozenset({
    "discussion.category.created","discussion.topic.created","discussion.reply.created",
    "discussion.answer.changed","discussion.lock.changed","discussion.content.hidden",
    "issue.opened","issue.closed","issue.reopened","issue.reply.created",
    "pr.opened","pr.closed","pr.reply.created","pr.merged",
})
_ACTIONS = {action: (False, action) for action in _MACHINE}
_ACTIONS.update({"admin/" + action: (True, action) for action in _ADMIN})
ROUTE = re.compile(r"/repos/([a-z0-9][a-z0-9-]{0,62})/api/v1/wake/("
                   + "|".join(re.escape(action) for action in _ACTIONS) + r")", re.ASCII)


def _fields(table, action, data):
    if type(data) is not dict or action not in table:
        raise events.EventError("invalid wake route data")
    required, optional = table[action]
    if required - data.keys() or data.keys() - required - optional:
        raise events.EventError("invalid wake route data")


def machine_call(store, slug, action, *, token, audience, data):
    """Call from an already mapped machine route; audience is route-owned."""
    _fields(_MACHINE, action, data)
    with store._connection(write=action != "status", snapshot=action == "status") as conn:
        if action == "claim":
            claimed = events.claim(conn, slug=slug, token=token, audience=audience, **data)
            result = {"job": None if claimed is None else {
                "job_id": claimed.job_id, "lease_token": claimed.lease_token,
                "lease_until": claimed.lease_until, "attempt": claimed.attempt, "wake": claimed.wake}}
        elif action == "status":
            result = events.status(conn, slug=slug, token=token, audience=audience, **data)
        else:
            result = {"state": events.finish(conn, slug=slug, token=token, audience=audience, **data)}
    # In particular, never disclose a provisional lease before COMMIT.
    return result


def owner_call(store, slug, action, *, actor, data):
    """Call from a live browser owner route after ordinary CSRF/origin checks."""
    _fields(_ADMIN, action, data)
    if action == "subscriptions/create":
        kinds = data["kinds"]
        if (type(kinds) not in (tuple,list,set,frozenset)
                or not 1 <= len(kinds) <= len(SUPPORTED_SUBSCRIPTION_KINDS)
                or any(type(kind) is not str or kind not in SUPPORTED_SUBSCRIPTION_KINDS for kind in kinds)):
            raise events.EventError("unsupported deployed wake subscription kind")
    with store._connection(write=True) as conn:
        if action == "subscriptions/create":
            result = {"subscription_id": events.subscribe(conn, slug=slug, actor=actor, **data)}
        elif action == "subscriptions/cancel":
            result = {"cancelled": events.unsubscribe(conn, slug=slug, actor=actor, **data)}
        else:
            result = {"state": events.cancel(conn, slug=slug, actor=actor, **data)}
    return result


def _cookie(headers):
    rows = headers.get(b"cookie", [])
    values = []
    for row in rows:
        for part in row.split(b";"):
            name, sep, value = part.strip().partition(b"=")
            if name == _COOKIE:
                values.append(value if sep else b"")
    if len(values) != 1 or _BROWSER_TOKEN.fullmatch(values[0]) is None:
        return None
    return values[0].decode("ascii")


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError()
    return result


def _invalid_constant(_):
    raise ValueError()


def _dispatch(store, slug, action, admin, credentials, raw):
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
        if admin:
            result = owner_call(store, slug, action, actor=credentials, data=data)
        else:
            result = machine_call(store, slug, action, token=credentials, audience="forge-api", data=data)
    except auth.ActorDenied:
        return 403, {"error": "not permitted"}
    except (events.EventConflict, events.EventLimit):
        return 409, {"error": "wake state or capacity does not permit the action"}
    except (events.EventError, UnicodeError, ValueError, RecursionError):
        return 400, {"error": "invalid parameters"}
    except auth.StoreError:
        return 503, {"error": "wake service unavailable"}
    return 200, result


def _encoded(data):
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def serve(handler, match):
    """Native Forge Handler integration; requires explicit server.wake_enabled."""
    server = handler.server
    def reply(code, body, extra=()):
        return handler.reply(code, _encoded(body), "application/json; charset=utf-8", extra=extra)

    if (getattr(server, "wake_enabled", False) is not True or match is None
            or ROUTE.fullmatch(handler.path) is None or match[0] != handler.path
            or not auth.good_slug(match[1])):
        return reply(404, {"error": "not found"})
    slug, suffix = match.groups()
    if suffix not in _ACTIONS:
        return reply(404, {"error": "not found"})
    admin, action = _ACTIONS[suffix]
    if handler.command != "POST":
        return reply(405, {"error": "method not allowed"}, (("Allow", "POST"),))
    if sum(len(key)+len(value)+4 for key,value in handler.headers.items()) > MAX_HEADERS:
        return reply(431, {"error": "headers too large"})
    headers = handler.headers.get_all
    if headers("Host", []) != [urlsplit(server.origin).netloc] or headers("Origin", []) not in ([], [server.origin]):
        return reply(403, {"error": "request origin not permitted"})
    bearer = headers("Authorization", [])
    if admin:
        csrf = headers("X-RV-CSRF", [])
        cookie = handler.cookie()
        if (headers("Origin", []) != [server.origin] or bearer or not cookie
                or len(csrf) != 1 or re.fullmatch(r"[A-Za-z0-9_-]{43}", csrf[0], re.ASCII) is None):
            return reply(403, {"error": "not permitted"})
        credentials = cookie, csrf[0]
    else:
        if (len(bearer) != 1 or headers("Cookie", []) or
                re.fullmatch(r"Bearer rva_api_[A-Za-z0-9_-]{43}", bearer[0], re.ASCII) is None):
            return reply(401, {"error": "authentication required"}, (("WWW-Authenticate", "Bearer"),))
        credentials = bearer[0][7:]
    if headers("Transfer-Encoding", []) or headers("Content-Encoding", []):
        return reply(415, {"error": "JSON required"})
    if headers("Content-Type", []) not in (["application/json"], ["application/json; charset=utf-8"]):
        return reply(415, {"error": "JSON required"})
    length = headers("Content-Length", [])
    if len(length) != 1 or re.fullmatch(r"(0|[1-9][0-9]{0,8})", length[0], re.ASCII) is None:
        return reply(400, {"error": "invalid request"})
    size = int(length[0])
    if size > MAX_BODY:
        return reply(413, {"error": "request too large"})
    raw = handler.rfile.read(size)
    if len(raw) != size:
        return reply(400, {"error": "invalid request"})
    return reply(*_dispatch(server.store, slug, action, admin, credentials, raw))


def application(store, slug, public_origin, *, allow_loopback_http=False):
    """Standalone ASGI callable, also convenient in process for offline tests."""
    if not auth.good_slug(slug) or type(public_origin) is not str or len(public_origin) > 256 or not public_origin.isascii():
        raise ValueError("exact configured wake repository and origin required")
    origin = urlsplit(public_origin)
    local_http = (allow_loopback_http is True and origin.scheme == "http"
                  and origin.hostname in ("127.0.0.1", "::1", "localhost"))
    if (origin.scheme != "https" and not local_http or not origin.hostname or origin.username is not None
            or origin.password is not None or origin.path or origin.query or origin.fragment
            or public_origin != f"{origin.scheme}://{origin.netloc}"
            or re.fullmatch(r"[a-z0-9.\[\]:-]+", origin.netloc, re.ASCII) is None):
        raise ValueError("exact configured wake repository and origin required")
    try:
        # Force explicit configured port validation even if not used directly.
        origin.port
    except ValueError:
        raise ValueError("invalid wake origin port") from None
    host = origin.netloc.encode("ascii")
    origin_header = public_origin.encode("ascii")
    base = "/repos/" + slug + "/api/v1/wake/"
    actions = {base + suffix: entry for suffix, entry in _ACTIONS.items()}

    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                notice = (await receive())["type"]
                if notice == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif notice == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return

        async def reply(code, data):
            body = _encoded(data)
            headers = [(b"content-type", b"application/json; charset=utf-8"),
                       (b"content-length", str(len(body)).encode("ascii")),
                       (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]
            if code == 401:
                headers.append((b"www-authenticate", b"Bearer"))
            if code == 405:
                headers.append((b"allow", b"POST"))
            await send({"type": "http.response.start", "status": code, "headers": headers})
            await send({"type": "http.response.body", "body": body})

        path = scope["path"]
        if path not in actions or scope.get("raw_path", path.encode("ascii")) != path.encode("ascii"):
            return await reply(404, {"error": "not found"})
        if scope["method"] != "POST":
            return await reply(405, {"error": "method not allowed"})
        if scope.get("query_string"):
            return await reply(400, {"error": "invalid request"})
        admin, action = actions[path]
        headers, header_bytes = {}, 0
        for key, value in scope["headers"]:
            header_bytes += len(key) + len(value) + 4
            if header_bytes > MAX_HEADERS:
                return await reply(431, {"error": "headers too large"})
            headers.setdefault(key.lower(), []).append(value)
        if headers.get(b"host") != [host] or (b"origin" in headers and headers[b"origin"] != [origin_header]):
            return await reply(403, {"error": "request origin not permitted"})
        if admin:
            cookie, csrf = _cookie(headers), headers.get(b"x-rv-csrf", [])
            if (headers.get(b"origin") != [origin_header] or cookie is None or b"authorization" in headers
                    or len(csrf) != 1 or _BROWSER_TOKEN.fullmatch(csrf[0]) is None):
                return await reply(403, {"error": "not permitted"})
            actor = cookie, csrf[0].decode("ascii")
        else:
            bearer = headers.get(b"authorization", [])
            if len(bearer) != 1 or _BEARER.fullmatch(bearer[0]) is None or b"cookie" in headers:
                return await reply(401, {"error": "authentication required"})
            token = bearer[0][7:].decode("ascii")
        if (headers.get(b"content-type") not in ([b"application/json"], [b"application/json; charset=utf-8"])
                or b"content-encoding" in headers):
            return await reply(415, {"error": "JSON required"})
        declared = headers.get(b"content-length")
        if declared is not None and (len(declared) != 1 or not re.fullmatch(rb"(0|[1-9][0-9]{0,8})", declared[0])):
            return await reply(400, {"error": "invalid request"})
        if declared is not None and int(declared[0]) > MAX_BODY:
            return await reply(413, {"error": "request too large"})
        raw = bytearray()
        for _ in range(MAX_BODY + 1):
            message = await receive()
            if message["type"] != "http.request":
                return
            block = message.get("body", b"")
            if len(raw) + len(block) > MAX_BODY:
                return await reply(413, {"error": "request too large"})
            raw.extend(block)
            if not message.get("more_body", False):
                break
        else:
            return await reply(400, {"error": "invalid request"})
        if declared is not None and int(declared[0]) != len(raw):
            return await reply(400, {"error": "invalid request"})
        return await reply(*_dispatch(store, slug, action, admin, actor if admin else token, raw))

    return app
