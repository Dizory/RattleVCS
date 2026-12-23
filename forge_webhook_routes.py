"""Owner-only Forge webhook UI and optional bounded background delivery.

No request accepts a callback URL, address, payload, headers or secret.
Wire this module only on the explicit schema-5 integration runtime. Call
`worker.arm()` after the service's startup recovery, and `close()` on stop.
"""

from html import escape
import hmac
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
from urllib.parse import urlencode

import forge_auth as auth
import forge_i18n as i18n
import forge_webhooks as hooks


ROUTE = re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/webhooks", re.ASCII)
_MUTATION_FIELDS = {
    "/webhooks/register": {"target", "events"},
    "/webhooks/test": {"hook"},
    "/webhooks/rotate": {"hook"},
    "/webhooks/disable": {"hook"},
    "/webhooks/retry": {"hook", "event"},
}
MUTATIONS = frozenset(_MUTATION_FIELDS)
_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_CAP = 4


def _binding(service, slug):
    import forge_catalogue
    import forge_git
    import private_boot
    try:
        path = forge_git.repo_path(service.root, slug)
        raw = private_boot.read(path / forge_catalogue.MARK, 160)
    except (OSError, ValueError, RuntimeError):
        return None
    match = re.fullmatch(re.escape(slug.encode("ascii")) + rb":([0-9a-f]{64})", raw)
    return match[1].decode("ascii") if match else None


def make(service, *, targets=(), signing_key=None, enabled=False, interval=10):
    """Provide trusted live owner/generation guards from the exact Forge DB."""
    if type(enabled) is not bool:
        raise hooks.WebhookError("Invalid webhook enable flag")

    def manage(conn, slug, actor):
        if type(actor) is not tuple or len(actor) != 2:
            raise hooks.WebhookDenied("Webhook not available")
        auth._check_actor(conn, actor, owner=True)
        row = auth._session_row(conn, auth._token_digest(actor[0]), int(time.time()))
        if row is None or row[1] != "owner" or auth._access(conn, row[0], slug) != "owner":
            raise hooks.WebhookDenied("Webhook not available")
        binding = _binding(service, slug)
        credential = auth._credentials(conn, row[0])
        if binding is None or credential is None:
            raise hooks.WebhookDenied("Webhook not available")
        return binding, f"{row[0]}:{credential[-1]}"

    def live(conn, slug, binding, principal):
        name, sep, revision = principal.rpartition(":")
        if not sep or not auth.good_username(name) or not revision.isascii() or not revision.isdecimal():
            return False
        cred = auth._credentials(conn, name)
        return bool(cred and cred[0] == "owner" and str(cred[-1]) == revision
                    and auth._access(conn, name, slug) == "owner" and _binding(service, slug) == binding)

    store = hooks.WebhookStore(service.store._connection, manage=manage, live=live, targets=targets,
                               signing_key=signing_key, enabled=enabled)
    return store, Worker(store, interval=interval)


OPERATOR_DIR = Path("/run/rv-webhooks")
_CONFIG = "endpoints.json"
_SIGNING = "signing.key"
_EXPECTED_FILES = {_CONFIG, _SIGNING}
_MAX_CONFIG_BYTES = 16384


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate operator configuration field")
        result[key] = value
    return result


def _load_operator(root):
    import pilot
    import private_boot
    try:
        if (root.resolve(strict=True) != root or not pilot.exact_mount(root, readonly=True)
                or not pilot.no_submounts(root)):
            raise ValueError()
        info = root.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) not in (0o500, 0o700)
                or (info.st_uid, info.st_gid) != (os.geteuid(), os.getegid())):
            raise ValueError()
        remaining = _EXPECTED_FILES.copy()
        with os.scandir(root) as items:
            for entry in items:
                if entry.name not in remaining or not entry.is_file(follow_symlinks=False):
                    raise ValueError()
                remaining.remove(entry.name)
        if remaining:
            raise ValueError()
        config = root / _CONFIG
        config_info = config.lstat()
        if (config_info.st_gid != os.getegid() or config_info.st_nlink != 1
                or config_info.st_size > _MAX_CONFIG_BYTES):
            raise ValueError()
        raw = private_boot.read(config, _MAX_CONFIG_BYTES)
        if not raw.isascii():
            raise ValueError()
        rows = json.loads(raw, object_pairs_hook=_pairs)
        if (type(rows) is not dict or set(rows) != {"version", "endpoints"}
                or type(rows["version"]) is not int or rows["version"] != 1
                or type(rows["endpoints"]) is not dict or not 1 <= len(rows["endpoints"]) <= 64):
            raise ValueError()
        targets = []
        for name, row in rows["endpoints"].items():
            if type(row) is not dict or set(row) != {"url", "address"}:
                raise ValueError()
            targets.append(hooks.Endpoint(name, row["url"], row["address"]))
        return tuple(targets), hooks.SigningKey.load(root / _SIGNING)
    except (OSError, ValueError, RuntimeError, TypeError):
        raise hooks.WebhookError("Webhook operator files are missing or unsafe") from None


def configure_from_env(service, env):
    """Install optional webhook runtime after normal Forge startup recovery.

    RV_WEBHOOK025=0 or absent performs no filesystem reads and no network.
    RV_WEBHOOK025=1 uses only the fixed, private read-only operator mount.
    Returns the Worker (call close() at shutdown), or None when disabled.
    Config alone never activates a destination: arm requires a saved and
    currently authorized repo subscription, and egress requires a queued event.
    """
    raw = env.get("RV_WEBHOOK025", "0")
    if type(raw) is not str or raw not in ("0", "1"):
        raise hooks.WebhookError("Invalid RV_WEBHOOK025")
    if raw == "0":
        return None
    if getattr(service, "webhook_worker", None) is not None:
        raise hooks.WebhookError("Webhook service already configured")
    targets, signing_key = _load_operator(OPERATOR_DIR)
    store, worker = make(service, targets=targets, signing_key=signing_key, enabled=True)
    service.webhooks, service.webhook_worker = store, worker
    try:
        worker.arm()
    except Exception:
        worker.close()
        service.webhooks = service.webhook_worker = None
        raise
    return worker


class Worker:
    """One local worker, no job execution beyond the bound webhook sender."""

    def __init__(self, store, *, interval=10):
        if type(interval) is not int or not 1 <= interval <= 300 or not isinstance(store, hooks.WebhookStore):
            raise hooks.WebhookError("Invalid webhook poll interval")
        self.store, self.interval = store, interval
        self._lock, self._wake, self._shutdown = threading.Lock(), threading.Event(), threading.Event()
        self._thread = None
        self._offset = 0

    def arm(self):
        if not self.store.enabled or not self.store.targets or self._shutdown.is_set():
            return False
        with self._lock:
            if self._shutdown.is_set() or not self.store.active_ids():
                return False
            if self._thread is not None:
                self._wake.set()
                return True
            self._thread = threading.Thread(target=self._run, name="rattle-webhook-delivery", daemon=True)
            self._thread.start()
        return True

    def _run(self):
        try:
            while not self._shutdown.is_set():
                try:
                    ids = self.store.active_ids()
                    if not ids:
                        # Serialize empty exit with arm() at registration.
                        with self._lock:
                            if not self.store.active_ids():
                                self._thread = None
                                return
                        continue
                    offset = self._offset % len(ids)
                    take = min(len(ids), _CAP)
                    for id_ in (ids + ids)[offset:offset+take]:
                        if self._shutdown.is_set():
                            return
                        try:
                            self.store.stage(id_)
                            if not self._shutdown.is_set():
                                self.store.dispatch_once(id_)
                        except (auth.StoreError, OSError, ValueError):
                            # Status goes through bounded stored delivery rows;
                            # no request/response secrets in the service log.
                            continue
                    self._offset = offset + take
                except (auth.StoreError, OSError, ValueError):
                    pass
                self._wake.wait(self.interval)
                self._wake.clear()
        finally:
            with self._lock:
                if self._thread is threading.current_thread():
                    self._thread = None

    def close(self):
        self._shutdown.set()
        self._wake.set()
        with self._lock:
            thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(6)


def available(service):
    store = getattr(service, "webhooks", None)
    return isinstance(store, hooks.WebhookStore) and store.enabled and bool(store.targets)


def base_url(slug):
    if not auth.good_slug(slug):
        raise FileNotFoundError()
    return "/r/" + slug + "/webhooks"


def _owner(handler, session, token):
    if not available(handler.server) or not session or not token or session[1] != "owner":
        raise FileNotFoundError()
    return session[0]


def _html(value):
    return escape(str(value), quote=True)


def _screen(handler, slug, session, store, rows, history=None, selected=None, issued=None):
    base = base_url(slug)
    csrf = _html(session[2])

    def text(key, **values):
        return _html(i18n.translate(key, **values))

    def form(path, caption, **fields):
        kw = {"csrf": csrf, "slug": _html(slug), **{k: _html(v) for k,v in fields.items()}}
        inputs = "".join(f'<input type="hidden" name="{key}" value="{value}">' for key,value in kw.items())
        return f'<form method="post" action="{path}">{inputs}<button>{text(caption)}</button></form>'

    # Only the owner-verified list/history screen offers this navigation.
    # Never offer it on a one-time secret display.
    picker = ""
    if issued is None:
        from forge_ui import _language_picker
        picker = _language_picker({"username": session[0], "csrf": session[2]})
    stylesheet = "/assets/forge.css" if picker else "/forge.css"
    main = '<main class="content">' if picker else "<main>"
    parts = [f'<!doctype html><html lang="{i18n.locale()}"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             f'<title>{text("owner.hooks.page_title")}</title><link rel="stylesheet" href="{stylesheet}"></head><body>',
             f'{main}<h1>{text("owner.hooks.title")}</h1>',
             f'<p><a href="/r/{_html(slug)}/settings">{text("repo.settings_title")}</a></p>',
             f'<p>{text("owner.hooks.lede")}</p>', picker]
    if issued is not None:
        parts.append(f'<p><strong>{text("owner.hooks.one_time")}</strong></p><p><code>' +
                     _html(issued.secret) + '</code></p>')
    parts.extend((f'<h2>{text("owner.hooks.register")}</h2><form method="post" action="/webhooks/register">',
                  f'<input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="slug" value="{_html(slug)}">',
                  f'<label>{text("owner.hooks.target")} <select name="target" required>'))
    for endpoint in sorted(store.targets):
        parts.append(f'<option value="{_html(endpoint)}">{_html(endpoint)}</option>')
    parts.append(f'</select></label><label>{text("owner.hooks.events_input")} '
                 '<input name="events" required maxlength="512" placeholder="discussion.topic.created"></label>')
    parts.append(f'<details><summary>{text("owner.hooks.supported")}</summary><ul>')
    parts.extend(f'<li><code>{_html(kind)}</code></li>' for kind in sorted(hooks.NOTIFY_KINDS))
    parts.append(f'</ul></details><button>{text("owner.hooks.register")}</button></form>'
                 f'<h2>{text("owner.hooks.subscriptions")}</h2>')
    for row in rows:
        id_ = row["hook_id"]
        url = base + "?" + urlencode({"hook":id_})
        state = "owner.hooks.active" if row["configured"] else "owner.hooks.inactive"
        parts.append(f'<section><h3>{_html(row["endpoint"])}</h3><p>{text(state)}. '
                     f'<a href="{_html(url)}">{text("owner.hooks.history")}</a></p>')
        parts.append(f'<p>{text("owner.hooks.events")} <code>' + _html(", ".join(row["kinds"])) + '</code></p>')
        if row["configured"] and row["managed"]:
            parts.append(form("/webhooks/test", "owner.hooks.test", hook=id_))
            parts.append(form("/webhooks/rotate", "owner.hooks.rotate", hook=id_))
        if row["enabled"]:
            parts.append(form("/webhooks/disable", "owner.hooks.disable", hook=id_))
        parts.append('</section>')
    if history is not None:
        parts.append(f'<section><h2>{text("owner.hooks.latest")}</h2><ul>')
        names = {"queued","leased","delivered","dead","cancelled"}
        for row in history:
            state = row["state"] if row["state"] in names else "unavailable"
            parts.append(f'<li><code>{_html(row["event_id"])}</code> {_html(row["kind"])}. '
                         f'{text("owner.hooks." + state)}, {text("owner.hooks.attempts", count=row["attempts"])}')
            if row["retry"]:
                parts.append(form("/webhooks/retry", "owner.hooks.retry", hook=selected, event=row["event_id"]))
            parts.append('</li>')
        parts.append('</ul></section>')
    parts.append('</main></body></html>')
    return handler.reply(200, "".join(parts).encode("utf-8"), "text/html; charset=utf-8")


def get(handler, match, query, session, token):
    name = _owner(handler, session, token)
    slug = match[1]
    base_url(slug)
    if set(query) - {"hook"} or ("hook" in query and not _ID.fullmatch(query["hook"])):
        raise ValueError("Invalid webhook history selection")
    service = handler.server
    actor = (token, session[2])
    with service.transaction(slug, name, session_token=token):
        rows = service.webhooks.list(slug, actor=actor)
        selected = query.get("hook")
        history = service.webhooks.history(slug, selected, actor=actor) if selected else None
    return _screen(handler, slug, session, service.webhooks, rows, history, selected)


def post(handler, path, data, session, token):
    name = _owner(handler, session, token)
    if path not in MUTATIONS or set(data) != _MUTATION_FIELDS[path] | {"slug", "csrf"}:
        raise ValueError("Invalid webhook form")
    service = handler.server
    if (handler.headers.get_all("Origin", []) != [service.origin]
            or not data["csrf"].isascii() or not hmac.compare_digest(session[2], data["csrf"])):
        raise PermissionError()
    slug = data["slug"]
    base = base_url(slug)
    actor = (token, data["csrf"])
    store = service.webhooks
    id_ = data.get("hook")
    if id_ is not None and not _ID.fullmatch(id_):
        raise ValueError("Invalid webhook selection")
    issued = None
    try:
        with service.transaction(slug, name, write=True, session_token=token):
            if path == "/webhooks/register":
                selected = data["events"]
                if not isinstance(selected, str) or not 1 <= len(selected) <= 512 or not selected.isascii():
                    raise hooks.WebhookError("Invalid webhook event selection")
                issued = store.register(slug, data["target"], actor=actor,
                                        kinds=tuple(kind.strip() for kind in selected.split(",")))
            elif path == "/webhooks/rotate":
                issued = store.rotate(slug, id_, actor=actor)
            elif path == "/webhooks/test":
                store.queue_test(slug, id_, actor=actor)
            elif path == "/webhooks/disable":
                store.disable(slug, id_, actor=actor)
            else:
                store.retry(slug, id_, data["event"], actor=actor)
        if path != "/webhooks/disable":
            worker = getattr(service, "webhook_worker", None)
            if isinstance(worker, Worker):
                worker.arm()
        if issued is not None:
            with service.transaction(slug, name, session_token=token):
                rows = store.list(slug, actor=actor)
                store.status(slug, issued.hook_id, actor=actor)  # last live owner check for one-time key
            return _screen(handler, slug, session, store, rows, issued=issued)
    except hooks.WebhookError:
        return handler.reply(409, i18n.translate("owner.hooks.failed").encode())
    return handler.redirect(base + ("?" + urlencode({"hook":id_}) if id_ else ""))
