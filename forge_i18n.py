"""Local, immutable UI labels. No automatic locale detection or data translation."""
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
import json
from pathlib import Path
import re
from string import Formatter
from types import MappingProxyType

LANGUAGES = ("en", "ru")
COOKIE = "__Host-rvlocale"
YEAR_SECONDS = 365 * 24 * 60 * 60
_KEY = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")
_FIELD = re.compile(r"[a-z][a-z0-9_]*")
_REPO = re.compile(
    r"/r/[a-z0-9](?:(?:[a-z0-9]|-){0,61}[a-z0-9])?"
    r"(?:/(?:search|history|large|large-tags|settings|settings/(?:agents|wake)|webhooks|"
    r"(?:pulls|issues|discussions)(?:/[1-9][0-9]{0,15})?|discussions/audit))?"
)
_STATE = ContextVar("forge_locale", default=("ru", False, "/"))


def _unique(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("Duplicate UI translation key")
        values[key] = value
    return values


def _placeholders(message):
    fields = Counter()
    for _, field, spec, conv in Formatter().parse(message):
        if field is not None:
            if not _FIELD.fullmatch(field) or spec or conv is not None:
                raise ValueError("Invalid UI translation placeholder")
            fields[field] += 1
    return fields


def load_catalogs(directory):
    bundles, parity = {}, None
    for locale in LANGUAGES:
        with (Path(directory) / (locale + ".json")).open("r", encoding="utf-8") as file:
            items = json.load(file, object_pairs_hook=_unique)
        if not isinstance(items, dict) or not items:
            raise ValueError("Invalid UI locale catalog")
        fields = {}
        for key, message in items.items():
            if (not _KEY.fullmatch(key) or not isinstance(message, str) or not message.strip()
                    or len(message) > 2048 or any(ord(c) < 32 or 127 <= ord(c) <= 159
                                                  or 0xd800 <= ord(c) <= 0xdfff for c in message)):
                raise ValueError("Invalid UI translation entry")
            fields[key] = _placeholders(message)
        if parity is not None and parity != fields:
            raise ValueError("UI locale key or placeholder mismatch")
        parity = fields
        bundles[locale] = MappingProxyType(items)
    return MappingProxyType(bundles), MappingProxyType({key: frozenset(v) for key, v in parity.items()})


@lru_cache(maxsize=1)
def catalogs():
    return load_catalogs(Path(__file__).resolve().parent / "ui-locales")


def translate(key, **values):
    """Plain string, never HTML. Escape the entire output at the render boundary."""
    bundle, slots = catalogs()
    if slots[key] != values.keys():
        raise ValueError("Incorrect UI translation arguments")
    return bundle[locale()][key].format_map(values)


def locale():
    return _STATE.get()[0]


def enabled():
    return _STATE.get()[1]


def return_to():
    return _STATE.get()[2]


def safe_return(target):
    """Retain a known local page only. Never retain search or other query data."""
    if not isinstance(target, str):
        return "/"
    path = target.partition("?")[0]
    if len(path) > 256:
        return "/"
    if path in ("/", "/login", "/tokens", "/settings") or _REPO.fullmatch(path):
        # File/tree/history routes require a pinned query. Switching language
        # drops queries intentionally, so land on the repository's Code page
        # instead of serving a bare route or silently inventing a tip.
        if path.count("/") == 3 and path.endswith(("/large", "/history")):
            return path.rsplit("/", 1)[0]
        return path
    return "/"


def from_headers(headers, default):
    """Deterministic explicit choice; invalid/conflicting preferences use default."""
    rows = headers.get_all("Cookie", [])
    if len(rows) > 8 or sum(map(len, rows)) > 32768:
        return default
    found = None
    for row in rows:
        for field in row.split(";"):
            name, sep, candidate = field.strip().partition("=")
            if name != COOKIE:
                continue
            if found is not None or not sep or candidate not in LANGUAGES:
                return default
            found = candidate
    return found if found is not None else default


@contextmanager
def request(headers, *, active, default, path):
    token = _STATE.set((from_headers(headers, default), True, safe_return(path)) if active
                       else ("ru", False, "/"))
    try:
        yield
    finally:
        _STATE.reset(token)


def preference_action(handler, *, session, session_token):
    """An exact same-origin form changes only a browser locale preference."""
    import hmac
    data = handler.form(768)  # shared exact Origin, bounded type/size/parser checks
    current = handler.server.store.session(session_token) if session_token else None
    if session or current:
        # Fail closed if a session changes during the bounded form read.
        if (not session or not current or current[0] != session[0]
                or not hmac.compare_digest(current[2].encode(), data.get("csrf", "").encode())):
            raise PermissionError()
    fields = {"locale", "return_to", "csrf"} if session else {"locale", "return_to"}
    if set(data) != fields or data["locale"] not in LANGUAGES:
        raise ValueError("Invalid locale preference")
    value = data["locale"]
    return handler.reply(303, extra=(
        ("Location", safe_return(data["return_to"])),
        ("Set-Cookie", f"{COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={YEAR_SECONDS}"),
    ))
