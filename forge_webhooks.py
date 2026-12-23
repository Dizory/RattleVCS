"""Outbound Forge notifications. No automatic worker, network, or default target.

`connection(write=True)` / `connection(snapshot=True)` use Forge's SQLite context factory.
`manage(conn, slug, actor)` must verify a live CSRF-protected repo owner, returning
(repo_registration_id, owner_principal_id). `live(conn, slug, binding, owner)`
must verify the same repo and owner generation before serving queued work.
Both are trusted injected application services, never HTTP request data.

The committed Forge event log is the only feed. Keep it until every relevant
hook cursor has advanced (or the operator explicitly cancels that hook). The
independent per-hook queue cannot roll back a Git ref or its event receipt.
"""
import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import time
from threading import BoundedSemaphore
from types import MappingProxyType
from urllib.parse import urlsplit

import forge_auth as auth


# Only events actually emitted by the supported transactional writers.
# Raw ref updates are not notifications. PR merges require a witnessed adapter.
# Private mentions and hidden-content moderation have a narrower audience.
_V5_NOTIFY_KINDS = frozenset({
    "discussion.category.created", "discussion.topic.created", "discussion.reply.created",
    "discussion.answer.changed", "discussion.lock.changed",
    "pr.opened", "pr.closed", "pr.reply.created",
    "issue.opened", "issue.closed", "issue.reopened", "issue.reply.created",
})
NOTIFY_KINDS = _V5_NOTIFY_KINDS | {"pr.merged"}
_KIND_SQL = ",".join("'" + kind + "'" for kind in sorted(NOTIFY_KINDS))
_V5_KIND_SQL = ",".join("'" + kind + "'" for kind in sorted(_V5_NOTIFY_KINDS))


WEBHOOK_SCHEMA_SQL = (
    """CREATE TABLE forge_webhooks (
       hook_id TEXT PRIMARY KEY, slug TEXT NOT NULL REFERENCES repositories(slug),
       binding TEXT NOT NULL, owner TEXT NOT NULL, endpoint TEXT NOT NULL, pin TEXT NOT NULL,
       key_salt TEXT NOT NULL, custody TEXT NOT NULL,
       generation INTEGER NOT NULL CHECK(generation>=1),
       enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), after_sequence INTEGER NOT NULL CHECK(after_sequence>=0),
       last_test INTEGER NOT NULL DEFAULT 0, UNIQUE(slug,endpoint),
       CHECK(length(custody)=32 AND custody NOT GLOB '*[^0-9a-f]*'),
       CHECK((enabled=0 AND key_salt='') OR
             (enabled=1 AND length(key_salt)=32 AND key_salt NOT GLOB '*[^0-9a-f]*')))""",
    f"""CREATE TABLE forge_webhook_filters (
       hook_id TEXT NOT NULL REFERENCES forge_webhooks(hook_id),
       kind TEXT NOT NULL CHECK(kind IN ({_KIND_SQL})),
       PRIMARY KEY(hook_id,kind))""",
    f"""CREATE TABLE forge_webhook_deliveries (
       hook_id TEXT NOT NULL REFERENCES forge_webhooks(hook_id),
       event_id TEXT NOT NULL, generation INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('webhook.test',{_KIND_SQL})), entity TEXT NOT NULL,
       state TEXT NOT NULL CHECK(state IN ('queued','leased','delivered','dead','cancelled')),
       due INTEGER NOT NULL, attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 4),
       lease TEXT, expires INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
       PRIMARY KEY(hook_id,event_id),
       CHECK((state='leased' AND lease IS NOT NULL AND expires>0)
             OR (state!='leased' AND lease IS NULL AND expires=0)))""",
    """CREATE INDEX forge_webhook_due ON forge_webhook_deliveries(hook_id,state,due,created_at)""",
)

WEBHOOK_SCHEMA_SQL_V5 = tuple(stmt.replace(_KIND_SQL,_V5_KIND_SQL) for stmt in WEBHOOK_SCHEMA_SQL)

_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}", re.ASCII)
_SUBJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}", re.ASCII)
_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_BINDING = re.compile(r"[0-9a-f]{32,64}", re.ASCII)
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_PATH = re.compile(r"/(?:[A-Za-z0-9._~/-]{0,191})", re.ASCII)
_KIND = re.compile(r"[a-z][a-z0-9_.]{1,63}", re.ASCII)
_ENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:@-]{0,191}", re.ASCII)
_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [ -~]*)?")
_MAX_HOOKS = 256
_MAX_REPO_HOOKS = 8
_MAX_QUEUE = 64
_MAX_HISTORY = 24
_MAX_STAGE = 16
_ATTEMPTS = 4
_RETRY = (15, 60, 300)
_LEASE = 30
_TIMEOUT = 5
_TEST_GAP = 60
_MAX_HEADER = 8192
_MAX_BODY = 1024



class WebhookError(ValueError):
    """Fixed local diagnostic, safe to map to a generic operator error."""


class WebhookDenied(auth.ActorDenied):
    """Current scoped permission or target binding was not confirmed."""


@dataclass(frozen=True)
class Endpoint:
    """Trusted administrator allowlist entry, never resolved from event data."""

    name: str
    url: str = field(repr=False)
    address: str = field(repr=False)
    host: str = field(init=False, repr=False)
    path: str = field(init=False, repr=False)
    pin: str = field(init=False, repr=False)

    def __post_init__(self):
        if not isinstance(self.name, str) or not _NAME.fullmatch(self.name):
            raise WebhookError("Invalid webhook endpoint identifier")
        if not isinstance(self.url, str) or not self.url.isascii() or not 1 <= len(self.url) <= 512:
            raise WebhookError("Invalid webhook endpoint")
        try:
            url = urlsplit(self.url)
            addr = ipaddress.IPv4Address(self.address)
        except (ValueError, TypeError):
            raise WebhookError("Invalid webhook endpoint") from None
        # The pilot accepts only ordinary public IPv4 pins and certificate
        # names. No address translation schemes, local names, DNS at send,
        # proxy, userinfo, escapes, variable path, query, or fragment.
        ip_text = str(addr)
        if (self.address != ip_text or not addr.is_global or addr.is_reserved or addr.is_multicast
                or addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified):
            raise WebhookError("Webhook address must be a public IPv4 pin")
        host, path = url.hostname or "", url.path
        labels = host.split(".")
        if (url.scheme != "https" or not 1 <= len(host) <= 253 or not all(_HOST_LABEL.fullmatch(x) for x in labels)
                or len(labels) < 2 or not labels[-1][0].isalpha()
                or labels[-1] in {"localhost", "local", "internal", "invalid", "test"}
                or url.netloc != host or not _PATH.fullmatch(path)
                or any(x in (".", "..") for x in path.split("/")) or "//" in path
                or self.url != "https://" + host + path):
            raise WebhookError("Invalid canonical HTTPS webhook endpoint")
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "pin", hashlib.sha256((self.url + "\n" + ip_text).encode("ascii")).hexdigest())


@dataclass(frozen=True)
class SigningKey:
    """Process-local operator key. The auth database contains only public salts."""

    _seed: bytes = field(repr=False)
    custody: str = field(init=False, repr=False)

    def __post_init__(self):
        if type(self._seed) is not bytes or len(self._seed) != 32:
            raise WebhookError("Invalid webhook signing key")
        marker = hmac.new(self._seed, b"forge/webhook/custody/v1", "sha256").hexdigest()
        object.__setattr__(self, "custody", marker[:32])

    @classmethod
    def load(cls, filename):
        """Read one canonical regular private file containing exactly 32 bytes."""
        path = Path(filename)
        try:
            if not path.is_absolute() or path.resolve(strict=True) != path:
                raise WebhookError("Unsafe webhook signing key file")
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK), "rb") as file:
                info = os.fstat(file.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != 32
                        or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)
                        or (info.st_uid, info.st_gid) != (os.geteuid(), os.getegid())):
                    raise WebhookError("Unsafe webhook signing key file")
                seed = file.read(33)
                live = path.lstat()
                if any(getattr(info, key) != getattr(live, key) for key in
                       ("st_dev", "st_ino", "st_mtime_ns", "st_ctime_ns", "st_mode",
                        "st_size", "st_uid", "st_gid", "st_nlink")):
                    raise WebhookError("Unsafe webhook signing key file")
            return cls(seed)
        except (OSError, ValueError, RuntimeError):
            raise WebhookError("Webhook signing key unavailable") from None

    def derive(self, binding, hook_id, generation, salt):
        if (not _valid(binding, _BINDING) or not _valid(hook_id, _ID)
                or type(generation) is not int or not 1 <= generation < (1 << 63)
                or not _valid(salt, _ID)):
            raise WebhookError("Invalid webhook key generation")
        # Fixed domain label and ASCII fields with unambiguous separators.
        material = f"forge/webhook/delivery/v1\n{binding}\n{hook_id}\n{generation}\n{salt}".encode("ascii")
        key = hmac.new(self._seed, material, "sha256").digest()
        return base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class RegisteredHook:
    hook_id: str
    secret: str = field(repr=False)


class _PinnedWire:
    def __init__(self, sock, endpoint):
        self.socket, self.endpoint = sock, endpoint

    def send(self, body, headers, deadline):
        # All values are generated from curated metadata and canonical fields.
        # Neither the webhook body nor response selects protocol/destination.
        first = [
            "POST " + self.endpoint.path + " HTTP/1.1",
            "Host: " + self.endpoint.host, "Connection: close",
            "Content-Type: application/json", "Content-Length: " + str(len(body)),
        ]
        lines = first + [name + ": " + value for name, value in headers.items()]
        data = "\r\n".join(lines).encode("ascii") + b"\r\n\r\n" + body
        self.socket.settimeout(_left(deadline))
        self.socket.sendall(data)
        head = bytearray()
        while b"\r\n\r\n" not in head:
            self.socket.settimeout(_left(deadline))
            block = self.socket.recv(min(1024, _MAX_HEADER + 1 - len(head)))
            if not block:
                raise WebhookError("Incomplete webhook response")
            head.extend(block)
            if len(head) > _MAX_HEADER:
                raise WebhookError("Webhook response headers exceed limit")
        status = _STATUS.fullmatch(head.split(b"\r\n", 1)[0])
        if status is None:
            raise WebhookError("Invalid webhook response status")
        return int(status[1])


def _left(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Webhook attempt expired")
    return remaining


@contextmanager
def _open_pinned(endpoint, deadline):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    # Deliberately use a TCP socket with the pinned IP. SNI and certificate
    # verification use the configured DNS name, not the IP or a redirect.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.settimeout(_left(deadline))
        tcp.connect((endpoint.address, 443))
        tcp.settimeout(_left(deadline))
        with context.wrap_socket(tcp, server_hostname=endpoint.host) as tls:
            yield _PinnedWire(tls, endpoint)


def _valid(value, grammar):
    return isinstance(value, str) and grammar.fullmatch(value) is not None


def _filter_values(kinds):
    if (type(kinds) not in (tuple, list, set, frozenset) or not 1 <= len(kinds) <= len(NOTIFY_KINDS)
            or any(type(kind) is not str or kind not in NOTIFY_KINDS for kind in kinds)
            or len(set(kinds)) != len(kinds)):
        raise WebhookError("Webhook requires explicit supported event kinds")
    return tuple(sorted(kinds))


def _wire(id_, slug, kind, entity, stamp, secret):
    body = json.dumps({"event_id": id_, "slug": slug, "kind": kind, "entity": entity},
                      sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(body) > _MAX_BODY:
        raise WebhookError("Webhook event exceeds limit")
    timestamp = str(stamp)
    # Documented envelope: ASCII timestamp, one dot, exact UTF-8 bytes.
    signature = hmac.new(secret.encode("ascii"), timestamp.encode("ascii") + b"." + body, "sha256").hexdigest()
    return body, {"X-Rattle-Event-Id": id_, "X-Rattle-Timestamp": timestamp,
                  "X-Rattle-Signature": "v1=" + signature}


class WebhookStore:
    """Bounded polling delivery, explicitly invoked by a trusted local caller."""

    def __init__(self, connection, *, manage, live, targets=(), enabled=False, events=None, signing_key=None,
                 open_wire=_open_pinned, clock=time.time):
        if type(enabled) is not bool or not all(callable(fn) for fn in (connection, manage, live, open_wire, clock)):
            raise WebhookError("Invalid webhook configuration")
        if type(targets) not in (tuple, list) or len(targets) > 64 or any(type(x) is not Endpoint for x in targets):
            raise WebhookError("Invalid webhook allowlist")
        registered = {target.name: target for target in targets}
        if len(registered) != len(targets):
            raise WebhookError("Duplicate webhook endpoint")
        if (signing_key is not None and type(signing_key) is not SigningKey) or (enabled and signing_key is None):
            raise WebhookError("Explicit webhook signing key is required")
        self.targets = MappingProxyType(registered)
        self._signing_key = signing_key
        self.enabled, self._db, self._manage, self._live = enabled, connection, manage, live
        self._events, self._open, self._clock = events, open_wire, clock
        self._slots = BoundedSemaphore(2)

    def _source(self):
        if self._events is not None:
            return self._events
        import forge_events
        return forge_events

    def _time(self):
        return int(self._clock())

    def _subject(self, conn, slug, actor):
        if not _valid(slug, _NAME):
            raise WebhookDenied("Webhook not available")
        result = self._manage(conn, slug, actor)
        if type(result) is not tuple or len(result) != 2 or not _valid(result[0], _BINDING) or not _valid(result[1], _SUBJECT):
            raise WebhookDenied("Webhook not available")
        return result

    @staticmethod
    def _hook(conn, id_):
        if not _valid(id_, _ID):
            return None
        return conn.execute(
            """SELECT slug,binding,owner,endpoint,pin,key_salt,generation,enabled,after_sequence,last_test,custody
               FROM forge_webhooks WHERE hook_id=?""", (id_,)).fetchone()

    @staticmethod
    def _filters(conn, id_):
        rows = [kind for (kind,) in conn.execute(
            "SELECT kind FROM forge_webhook_filters WHERE hook_id=? ORDER BY kind LIMIT ?",
            (id_, len(NOTIFY_KINDS)+1))]
        return _filter_values(rows)

    def register(self, slug, endpoint, *, actor, kinds):
        """Owner-only explicit create/re-enable; never replay prior events."""
        if not _valid(endpoint, _NAME):
            raise WebhookDenied("Webhook not available")
        target = self.targets.get(endpoint)
        if not self.enabled or target is None:
            raise WebhookDenied("Webhook not available")
        selected = _filter_values(kinds)
        id_, salt = secrets.token_hex(16), secrets.token_hex(16)
        custody = self._signing_key.custody
        with self._db(write=True) as conn:
            binding, owner = self._subject(conn, slug, actor)
            existing = conn.execute("SELECT hook_id,binding,enabled,generation FROM forge_webhooks WHERE slug=? AND endpoint=?",
                                    (slug, endpoint)).fetchone()
            watermark = self._source().watermark(conn, slug=slug)
            if existing is not None:
                # A changed target or owner never auto-adopts a subscription.
                # Explicit disable + fresh owner request starts a new epoch.
                if existing[1] != binding or existing[2]:
                    raise WebhookError("Webhook subscription already exists")
                id_, generation = existing[0], existing[3] + 1
                self._cancel(conn, id_)
                conn.execute("""UPDATE forge_webhooks SET owner=?,pin=?,key_salt=?,custody=?,generation=generation+1,
                                enabled=1,after_sequence=max(after_sequence,?),last_test=0 WHERE hook_id=?""",
                             (owner, target.pin, salt, custody, watermark, id_))
            else:
                generation = 1
                if conn.execute("SELECT COUNT(*) FROM forge_webhooks").fetchone()[0] >= _MAX_HOOKS or conn.execute(
                        "SELECT COUNT(*) FROM forge_webhooks WHERE slug=?", (slug,)).fetchone()[0] >= _MAX_REPO_HOOKS:
                    raise WebhookError("Webhook subscription limit")
                conn.execute(
                    """INSERT INTO forge_webhooks(hook_id,slug,binding,owner,endpoint,pin,key_salt,custody,generation,enabled,after_sequence)
                       VALUES (?,?,?,?,?,?,?,?,1,1,?)""", (id_, slug, binding, owner, endpoint, target.pin, salt, custody, watermark))
            conn.execute("DELETE FROM forge_webhook_filters WHERE hook_id=?", (id_,))
            conn.executemany("INSERT INTO forge_webhook_filters(hook_id,kind) VALUES (?,?)",
                             [(id_, kind) for kind in selected])
        return RegisteredHook(id_, self._signing_key.derive(binding, id_, generation, salt))

    def _managed(self, conn, id_, slug, actor):
        binding, owner = self._subject(conn, slug, actor)
        hook = self._hook(conn, id_)
        if hook is None or hook[:3] != (slug, binding, owner):
            raise WebhookDenied("Webhook not available")
        return hook

    def _cancel(self, conn, id_):
        conn.execute("""UPDATE forge_webhook_deliveries SET state='cancelled',lease=NULL,expires=0
                        WHERE hook_id=? AND state IN ('queued','leased')""", (id_,))

    def rotate(self, slug, id_, *, actor):
        """Display a new secret once and cancel deliveries signed by old key."""
        salt = secrets.token_hex(16)
        with self._db(write=True) as conn:
            hook = self._managed(conn, id_, slug, actor)
            if self._target(conn, hook) is None:
                raise WebhookDenied("Webhook not available")
            self._filters(conn, id_)
            # Undispatched old event backlog must not replay under a new key.
            seq = self._source().watermark(conn, slug=slug)
            self._cancel(conn, id_)
            conn.execute("""UPDATE forge_webhooks SET key_salt=?,generation=generation+1,after_sequence=max(after_sequence,?)
                            WHERE hook_id=?""", (salt, seq, id_))
        return RegisteredHook(id_, self._signing_key.derive(hook[1], id_, hook[6]+1, salt))

    def disable(self, slug, id_, *, actor):
        with self._db(write=True) as conn:
            binding, _owner = self._subject(conn, slug, actor)
            hook = self._hook(conn, id_)
            # A different still-authorized owner may stop a hook for the
            # same repository instance, but cannot take over or read its key.
            if hook is None or hook[:2] != (slug, binding):
                raise WebhookDenied("Webhook not available")
            self._cancel(conn, id_)
            conn.execute("UPDATE forge_webhooks SET enabled=0,key_salt='',generation=generation+1 WHERE hook_id=?", (id_,))

    def status(self, slug, id_, *, actor):
        """Return counts only, never URL, pin, body, credentials or response."""
        with self._db(snapshot=True) as conn:
            hook = self._managed(conn, id_, slug, actor)
            counts = dict(conn.execute(
                "SELECT state,count(*) FROM forge_webhook_deliveries WHERE hook_id=? GROUP BY state", (id_,)))
            return {"hook_id": id_, "enabled": self.enabled and bool(hook[7]), "counts": counts}

    def list(self, slug, *, actor):
        """Owner-view eligible registrations and no more than eight summaries."""
        with self._db(snapshot=True) as conn:
            binding, owner = self._subject(conn, slug, actor)
            rows = conn.execute("""SELECT hook_id,endpoint,enabled,owner FROM forge_webhooks
                                   WHERE slug=? AND binding=? ORDER BY endpoint LIMIT ?""",
                                (slug, binding, _MAX_REPO_HOOKS+1)).fetchall()
            if len(rows) > _MAX_REPO_HOOKS:
                raise WebhookError("Webhook subscription limit exceeded")
            result = []
            for id_, endpoint, enabled, registered_by in rows:
                hook = self._hook(conn, id_)
                result.append({"hook_id": id_, "endpoint": endpoint, "enabled": bool(enabled),
                               "configured": self._target(conn, hook) is not None, "managed": registered_by == owner,
                               "kinds": self._filters(conn, id_)})
            return result

    def history(self, slug, id_, *, actor):
        """Bounded result metadata; no request payload, response, URL or key."""
        with self._db(snapshot=True) as conn:
            binding, owner = self._subject(conn, slug, actor)
            hook = self._hook(conn, id_)
            if hook is None or hook[:2] != (slug, binding):
                raise WebhookDenied("Webhook not available")
            usable = hook[2] == owner and self._target(conn, hook) is not None
            kinds = self._filters(conn, id_)
            return [{"event_id": eid, "kind": kind, "state": state, "attempts": attempts, "due": due,
                     "retry": (usable and generation == hook[6] and state == "dead" and attempts < _ATTEMPTS
                               and (kind in kinds or kind == "webhook.test"))}
                    for eid, kind, state, attempts, due, generation in conn.execute(
                        """SELECT event_id,kind,state,attempts,due,generation FROM forge_webhook_deliveries
                           WHERE hook_id=? ORDER BY created_at DESC,event_id DESC LIMIT ?""",
                        (id_, _MAX_HISTORY)).fetchall()]

    def retry(self, slug, id_, event_id, *, actor):
        """Requeue a failed same-generation event without resetting its budget."""
        if not _valid(event_id, _ID):
            raise WebhookDenied("Webhook not available")
        with self._db(write=True) as conn:
            hook = self._managed(conn, id_, slug, actor)
            if self._target(conn, hook) is None:
                raise WebhookDenied("Webhook not available")
            if self._queue_size(conn, id_) >= _MAX_QUEUE:
                raise WebhookError("Webhook queue is full")
            self._filters(conn, id_)
            changed = conn.execute("""UPDATE forge_webhook_deliveries AS d SET state='queued',due=?
                                      WHERE d.hook_id=? AND d.event_id=? AND d.state='dead' AND d.generation=?
                                        AND d.attempts<? AND (d.kind='webhook.test' OR EXISTS(
                                          SELECT 1 FROM forge_webhook_filters f WHERE f.hook_id=d.hook_id
                                            AND f.kind=d.kind))""",
                                   (self._time(), id_, event_id, hook[6], _ATTEMPTS)).rowcount
            if changed != 1:
                raise WebhookError("Webhook delivery cannot be retried")

    def active_ids(self):
        """Worker-only catalogue: bounded, and excludes lost grants or pins."""
        if not self.enabled or not self.targets:
            return ()
        with self._db(snapshot=True) as conn:
            rows = conn.execute("SELECT hook_id FROM forge_webhooks WHERE enabled=1 ORDER BY hook_id LIMIT ?",
                                (_MAX_HOOKS+1,)).fetchall()
            if len(rows) > _MAX_HOOKS:
                raise WebhookError("Webhook subscription limit exceeded")
            return tuple(id_ for (id_,) in rows if self._target(conn, self._hook(conn, id_)) is not None
                         and self._filters(conn, id_))

    def _target(self, conn, hook):
        if not self.enabled or not hook or not hook[7]:
            return None
        target = self.targets.get(hook[3])
        if (target is None or target.pin != hook[4] or hook[10] != self._signing_key.custody
                or self._live(conn, *hook[:3]) is not True):
            return None
        return target

    @staticmethod
    def _queue_size(conn, id_):
        return conn.execute("""SELECT count(*) FROM forge_webhook_deliveries
                             WHERE hook_id=? AND state IN ('queued','leased')""", (id_,)).fetchone()[0]

    @staticmethod
    def _insert(conn, id_, event_id, generation, kind, entity, now):
        result = conn.execute(
            """INSERT INTO forge_webhook_deliveries(hook_id,event_id,generation,kind,entity,state,due,attempts,created_at)
               VALUES (?,?,?,?,?,'queued',?,0,?) ON CONFLICT(hook_id,event_id) DO NOTHING""",
            (id_, event_id, generation, kind, entity, now, now))
        return result.rowcount == 1

    def queue_test(self, slug, id_, *, actor):
        """Explicit test, metadata only; does not open a network connection."""
        now, eid = self._time(), secrets.token_hex(16)
        with self._db(write=True) as conn:
            hook = self._managed(conn, id_, slug, actor)
            if self._target(conn, hook) is None:
                raise WebhookDenied("Webhook not available")
            self._filters(conn, id_)
            if (hook[9] and now - hook[9] < _TEST_GAP) or self._queue_size(conn, id_) >= _MAX_QUEUE:
                raise WebhookError("Webhook test is rate limited")
            if not self._insert(conn, id_, eid, hook[6], "webhook.test", "test", now):
                raise WebhookError("Webhook test could not be queued")
            conn.execute("UPDATE forge_webhooks SET last_test=? WHERE hook_id=?", (now, id_))
        return eid

    def stage(self, id_, limit=_MAX_STAGE):
        """Copy up to sixteen committed events from this exact repo feed."""
        if type(limit) is not int or not 1 <= limit <= _MAX_STAGE:
            raise WebhookError("Invalid webhook poll size")
        if not self.enabled:
            return 0
        events = self._source()
        now = self._time()
        with self._db(write=True) as conn:
            hook = self._hook(conn, id_)
            if self._target(conn, hook) is None:
                return 0
            slug, generation, cursor = hook[0], hook[6], hook[8]
            selected = self._filters(conn, id_)
            cap = min(limit, _MAX_QUEUE - self._queue_size(conn, id_))
            if cap <= 0:
                return 0
            incoming = events.read_after(conn, slug=slug, after=cursor, limit=cap)
            if type(incoming) is not list or len(incoming) > cap:
                raise WebhookError("Invalid committed webhook event feed")
            count = 0
            for event in incoming:
                wake = event.wake()
                if (type(wake) is not dict or set(wake) != {"event_id", "slug", "kind", "entity"}
                        or wake["slug"] != slug or not _valid(wake["event_id"], _ID)
                        or not _valid(wake["kind"], _KIND) or wake["kind"] not in events.EVENT_KINDS
                        or not _valid(wake["entity"], _ENTITY)
                        or type(event.sequence) is not int or event.sequence <= cursor):
                    raise WebhookError("Invalid committed webhook event")
                if wake["kind"] in selected:
                    count += self._insert(conn, id_, wake["event_id"], generation, wake["kind"], wake["entity"], now)
                cursor = event.sequence
            conn.execute("UPDATE forge_webhooks SET after_sequence=? WHERE hook_id=?", (cursor, id_))
        return count

    @staticmethod
    def _trim(conn, id_):
        # Only bounded terminal delivery history is discarded, never the main
        # event log or a cursor. Committed event IDs remain stable in that log.
        conn.execute("""DELETE FROM forge_webhook_deliveries WHERE hook_id=?
                        AND event_id IN (SELECT event_id FROM forge_webhook_deliveries
                        WHERE hook_id=? AND state IN ('delivered','dead','cancelled')
                        ORDER BY created_at DESC,event_id DESC LIMIT -1 OFFSET ?)""",
                     (id_, id_, _MAX_HISTORY))

    def _claim(self, id_):
        now, lease = self._time(), secrets.token_hex(16)
        with self._db(write=True) as conn:
            hook = self._hook(conn, id_)
            target = self._target(conn, hook)
            if target is None:
                return None
            self._filters(conn, id_)
            self._trim(conn, id_)
            conn.execute("""UPDATE forge_webhook_deliveries SET state='dead',lease=NULL,expires=0
                            WHERE hook_id=? AND state='leased' AND expires<=? AND attempts>=?""",
                         (id_, now, _ATTEMPTS))
            if conn.execute("""SELECT 1 FROM forge_webhook_deliveries
                               WHERE hook_id=? AND state='leased' AND expires>? LIMIT 1""", (id_, now)).fetchone():
                return None
            row = conn.execute(
                """SELECT event_id,kind,entity,attempts FROM forge_webhook_deliveries AS d
                   WHERE d.hook_id=? AND d.generation=? AND d.attempts<? AND
                   ((d.state='queued' AND d.due<=?) OR (d.state='leased' AND d.expires<=?))
                   AND (d.kind='webhook.test' OR EXISTS (SELECT 1 FROM forge_webhook_filters f
                     WHERE f.hook_id=d.hook_id AND f.kind=d.kind))
                   ORDER BY due,created_at,event_id LIMIT 1""", (id_, hook[6], _ATTEMPTS, now, now)).fetchone()
            if row is None:
                return None
            conn.execute("""UPDATE forge_webhook_deliveries SET state='leased',lease=?,expires=?,attempts=attempts+1
                            WHERE hook_id=? AND event_id=?""", (lease, now + _LEASE, id_, row[0]))
            return target, hook[0], hook[6], row[0], row[1], row[2], row[3] + 1, lease

    def _fresh_key(self, id_, eid, generation, lease, target):
        now = self._time()
        with self._db(write=True) as conn:
            hook = self._hook(conn, id_)
            if self._target(conn, hook) != target or hook[6] != generation or not conn.execute(
                    """SELECT 1 FROM forge_webhook_deliveries AS d WHERE d.hook_id=? AND d.event_id=?
                       AND d.state='leased' AND d.generation=? AND d.lease=? AND d.expires>?
                       AND (d.kind='webhook.test' OR EXISTS (SELECT 1 FROM forge_webhook_filters f
                         WHERE f.hook_id=d.hook_id AND f.kind=d.kind))""",
                    (id_, eid, generation, lease, now)).fetchone():
                return None
            return self._signing_key.derive(hook[1], id_, generation, hook[5])

    def _complete(self, id_, eid, lease, attempt, outcome):
        now = self._time()
        if outcome == "retry":
            outcome = "queued" if attempt < _ATTEMPTS else "dead"
        due = now + _RETRY[attempt-1] if outcome == "queued" else now
        with self._db(write=True) as conn:
            changed = conn.execute(
                """UPDATE forge_webhook_deliveries SET state=?,due=?,lease=NULL,expires=0
                   WHERE hook_id=? AND event_id=? AND state='leased' AND lease=?""",
                (outcome, due, id_, eid, lease)).rowcount
            self._trim(conn, id_)
        return outcome if changed else "cancelled"

    def dispatch_once(self, id_):
        """Explicitly claim and try one event. No loops/threads/redirects."""
        if not self.enabled:
            return "idle"
        if not self._slots.acquire(False):
            return "busy"
        try:
            return self._dispatch(id_)
        finally:
            self._slots.release()

    def _dispatch(self, id_):
        delivery = self._claim(id_)
        if delivery is None:
            return "idle"
        target, slug, generation, eid, kind, entity, attempt, lease = delivery
        deadline = time.monotonic() + _TIMEOUT
        try:
            with self._open(target, deadline) as wire:
                key = self._fresh_key(id_, eid, generation, lease, target)
                if key is None:
                    outcome = "cancelled"
                else:
                    body, headers = _wire(eid, slug, kind, entity, self._time(), key)
                    code = wire.send(body, headers, deadline)
                    if type(code) is int and 200 <= code <= 299:
                        outcome = "delivered"
                    elif type(code) is int and (code in (408, 429) or 500 <= code <= 599):
                        outcome = "retry"
                    else:
                        outcome = "dead"
        except (OSError, ValueError):
            # Neither URLs, transport exceptions, response bytes, nor signed
            # request data are emitted into logs or persisted as diagnostics.
            outcome = "retry"
        return self._complete(id_, eid, lease, attempt, outcome)
