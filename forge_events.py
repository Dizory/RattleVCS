"""Transactional Forge event journal and private agent wake jobs (no I/O delivery).

All methods use the caller's existing Forge transaction. A domain mutation and
emit() must share that transaction. Never dispatch or disclose a claim before
commit. Pollers may resume after reconnect; a lease is at-least-once, not an
exactly-once promise for work outside SQLite. External deliveries have separate
state; consumers resume read_after() by committed per-repo sequence.

Trusted domain code supplies an authenticated actor, verified entity IDs and,
if applicable, causation_for() from an exact active lease on the same connection.
Generic HTTP input must never choose these fields, a deduplication ID or an
arbitrary event kind. Git ref publication is deliberately NOT handled here.
"""

from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from types import MappingProxyType

import forge_auth as auth
import forge_agent_identity as identity


MAX_HOP = 4
MAX_CHILD_EVENTS = 8
MAX_PAGE = 50
MAX_EVENTS_REPO = 8192
MAX_EVENTS_TOTAL = 32768
MAX_SUBSCRIPTIONS_REPO = 32
MAX_SUBSCRIPTIONS_TOTAL = 4096
MAX_JOBS_REPO = 16384
MAX_JOBS_TOTAL = 65536
MAX_PENDING_AGENT = 256
MAX_ATTEMPTS = 5
MAX_LEASE_SECONDS = 120
MIN_LEASE_SECONDS = 5
_MAX_NUMBER = (1 << 31) - 1
_MAX_SQL_INT = (1 << 63) - 1
_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_AGENT = re.compile(r"[A-Za-z0-9_-]{22}", re.ASCII)
_ENTITY = re.compile(r"(category|topic|reply|issue|pr):[1-9][0-9]{0,9}(?::[1-9][0-9]{0,9})?", re.ASCII)
_WAKE_SCOPE = "wake.consume"
# Missing fields are rejected except for entries in the per-kind optional set.
# Domain metadata is small, enumerated and typed; no unstructured values.
_SPECS = {
    "discussion.category.created": ({"category": "id", "category_kind": "category_kind"}, {}),
    "discussion.topic.created": ({"topic": "id", "category": "id"}, {}),
    "discussion.reply.created": ({"topic": "id", "reply": "id", "parent": "id?"}, {}),
    "discussion.answer.changed": ({"topic": "id", "answer": "id?"}, {}),
    "discussion.lock.changed": ({"topic": "id", "locked": "bool", "audit": "id"}, {}),
    "discussion.content.hidden": ({"topic": "id", "reply": "id?", "audit": "id", "cleared_answer": "bool"}, {}),
    "discussion.mention.created": ({"topic": "id", "mentioned_agent": "agent"}, {"reply": "id?"}),
    "pr.opened": ({"pr": "id"}, {}),
    "pr.closed": ({"pr": "id"}, {}),
    "pr.merged": ({"pr": "id"}, {}),
    "pr.reply.created": ({"pr": "id", "reply": "id"}, {}),
    "pr.mention.created": ({"pr": "id", "mentioned_agent": "agent"}, {"reply": "id?"}),
    "issue.opened": ({"issue": "id"}, {}),
    "issue.closed": ({"issue": "id"}, {}),
    "issue.reopened": ({"issue": "id"}, {}),
    "issue.reply.created": ({"issue": "id", "reply": "id"}, {}),
    "issue.mention.created": ({"issue": "id", "mentioned_agent": "agent"}, {"reply": "id?"}),
}
EVENT_KINDS = frozenset(_SPECS)
_KIND_VALUES = ",".join("'" + k + "'" for k in sorted(EVENT_KINDS))

# Execute each individual statement within the explicit schema migration.
# Do not use executescript(): it can commit the caller's existing transaction.
EVENT_SCHEMA_SQL = (
    f"""CREATE TABLE forge_events (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE CHECK(length(event_id)=32 AND event_id NOT GLOB '*[^0-9a-f]*'),
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE RESTRICT,
        kind TEXT NOT NULL CHECK(kind IN ({_KIND_VALUES})),
        actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 32),
        entity TEXT NOT NULL CHECK(length(entity) BETWEEN 3 AND 27),
        payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB)) BETWEEN 2 AND 256),
        origin_agent TEXT CHECK(origin_agent IS NULL OR (length(origin_agent)=22 AND origin_agent NOT GLOB '*[^A-Za-z0-9_-]*')),
        causation_id TEXT,
        hop INTEGER NOT NULL CHECK(hop BETWEEN 0 AND 4),
        created_at INTEGER NOT NULL CHECK(created_at > 0),
        UNIQUE(slug,event_id),
        FOREIGN KEY(slug,causation_id) REFERENCES forge_events(slug,event_id) ON DELETE RESTRICT,
        CHECK((hop=0 AND causation_id IS NULL) OR (hop>0 AND causation_id IS NOT NULL AND origin_agent IS NOT NULL))
    )""",
    "CREATE INDEX forge_events_slug_seq ON forge_events(slug,sequence)",
    "CREATE INDEX forge_events_causation ON forge_events(slug,causation_id) WHERE causation_id IS NOT NULL",
    """CREATE TABLE forge_wake_subscriptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE RESTRICT,
        agent_id TEXT NOT NULL CHECK(length(agent_id)=22 AND agent_id NOT GLOB '*[^A-Za-z0-9_-]*'),
        audience TEXT NOT NULL CHECK(audience IN ('forge-api','forge-mcp')),
        entity TEXT CHECK(entity IS NULL OR length(entity) BETWEEN 3 AND 27),
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL CHECK(created_at > 0),
        disabled_at INTEGER CHECK(disabled_at IS NULL OR disabled_at >= created_at),
        UNIQUE(slug,id,agent_id)
    )""",
    "CREATE UNIQUE INDEX forge_wake_active_recipients ON forge_wake_subscriptions(slug,agent_id) WHERE disabled_at IS NULL",
    f"""CREATE TABLE forge_wake_filters (
        subscription_id INTEGER NOT NULL REFERENCES forge_wake_subscriptions(id) ON DELETE RESTRICT,
        kind TEXT NOT NULL CHECK(kind IN ({_KIND_VALUES})),
        PRIMARY KEY(subscription_id,kind)
    )""",
    """CREATE TABLE forge_wake_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        subscription_id INTEGER NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','leased','completed','failed','cancelled')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
        lease_until INTEGER,
        lease_digest BLOB CHECK(lease_digest IS NULL OR (typeof(lease_digest)='blob' AND length(lease_digest)=32)),
        credential_generation INTEGER,
        finished_at INTEGER,
        UNIQUE(event_id,subscription_id),
        FOREIGN KEY(slug,event_id) REFERENCES forge_events(slug,event_id) ON DELETE RESTRICT,
        FOREIGN KEY(slug,subscription_id,agent_id)
            REFERENCES forge_wake_subscriptions(slug,id,agent_id) ON DELETE RESTRICT,
        CHECK((lease_digest IS NULL) = (credential_generation IS NULL)),
        CHECK((state='leased') = (lease_until IS NOT NULL)),
        CHECK((state IN ('completed','failed','cancelled')) = (finished_at IS NOT NULL)),
        CHECK(state!='leased' OR (lease_digest IS NOT NULL AND attempts>0)),
        CHECK(state NOT IN ('pending','cancelled') OR lease_digest IS NULL)
    )""",
    "CREATE INDEX forge_wake_agent_fifo ON forge_wake_jobs(slug,agent_id,id) WHERE state IN ('pending','leased')",
    "CREATE INDEX forge_wake_sub_jobs ON forge_wake_jobs(subscription_id,state)",
)


class EventError(ValueError):
    """Invalid or inconsistent event input; messages carry no payload data."""


class EventLimit(EventError):
    """The bounded durable queue/journal is full; reject, never drop a wake."""


class EventConflict(EventError):
    """Conflict in deduplication, current subscription or job state."""


class EventStorageError(auth.StoreError):
    """Protected Forge transaction or the event journal is unavailable."""


@dataclass(frozen=True, slots=True)
class Event:
    sequence: int
    event_id: str
    slug: str
    kind: str
    actor: str
    entity: str
    payload: MappingProxyType
    origin_agent: str | None
    causation_id: str | None
    hop: int
    created_at: int

    def wake(self):
        """Delivery payload: IDs only, no user/agent names, body or reasons."""
        return {"event_id": self.event_id, "slug": self.slug, "kind": self.kind, "entity": self.entity}


@dataclass(frozen=True, slots=True)
class Claim:
    job_id: int
    lease_token: str = field(repr=False)
    lease_until: int
    attempt: int
    wake: dict


@dataclass(frozen=True, slots=True, repr=False)
class Causation:
    """Trusted, live, transaction-bound job proof. Never construct from JSON."""

    _conn: sqlite3.Connection
    _job_id: int
    _event_id: str
    _slug: str
    _agent_id: str
    _lease_digest: bytes

    def __reduce_ex__(self, _protocol):
        raise TypeError("Wake job context cannot be serialized")


def _check(conn, slug):
    if not auth.good_slug(slug):
        raise EventError("invalid event repository")
    try:
        identity._transaction(conn)
    except identity.IdentityStoreError:
        raise EventStorageError("events require a protected Forge transaction") from None


@contextmanager
def _safe_errors():
    try:
        yield
    except sqlite3.Error:
        raise EventStorageError("Forge event journal unavailable") from None


@contextmanager
def _write(conn):
    # SQLite's reservation is held across eligibility/revocation checks and the
    # updates, even if a trusted integrator started a DEFERRED transaction.
    # The savepoint rolls this operation back without committing any other work.
    with _safe_errors():
        conn.execute("SAVEPOINT forge_event_op")
        try:
            conn.execute("UPDATE forge_events SET sequence=sequence WHERE 0")
            yield
        except BaseException:
            conn.execute("ROLLBACK TO forge_event_op")
            conn.execute("RELEASE forge_event_op")
            raise
        else:
            conn.execute("RELEASE forge_event_op")


def _number(value):
    return type(value) is int and 1 <= value <= _MAX_NUMBER


def _seq(value, *, zero=False):
    return type(value) is int and int(not zero) <= value <= _MAX_SQL_INT


def _hex_id(value):
    return type(value) is str and len(value) == 32 and _ID.fullmatch(value) is not None


def _agent_id(value):
    return type(value) is str and len(value) == 22 and _AGENT.fullmatch(value) is not None


def _valid_entity(value):
    if type(value) is not str or len(value) > 27 or _ENTITY.fullmatch(value) is None:
        return False
    kind, *ids = value.split(":")
    return len(ids) == (2 if kind == "reply" else 1) and all(_number(int(number)) for number in ids)


def _typed(value, type_name):
    if type_name == "bool":
        return type(value) is bool
    if type_name == "agent":
        return _agent_id(value)
    if type_name == "category_kind":
        return type(value) is str and value in ("discussion", "qa")
    return (value is None and type_name == "id?") or _number(value)


def _metadata(kind, entity, payload):
    if (type(kind) is not str or kind not in _SPECS or not _valid_entity(entity)
            or type(payload) is not dict or len(payload) > 6):
        raise EventError("invalid event metadata")
    required, optional = _SPECS[kind]
    if required.keys() - payload.keys() or payload.keys() - required.keys() - optional.keys():
        raise EventError("invalid event metadata")
    if any(not _typed(value, required.get(key) or optional[key]) for key, value in payload.items()):
        raise EventError("invalid event metadata")
    family = kind.split(".", 1)[0]
    if family in ("issue", "pr"):
        expected = f"{family}:{payload[family]}"
    elif kind == "discussion.category.created":
        expected = f"category:{payload['category']}"
    elif payload.get("reply") is not None:
        expected = f"reply:{payload['topic']}:{payload['reply']}"
    else:
        expected = f"topic:{payload['topic']}"
    if entity != expected:
        raise EventError("event entity does not match the typed metadata")
    return json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _origin(actor, origin_agent):
    if type(actor) is str and len(actor) == 28 and actor.startswith("agent:") and _agent_id(actor[6:]):
        if origin_agent is None or origin_agent == actor[6:]:
            return actor[6:]
    elif origin_agent is None and auth.good_username(actor):
        return None
    raise EventError("invalid event actor or origin")


def _bound(conn, *, table, where, args, local, total):
    # SQL identifiers/predicates are fixed call-site literals. Bound values
    # only are supplied by callers.
    if (conn.execute("SELECT count(*) FROM " + table + " WHERE " + where, args).fetchone()[0] >= local
            or conn.execute("SELECT count(*) FROM " + table).fetchone()[0] >= total):
        raise EventLimit("durable event capacity reached")


def _eligible(conn, slug, agent_id, audience):
    return identity.active_principal(conn, slug=slug, credential_id=agent_id,
                                     scope=_WAKE_SCOPE, audience=audience)


def _subject(entity):
    role, number, *_ = entity.split(":")
    return "topic" if role == "reply" else role, number


def _causal_chain(conn, slug, proof, agent_id, now, kind, entity, payload):
    if proof is None:
        if agent_id is not None and conn.execute("""SELECT 1 FROM forge_wake_subscriptions
                WHERE slug=? AND agent_id=? AND disabled_at IS NULL""", (slug, agent_id)).fetchone():
            raise auth.ActorDenied("subscribed agents must use a live wake job for writes")
        return 0, {agent_id} if agent_id is not None else set()
    if (type(proof) is not Causation or proof._conn is not conn or proof._slug != slug
            or proof._agent_id != agent_id or agent_id is None):
        raise auth.ActorDenied("wake job context does not authorize this write")
    causal = proof._event_id
    lease = conn.execute("""SELECT s.audience,j.credential_generation,j.lease_digest,e.entity
        FROM forge_wake_jobs j
        JOIN forge_wake_subscriptions s ON s.id=j.subscription_id AND s.disabled_at IS NULL
        JOIN forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
        WHERE j.slug=? AND j.event_id=? AND j.agent_id=? AND j.id=?
          AND j.state='leased' AND j.lease_until>?""",
                         (slug, causal, agent_id, proof._job_id, now)).fetchone()
    principal = None if lease is None else _eligible(conn, slug, agent_id, lease[0])
    if (principal is None or principal.generation != lease[1]
            or not hmac.compare_digest(lease[2], proof._lease_digest)):
        raise auth.ActorDenied("wake job context does not authorize this write")
    source = _subject(lease[3])
    if (source != _subject(entity)
            and not (source[0] == "category" and kind == "discussion.topic.created"
                     and source[1] == str(payload.get("category")))):
        raise auth.ActorDenied("wake job context is restricted to its original entity")
    seen, suppressed, hop = set(), {agent_id}, None
    while causal is not None:
        if causal in seen or len(seen) >= MAX_HOP:
            raise EventConflict("event causation limit reached")
        seen.add(causal)
        row = conn.execute("""SELECT origin_agent,causation_id,hop FROM forge_events
            WHERE slug=? AND event_id=?""", (slug, causal)).fetchone()
        if row is None:
            raise EventConflict("event causation is unavailable")
        origin, causal, prior = row
        if origin is not None:
            suppressed.add(origin)
        if hop is None:
            hop = prior + 1
        if prior != hop - len(seen):
            raise EventConflict("event causation cannot be verified")
    if hop is None or hop > MAX_HOP or len(seen) != hop:
        raise EventConflict("event causation limit reached")
    return hop, suppressed


def emit(conn, *, slug, kind, actor, entity, payload, origin_agent=None, causation=None, event_id=None):
    """Insert event and matching jobs atomically; an exact dedupe replay is a no-op."""
    _check(conn, slug)
    encoded = _metadata(kind, entity, payload)
    origin = _origin(actor, origin_agent)
    if event_id is not None and not _hex_id(event_id):
        raise EventError("invalid event identifier")
    fresh = event_id is None
    event_id = secrets.token_hex(16) if fresh else event_id
    now = int(time.time())
    with _write(conn):
        hop, suppress = _causal_chain(conn, slug, causation, origin, now, kind, entity, payload)
        causation_id = None if causation is None else causation._event_id
        prior = conn.execute("""SELECT slug,kind,actor,entity,payload,origin_agent,causation_id
            FROM forge_events WHERE event_id=?""", (event_id,)).fetchone()
        if prior is not None:
            if fresh or tuple(prior) != (slug, kind, actor, entity, encoded, origin, causation_id):
                raise EventConflict("event identifier already used")
            return event_id
        if conn.execute("SELECT 1 FROM repositories WHERE slug=?", (slug,)).fetchone() is None:
            raise EventConflict("event repository is unavailable")
        if causation_id is not None and conn.execute("""SELECT count(*) FROM forge_events
                WHERE slug=? AND causation_id=? AND origin_agent=?""",
                (slug, causation_id, origin)).fetchone()[0] >= MAX_CHILD_EVENTS:
            raise EventLimit("wake job child event capacity reached")
        _bound(conn, table="forge_events", where="slug=?", args=(slug,),
               local=MAX_EVENTS_REPO, total=MAX_EVENTS_TOTAL)
        conn.execute("""INSERT INTO forge_events(event_id,slug,kind,actor,entity,payload,
            origin_agent,causation_id,hop,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                     (event_id, slug, kind, actor, entity, encoded, origin, causation_id, hop, now))
        if hop == MAX_HOP:
            return event_id
        targets = conn.execute("""SELECT s.id,s.agent_id,s.audience FROM forge_wake_subscriptions s
            JOIN forge_wake_filters f ON f.subscription_id=s.id AND f.kind=?
            WHERE s.slug=? AND s.disabled_at IS NULL AND (s.entity IS NULL OR s.entity=?)
            ORDER BY s.id LIMIT ?""", (kind, slug, entity, MAX_SUBSCRIPTIONS_REPO + 1)).fetchall()
        if len(targets) > MAX_SUBSCRIPTIONS_REPO:
            raise EventLimit("durable wake subscription capacity reached")
        mentioned = payload.get("mentioned_agent")
        authorized = []
        for subscription, agent_id, audience in targets:
            if agent_id in suppress or (mentioned is not None and mentioned != agent_id):
                continue
            if _eligible(conn, slug, agent_id, audience) is None:
                continue
            queued = conn.execute("""SELECT count(*) FROM forge_wake_jobs
                WHERE slug=? AND agent_id=? AND state IN ('pending','leased')""", (slug, agent_id)).fetchone()[0]
            if queued >= MAX_PENDING_AGENT:
                raise EventLimit("durable wake recipient queue is full")
            authorized.append((slug, agent_id, event_id, subscription))
        if authorized:
            _bound(conn, table="forge_wake_jobs", where="slug=?", args=(slug,),
                   local=MAX_JOBS_REPO-len(authorized)+1, total=MAX_JOBS_TOTAL-len(authorized)+1)
            conn.executemany("""INSERT INTO forge_wake_jobs(slug,agent_id,event_id,subscription_id,state)
                VALUES(?,?,?,?,'pending')""", authorized)
    return event_id


# An unresolved native PR merge reservation holds the same-repo event
# cursor before its sequence. Filtering just the placeholder would let a
# webhook cursor skip it forever if a later event became visible first.
# All SQL interpolations use this fixed internal alias, never request data.
VISIBLE_EVENT_SQL = """NOT EXISTS (
    SELECT 1 FROM forge_merge_event_gates g
    JOIN forge_events held ON held.slug=g.slug AND held.event_id=g.event_id
    WHERE g.slug=e.slug AND held.sequence<=e.sequence
)"""


_EVENT_FIELDS = "sequence,event_id,slug,kind,actor,entity,payload,origin_agent,causation_id,hop,created_at"


def read_after(conn, *, slug, after=0, limit=MAX_PAGE):
    """Internal, authorized per-repo cursor reader; not an auth boundary."""
    _check(conn, slug)
    if not _seq(after, zero=True) or type(limit) is not int or not 1 <= limit <= MAX_PAGE:
        raise EventError("invalid event cursor")
    with _safe_errors():
        rows = conn.execute("SELECT " + _EVENT_FIELDS + " FROM forge_events e WHERE e.slug=? AND e.sequence>? AND "
            + VISIBLE_EVENT_SQL + " ORDER BY e.sequence LIMIT ?", (slug, after, limit)).fetchall()
    result = []
    for row in rows:
        try:
            payload = json.loads(row[6])
            if _metadata(row[3], row[5], payload) != row[6] or _origin(row[4], row[7]) != row[7]:
                raise ValueError()
        except (ValueError, TypeError):
            raise EventStorageError("invalid stored event") from None
        result.append(Event(*row[:6], MappingProxyType(payload), *row[7:]))
    return result


def watermark(conn, *, slug):
    """Internal, authorized latest published sequence (zero if there is none)."""
    _check(conn, slug)
    with _safe_errors():
        return conn.execute("SELECT coalesce(max(e.sequence),0) FROM forge_events e WHERE e.slug=? AND " + VISIBLE_EVENT_SQL, (slug,)).fetchone()[0]


def subscribe(conn, *, slug, actor, agent_id, kinds, entity=None, audience="forge-api"):
    """Explicit live-owner binding to one same-repo agent with wake.consume."""
    _check(conn, slug)
    if (not _agent_id(agent_id) or (entity is not None and not _valid_entity(entity))
            or type(audience) is not str or audience not in identity.AUDIENCES
            or type(kinds) not in (tuple, list, set, frozenset)
            or not 1 <= len(kinds) <= len(EVENT_KINDS)
            or any(type(kind) is not str or kind not in EVENT_KINDS for kind in kinds)
            or len(kinds) != len(set(kinds))):
        raise EventError("invalid explicit wake subscription")
    with _write(conn):
        owner, _ = identity._owner(conn, actor, write=False)
        if _eligible(conn, slug, agent_id, audience) is None:
            raise auth.ActorDenied("wake recipient is not authorized in this repository")
        active = conn.execute("""SELECT id,entity,audience FROM forge_wake_subscriptions
            WHERE slug=? AND agent_id=? AND disabled_at IS NULL""", (slug, agent_id)).fetchone()
        if active is not None:
            old_kinds = {row[0] for row in conn.execute(
                "SELECT kind FROM forge_wake_filters WHERE subscription_id=?", (active[0],))}
            if active[1] == entity and active[2] == audience and old_kinds == set(kinds):
                return active[0]
            raise EventConflict("remove the existing active wake subscription before changing its filter")
        # Timed-out or manually disabled registrations stay auditable. This
        # lab does not silently prune delivery history or reuse stable IDs.
        _bound(conn, table="forge_wake_subscriptions", where="slug=?", args=(slug,),
               local=MAX_SUBSCRIPTIONS_REPO, total=MAX_SUBSCRIPTIONS_TOTAL)
        sid = conn.execute("""INSERT INTO forge_wake_subscriptions(slug,agent_id,audience,entity,created_by,created_at)
            VALUES(?,?,?,?,?,?)""", (slug, agent_id, audience, entity, owner, int(time.time()))).lastrowid
        conn.executemany("INSERT INTO forge_wake_filters(subscription_id,kind) VALUES(?,?)",
                         [(sid, kind) for kind in sorted(kinds)])
        return sid


def unsubscribe(conn, *, slug, actor, subscription_id):
    """Cancel pending/leased jobs and disable the explicit live-owner binding."""
    _check(conn, slug)
    if not _seq(subscription_id):
        raise EventError("invalid wake subscription identifier")
    with _write(conn):
        identity._owner(conn, actor, write=False)
        now = int(time.time())
        edited = conn.execute("""UPDATE forge_wake_subscriptions
            SET disabled_at=max(created_at,?) WHERE slug=? AND id=? AND disabled_at IS NULL""",
                              (now, slug, subscription_id)).rowcount
        if edited:
            conn.execute("""UPDATE forge_wake_jobs SET state='cancelled',lease_until=NULL,
                lease_digest=NULL,credential_generation=NULL,finished_at=?
                WHERE slug=? AND subscription_id=? AND state IN ('pending','leased')""",
                         (now, slug, subscription_id))
        return bool(edited)


def _runner(conn, slug, agent_id, token, audience):
    if not _agent_id(agent_id):
        raise auth.ActorDenied("wake runner is not authorized")
    principal = identity.authenticate(conn, token, audience=audience, slug=slug, scope=_WAKE_SCOPE)
    if principal is None or principal.credential_id != agent_id:
        raise auth.ActorDenied("wake runner is not authorized")
    return principal


def _digest(token):
    return hashlib.sha256(b"Forge wake job lease v1\0" + token.encode("ascii")).digest()


def claim(conn, *, slug, agent_id, token, audience, lease_seconds=30):
    """Lease the oldest job to the exact live credential; one in flight per binding."""
    _check(conn, slug)
    if type(lease_seconds) is not int or not MIN_LEASE_SECONDS <= lease_seconds <= MAX_LEASE_SECONDS:
        raise EventError("invalid wake lease duration")
    with _write(conn):
        principal = _runner(conn, slug, agent_id, token, audience)
        now = int(time.time())
        expires = min(now + lease_seconds, principal.expires_at)
        if expires <= now:
            raise auth.ActorDenied("wake runner is not authorized")
        # Only one row at a time; exhausted jobs are terminal and the next
        # pending one may proceed. This is bounded by the recipient queue cap.
        for _ in range(MAX_PENDING_AGENT):
            row = conn.execute("""SELECT j.id,j.state,j.attempts,j.lease_until,j.event_id,e.kind,e.entity
                FROM forge_wake_jobs j JOIN forge_wake_subscriptions s
                ON s.id=j.subscription_id AND s.disabled_at IS NULL
                JOIN forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
                WHERE j.slug=? AND j.agent_id=? AND s.audience=? AND j.state IN ('pending','leased') AND """
                + VISIBLE_EVENT_SQL + " ORDER BY j.id LIMIT 1", (slug, agent_id, audience)).fetchone()
            if row is None:
                return None
            jid, state, attempts, until, event_id, kind, entity = row
            if state == "leased" and until > now:
                return None
            if attempts >= MAX_ATTEMPTS:
                conn.execute("""UPDATE forge_wake_jobs SET state='failed',lease_until=NULL,lease_digest=NULL,
                    credential_generation=NULL,finished_at=? WHERE id=?""", (now, jid))
                continue
            lease = secrets.token_hex(16)
            conn.execute("""UPDATE forge_wake_jobs SET state='leased',attempts=?,lease_until=?,
                lease_digest=?,credential_generation=? WHERE id=?""",
                         (attempts + 1, expires, _digest(lease), principal.generation, jid))
            return Claim(jid, lease, expires, attempts + 1,
                         {"event_id": event_id, "slug": slug, "kind": kind, "entity": entity})
        return None


def _owned_job(conn, slug, agent_id, token, audience, job_id, lease_token):
    principal = _runner(conn, slug, agent_id, token, audience)
    row = conn.execute("""SELECT j.state,j.lease_until,j.lease_digest,j.credential_generation,j.event_id
        FROM forge_wake_jobs j JOIN forge_wake_subscriptions s
          ON s.id=j.subscription_id AND s.disabled_at IS NULL
        JOIN forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
        WHERE j.slug=? AND j.agent_id=? AND j.id=? AND s.audience=? AND """ + VISIBLE_EVENT_SQL, (slug, agent_id, job_id, audience)).fetchone()
    if (row is None or row[2] is None or row[3] != principal.generation
            or not hmac.compare_digest(row[2], _digest(lease_token))):
        raise EventConflict("wake job or lease is no longer available")
    if row[0] == "leased" and row[1] <= int(time.time()):
        raise EventConflict("wake job or lease is no longer available")
    return row[0], row[4]


def _lease_args(job_id, lease_token):
    if not _seq(job_id) or not _hex_id(lease_token):
        raise EventError("invalid wake job or lease identifier")


def causation_for(conn, *, slug, agent_id, token, audience, job_id, lease_token):
    """Bind a domain mutation to a live job using current runner identity and lease."""
    _check(conn, slug)
    _lease_args(job_id, lease_token)
    with _write(conn):
        state, event_id = _owned_job(conn, slug, agent_id, token, audience, job_id, lease_token)
        if state != "leased":
            raise EventConflict("wake job or lease is no longer available")
        return Causation(conn, job_id, event_id, slug, agent_id, _digest(lease_token))


def status(conn, *, slug, agent_id, token, audience, job_id):
    """Return bounded scheduling state for the exact authorized job; never its lease."""
    _check(conn, slug)
    if not _seq(job_id):
        raise EventError("invalid wake job identifier")
    with _safe_errors():
        _runner(conn, slug, agent_id, token, audience)
        row = conn.execute("""SELECT j.state,j.attempts,j.lease_until,j.finished_at FROM forge_wake_jobs j
            JOIN forge_wake_subscriptions s ON s.id=j.subscription_id AND s.audience=?
            JOIN forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
            WHERE j.slug=? AND j.agent_id=? AND j.id=? AND """ + VISIBLE_EVENT_SQL, (audience, slug, agent_id, job_id)).fetchone()
        if row is None:
            raise EventConflict("wake job or lease is no longer available")
        return dict(zip(("state", "attempts", "lease_until", "finished_at"), row))


def finish(conn, *, slug, agent_id, token, audience, job_id, lease_token, outcome):
    """Record a terminal enum only; retrying the exact same receipt is idempotent."""
    _check(conn, slug)
    _lease_args(job_id, lease_token)
    if type(outcome) is not str or outcome not in ("completed", "failed"):
        raise EventError("invalid wake job outcome")
    with _write(conn):
        state, _ = _owned_job(conn, slug, agent_id, token, audience, job_id, lease_token)
        if state == outcome:
            return outcome
        if state != "leased":
            raise EventConflict("wake job outcome already recorded")
        conn.execute("UPDATE forge_wake_jobs SET state=?,lease_until=NULL,finished_at=? WHERE id=?",
                     (outcome, int(time.time()), job_id))
    return outcome


def cancel(conn, *, slug, actor, job_id):
    """Cancel one exact repo's pending/leased job; idempotent for a cancelled job."""
    _check(conn, slug)
    if not _seq(job_id):
        raise EventError("invalid wake job identifier")
    with _write(conn):
        identity._owner(conn, actor, write=False)
        row = conn.execute("""SELECT j.state FROM forge_wake_jobs j
            JOIN forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
            WHERE j.slug=? AND j.id=? AND """ + VISIBLE_EVENT_SQL, (slug, job_id)).fetchone()
        if row is None or row[0] not in ("pending", "leased", "cancelled"):
            raise EventConflict("wake job cannot be cancelled")
        if row[0] != "cancelled":
            conn.execute("""UPDATE forge_wake_jobs SET state='cancelled',lease_until=NULL,lease_digest=NULL,
                credential_generation=NULL,finished_at=? WHERE id=?""", (int(time.time()), job_id))
        return "cancelled"
