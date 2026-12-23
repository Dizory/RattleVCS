"""Private repo-scoped machine credentials for the Forge integration lab.

No migration or network side effects. Install AGENT_SCHEMA_SQL only as part of
an explicit schema migration (or in a disposable schema-4 test fixture).
Authenticate on a freshly started transaction for every operation: a service
write must authenticate and mutate inside the same BEGIN IMMEDIATE. Never
cache a Principal across calls, share bearer tokens or expose them in logs.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time
import unicodedata

import forge_auth as auth


AUDIENCES = frozenset(("forge-api", "forge-mcp"))
# Every bit is independent. Additions must keep the original bit positions
# and explicitly migrate the schema check; never infer rights from another bit.
_BITS = {"repo.read": 1, "discussion.read": 2,
         "discussion.write": 4, "discussion.moderate": 8, "wake.consume": 16,
         "issue.read": 32, "issue.write": 64, "pr.read": 128, "pr.write": 256, "pr.merge": 512}
SCOPES = frozenset(_BITS)
_PREFIX = {"forge-api": "rva_api_", "forge-mcp": "rva_mcp_"}
_TOKEN_BODY = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_CREDENTIAL_ID = re.compile(r"[A-Za-z0-9_-]{22}", re.ASCII)
# Labels are non-secret owner-visible metadata, not places to paste tokens.
_CREDENTIAL_LIKE = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
MAX_DAYS = 90
MAX_PER_REPO = 32
MAX_TOTAL = 4096
_MAX_LABEL_CHARS = 80
_MAX_LABEL_BYTES = 160
_MAX_GENERATION = (1 << 31) - 1
_DAY = 86400
_DOMAIN = b"RattleVCS Forge service bearer credential v1\0"

# Additive and exact SQL, with no PRAGMAs/transaction/version or live actions.
AGENT_SCHEMA_SQL = (
    """CREATE TABLE agent_credentials (
        id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 22 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        audience TEXT NOT NULL CHECK (audience IN ('forge-api', 'forge-mcp')),
        digest BLOB NOT NULL UNIQUE CHECK (typeof(digest) = 'blob' AND length(digest) = 32),
        scope_mask INTEGER NOT NULL CHECK (typeof(scope_mask) = 'integer' AND scope_mask BETWEEN 1 AND 1023),
        label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 80 AND length(CAST(label AS BLOB)) <= 160),
        issuer TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
        issuer_revision INTEGER NOT NULL CHECK (typeof(issuer_revision) = 'integer' AND issuer_revision >= 0),
        generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation BETWEEN 0 AND 2147483647),
        created_at INTEGER NOT NULL CHECK (typeof(created_at) = 'integer' AND created_at > 0),
        issued_at INTEGER NOT NULL CHECK (typeof(issued_at) = 'integer' AND issued_at >= created_at),
        expires_at INTEGER NOT NULL CHECK (typeof(expires_at) = 'integer'
            AND expires_at > issued_at AND expires_at <= issued_at + 7776000)
    )""",
    "CREATE INDEX agent_credentials_repo_idx ON agent_credentials(slug, created_at, id)",
    "CREATE INDEX agent_credentials_issuer_idx ON agent_credentials(issuer)",
)


class IdentityError(auth.InputError):
    """Invalid or unavailable management input; message contains no secrets."""


class IdentityStoreError(auth.StoreError):
    """Transaction or service identity storage invariant failed."""


@dataclass(frozen=True, slots=True)
class Principal:
    """Verified repo service identity. Not a bearer and never a human role."""

    credential_id: str
    slug: str
    audience: str
    scopes: frozenset[str]
    expires_at: int
    generation: int

    @property
    def author(self) -> str:
        # Valid human usernames cannot contain ':'.
        return "agent:" + self.credential_id


@dataclass(frozen=True, slots=True)
class CredentialInfo:
    principal: Principal
    label: str
    issued_by: str
    created_at: int
    issued_at: int
    active: bool


class Issued:
    """In-process one-shot bearer result. Consume only after successful COMMIT."""

    __slots__ = ("principal", "_token", "_lock")

    def __init__(self, principal: Principal, token: str):
        self.principal = principal
        self._token = token
        self._lock = threading.Lock()

    def __repr__(self):
        return f"Issued(principal={self.principal!r}, token=<withheld>)"

    def __reduce_ex__(self, _protocol):
        raise TypeError("One-time credentials are not serializable")

    def take_token(self) -> str:
        with self._lock:
            token, self._token = self._token, None
        if token is None:
            raise IdentityError("The one-time credential has already been returned")
        return token

    @property
    def token(self) -> str:
        """Alias for take_token; do not read before the transaction commits."""
        return self.take_token()


@contextmanager
def _safe_storage():
    try:
        yield
    except sqlite3.Error:
        raise IdentityStoreError("Forge service identity storage unavailable") from None


def _transaction(conn):
    if not isinstance(conn, sqlite3.Connection) or not conn.in_transaction:
        raise IdentityStoreError("Service identity requires the operation's Forge transaction")
    if (conn.execute("PRAGMA application_id").fetchone()[0] != auth._APP_ID
            or conn.execute("PRAGMA user_version").fetchone()[0] not in (4, 5, 6)
            or conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1
            or conn.execute("PRAGMA trusted_schema").fetchone()[0] != 0):
        raise IdentityStoreError("Service identity requires protected Forge SQLite state")


def _owner(conn, actor, *, write):
    # Existing Forge supports a trusted offline actor=None for legacy APIs;
    # this integration's credential management has no such bypass.
    if not isinstance(actor, tuple) or len(actor) != 2 or auth._token_digest(actor[0]) is None:
        raise auth.ActorDenied("Current owner session required")
    _transaction(conn)
    if write:
        # Standard callers already hold BEGIN IMMEDIATE. Also take the SQLite
        # writer reservation before reading the owner if a trusted integrator
        # used a deferred BEGIN; no credential row is changed by this step.
        conn.execute("UPDATE agent_credentials SET generation=generation WHERE 0")
    auth._check_actor(conn, actor, owner=True)
    row = auth._session_row(conn, auth._token_digest(actor[0]), int(time.time()))
    if row is None or row[1] != "owner":
        raise auth.ActorDenied("Current owner session required")
    name = row[0]
    revision = conn.execute("SELECT session_revision FROM users WHERE username=? AND role='owner'",
                            (name,)).fetchone()
    if revision is None:
        raise auth.ActorDenied("Current owner session required")
    return name, revision[0]


def _slug(value):
    if not auth.good_slug(value):
        raise IdentityError("Invalid service repository")


def _issuer_repo(conn, slug):
    if conn.execute("SELECT 1 FROM repositories WHERE slug=?", (slug,)).fetchone() is None:
        raise IdentityError("Service repository unavailable")


def _identifier(value):
    if not isinstance(value, str) or not _CREDENTIAL_ID.fullmatch(value):
        raise IdentityError("Invalid service credential identifier")


def _days(value):
    if type(value) is not int or not 1 <= value <= MAX_DAYS:
        raise IdentityError("Invalid service credential lifetime")


def _mask(scopes):
    if (not isinstance(scopes, (tuple, list, set, frozenset)) or not 1 <= len(scopes) <= len(SCOPES)
            or any(not isinstance(scope, str) or scope not in _BITS for scope in scopes)
            or len(set(scopes)) != len(scopes)):
        raise IdentityError("Invalid explicit service credential scopes")
    return sum(_BITS[scope] for scope in scopes)


def _label(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= _MAX_LABEL_CHARS or not value.strip()
            or any(unicodedata.category(c).startswith("C") for c in value) or _CREDENTIAL_LIKE.search(value)
            or len(value.encode("utf-8")) > _MAX_LABEL_BYTES):
        raise IdentityError("Invalid non-secret service credential label")


def _digest(token, audience):
    if not isinstance(token, str):
        return None
    prefix = _PREFIX[audience]
    if (len(token) != len(prefix) + 43 or not token.startswith(prefix)
            or not _TOKEN_BODY.fullmatch(token[len(prefix):])):
        return None
    return hashlib.sha256(_DOMAIN + audience.encode("ascii") + b"\0" + token.encode("ascii")).digest()


def _new(audience):
    token = _PREFIX[audience] + secrets.token_urlsafe(32)
    digest = _digest(token, audience)
    if digest is None:
        raise IdentityStoreError("Could not generate private service credential")
    return token, digest


def _principal(ident, slug, audience, mask, expiry, generation):
    if (not isinstance(ident, str) or not _CREDENTIAL_ID.fullmatch(ident) or not auth.good_slug(slug)
            or not isinstance(audience, str) or audience not in AUDIENCES
            or type(mask) is not int or not 1 <= mask <= sum(_BITS.values())
            or type(expiry) is not int or expiry <= 0
            or type(generation) is not int or not 0 <= generation <= _MAX_GENERATION):
        raise IdentityStoreError("Invalid service identity record")
    return Principal(ident, slug, audience, frozenset(key for key, bit in _BITS.items() if mask & bit),
                     expiry, generation)


_ACTIVE = """
FROM agent_credentials AS c
JOIN repositories AS r ON r.slug = c.slug
JOIN users AS u ON u.username = c.issuer
  AND u.session_revision = c.issuer_revision AND u.role = 'owner'
WHERE c.slug = ? AND c.audience = ? AND c.issued_at <= ? AND c.expires_at > ?
"""
_SCOPE_MATCH = " AND (c.scope_mask & ?) != 0"


def _request_target(audience, slug):
    return isinstance(audience, str) and audience in AUDIENCES and auth.good_slug(slug)


def _request_scope(audience, slug, scope):
    return (_request_target(audience, slug) and isinstance(scope, str) and scope in _BITS)


def _authenticate(conn, token, *, audience, slug, bit):
    digest = _digest(token, audience)
    if digest is None:
        return None
    with _safe_storage():
        _transaction(conn)
        now = int(time.time())
        clause = _SCOPE_MATCH if bit is not None else ""
        args = (slug, audience, now, now) + ((bit,) if bit is not None else ()) + (digest,)
        row = conn.execute("SELECT c.id,c.scope_mask,c.expires_at,c.generation,c.digest " +
                           _ACTIVE + clause + " AND c.digest = ?", args).fetchone()
        if row is None or not isinstance(row[4], bytes) or not hmac.compare_digest(row[4], digest):
            return None
        return _principal(row[0], slug, audience, row[1], row[2], row[3])


def authenticate(conn, token, *, audience, slug, scope) -> Principal | None:
    """Authenticate and enforce one explicitly named operation scope."""
    if not _request_scope(audience, slug, scope):
        return None
    return _authenticate(conn, token, audience=audience, slug=slug, bit=_BITS[scope])


def authenticate_transport(conn, token, *, audience, slug) -> Principal | None:
    """Authenticate an exact transport principal; confer no operation rights.

    This lookup is for transport handshakes and discovery of the credential's
    explicit scopes. Every application operation still authenticates its own
    required permission transactionally; a Principal is never a bearer.
    """
    if not _request_target(audience, slug):
        return None
    return _authenticate(conn, token, audience=audience, slug=slug, bit=None)


def active_principal(conn, *, slug, credential_id, scope, audience) -> Principal | None:
    """Trusted in-process recipient eligibility only, never bearer authentication."""
    if (not _request_scope(audience, slug, scope) or not isinstance(credential_id, str)
            or not _CREDENTIAL_ID.fullmatch(credential_id)):
        return None
    with _safe_storage():
        _transaction(conn)
        now = int(time.time())
        row = conn.execute("SELECT c.id,c.scope_mask,c.expires_at,c.generation " +
                           _ACTIVE + _SCOPE_MATCH + " AND c.id = ?",
                           (slug, audience, now, now, _BITS[scope], credential_id)).fetchone()
        return _principal(row[0], slug, audience, row[1], row[2], row[3]) if row else None


def issue(conn, *, actor, audience, slug, scopes, label, days=30) -> Issued:
    """Issue a new repo+audience credential; only a live owner can do so."""
    _slug(slug)
    if not isinstance(audience, str) or audience not in AUDIENCES:
        raise IdentityError("Invalid service credential audience")
    mask = _mask(scopes)
    _label(label)
    _days(days)
    with _safe_storage():
        issuer, revision = _owner(conn, actor, write=True)
        _issuer_repo(conn, slug)
        per_repo = conn.execute("SELECT count(*) FROM agent_credentials WHERE slug=?", (slug,)).fetchone()[0]
        total = conn.execute("SELECT count(*) FROM agent_credentials").fetchone()[0]
        if per_repo >= MAX_PER_REPO or total >= MAX_TOTAL:
            raise IdentityError("Service credential limit reached; revoke unused credentials")
        now = int(time.time())
        expiry = now + days*_DAY
        ident = secrets.token_urlsafe(16)
        token, digest = _new(audience)
        conn.execute(
            """INSERT INTO agent_credentials
                 (id,slug,audience,digest,scope_mask,label,issuer,issuer_revision,generation,
                  created_at,issued_at,expires_at)
               VALUES (?,?,?,?,?,?,?,?,0,?,?,?)""",
            (ident, slug, audience, digest, mask, label, issuer, revision, now, now, expiry),
        )
        return Issued(_principal(ident, slug, audience, mask, expiry, 0), token)


def revoke(conn, *, actor, slug, credential_id) -> bool:
    """Delete the selected credential in its repo, never globally by ID alone."""
    _slug(slug)
    _identifier(credential_id)
    with _safe_storage():
        _owner(conn, actor, write=True)
        return conn.execute("DELETE FROM agent_credentials WHERE slug=? AND id=?",
                            (slug, credential_id)).rowcount == 1


def rotate(conn, *, actor, slug, credential_id, days=30) -> Issued:
    """Atomically replace the bearer, keeping the agent ID/audience/scopes."""
    _slug(slug)
    _identifier(credential_id)
    _days(days)
    with _safe_storage():
        issuer, revision = _owner(conn, actor, write=True)
        now = int(time.time())
        row = conn.execute(
            """SELECT audience, scope_mask, generation, digest
               FROM agent_credentials WHERE slug=? AND id=? AND issued_at<=? AND expires_at>?""",
            (slug, credential_id, now, now),
        ).fetchone()
        if row is None or row[2] >= _MAX_GENERATION:
            raise IdentityError("Service credential unavailable for rotation")
        audience, mask, generation, previous = row
        token, digest = _new(audience)
        if hmac.compare_digest(previous, digest):
            raise IdentityStoreError("Could not generate a different service credential")
        expiry = now + days*_DAY
        updated = conn.execute(
            """UPDATE agent_credentials SET digest=?, issuer=?, issuer_revision=?,
                      generation=generation+1, issued_at=?, expires_at=?
               WHERE slug=? AND id=? AND generation=?""",
            (digest, issuer, revision, now, expiry, slug, credential_id, generation),
        )
        if updated.rowcount != 1:
            raise IdentityStoreError("Service credential changed before rotation")
        return Issued(_principal(credential_id, slug, audience, mask, expiry, generation+1), token)


def list_credentials(conn, *, actor, slug) -> tuple[CredentialInfo, ...]:
    """Owner-visible metadata only; even rotated or expired bearers cannot be read."""
    _slug(slug)
    with _safe_storage():
        _owner(conn, actor, write=False)
        _issuer_repo(conn, slug)
        now = int(time.time())
        rows = conn.execute(
            """SELECT c.id,c.audience,c.scope_mask,c.expires_at,c.generation,c.label,c.issuer,
                      c.created_at,c.issued_at,
                      c.issued_at<=? AND c.expires_at>? AND u.role='owner'
                        AND c.issuer_revision=u.session_revision
               FROM agent_credentials AS c JOIN users AS u ON u.username=c.issuer
               WHERE c.slug=? ORDER BY c.created_at DESC,c.id LIMIT ?""",
            (now, now, slug, MAX_PER_REPO+1),
        ).fetchall()
        if len(rows) > MAX_PER_REPO:
            raise IdentityStoreError("Service credential inventory exceeds limits")
        return tuple(CredentialInfo(_principal(ident,slug,audience,mask,expiry,generation),
                                    label,issuer,created_at,issued_at,bool(active))
                     for ident,audience,mask,expiry,generation,label,issuer,created_at,issued_at,active in rows)
