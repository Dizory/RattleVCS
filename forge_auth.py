"""Private, local RattleVCS Forge identity/session/repository registry.

Global roles cap explicitly granted repository access. This module is a
trusted storage interface; the HTTP layer must authorize the caller of every
administrative action. No default credentials or remote recovery are provided.
"""
import argparse
from contextlib import closing, contextmanager
import fcntl
import getpass
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from typing import NamedTuple
import unicodedata
import warnings

ROLES = frozenset({"owner", "writer", "reader"})
SESSION_SECONDS = 12 * 60 * 60
MAX_SESSIONS_PER_USER = 16
MAX_USERS = 512
MAX_REPOS = 1024
MAX_PATS_PER_USER = 32
MAX_PAT_DAYS = 90
_MAX_PAT_LABEL = 80
_ACCESS_LEVELS = frozenset({"none", "viewer", "contributor"})
_PAT_SCOPES = frozenset({"read", "write"})

_DB_NAME = "auth.sqlite3"
_APP_ID = 0x52564647  # RVFG
_SCHEMA_VERSION = 5
_V4_SCHEMA_VERSION = 4
_V2_SCHEMA_VERSION = 2
_V3_SCHEMA_VERSION = 3
_KDF_ITERATIONS = 600_000
_KDF_SLOTS = threading.BoundedSemaphore(2)
_DUMMY_SALT = bytes(16)
_DUMMY_DIGEST = bytes(32)
_USER_RE = re.compile(r"[a-z][a-z0-9._-]{0,31}", re.ASCII)
_SLUG_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_PAT_RE = re.compile(r"rvp_[A-Za-z0-9_-]{43}", re.ASCII)
_PAT_ID_RE = re.compile(r"[A-Za-z0-9_-]{22}", re.ASCII)


class StoreError(RuntimeError):
    """Storage is unavailable or cannot be trusted."""


class AuthBusy(StoreError):
    """Too many concurrent password checks; retry later."""


class ActorDenied(PermissionError):
    """The browser session no longer authorizes this mutation."""


class InputError(ValueError):
    """Invalid or conflicting input; messages contain no user secrets."""


def good_username(username):
    return isinstance(username, str) and len(username) <= 32 and bool(_USER_RE.fullmatch(username))


def good_slug(slug):
    return isinstance(slug, str) and len(slug) <= 63 and bool(_SLUG_RE.fullmatch(slug))


def _password_bytes(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 512:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in password):
        return None
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return encoded if len(encoded) <= 512 else None


def _check_username(username):
    if not good_username(username):
        raise InputError("username must be 1–32 lowercase ASCII characters, starting with a letter")


def _check_role(role):
    if not isinstance(role, str) or role not in ROLES:
        raise InputError("role must be owner, writer or reader")


def _kdf(password, salt):
    if not _KDF_SLOTS.acquire(blocking=False):
        raise AuthBusy("password verification is busy")
    try:
        return hashlib.pbkdf2_hmac("sha256", password, salt, _KDF_ITERATIONS)
    finally:
        _KDF_SLOTS.release()


def _password_record(password):
    encoded = _password_bytes(password)
    if encoded is None:
        raise InputError("password must be at least 12 characters and at most 512 UTF-8 bytes, without control characters")
    if _PAT_RE.fullmatch(password):
        raise InputError("the reserved personal access token format cannot be used for a password")
    salt = secrets.token_bytes(16)
    return salt, _kdf(encoded, salt)


def _token_digest(token):
    if not isinstance(token, str) or len(token) != 43 or not _TOKEN_RE.fullmatch(token):
        return None
    return hashlib.sha256(token.encode("ascii")).digest()


_V2_SCHEMA = (
    """CREATE TABLE repo_grants (
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
        level TEXT NOT NULL CHECK (level IN ('viewer', 'contributor')),
        PRIMARY KEY (slug, username)
    )""",
    "CREATE INDEX repo_grants_user_idx ON repo_grants(username, slug)",
    """CREATE TABLE personal_tokens (
        id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 22),
        username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        digest BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
        scope TEXT NOT NULL CHECK (scope IN ('read', 'write')),
        label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL CHECK (expires_at > created_at)
    )""",
    "CREATE INDEX personal_tokens_user_repo_idx ON personal_tokens(username, slug)",
    "CREATE INDEX personal_tokens_expiry_idx ON personal_tokens(expires_at)",
)
_SCHEMA_ADDITIONS = ";\n".join(_V2_SCHEMA) + ";"

_V1_TABLES = """
CREATE TABLE users (
    username TEXT PRIMARY KEY NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'writer', 'reader')),
    salt BLOB NOT NULL CHECK (length(salt) = 16),
    password_digest BLOB NOT NULL CHECK (length(password_digest) = 32),
    session_revision INTEGER NOT NULL DEFAULT 0 CHECK (session_revision >= 0)
);
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    digest BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    session_revision INTEGER NOT NULL,
    csrf TEXT NOT NULL CHECK (length(csrf) = 43),
    expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions(username, id);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);
CREATE TABLE repositories (slug TEXT PRIMARY KEY NOT NULL);
"""
_SCHEMA = f"""
BEGIN IMMEDIATE;
PRAGMA application_id = {_APP_ID};
PRAGMA user_version = {_V2_SCHEMA_VERSION};
{_V1_TABLES}
{_SCHEMA_ADDITIONS}
COMMIT;
"""


def _feature_schema_statements(version):
    """Past v3, exact frozen v4 and active v5 feature schemas."""
    from forge_pr import PR_SCHEMA_SQL, PR_SCHEMA_SQL_V3
    from forge_issues import ISSUE_SCHEMA_SQL
    if version == _V3_SCHEMA_VERSION:
        return PR_SCHEMA_SQL_V3 + ISSUE_SCHEMA_SQL
    if version == _V4_SCHEMA_VERSION:
        return PR_SCHEMA_SQL + ISSUE_SCHEMA_SQL
    if version == _SCHEMA_VERSION:
        return PR_SCHEMA_SQL + ISSUE_SCHEMA_SQL + _schema_v5_additions()
    raise StoreError("unknown Forge feature schema version")


def _schema_v5_additions():
    # Lazy imports also let the copied v4 database be verified independent
    # of service initialization/credential issuance.
    from forge_agent_identity import AGENT_SCHEMA_SQL
    from forge_discussions import DISCUSSION_SCHEMA_SQL
    from forge_events import EVENT_SCHEMA_SQL
    from forge_webhooks import WEBHOOK_SCHEMA_SQL
    return AGENT_SCHEMA_SQL + DISCUSSION_SCHEMA_SQL + EVENT_SCHEMA_SQL + WEBHOOK_SCHEMA_SQL


def _schema_sql(version=_SCHEMA_VERSION):
    """Known SQL. Keep _SCHEMA as the exact frozen v0.9 baseline."""
    if version == _V2_SCHEMA_VERSION:
        return _SCHEMA
    statements = ";\n".join(_feature_schema_statements(version)) + ";\n"
    return _SCHEMA.replace(
        f"PRAGMA user_version = {_V2_SCHEMA_VERSION};",
        f"PRAGMA user_version = {version};",
        1,
    ).replace("COMMIT;\n", statements + "COMMIT;\n", 1)


def _schema_fingerprint(conn):
    return conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
    ).fetchall()


def _private_path(path, mode, kind):
    info = path.lstat()  # Reject symlinks, including dangling ones.
    if not kind(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
        raise StoreError("Forge auth state is not a private file/directory owned by the service account")


def _sqlite(path):
    # Opening read-write without CREATE avoids accidentally recreating a lost DB.
    conn = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5.0, isolation_level=None)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA synchronous = FULL")
    except Exception:
        conn.close()
        raise
    return conn


def _session_row(conn, digest, now):
    return conn.execute(
        """SELECT users.username, users.role, sessions.csrf FROM sessions
           JOIN users ON sessions.username = users.username
             AND sessions.session_revision = users.session_revision
           WHERE sessions.digest = ? AND sessions.expires_at > ?""",
        (digest, now),
    ).fetchone()


def _check_actor(conn, actor, *, owner=False, username=None):
    """Admit a Web mutation on its transaction's live session snapshot.

    None is reserved for trusted in-process callers, such as offline tooling.
    """
    if actor is None:
        return
    if not isinstance(actor, tuple) or len(actor) != 2:
        raise ActorDenied("session no longer permits this action")
    token, csrf = actor
    digest = _token_digest(token)
    if digest is None or not isinstance(csrf, str) or not _TOKEN_RE.fullmatch(csrf):
        raise ActorDenied("session no longer permits this action")
    row = _session_row(conn, digest, int(time.time()))
    if (row is None or not hmac.compare_digest(row[2], csrf)
            or (owner and row[1] != "owner")
            or (username is not None and row[0] != username)):
        raise ActorDenied("session no longer permits this action")


def _credentials(conn, username):
    return conn.execute(
        "SELECT role, salt, password_digest, session_revision FROM users WHERE username = ?",
        (username,),
    ).fetchone()


def _credential_witness(username, record):
    # This is scoped to the current process's pending Git request. It is not a
    # credential and is not accepted over HTTP; never contains a password hash.
    _, salt, _, generation = record
    if not isinstance(salt, bytes) or len(salt) != 16 or not isinstance(generation, int) or generation < 0:
        raise StoreError("invalid credential generation in Forge auth storage")
    return hashlib.sha256(
        b"RattleVCS Forge Basic identity v1\x00" + salt + generation.to_bytes(8, "big") + username.encode("ascii")
    ).digest()


class _GitIdentity(NamedTuple):
    username: str
    slug: str
    kind: str
    witness: bytes


def _pat_hash(secret):
    if not isinstance(secret, str) or len(secret) != 47 or not _PAT_RE.fullmatch(secret):
        return None
    return hashlib.sha256(secret.encode("ascii")).digest()


def _effective_access(role, level):
    if role not in ROLES or level not in (None, "viewer", "contributor"):
        raise StoreError("invalid repository access record")
    if role == "owner":
        return "owner"
    if level is None:
        return "none"
    return "contributor" if role == "writer" and level == "contributor" else "viewer"


def _access(conn, username, slug):
    row = conn.execute(
        """SELECT u.role, g.level
           FROM repositories r JOIN users u ON u.username = ?
           LEFT JOIN repo_grants g ON g.slug = r.slug AND g.username = u.username
           WHERE r.slug = ?""",
        (username, slug),
    ).fetchone()
    return _effective_access(*row) if row is not None else "none"


def _allowed(access, write):
    return access in (("contributor", "owner") if write else ("viewer", "contributor", "owner"))


def _current_pat(conn, username, slug, witness, now):
    row = conn.execute(
        """SELECT digest, scope FROM personal_tokens
           WHERE digest = ? AND username = ? AND slug = ? AND expires_at > ? AND created_at <= ?""",
        (witness, username, slug, now, now),
    ).fetchone()
    if row is None or not hmac.compare_digest(row[0], witness):
        return None
    if row[1] not in _PAT_SCOPES:
        raise StoreError("invalid personal token scope")
    return row[1]


class Store:
    def __init__(self, directory: Path):
        """Use a dedicated auth-only directory, directly under a trusted parent.

        Missing directory/DB: create private empty state, without any account.
        Existing state with the wrong owner, permissions or format: fail closed.
        """
        self.directory = Path(directory).absolute()
        self.path = self.directory / _DB_NAME
        try:
            self.directory.mkdir(mode=0o700, exist_ok=True)
            _private_path(self.directory, 0o700, stat.S_ISDIR)
            try:
                _private_path(self.path, 0o600, stat.S_ISREG)
            except FileNotFoundError:
                self._create_db()
        except (OSError, sqlite3.Error) as exc:
            raise StoreError("cannot initialize Forge auth state") from exc
        with closing(sqlite3.connect(":memory:")) as baseline:
            baseline.executescript(_schema_sql())
            expected = _schema_fingerprint(baseline)
        with self._connection(snapshot=True) as conn:
            if _schema_fingerprint(conn) != expected:
                raise StoreError("incomplete or unexpected active Forge schema")

    @staticmethod
    def upgrade_v1(copy_auth_dir):
        """Atomically upgrade an offline, independent copy; never call on the source.

        A copied private v1 SQLite DB must be self-contained (no sidecar files).
        Existing users/passwords/registry/sessions survive. No rights are
        inferred for nonowners and no PATs are created.
        """
        directory = Path(copy_auth_dir).absolute()
        path = directory / _DB_NAME
        try:
            _private_path(directory, 0o700, stat.S_ISDIR)
            _private_path(path, 0o600, stat.S_ISREG)
            if path.stat().st_nlink != 1 or any(
                os.path.lexists(str(path) + suffix) for suffix in ("-journal", "-wal", "-shm")
            ):
                raise StoreError("Forge migration requires an independent clean database copy")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as database:
                header = database.read(20)
            if not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
                raise StoreError("Forge migration requires a self-contained rollback-journal database")
            with closing(sqlite3.connect(":memory:")) as baseline:
                baseline.executescript(_V1_TABLES)
                expected_schema = _schema_fingerprint(baseline)
            with closing(_sqlite(path)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                if (
                    conn.execute("PRAGMA application_id").fetchone()[0] != _APP_ID
                    or conn.execute("PRAGMA user_version").fetchone()[0] != 1
                ):
                    raise StoreError("Forge migration accepts exactly the v1 source schema")
                if _schema_fingerprint(conn) != expected_schema:
                    raise StoreError("unexpected Forge v1 schema definitions")
                if conn.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",) or conn.execute(
                    "PRAGMA foreign_key_check"
                ).fetchone() is not None:
                    raise StoreError("Forge v1 database is inconsistent")
                users = conn.execute("SELECT username, role FROM users").fetchall()
                repos = conn.execute("SELECT slug FROM repositories").fetchall()
                if any(not good_username(name) or role not in ROLES for name, role in users) or any(
                    not good_slug(slug) for (slug,) in repos
                ) or ((users or repos) and not any(role == "owner" for _, role in users)):
                    raise StoreError("invalid identities or repositories in Forge v1 registry")
                for statement in _V2_SCHEMA:
                    conn.execute(statement)
                conn.execute(f"PRAGMA user_version = {_V2_SCHEMA_VERSION}")
                conn.execute("COMMIT")
        except (OSError, sqlite3.Error) as exc:
            raise StoreError("cannot migrate the offline Forge v1 copy") from exc

    @staticmethod
    def upgrade_v2(copy_auth_dir):
        """Upgrade a verified v0.9 copy within a staged v0.10 destination."""
        from forge_migrate import V3_IN_PROGRESS

        directory = Path(copy_auth_dir).absolute()
        path = directory / _DB_NAME
        try:
            # This marker is only created on the independently mounted target
            # after both independent-volume and quiesced source checks.
            _private_path(directory.parent / V3_IN_PROGRESS, 0o700, stat.S_ISDIR)
            _private_path(directory, 0o700, stat.S_ISDIR)
            _private_path(path, 0o600, stat.S_ISREG)
            if path.stat().st_nlink != 1 or {p.name for p in directory.iterdir()} != {_DB_NAME}:
                raise StoreError("Forge migration requires an independent clean database copy")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as database:
                header = database.read(20)
            if not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
                raise StoreError("Forge migration requires a self-contained rollback-journal database")
            with closing(sqlite3.connect(":memory:")) as baseline:
                baseline.executescript(_SCHEMA)
                expected_v2 = _schema_fingerprint(baseline)
            with closing(sqlite3.connect(":memory:")) as baseline:
                baseline.executescript(_schema_sql(_V3_SCHEMA_VERSION))
                expected_v3 = _schema_fingerprint(baseline)
            with closing(_sqlite(path)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                if (
                    conn.execute("PRAGMA application_id").fetchone()[0] != _APP_ID
                    or conn.execute("PRAGMA user_version").fetchone()[0] != _V2_SCHEMA_VERSION
                    or _schema_fingerprint(conn) != expected_v2
                ):
                    raise StoreError("Forge migration accepts exactly the v0.9 schema")
                if (conn.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",)
                        or conn.execute("PRAGMA foreign_key_check").fetchone() is not None):
                    raise StoreError("Forge v0.9 database is inconsistent")
                for statement in _feature_schema_statements(_V3_SCHEMA_VERSION):
                    conn.execute(statement)
                conn.execute(f"PRAGMA user_version = {_V3_SCHEMA_VERSION}")
                if _schema_fingerprint(conn) != expected_v3:
                    raise StoreError("Forge migrated schema is incomplete")
                conn.execute("COMMIT")
        except (OSError, sqlite3.Error) as exc:
            raise StoreError("cannot migrate the independent Forge v0.9 copy") from exc

    @staticmethod
    def _check_v3(conn, expected, *, integrity=False):
        if (
            conn.execute("PRAGMA application_id").fetchone()[0] != _APP_ID
            or conn.execute("PRAGMA user_version").fetchone()[0] != _V3_SCHEMA_VERSION
            or _schema_fingerprint(conn) != expected
        ):
            raise StoreError("Forge migration accepts exactly the v0.10 schema")
        if integrity and (conn.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",)
                         or conn.execute("PRAGMA foreign_key_check").fetchone() is not None):
            raise StoreError("Forge v0.10 database is inconsistent")
        if conn.execute(
            "SELECT 1 FROM pull_request_merges WHERE state='pending' LIMIT 1"
        ).fetchone() is not None:
            raise StoreError("Reconcile pending pull requests on the isolated old Forge before copying")

    @staticmethod
    def verify_v3_source(auth_dir):
        """Check exact clean v0.10 SQLite without opening it for writing."""
        directory = Path(auth_dir).absolute()
        path = directory / _DB_NAME
        try:
            _private_path(directory, 0o700, stat.S_ISDIR)
            _private_path(path, 0o600, stat.S_ISREG)
            if path.stat().st_nlink != 1 or {p.name for p in directory.iterdir()} != {_DB_NAME}:
                raise StoreError("Forge migration requires a self-contained database")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as database:
                header = database.read(20)
            if not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
                raise StoreError("Forge migration requires a clean rollback-journal database")
            with closing(sqlite3.connect(":memory:")) as baseline:
                baseline.executescript(_schema_sql(_V3_SCHEMA_VERSION))
                expected = _schema_fingerprint(baseline)
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
                conn.execute("PRAGMA query_only=ON")
                conn.execute("PRAGMA trusted_schema=OFF")
                conn.execute("PRAGMA temp_store=MEMORY")
                Store._check_v3(conn, expected, integrity=True)
        except (OSError, sqlite3.Error) as exc:
            raise StoreError("cannot read the stopped Forge v0.10 registry") from exc
        return expected

    @staticmethod
    def upgrade_v3(copy_auth_dir):
        """Rebuild PR metadata in a verified independent v0.11 destination."""
        from forge_migrate import IN_PROGRESS
        from forge_pr import PR_SCHEMA_SQL

        directory = Path(copy_auth_dir).absolute()
        path = directory / _DB_NAME
        try:
            _private_path(directory.parent / IN_PROGRESS, 0o700, stat.S_ISDIR)
            expected_old = Store.verify_v3_source(directory)
            with closing(sqlite3.connect(":memory:")) as baseline:
                baseline.executescript(_schema_sql(_V4_SCHEMA_VERSION))
                expected_new = _schema_fingerprint(baseline)
            with closing(_sqlite(path)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                Store._check_v3(conn, expected_old)
                conn.execute("DROP INDEX pull_requests_one_open_pair")
                conn.execute("DROP INDEX pull_request_merges_one_pending_target")
                for name in ("pull_request_comments", "pull_request_merges", "pull_requests"):
                    conn.execute(f"ALTER TABLE {name} RENAME TO {name}_schema3")
                for statement in PR_SCHEMA_SQL:
                    conn.execute(statement)
                conn.execute(
                    """INSERT INTO pull_requests (slug,number,title,body,author,source,target,source_oid,target_oid,
                           status,created_at,updated_at,merged_oid,merged_by,closed_by)
                       SELECT slug,number,title,body,author,source,target,source_oid,target_oid,
                           status,created_at,updated_at,merged_oid,merged_by,closed_by
                       FROM pull_requests_schema3"""
                )
                conn.execute(
                    """INSERT INTO pull_request_comments (slug,pr_number,number,author,body,created_at)
                       SELECT slug,pr_number,number,author,body,created_at FROM pull_request_comments_schema3"""
                )
                # Only old blocked rows can be present here. Audit context stays;
                # a copied inode, by definition, cannot attest new publication.
                conn.execute(
                    """INSERT INTO pull_request_merges
                           (slug,pr_number,target,attempt,actor_name,started_at,state,device,inode,result_oid)
                       SELECT slug,pr_number,target,attempt,actor_name,started_at,state,NULL,NULL,NULL
                       FROM pull_request_merges_schema3"""
                )
                for name in ("pull_request_comments", "pull_request_merges", "pull_requests"):
                    conn.execute(f"DROP TABLE {name}_schema3")
                conn.execute(f"PRAGMA user_version = {_V4_SCHEMA_VERSION}")
                if (conn.execute("PRAGMA foreign_key_check").fetchone() is not None
                        or _schema_fingerprint(conn) != expected_new):
                    raise StoreError("Forge migrated schema is incomplete")
                conn.execute("COMMIT")
        except (OSError, sqlite3.Error) as exc:
            raise StoreError("cannot migrate the independent Forge v0.10 copy") from exc

    @staticmethod
    def _upgrade_v4_offline(copy_auth_dir):
        """Install schema 5 only inside the separately leased offline target."""
        from schema5_volume import COPY_GUARD, verify_database

        directory = Path(copy_auth_dir).absolute()
        lock_root = directory.parent
        path = directory / _DB_NAME
        try:
            _private_path(lock_root / COPY_GUARD, 0o700, stat.S_ISDIR)
            _private_path(directory, 0o700, stat.S_ISDIR)
            if set(os.listdir(lock_root / COPY_GUARD)):
                raise StoreError("Unexpected offline copy guard contents")
            old = verify_database(directory, _V4_SCHEMA_VERSION)
            before = path.stat()
            with closing(sqlite3.connect(":memory:")) as baseline:
                baseline.executescript(_schema_sql(_SCHEMA_VERSION))
                expected = _schema_fingerprint(baseline)
            with closing(_sqlite(path)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                now = path.lstat()
                if (
                    (now.st_dev, now.st_ino, now.st_nlink) != (before.st_dev, before.st_ino, 1)
                    or conn.execute("PRAGMA application_id").fetchone() != (_APP_ID,)
                    or conn.execute("PRAGMA user_version").fetchone() != (_V4_SCHEMA_VERSION,)
                    or tuple(_schema_fingerprint(conn)) != old.schema
                ):
                    raise StoreError("Schema 4 candidate changed before the offline transaction")
                for statement in _schema_v5_additions():
                    conn.execute(statement)
                conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                if (
                    _schema_fingerprint(conn) != expected
                    or conn.execute("PRAGMA foreign_key_check").fetchone() is not None
                ):
                    raise StoreError("Converted schema 5 is incomplete or inconsistent")
                conn.execute("COMMIT")
            converted = verify_database(directory, _SCHEMA_VERSION, require_empty_extension=True)
            if converted.slugs != old.slugs or converted.nonce != old.nonce:
                raise StoreError("Converted registry or LFS nonce changed")
        except (OSError, sqlite3.Error) as exc:
            raise StoreError("Cannot convert the independently copied schema 4") from exc

    def _create_db(self):
        # Serialize first initialization and never mistake a partial/nonempty
        # directory for an unused volume. The directory is private to this UID.
        directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            try:
                _private_path(self.path, 0o600, stat.S_ISREG)
            except FileNotFoundError:
                if os.listdir(directory_fd):
                    raise StoreError("Forge auth directory is not empty; refusing to reinitialize")
            else:
                return
            fd, name = tempfile.mkstemp(prefix=".auth-new-", suffix=".sqlite3", dir=self.directory)
            os.close(fd)
            staged = Path(name)
            try:
                with closing(_sqlite(staged)) as conn:
                    conn.executescript(_schema_sql())
                os.link(staged, self.path)
            finally:
                staged.unlink(missing_ok=True)
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    @contextmanager
    def _connection(self, write=False, snapshot=False):
        try:
            _private_path(self.directory, 0o700, stat.S_ISDIR)
            _private_path(self.path, 0o600, stat.S_ISREG)
            with closing(_sqlite(self.path)) as conn:
                if (
                    conn.execute("PRAGMA application_id").fetchone()[0] != _APP_ID
                    or conn.execute("PRAGMA user_version").fetchone()[0] != _SCHEMA_VERSION
                ):
                    raise StoreError("unsupported Forge auth storage format; no migration attempted")
                if write or snapshot:
                    conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                try:
                    yield conn
                    if write or snapshot:
                        conn.execute("COMMIT")
                except BaseException:
                    if conn.in_transaction:
                        conn.rollback()
                    raise
        except ActorDenied:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise StoreError("Forge auth storage is unavailable") from exc

    def bootstrap(self, username, password):
        """Install the first owner exactly once; call only from trusted local setup."""
        _check_username(username)
        salt, digest = _password_record(password)
        with self._connection(write=True) as conn:
            if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                raise InputError("Forge already has an owner; bootstrap refused")
            conn.execute(
                "INSERT INTO users(username, role, salt, password_digest) VALUES (?, 'owner', ?, ?)",
                (username, salt, digest),
            )

    def add_user(self, username, password, role, *, actor=None):
        _check_username(username)
        _check_role(role)
        salt, digest = _password_record(password)
        with self._connection(write=True) as conn:
            _check_actor(conn, actor, owner=True)
            if not conn.execute("SELECT 1 FROM users WHERE role = 'owner' LIMIT 1").fetchone():
                raise InputError("bootstrap the first owner offline")
            if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                raise InputError("username already exists")
            if conn.execute("SELECT count(*) FROM users").fetchone()[0] >= MAX_USERS:
                raise InputError("user limit reached")
            conn.execute(
                "INSERT INTO users(username, role, salt, password_digest) VALUES (?, ?, ?, ?)",
                (username, role, salt, digest),
            )

    def set_role(self, username, role, *, actor=None):
        _check_username(username)
        _check_role(role)
        with self._connection(write=True) as conn:
            _check_actor(conn, actor, owner=True)
            row = conn.execute("SELECT role FROM users WHERE username = ?", (username,)).fetchone()
            if row is None:
                raise InputError("unknown username")
            if row[0] == role:
                return
            if row[0] == "owner" and conn.execute(
                "SELECT 1 FROM users WHERE role = 'owner' AND username != ? LIMIT 1", (username,)
            ).fetchone() is None:
                raise InputError("cannot change the role of the last owner")
            conn.execute(
                "UPDATE users SET role = ?, session_revision = session_revision + 1 WHERE username = ?",
                (role, username),
            )
            conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
            conn.execute("DELETE FROM personal_tokens WHERE username = ?", (username,))

    def revoke(self, username):
        """Remove a non-owner account and all its sessions; offline trusted action."""
        _check_username(username)
        with self._connection(write=True) as conn:
            row = _credentials(conn, username)
            if row is None:
                raise InputError("unknown username")
            if row[0] == "owner":
                raise InputError("owners cannot be revoked")
            conn.execute("DELETE FROM users WHERE username = ?", (username,))
            # ON DELETE CASCADE also removes sessions, PATs and grants, never repos.

    def reset_password(self, username, password):
        """Replace an existing password and revoke all sessions; offline trusted action."""
        _check_username(username)
        salt, digest = _password_record(password)
        with self._connection(write=True) as conn:
            updated = conn.execute(
                """UPDATE users SET salt = ?, password_digest = ?, session_revision = session_revision + 1
                   WHERE username = ?""",
                (salt, digest, username),
            ).rowcount
            if updated != 1:
                raise InputError("unknown username")
            conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
            conn.execute("DELETE FROM personal_tokens WHERE username = ?", (username,))

    def _verified(self, username, password):
        encoded = _password_bytes(password)
        if encoded is None:
            return None
        row = None
        if good_username(username):
            with self._connection() as conn:
                row = _credentials(conn, username)
        salt, digest = (_DUMMY_SALT, _DUMMY_DIGEST) if row is None else row[1:3]
        matches = hmac.compare_digest(_kdf(encoded, salt), digest)
        if row is None or not matches:
            return None
        if row[0] not in ROLES:
            raise StoreError("invalid role in Forge auth storage")
        return row

    def verify_identity(self, username, password):
        """Return (role, witness) for an authenticated request, not for public delivery."""
        verified = self._verified(username, password)
        if verified is None:
            return None
        with self._connection() as conn:
            if _credentials(conn, username) != verified:
                return None
            return verified[0], _credential_witness(username, verified)

    def verify(self, username, password):
        identity = self.verify_identity(username, password)
        return identity[0] if identity is not None else None

    def role_if_current(self, username, witness):
        """Recheck a pending request without rehashing the password."""
        if not good_username(username) or not isinstance(witness, bytes) or len(witness) != 32:
            return None
        with self._connection() as conn:
            record = _credentials(conn, username)
            if record is None or not hmac.compare_digest(_credential_witness(username, record), witness):
                return None
            if record[0] not in ROLES:
                raise StoreError("invalid role in Forge auth storage")
            return record[0]

    def login(self, username, password):
        verified = self._verified(username, password)
        if verified is None:
            return None
        revision = verified[3]
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self._connection(write=True) as conn:
            if _credentials(conn, username) != verified:
                return None  # The user changed during the password check.
            now = int(time.time())
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            conn.execute(
                "INSERT INTO sessions(digest, username, session_revision, csrf, expires_at) VALUES (?, ?, ?, ?, ?)",
                (_token_digest(token), username, revision, csrf, now + SESSION_SECONDS),
            )
            conn.execute(
                """DELETE FROM sessions WHERE id IN (
                    SELECT id FROM sessions WHERE username = ? ORDER BY id DESC LIMIT -1 OFFSET ?
                )""",
                (username, MAX_SESSIONS_PER_USER),
            )
        return token, csrf

    def session(self, token):
        digest = _token_digest(token)
        if digest is None:
            return None
        with self._connection() as conn:
            row = _session_row(conn, digest, int(time.time()))
        if row is not None and row[1] not in ROLES:
            raise StoreError("invalid role in Forge auth storage")
        return row

    def logout(self, token):
        digest = _token_digest(token)
        if digest is not None:
            with self._connection(write=True) as conn:
                conn.execute("DELETE FROM sessions WHERE digest = ?", (digest,))

    def current_role(self, username):
        """Read the present role of a previously authenticated account."""
        if not good_username(username):
            return None
        with self._connection() as conn:
            row = conn.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()
        if row is not None and row[0] not in ROLES:
            raise StoreError("invalid role in Forge auth storage")
        return row[0] if row is not None else None

    def users(self):
        with self._connection() as conn:
            rows = conn.execute("SELECT username, role FROM users ORDER BY username").fetchall()
        if any(not good_username(username) or role not in ROLES for username, role in rows):
            raise StoreError("invalid user in Forge auth storage")
        return [{"username": username, "role": role} for username, role in rows]

    def repos(self):
        with self._connection() as conn:
            rows = conn.execute("SELECT slug FROM repositories ORDER BY slug").fetchall()
        if any(not good_slug(row[0]) for row in rows):
            raise StoreError("invalid repository in Forge auth storage")
        return [row[0] for row in rows]

    def register_repo(self, slug):
        if not good_slug(slug):
            raise InputError("repository slug must be 1–63 lowercase ASCII letters/digits with optional internal hyphens")
        with self._connection(write=True) as conn:
            if not conn.execute("SELECT 1 FROM users WHERE role = 'owner' LIMIT 1").fetchone():
                raise InputError("bootstrap the first owner offline")
            if conn.execute("SELECT 1 FROM repositories WHERE slug = ?", (slug,)).fetchone():
                raise InputError("repository already registered")
            if conn.execute("SELECT count(*) FROM repositories").fetchone()[0] >= MAX_REPOS:
                raise InputError("repository limit reached")
            conn.execute("INSERT INTO repositories(slug) VALUES (?)", (slug,))


    def grant(self, slug, username, level, *, actor=None):
        """Set an explicit repository grant."""
        if not good_slug(slug):
            raise InputError("invalid repository slug")
        _check_username(username)
        if not isinstance(level, str) or level not in _ACCESS_LEVELS:
            raise InputError("repository level must be viewer, contributor or none")
        with self._connection(write=True) as conn:
            _check_actor(conn, actor, owner=True)
            exists = conn.execute("SELECT 1 FROM repositories WHERE slug = ?", (slug,)).fetchone()
            account = conn.execute("SELECT role FROM users WHERE username = ?", (username,)).fetchone()
            if exists is None or account is None:
                raise InputError("unknown repository or account")
            if account[0] == "owner" and level != "none":
                raise InputError("owners already have access to every repository")
            if level == "none":
                conn.execute("DELETE FROM repo_grants WHERE slug = ? AND username = ?", (slug, username))
                if account[0] != "owner":
                    conn.execute("DELETE FROM personal_tokens WHERE slug = ? AND username = ?", (slug, username))
            else:
                conn.execute(
                    """INSERT INTO repo_grants(slug, username, level) VALUES (?, ?, ?)
                       ON CONFLICT(slug, username) DO UPDATE SET level = excluded.level""",
                    (slug, username, level),
                )
                if level == "viewer":
                    conn.execute(
                        "DELETE FROM personal_tokens WHERE slug = ? AND username = ? AND scope = 'write'",
                        (slug, username),
                    )

    def visible(self, username):
        if not good_username(username):
            return []
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT r.slug
                   FROM repositories r JOIN users u ON u.username = ?
                   LEFT JOIN repo_grants g ON g.slug = r.slug AND g.username = u.username
                   WHERE u.role = 'owner' OR g.level IN ('viewer', 'contributor') ORDER BY r.slug""",
                (username,),
            ).fetchall()
        if any(not good_slug(row[0]) for row in rows):
            raise StoreError("invalid repository in Forge auth storage")
        return [row[0] for row in rows]

    def writable(self, username):
        if not good_username(username):
            return []
        with self._connection() as conn:
            return [row[0] for row in conn.execute(
                """SELECT r.slug FROM repositories r JOIN users u ON u.username=?
                   LEFT JOIN repo_grants g ON g.slug=r.slug AND g.username=u.username
                   WHERE u.role='owner' OR (u.role='writer' AND g.level='contributor')
                   ORDER BY r.slug""", (username,))]

    def grants(self, slug):
        if not good_slug(slug):
            raise InputError("invalid repository slug")
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT username, level FROM repo_grants WHERE slug = ? ORDER BY username", (slug,)
            ).fetchall()
        if any(not good_username(name) or level not in ("viewer", "contributor") for name, level in rows):
            raise StoreError("invalid Forge grant record")
        return [{"username": name, "level": level} for name, level in rows]

    def access(self, username, slug):
        if not good_username(username) or not good_slug(slug):
            return "none"
        with self._connection() as conn:
            return _access(conn, username, slug)

    def issue_pat(self, username, slug, scope, days, label, *, actor=None):
        _check_username(username)
        if not good_slug(slug):
            raise InputError("invalid repository slug")
        if not isinstance(scope, str) or scope not in _PAT_SCOPES:
            raise InputError("token scope must be read or write")
        if type(days) is not int or not 1 <= days <= MAX_PAT_DAYS:
            raise InputError("token lifetime must be 1–90 days")
        if not isinstance(label, str) or not 1 <= len(label) <= _MAX_PAT_LABEL or not label.strip() or any(
            unicodedata.category(char).startswith("C") for char in label
        ):
            raise InputError("token label must contain 1–80 printable characters")
        token_id, plaintext = secrets.token_urlsafe(16), "rvp_" + secrets.token_urlsafe(32)
        with self._connection(write=True) as conn:
            _check_actor(conn, actor, username=username)
            if not _allowed(_access(conn, username, slug), write=scope == "write"):
                raise InputError("current repository access does not permit this token scope")
            now = int(time.time())
            conn.execute("DELETE FROM personal_tokens WHERE expires_at <= ?", (now,))
            if conn.execute(
                "SELECT count(*) FROM personal_tokens WHERE username = ?", (username,)
            ).fetchone()[0] >= MAX_PATS_PER_USER:
                raise InputError("personal token limit reached")
            conn.execute(
                """INSERT INTO personal_tokens (id, username, slug, digest, scope, label, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (token_id, username, slug, _pat_hash(plaintext), scope, label, now, now + 86400 * days),
            )
        return token_id, plaintext

    def list_pats(self, username):
        _check_username(username)
        fields = ("id", "slug", "scope", "label", "expires_at", "created_at")
        with self._connection() as conn:
            rows = conn.execute(
                """SELECT id, slug, scope, label, expires_at, created_at FROM personal_tokens
                   WHERE username = ? ORDER BY created_at DESC, id""",
                (username,),
            ).fetchall()
        return [dict(zip(fields, row)) for row in rows]

    def revoke_pat(self, username, token_id, *, actor=None):
        _check_username(username)
        if not isinstance(token_id, str) or len(token_id) != 22 or not _PAT_ID_RE.fullmatch(token_id):
            raise InputError("invalid personal token identifier")
        with self._connection(write=True) as conn:
            _check_actor(conn, actor, username=username)
            return conn.execute(
                "DELETE FROM personal_tokens WHERE username = ? AND id = ?", (username, token_id)
            ).rowcount == 1

    def authenticate_git(self, username, secret, slug):
        """Validate Basic auth (PAT or existing password); do not grant rights."""
        if not good_username(username) or not good_slug(slug):
            return None
        witness = _pat_hash(secret)
        if witness is not None:
            with self._connection() as conn:
                if _current_pat(conn, username, slug, witness, int(time.time())) is not None:
                    return _GitIdentity(username, slug, "pat", witness)
            return None  # The reserved PAT shape never falls back to password auth.
        identity = self.verify_identity(username, secret)
        return _GitIdentity(username, slug, "password", identity[1]) if identity is not None else None

    @staticmethod
    def _can_use_git(conn, username, identity, slug, write):
        if not isinstance(identity, _GitIdentity) or identity.username != username or identity.slug != slug:
            return False
        if not good_username(username) or not good_slug(slug) or type(write) is not bool:
            return False
        if not _allowed(_access(conn, username, slug), write):
            return False
        if identity.kind == "pat":
            scope = _current_pat(conn, username, slug, identity.witness, int(time.time()))
            return scope == "write" if write else scope is not None
        if identity.kind == "password":
            record = _credentials(conn, username)
            return record is not None and hmac.compare_digest(_credential_witness(username, record), identity.witness)
        return False

    def git_access(self, username, identity, slug, write):
        """Authorize a verified Basic identity using one current SQLite snapshot."""
        with self._connection(snapshot=True) as conn:
            return self._can_use_git(conn,username,identity,slug,write)

    @contextmanager
    def git_publication_guard(self, username, identity, slug):
        """Serialize short immutable-tag publication with account, PAT and ACL writes.

        The caller already validated and staged the object graph. Do not hold
        this transaction while receiving a PACK, walking history or sending bytes.
        """
        with self._connection(write=True) as conn:
            if not self._can_use_git(conn,username,identity,slug,True):
                raise ActorDenied("Current write permission required")
            yield


def _prepared_store(root):
    # The pilot owns volume creation and binds its root to the existing CA.
    # This local CLI is allowed to change accounts, never prepare or migrate.
    import forge_migrate
    import private_boot
    import schema5_volume

    try:
        _private_path(root, 0o700, stat.S_ISDIR)
        if os.path.lexists(root / schema5_volume.COPY_GUARD) or os.path.lexists(root / forge_migrate.IN_PROGRESS):
            raise StoreError("Forge migration is incomplete; account changes refused")
        marker = root / forge_migrate.MARKER
        schema_marker = root / schema5_volume.SCHEMA5
        _private_path(schema_marker, 0o600, stat.S_ISREG)
        if private_boot.read(schema_marker, 128) != schema5_volume.SCHEMA5_MARK:
            raise StoreError("Forge schema 5 volume marker is invalid")
        _private_path(root / "repos", 0o700, stat.S_ISDIR)
        _private_path(root / "auth", 0o700, stat.S_ISDIR)
        _private_path(root / forge_migrate.LOCK, 0o600, stat.S_ISREG)
        _private_path(marker, 0o600, stat.S_ISREG)
        stamp = private_boot.read(marker, 128)
        if not re.fullmatch(rb"RattleVCS Forge v1\n[0-9a-f]{64}\n", stamp):
            raise StoreError("Forge volume marker is invalid")
        receipt = schema5_volume._read_receipt(root)
        origin = private_boot.read(root / forge_migrate.ORIGIN, 128)
        if receipt is None:
            if origin != schema5_volume.FRESH_ORIGIN:
                raise StoreError("Forge fresh volume origin is invalid")
        elif schema5_volume.OLD_ORIGIN.fullmatch(origin) is None:
            raise StoreError("Forge copied volume origin is invalid")
        _private_path(root / "auth" / _DB_NAME, 0o600, stat.S_ISREG)
    except FileNotFoundError as exc:
        raise StoreError("initialize the dedicated Forge volume with the private pilot before bootstrap") from exc
    except (OSError, ValueError) as exc:
        raise StoreError("cannot read the prepared Forge volume") from exc
    return Store(root / "auth")




def _confirmed_password(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass(prompt)
        if password != getpass.getpass("Repeat password: "):
            raise InputError("passwords do not match")
        return password


def main(argv=None):
    parser = argparse.ArgumentParser(description="Manage local RattleVCS Forge accounts")
    subcommands = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("bootstrap", "create the first owner"),
        ("revoke", "remove a non-owner account and its sessions"),
        ("password", "replace an existing account's password and revoke its sessions"),
    ):
        operation = subcommands.add_parser(command, help=help_text)
        operation.add_argument("--root", required=True, type=Path,
                               help="initialized, dedicated Forge volume (not the legacy /data)")
        operation.add_argument("--username", required=True)
    args = parser.parse_args(argv)
    try:
        if not sys.stdin.isatty():
            raise InputError("an interactive TTY is required; passwords cannot be passed on stdin or the command line")
        _check_username(args.username)
        store = _prepared_store(args.root)
        users = {user["username"]: user["role"] for user in store.users()}
        if args.command == "bootstrap":
            if users:
                raise InputError("Forge already has an owner; bootstrap refused")
            store.bootstrap(args.username, _confirmed_password("Owner password: "))
            outcome = "Forge owner created."
        else:
            if args.username not in users:
                raise InputError("unknown username")
            if args.command == "password":
                store.reset_password(args.username, _confirmed_password("New password: "))
                outcome = "Forge password changed; existing sessions revoked."
            else:
                if users[args.username] == "owner":
                    raise InputError("owners cannot be revoked")
                if input(f"Type {args.username} to revoke this account and its sessions: ") != args.username:
                    raise InputError("username confirmation did not match")
                store.revoke(args.username)
                outcome = "Forge account revoked."
    except (InputError, StoreError, getpass.GetPassWarning, EOFError, KeyboardInterrupt) as exc:
        print(f"Forge {args.command} refused: " + (str(exc) or "cancelled"), file=sys.stderr)
        return 1
    print(outcome)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
