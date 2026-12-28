"""Private, bounded, same-repository pull requests stored in Forge auth SQLite.

The route layer must hold the existing repository guard for Git snapshots,
merge and reconciliation, from reading refs through publication. Callbacks
are trusted in-process adapters, never values from an HTTP request.
"""
from contextlib import contextmanager, suppress
import hmac
import re
import secrets
import time
from typing import NamedTuple
import unicodedata

import forge_auth as auth
from forge_branches import good_branch
from forge_list_search import PAGE_SIZE, Query, comment_reader

MAX_TITLE_BYTES = 240
MAX_TITLE_CHARS = 120
MAX_DISCUSSION_CHARS = 1000
MAX_BODY_BYTES = 4096
MAX_COMMENT_BYTES = 2048
MAX_PRS_PER_REPO = 256
MAX_PRS_TOTAL = 4096
MAX_COMMENTS_PER_PR = 128
MAX_COMMENTS_TOTAL = 16384
MAX_PAGE = 50
_MAX_NUMBER = 2 ** 31 - 1
_OID = re.compile(r"[0-9a-f]{40}", re.ASCII)


# Frozen v0.10 schema for exact detection before an explicit offline copy upgrade.
PR_SCHEMA_SQL_V3 = (
    """CREATE TABLE pull_requests (
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        number INTEGER NOT NULL CHECK (number > 0),
        title TEXT NOT NULL CHECK (length(title) <= 120 AND length(CAST(title AS BLOB)) BETWEEN 1 AND 240),
        body TEXT NOT NULL CHECK (length(body) <= 1000 AND length(CAST(body AS BLOB)) <= 4096),
        author TEXT NOT NULL,
        source TEXT NOT NULL,
        target TEXT NOT NULL,
        source_oid TEXT NOT NULL CHECK (length(source_oid) = 40),
        target_oid TEXT NOT NULL CHECK (length(target_oid) = 40),
        status TEXT NOT NULL CHECK (status IN ('open', 'closed', 'merged')),
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        merged_oid TEXT,
        merged_by TEXT,
        closed_by TEXT,
        PRIMARY KEY (slug, number),
        CHECK (source <> target AND source_oid <> target_oid),
        CHECK ((status = 'open' AND merged_oid IS NULL AND merged_by IS NULL AND closed_by IS NULL)
            OR (status = 'closed' AND merged_oid IS NULL AND merged_by IS NULL AND closed_by IS NOT NULL)
            OR (status = 'merged' AND merged_oid IS NOT NULL AND merged_oid = source_oid
                AND merged_by IS NOT NULL AND closed_by IS NULL))
    )""",
    """CREATE UNIQUE INDEX pull_requests_one_open_pair
       ON pull_requests(slug,source,target) WHERE status = 'open'""",
    """CREATE TABLE pull_request_comments (
        slug TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        number INTEGER NOT NULL CHECK (number > 0),
        author TEXT NOT NULL,
        body TEXT NOT NULL CHECK (length(body) <= 1000 AND length(CAST(body AS BLOB)) BETWEEN 1 AND 2048),
        created_at INTEGER NOT NULL,
        PRIMARY KEY (slug, pr_number, number),
        FOREIGN KEY (slug, pr_number) REFERENCES pull_requests(slug, number) ON DELETE CASCADE
    )""",
    """CREATE TABLE pull_request_merges (
        slug TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        target TEXT NOT NULL,
        attempt TEXT NOT NULL CHECK (length(attempt) = 22),
        actor_name TEXT NOT NULL,
        started_at INTEGER NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('pending', 'blocked')),
        device TEXT,
        inode TEXT,
        PRIMARY KEY (slug, pr_number),
        FOREIGN KEY (slug, pr_number) REFERENCES pull_requests(slug, number) ON DELETE CASCADE,
        CHECK ((device IS NULL) = (inode IS NULL))
    )""",
    """CREATE UNIQUE INDEX pull_request_merges_one_pending_target
       ON pull_request_merges(slug,target) WHERE state = 'pending'""",
)


# Current schema, applied transactionally by auth initialization or migration.
# A 3-way merge records the actual generated commit, rather than pretending
# that the source tip itself was published as in a fast-forward.
PR_SCHEMA_SQL = (
    PR_SCHEMA_SQL_V3[0].replace(
        "merged_oid IS NOT NULL AND merged_oid = source_oid",
        """merged_oid IS NOT NULL AND length(merged_oid) = 40
                AND merged_oid NOT GLOB '*[^0-9a-f]*'
                AND merged_oid <> '0000000000000000000000000000000000000000'
                AND merged_oid <> target_oid""",
    ),
    *PR_SCHEMA_SQL_V3[1:3],
    PR_SCHEMA_SQL_V3[3].replace(
        "        inode TEXT,",
        """        inode TEXT,
        result_oid TEXT CHECK (result_oid IS NULL OR (
            length(result_oid) = 40 AND result_oid NOT GLOB '*[^0-9a-f]*'
            AND result_oid <> '0000000000000000000000000000000000000000'
        )),""",
    ).replace(
        "CHECK ((device IS NULL) = (inode IS NULL))",
        "CHECK ((device IS NULL) = (inode IS NULL) AND (device IS NULL) = (result_oid IS NULL))",
    ),
    PR_SCHEMA_SQL_V3[4],
)


class PRConflict(ValueError):
    """The proposal or its current state cannot be changed as requested."""


class MergeUncertain(RuntimeError):
    """Publication was not confirmed; inspect/reconcile instead of replaying."""


class _Missing(LookupError):
    """Cross the DB wrapper without its deliberate OS-error translation."""


@contextmanager
def _db(store, **options):
    try:
        with store._connection(**options) as conn:
            yield conn
    except _Missing as exc:
        raise FileNotFoundError(str(exc)) from None


def _identifier(value):
    return type(value) is int and 1 <= value <= _MAX_NUMBER


def _args(slug, number=None):
    if not auth.good_slug(slug) or (number is not None and not _identifier(number)):
        raise ValueError("invalid pull request identifier")


def _number(number):
    if not _identifier(number):
        raise ValueError("invalid pull request number")


def _page(cursor, limit):
    if (cursor is not None and not _identifier(cursor)) or type(limit) is not int or not 1 <= limit <= MAX_PAGE:
        raise ValueError("invalid pull request page")


def _text(value, label, maximum, *, multiline, required=True):
    characters = MAX_DISCUSSION_CHARS if multiline else MAX_TITLE_CHARS
    if not isinstance(value, str) or len(value) > characters or (required and not value.strip()):
        raise ValueError(f"invalid pull request {label}")
    allowed_controls = "\n\r\t" if multiline else ""
    if any(unicodedata.category(char).startswith("C") and char not in allowed_controls for char in value):
        raise ValueError(f"invalid pull request {label}")
    if len(value.encode("utf-8")) > maximum:
        raise ValueError(f"pull request {label} exceeds size limit")
    return value.replace("\r\n", "\n").replace("\r", "\n") if multiline else value.strip()


def _is_oid(value):
    return isinstance(value, str) and len(value) == 40 and bool(_OID.fullmatch(value)) and value != "0" * 40


def _witness(device, inode):
    if (type(device) is not int or type(inode) is not int
            or not 0 <= device < 2 ** 64 or not 1 <= inode < 2 ** 64):
        raise MergeUncertain("invalid reference publication witness")
    # SQLite integers are signed; Linux can use unsigned 64-bit inode/device IDs.
    return str(device), str(inode)


def _seen(observed, expected_oid, stored):
    return (
        isinstance(observed, tuple) and len(observed) == 3 and observed[0] == expected_oid
        and _witness(observed[1], observed[2]) == stored
    )


def _read_access(conn, slug, session_token):
    digest = auth._token_digest(session_token)
    live = auth._session_row(conn, digest, int(time.time())) if digest is not None else None
    if live is None or auth._access(conn, live[0], slug) == "none":
        raise _Missing("pull requests are not available")
    return live[0]


def _mutation_actor(conn, slug, actor, *, write):
    if not isinstance(actor, tuple) or len(actor) != 2:
        raise auth.ActorDenied("a live session and CSRF token are required")
    session_token, csrf = actor
    digest = auth._token_digest(session_token)
    live = auth._session_row(conn, digest, int(time.time())) if digest is not None else None
    if (
        live is None or auth._token_digest(csrf) is None
        or not hmac.compare_digest(live[2], csrf)
        or not auth._allowed(auth._access(conn, live[0], slug), write)
    ):
        raise auth.ActorDenied("this session cannot change this pull request")
    return live[0]


_FIELDS = (
    "slug", "number", "title", "body", "author", "source", "target", "source_oid", "target_oid",
    "status", "created_at", "updated_at", "merged_oid", "merged_by", "closed_by", "comment_count", "merge_state",
)
_ROWS = """
SELECT p.slug,p.number,p.title,p.body,p.author,p.source,p.target,p.source_oid,p.target_oid,
       p.status,p.created_at,p.updated_at,p.merged_oid,p.merged_by,p.closed_by,
       (SELECT count(*) FROM pull_request_comments c WHERE c.slug=p.slug AND c.pr_number=p.number),
       coalesce(m.state,'none')
FROM pull_requests p
LEFT JOIN pull_request_merges m ON m.slug=p.slug AND m.pr_number=p.number
"""


def _record(conn, slug, number):
    row = conn.execute(_ROWS + " WHERE p.slug=? AND p.number=?", (slug, number)).fetchone()
    if row is None:
        raise _Missing("pull request not found")
    return dict(zip(_FIELDS, row))


class _Intent(NamedTuple):
    attempt: str
    actor_name: str
    state: str
    device: str | None
    inode: str | None
    result_oid: str | None


def _intent(conn, slug, number):
    found = conn.execute(
        """SELECT attempt, actor_name, state, device, inode, result_oid
           FROM pull_request_merges WHERE slug=? AND pr_number=?""", (slug, number)
    ).fetchone()
    return _Intent(*found) if found is not None else None


def _planned_result(row, result_oid):
    if not _is_oid(result_oid) or result_oid == row["target_oid"]:
        raise MergeUncertain("invalid planned result")
    return result_oid


def _proof(row, intent):
    if intent.device is None or intent.inode is None:
        raise MergeUncertain("publication was not the expected attempt")
    return _planned_result(row, intent.result_oid), (intent.device, intent.inode)


def _mark_merged(conn, row, name, oid):
    result = conn.execute(
        """UPDATE pull_requests SET status='merged',merged_by=?,merged_oid=?,updated_at=max(updated_at,?)
           WHERE slug=? AND number=? AND status='open' AND source=? AND target=?
             AND source_oid=? AND target_oid=?""",
        (name, oid, int(time.time()), row["slug"], row["number"], row["source"], row["target"],
         row["source_oid"], row["target_oid"]),
    )
    if result.rowcount != 1:
        raise MergeUncertain("pull request state changed during publication")
    conn.execute(
        "DELETE FROM pull_request_merges WHERE slug=? AND pr_number=?", (row["slug"], row["number"])
    )


import forge_agent_collab as collab
import forge_merge_outbox as merge_outbox


def _merge_actor(conn, slug, actor):
    from forge_discussions import MachineCredentials
    if type(actor) is MachineCredentials:
        return merge_outbox.machine_actor(conn, slug, actor)
    return _mutation_actor(conn, slug, actor, write=True)

class PRStore:
    def __init__(self, store):
        self.store = store

    def list(self, slug, session_token, *, before=None, limit=20):
        _args(slug)
        _page(before, limit)
        with _db(self.store, snapshot=True) as conn:
            collab.read(conn, slug, session_token, "pr")
            rows = conn.execute(
                _ROWS + " WHERE p.slug=? AND p.number < ? ORDER BY p.number DESC LIMIT ?",
                (slug, before if before is not None else _MAX_NUMBER + 1, limit + 1),
            ).fetchall()
        items = [dict(zip(_FIELDS, row)) for row in rows[:limit]]
        return {"items": items, "next_before": items[-1]["number"] if len(rows) > limit else None}

    def browser_list(self, slug, session_token, *, before=None, q="", sort=""):
        _args(slug)
        _page(before, PAGE_SIZE)
        selection = Query("pulls", q, sort)
        with _db(self.store, snapshot=True) as conn:
            name = _read_access(conn, slug, session_token)
            rows = conn.execute(_ROWS + " WHERE p.slug=? LIMIT ?", (slug, MAX_PRS_PER_REPO + 1)).fetchall()
            if len(rows) > MAX_PRS_PER_REPO:
                raise ValueError("Pull request list exceeds capacity")
            comments = None
            if selection.needs_comments:
                comments = comment_reader(
                    conn, "SELECT number,author,body FROM pull_request_comments WHERE slug=? AND pr_number=?",
                    slug, MAX_COMMENTS_PER_PR,
                )
            items, search = selection.page((dict(zip(_FIELDS, row)) for row in rows), name, before, comments=comments)
        return {"items": items, "next_before": search["next_before"], "list_search": search}

    def detail(self, slug, number, session_token, *, after=None, limit=20):
        _args(slug)
        _number(number)
        _page(after, limit)
        with _db(self.store, snapshot=True) as conn:
            collab.read(conn, slug, session_token, "pr")
            result = _record(conn, slug, number)
            rows = conn.execute(
                """SELECT number,author,body,created_at FROM pull_request_comments
                   WHERE slug=? AND pr_number=? AND number>? ORDER BY number LIMIT ?""",
                (slug, number, after if after is not None else 0, limit + 1),
            ).fetchall()
        comments = [dict(zip(("number", "author", "body", "created_at"), row)) for row in rows[:limit]]
        result.update(comments=comments, next_after=comments[-1]["number"] if len(rows) > limit else None)
        return result

    def counts(self, slug, session_token):
        _args(slug)
        with _db(self.store, snapshot=True) as conn:
            collab.read(conn, slug, session_token, "pr")
            rows = conn.execute(
                "SELECT status,count(*) FROM pull_requests WHERE slug=? GROUP BY status", (slug,)
            ).fetchall()
        result = {"open": 0, "closed": 0, "merged": 0}
        result.update(rows)
        return result

    def open(self, slug, *, actor, title, body, source, target, source_oid, target_oid):
        _args(slug)
        title = _text(title, "title", MAX_TITLE_BYTES, multiline=False)
        body = _text(body, "body", MAX_BODY_BYTES, multiline=True, required=False)
        if not good_branch(source) or not good_branch(target) or not _is_oid(source_oid) or not _is_oid(target_oid):
            raise ValueError("invalid pull request branches or tips")
        if source == target or source_oid == target_oid:
            raise PRConflict("source and target must differ")
        now = int(time.time())
        with _db(self.store, write=True) as conn:
            author = collab.actor(conn, slug, actor, "pr", write=True)
            count, latest = conn.execute(
                "SELECT count(*),coalesce(max(number),0) FROM pull_requests WHERE slug=?", (slug,)
            ).fetchone()
            if count >= MAX_PRS_PER_REPO or conn.execute("SELECT count(*) FROM pull_requests").fetchone()[0] >= MAX_PRS_TOTAL:
                raise PRConflict("pull request limit reached")
            if conn.execute(
                "SELECT 1 FROM pull_requests WHERE slug=? AND source=? AND target=? AND status='open'",
                (slug, source, target),
            ).fetchone():
                raise PRConflict("an open pull request already uses those branches")
            number = latest + 1
            _number(number)
            conn.execute(
                """INSERT INTO pull_requests
                   (slug,number,title,body,author,source,target,source_oid,target_oid,status,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,'open',?,?)""",
                (slug, number, title, body, author, source, target, source_oid, target_oid, now, now),
            )
            collab.emit(conn,slug,actor,author,"pr.opened",number)
            return _record(conn, slug, number)

    def comment(self, slug, number, body, *, actor, mention_agent=None):
        _args(slug)
        _number(number)
        body = _text(body, "comment", MAX_COMMENT_BYTES, multiline=True)
        now = int(time.time())
        with _db(self.store, write=True) as conn:
            author = collab.actor(conn, slug, actor, "pr", write=False)
            record = _record(conn, slug, number)
            if record["status"] != "open" or record["merge_state"] != "none":
                raise PRConflict("comments are unavailable on a resolved or paused pull request")
            count, latest = conn.execute(
                """SELECT count(*),coalesce(max(number),0) FROM pull_request_comments
                   WHERE slug=? AND pr_number=?""", (slug, number)
            ).fetchone()
            if (count >= MAX_COMMENTS_PER_PR or
                    conn.execute("SELECT count(*) FROM pull_request_comments").fetchone()[0] >= MAX_COMMENTS_TOTAL):
                raise PRConflict("pull request comment limit reached")
            created = latest + 1
            _number(created)
            conn.execute(
                """INSERT INTO pull_request_comments (slug,pr_number,number,author,body,created_at)
                   VALUES (?,?,?,?,?,?)""", (slug, number, created, author, body, now),
            )
            conn.execute(
                "UPDATE pull_requests SET updated_at=max(updated_at,?) WHERE slug=? AND number=?",
                (now, slug, number),
            )
            target = collab.emit(conn,slug,actor,author,"pr.reply.created",number,created,mention_agent=mention_agent)
            if mention_agent is not None:
                return {"number": created, "author": author, "body": body, "created_at": now, "mentioned_agent": target}
            return {"number": created, "author": author, "body": body, "created_at": now}

    def close(self, slug, number, *, actor):
        _args(slug)
        _number(number)
        with _db(self.store, write=True) as conn:
            name = collab.actor(conn, slug, actor, "pr", write=True)
            record = _record(conn, slug, number)
            if record["status"] != "open" or record["merge_state"] == "pending":
                raise PRConflict("pull request cannot be closed in its current state")
            conn.execute(
                """UPDATE pull_requests SET status='closed',closed_by=?,updated_at=max(updated_at,?)
                   WHERE slug=? AND number=?""", (name, int(time.time()), slug, number),
            )
            collab.emit(conn,slug,actor,name,"pr.closed",number)
            return _record(conn, slug, number)

    def merge(self, slug, number, *, actor, publish, observe, expected=None):
        """Try exactly one pinned merge via verified filesystem publication.

        publish(source, target, source_oid, target_oid, before_publish=hook,
                publication_guard=guard) must invoke hook(device,inode[,result_oid])
        after staging/syncing the actual result ref file, then run the final
        source+target CAS and rename/fsync inside 'with guard():'. FF callers
        omit result_oid and retain the original expectation of the source tip.
        Only the trusted Git adapter (never the request) supplies a new result_oid.
        observe(target) reopens and syncs the loose ref, then returns (oid,dev,ino).
        """
        _args(slug)
        _number(number)
        attempt = secrets.token_urlsafe(16)
        with _db(self.store, write=True) as conn:
            name = _merge_actor(conn, slug, actor)
            row = _record(conn, slug, number)
            if expected is not None and expected != (row["source_oid"], row["target_oid"]):
                raise PRConflict("stale submitted revision")
            if row["status"] != "open" or row["merge_state"] != "none":
                raise PRConflict("pull request cannot be merged in its current state")
            if conn.execute(
                "SELECT 1 FROM pull_request_merges WHERE slug=? AND state='pending'",
                (slug,),
            ).fetchone():
                raise PRConflict("another publication for this repository needs reconciliation")
            conn.execute(
                """INSERT INTO pull_request_merges(slug,pr_number,target,attempt,actor_name,started_at,state)
                   VALUES (?,?,?,?,?,?,'pending')""",
                (slug, number, row["target"], attempt, name, int(time.time())),
            )

        def before_publish(device, inode, result_oid=None):
            pair = _witness(device, inode)
            result_oid = _planned_result(row, row["source_oid"] if result_oid is None else result_oid)
            with _db(self.store, write=True) as conn:
                if _merge_actor(conn, slug, actor) != name:
                    raise auth.ActorDenied("the requesting session changed")
                changed = conn.execute(
                    """UPDATE pull_request_merges SET device=?,inode=?,result_oid=?
                       WHERE slug=? AND pr_number=? AND attempt=? AND state='pending'
                         AND device IS NULL AND result_oid IS NULL""",
                    (*pair, result_oid, slug, number, attempt),
                ).rowcount
                if changed != 1:
                    raise MergeUncertain("publication was not the expected attempt")
                merge_outbox.reserve(conn, slug=slug, number=number, attempt=attempt, actor=actor, name=name)

        result = None

        @contextmanager
        def publication_guard():
            nonlocal result
            with _db(self.store, write=True) as conn:
                if _merge_actor(conn, slug, actor) != name:
                    raise auth.ActorDenied("the requesting session changed")
                intent = _intent(conn, slug, number)
                live = _record(conn, slug, number)
                pinned = ("source", "target", "source_oid", "target_oid")
                if (intent is None or intent[:3] != (attempt, name, "pending")
                        or live["status"] != "open" or any(live[key] != row[key] for key in pinned)):
                    raise MergeUncertain("publication was not the expected attempt")
                planned_oid, pair = _proof(row, intent)
                merge_outbox.verify_live(conn, slug=slug, number=number, attempt=attempt, actor=actor, name=name)
                # Serialize permission mutation and ref publication: a revoke
                # committed before this guard denies the operation.
                yield
                if not _seen(observe(row["target"]), planned_oid, pair):
                    raise MergeUncertain("durable published reference could not be confirmed")
                merge_outbox.resolve(conn, slug=slug, number=number, attempt=attempt, name=name, published=True)
                _mark_merged(conn, row, name, planned_oid)
                result = _record(conn, slug, number)

        try:
            publish(row["source"], row["target"], row["source_oid"], row["target_oid"],
                    before_publish=before_publish, publication_guard=publication_guard)
            if result is None:
                raise MergeUncertain("reference adapter did not complete guarded publication")
            return result
        except Exception:
            # No durable witness means the trusted Git adapter never entered
            # publication. A witnessed interruption stays pending, even when
            # the loose branch now happens to hold the desired object ID.
            with suppress(auth.StoreError), _db(self.store, write=True) as conn:
                conn.execute(
                    """DELETE FROM pull_request_merges
                       WHERE slug=? AND pr_number=? AND attempt=? AND device IS NULL""",
                    (slug, number, attempt),
                )
            raise

    def pending(self):
        """Internal startup/recovery catalogue; never exposed as a web view."""
        with _db(self.store) as conn:
            return conn.execute(
                "SELECT slug,pr_number FROM pull_request_merges WHERE state='pending' ORDER BY slug,pr_number"
            ).fetchall()

    def reconcile(self, slug, number, *, observe):
        """Recover an interrupted operation under the repo guard; never writes a Git ref."""
        _args(slug)
        _number(number)
        with _db(self.store, write=True) as conn:
            row = _record(conn, slug, number)
            intent = _intent(conn, slug, number)
            if intent is None:
                return "merged" if row["status"] == "merged" else "none"
            if intent.state == "blocked":
                return "blocked"
            if intent.device is None:
                if intent.inode is not None or intent.result_oid is not None:
                    raise MergeUncertain("invalid pending publication proof")
                conn.execute("DELETE FROM pull_request_merges WHERE slug=? AND pr_number=?", (slug, number))
                return "none"
            planned_oid, pair = _proof(row, intent)
            observed = _seen(observe(row["target"]), planned_oid, pair)
            merge_outbox.resolve(conn, slug=slug, number=number, attempt=intent.attempt,
                                 name=intent.actor_name, published=observed)
            if observed:
                _mark_merged(conn, row, intent.actor_name, planned_oid)
                return "merged"
            conn.execute(
                "UPDATE pull_request_merges SET state='blocked' WHERE slug=? AND pr_number=?", (slug, number)
            )
            return "blocked"
