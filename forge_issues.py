"""Private repo tasks, with scoped ACLs and live browser authorization."""
import time

from forge_pr import (
    MAX_BODY_BYTES, MAX_COMMENT_BYTES, MAX_DISCUSSION_CHARS, MAX_TITLE_BYTES, MAX_TITLE_CHARS,
    _Missing, _args, _db, _mutation_actor, _number, _page, _read_access, _text,
)

MAX_ISSUES_PER_REPO = 512
MAX_ISSUES_TOTAL = 4096
MAX_COMMENTS_PER_ISSUE = 128
MAX_ISSUE_COMMENTS_TOTAL = 16384
_MAX_NUMBER = 2 ** 31 - 1

ISSUE_SCHEMA_SQL = (
    """CREATE TABLE issues (
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        number INTEGER NOT NULL CHECK (number > 0),
        title TEXT NOT NULL CHECK (length(title) <= 120 AND length(CAST(title AS BLOB)) BETWEEN 1 AND 240),
        body TEXT NOT NULL CHECK (length(body) <= 1000 AND length(CAST(body AS BLOB)) <= 4096),
        author TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        closed_by TEXT,
        closed_at INTEGER,
        PRIMARY KEY (slug, number),
        CHECK ((status = 'open' AND closed_by IS NULL AND closed_at IS NULL)
            OR (status = 'closed' AND closed_by IS NOT NULL AND closed_at IS NOT NULL))
    )""",
    """CREATE TABLE issue_comments (
        slug TEXT NOT NULL,
        issue_number INTEGER NOT NULL,
        number INTEGER NOT NULL CHECK (number > 0),
        author TEXT NOT NULL,
        body TEXT NOT NULL CHECK (length(body) <= 1000 AND length(CAST(body AS BLOB)) BETWEEN 1 AND 2048),
        created_at INTEGER NOT NULL,
        PRIMARY KEY (slug, issue_number, number),
        FOREIGN KEY (slug,issue_number) REFERENCES issues(slug,number) ON DELETE CASCADE
    )""",
)


class IssueConflict(ValueError):
    """The issue state or the configured capacity prevents this operation."""


def _field(value, name, maximum, *, multiline, required=True):
    try:
        return _text(value, name, maximum, multiline=multiline, required=required)
    except ValueError:
        raise ValueError(f"invalid or oversized issue {name}") from None


_FIELDS = (
    "slug", "number", "title", "body", "author", "status", "created_at", "updated_at",
    "closed_by", "closed_at", "comment_count",
)
_ROWS = """
SELECT i.slug,i.number,i.title,i.body,i.author,i.status,i.created_at,i.updated_at,i.closed_by,i.closed_at,
       (SELECT count(*) FROM issue_comments c WHERE c.slug=i.slug AND c.issue_number=i.number)
FROM issues i
"""


def _record(conn, slug, number):
    found = conn.execute(_ROWS + " WHERE i.slug=? AND i.number=?", (slug, number)).fetchone()
    if found is None:
        raise _Missing("issue not found")
    return dict(zip(_FIELDS, found))


import forge_agent_collab as collab

class IssueStore:
    def __init__(self, store):
        self.store = store

    def list(self, slug, session_token, *, before=None, limit=20):
        _args(slug)
        _page(before, limit)
        with _db(self.store, snapshot=True) as conn:
            collab.read(conn, slug, session_token, "issue")
            rows = conn.execute(
                _ROWS + " WHERE i.slug=? AND i.number<? ORDER BY i.number DESC LIMIT ?",
                (slug, before if before is not None else _MAX_NUMBER + 1, limit + 1),
            ).fetchall()
        items = [dict(zip(_FIELDS, row)) for row in rows[:limit]]
        return {"items": items, "next_before": items[-1]["number"] if len(rows) > limit else None}

    def detail(self, slug, number, session_token, *, after=None, limit=20):
        _args(slug)
        _number(number)
        _page(after, limit)
        with _db(self.store, snapshot=True) as conn:
            collab.read(conn, slug, session_token, "issue")
            result = _record(conn, slug, number)
            rows = conn.execute(
                """SELECT number,author,body,created_at FROM issue_comments
                   WHERE slug=? AND issue_number=? AND number>? ORDER BY number LIMIT ?""",
                (slug, number, after if after is not None else 0, limit + 1),
            ).fetchall()
        comments = [dict(zip(("number", "author", "body", "created_at"), row)) for row in rows[:limit]]
        result.update(comments=comments, next_after=comments[-1]["number"] if len(rows) > limit else None)
        return result

    def counts(self, slug, session_token):
        _args(slug)
        with _db(self.store, snapshot=True) as conn:
            collab.read(conn, slug, session_token, "issue")
            rows = conn.execute("SELECT status,count(*) FROM issues WHERE slug=? GROUP BY status", (slug,)).fetchall()
        result = {"open": 0, "closed": 0}
        result.update(rows)
        return result

    def create(self, slug, *, actor, title, body):
        _args(slug)
        title = _field(title, "title", MAX_TITLE_BYTES, multiline=False)
        body = _field(body, "description", MAX_BODY_BYTES, multiline=True, required=False)
        with _db(self.store, write=True) as conn:
            author = collab.actor(conn, slug, actor, "issue", write=True)
            count, latest = conn.execute(
                "SELECT count(*),coalesce(max(number),0) FROM issues WHERE slug=?", (slug,)
            ).fetchone()
            if count >= MAX_ISSUES_PER_REPO or conn.execute("SELECT count(*) FROM issues").fetchone()[0] >= MAX_ISSUES_TOTAL:
                raise IssueConflict("issue limit reached")
            number = latest + 1
            _number(number)
            now = int(time.time())
            conn.execute(
                """INSERT INTO issues(slug,number,title,body,author,status,created_at,updated_at)
                   VALUES (?,?,?,?,?,'open',?,?)""",
                (slug, number, title, body, author, now, now),
            )
            collab.emit(conn,slug,actor,author,"issue.opened",number)
            return _record(conn, slug, number)

    def comment(self, slug, number, body, *, actor, mention_agent=None):
        _args(slug)
        _number(number)
        body = _field(body, "comment", MAX_COMMENT_BYTES, multiline=True)
        with _db(self.store, write=True) as conn:
            author = collab.actor(conn, slug, actor, "issue", write=False)
            if _record(conn, slug, number)["status"] != "open":
                raise IssueConflict("comments are unavailable on a closed issue")
            count, latest = conn.execute(
                "SELECT count(*),coalesce(max(number),0) FROM issue_comments WHERE slug=? AND issue_number=?",
                (slug, number),
            ).fetchone()
            if (count >= MAX_COMMENTS_PER_ISSUE or
                    conn.execute("SELECT count(*) FROM issue_comments").fetchone()[0] >= MAX_ISSUE_COMMENTS_TOTAL):
                raise IssueConflict("issue comment limit reached")
            created = latest + 1
            _number(created)
            now = int(time.time())
            conn.execute(
                "INSERT INTO issue_comments(slug,issue_number,number,author,body,created_at) VALUES (?,?,?,?,?,?)",
                (slug, number, created, author, body, now),
            )
            conn.execute("UPDATE issues SET updated_at=max(updated_at,?) WHERE slug=? AND number=?", (now, slug, number))
            target = collab.emit(conn,slug,actor,author,"issue.reply.created",number,created,mention_agent=mention_agent)
            if mention_agent is not None:
                return {"number": created, "author": author, "body": body, "created_at": now, "mentioned_agent": target}
            return {"number": created, "author": author, "body": body, "created_at": now}

    def _transition(self, slug, number, actor, *, closing):
        _args(slug)
        _number(number)
        with _db(self.store, write=True) as conn:
            author = collab.actor(conn, slug, actor, "issue", write=True)
            record = _record(conn, slug, number)
            if record["status"] != ("open" if closing else "closed"):
                raise IssueConflict("issue state already changed")
            now = int(time.time())
            conn.execute(
                """UPDATE issues SET status=?,closed_by=?,closed_at=?,updated_at=max(updated_at,?)
                   WHERE slug=? AND number=?""",
                ("closed" if closing else "open", author if closing else None, now if closing else None,
                 now, slug, number),
            )
            collab.emit(conn,slug,actor,author,"issue.closed" if closing else "issue.reopened",number)
            return _record(conn, slug, number)

    def close(self, slug, number, *, actor):
        return self._transition(slug, number, actor, closing=True)

    def reopen(self, slug, number, *, actor):
        return self._transition(slug, number, actor, closing=False)
