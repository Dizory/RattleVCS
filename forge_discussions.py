"""Private, bounded repository discussions; not an Issues adapter.

Permissions are checked on the same connection/snapshot as every read or
mutation. Human viewers can read and reply; contributors can start topics.
Only the owner can add categories. An author with current access or the owner
can accept or clear an answer in Q&A. Locking and hiding require ownership or
an explicit repository-scoped machine moderation grant. Machine credentials
are revalidated in the transaction, never persisted, and cannot act as a human.

Persisted IDs are monotonic within a repository (categories/topics/audit) or
topic (replies). No public operation deletes rows or rewrites history. A hidden
reply retains its place in the thread, while a hidden topic shows no contents.
"""

from dataclasses import dataclass, field
import time

import forge_auth as auth
from forge_list_search import PAGE_SIZE, Query, comment_reader
from forge_pr import _Missing, _db, _mutation_actor, _read_access, _text


MAX_CATEGORIES_PER_REPO = 24
MAX_CATEGORIES_TOTAL = 1024
MAX_TOPICS_PER_REPO = 512
MAX_TOPICS_TOTAL = 4096
MAX_REPLIES_PER_TOPIC = 256
MAX_REPLIES_TOTAL = 16384
MAX_AUDIT_PER_REPO = 4096
MAX_AUDIT_TOTAL = 32768
MAX_REPLY_DEPTH = 6
MAX_NUMBER = (1 << 31) - 1
MAX_PAGE = 50
MAX_TITLE_BYTES = 240
MAX_TOPIC_BYTES = 4096
MAX_REPLY_BYTES = 2048
MAX_REASON_BYTES = 240
CATEGORY_KINDS = frozenset(("discussion", "qa"))

DISCUSSION_SCHEMA_SQL = (
    """CREATE TABLE discussion_categories(
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE RESTRICT,
        number INTEGER NOT NULL CHECK (number BETWEEN 1 AND 2147483647),
        name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120 AND length(CAST(name AS BLOB)) <= 240),
        name_key TEXT NOT NULL CHECK (length(CAST(name_key AS BLOB)) BETWEEN 1 AND 720),
        kind TEXT NOT NULL CHECK (kind IN ('discussion','qa')),
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        PRIMARY KEY (slug,number),
        UNIQUE (slug,name_key)
    )""",
    """CREATE TABLE discussion_topics(
        slug TEXT NOT NULL,
        number INTEGER NOT NULL CHECK (number BETWEEN 1 AND 2147483647),
        category_number INTEGER NOT NULL,
        title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 120 AND length(CAST(title AS BLOB)) <= 240),
        body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 1000 AND length(CAST(body AS BLOB)) <= 4096),
        author TEXT NOT NULL,
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        updated_at INTEGER NOT NULL CHECK (updated_at >= created_at),
        locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0,1)),
        hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0,1)),
        accepted_reply INTEGER,
        PRIMARY KEY (slug,number),
        FOREIGN KEY (slug,category_number) REFERENCES discussion_categories(slug,number) ON DELETE RESTRICT,
        FOREIGN KEY (slug,number,accepted_reply) REFERENCES discussion_replies(slug,topic_number,number) ON DELETE RESTRICT,
        CHECK (hidden=0 OR accepted_reply IS NULL)
    )""",
    """CREATE TABLE discussion_replies(
        slug TEXT NOT NULL,
        topic_number INTEGER NOT NULL,
        number INTEGER NOT NULL CHECK (number BETWEEN 1 AND 2147483647),
        parent_number INTEGER,
        depth INTEGER NOT NULL CHECK (depth BETWEEN 0 AND 6),
        body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 1000 AND length(CAST(body AS BLOB)) <= 2048),
        author TEXT NOT NULL,
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0,1)),
        PRIMARY KEY (slug,topic_number,number),
        FOREIGN KEY (slug,topic_number) REFERENCES discussion_topics(slug,number) ON DELETE RESTRICT,
        FOREIGN KEY (slug,topic_number,parent_number) REFERENCES discussion_replies(slug,topic_number,number) ON DELETE RESTRICT,
        CHECK ((parent_number IS NULL AND depth=0)
            OR (parent_number IS NOT NULL AND parent_number BETWEEN 1 AND number-1 AND depth>0))
    )""",
    """CREATE TABLE discussion_moderation(
        slug TEXT NOT NULL,
        number INTEGER NOT NULL CHECK (number BETWEEN 1 AND 2147483647),
        topic_number INTEGER NOT NULL,
        reply_number INTEGER,
        action TEXT NOT NULL CHECK (action IN ('locked','unlocked','topic-hidden','reply-hidden')),
        actor TEXT NOT NULL,
        reason TEXT NOT NULL CHECK (length(reason) <= 120 AND length(CAST(reason AS BLOB)) <= 240),
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        PRIMARY KEY (slug,number),
        FOREIGN KEY (slug,topic_number) REFERENCES discussion_topics(slug,number) ON DELETE RESTRICT,
        FOREIGN KEY (slug,topic_number,reply_number) REFERENCES discussion_replies(slug,topic_number,number) ON DELETE RESTRICT,
        CHECK ((action='reply-hidden' AND reply_number IS NOT NULL)
            OR (action!='reply-hidden' AND reply_number IS NULL))
    )""",
    "CREATE INDEX discussion_topics_by_category ON discussion_topics(slug,category_number,number)",
)


@dataclass(frozen=True, repr=False)
class MachineCredentials:
    """Opaque bearer input; routes assign their expected audience, not the client."""

    token: str = field(repr=False)
    audience: str = field(repr=False)
    wake_job_id: int | None = None
    wake_lease_token: str | None = field(default=None, repr=False)


class DiscussionConflict(ValueError):
    """The thread state or a configured quota prevents this operation."""


def _slug(value):
    if not auth.good_slug(value):
        raise ValueError("invalid discussion repository")


def _number(value):
    if type(value) is not int or not 1 <= value <= MAX_NUMBER:
        raise ValueError("invalid discussion identifier")


def _page(cursor, limit):
    if cursor is not None:
        _number(cursor)
    if type(limit) is not int or not 1 <= limit <= MAX_PAGE:
        raise ValueError("invalid discussion page")


def _field(value, name, maximum, *, multiline=False, required=True):
    try:
        return _text(value, name, maximum, multiline=multiline, required=required)
    except ValueError:
        raise ValueError(f"invalid or oversized discussion {name}") from None


def _machine(conn, slug, credentials, scope, *, reading=False):
    from forge_agent_identity import authenticate
    result = authenticate(conn, credentials.token, audience=credentials.audience, slug=slug, scope=scope)
    if result is None:
        if reading:
            raise _Missing("discussions are not available")
        raise auth.ActorDenied("machine credential does not permit this discussion action")
    return result.author


def _human_read(conn, slug, subject):
    try:
        return _read_access(conn, slug, subject)
    except _Missing:
        raise _Missing("discussions are not available") from None


def _read_subject(conn, slug, subject):
    if type(subject) is MachineCredentials:
        _machine(conn, slug, subject, "discussion.read", reading=True)
    else:
        _human_read(conn, slug, subject)


def _author(conn, slug, subject, action):
    machine = type(subject) is MachineCredentials
    if machine:
        if action == "category":
            raise auth.ActorDenied("only a human owner can add categories")
        author = _machine(conn, slug, subject, "discussion.moderate" if action == "moderate" else "discussion.write")
        proof = None
        if subject.wake_job_id is not None or subject.wake_lease_token is not None:
            from forge_events import causation_for
            proof = causation_for(conn, slug=slug, agent_id=author[6:], token=subject.token,
                                  audience=subject.audience, job_id=subject.wake_job_id,
                                  lease_token=subject.wake_lease_token)
        return author, False, proof
    name = _mutation_actor(conn, slug, subject, write=action in ("category", "create", "moderate"))
    owner = auth._access(conn, name, slug) == "owner"
    if action in ("category", "moderate") and not owner:
        raise auth.ActorDenied("only a repository owner can moderate discussions")
    return name, owner, None


def _record(conn, query, values, fields, missing):
    data = conn.execute(query, values).fetchone()
    if data is None:
        raise _Missing(missing)
    return dict(zip(fields, data))


_CATEGORY = ("number", "name", "kind", "created_by", "created_at")
_CATEGORY_SQL = "SELECT number,name,kind,created_by,created_at FROM discussion_categories"
_TOPIC = ("number", "category_number", "category_name", "kind", "title", "body", "author",
          "created_at", "updated_at", "locked", "hidden", "accepted_reply", "reply_count")
_TOPIC_SQL = """SELECT t.number,t.category_number,c.name,c.kind,
    CASE WHEN t.hidden=0 THEN t.title END,CASE WHEN t.hidden=0 THEN t.body END,
    CASE WHEN t.hidden=0 THEN t.author END,t.created_at,t.updated_at,t.locked,t.hidden,t.accepted_reply,
    CASE WHEN t.hidden=0 THEN
      (SELECT count(*) FROM discussion_replies r WHERE r.slug=t.slug AND r.topic_number=t.number)
    ELSE 0 END
    FROM discussion_topics t JOIN discussion_categories c ON c.slug=t.slug AND c.number=t.category_number"""
_REPLY = ("number", "parent_number", "depth", "body", "author", "created_at", "hidden")
_REPLY_SQL = """SELECT number,parent_number,depth,CASE WHEN hidden=0 THEN body END,
    CASE WHEN hidden=0 THEN author END,created_at,hidden FROM discussion_replies"""
_AUDIT = ("number", "topic_number", "reply_number", "action", "actor", "reason", "created_at")
_AUDIT_SQL = """SELECT number,topic_number,reply_number,action,actor,reason,created_at
    FROM discussion_moderation"""


def _categories(conn, slug):
    return [dict(zip(_CATEGORY, row)) for row in conn.execute(
        _CATEGORY_SQL + " WHERE slug=? ORDER BY number LIMIT ?", (slug, MAX_CATEGORIES_PER_REPO))]


def _category(conn, slug, number):
    return _record(conn, _CATEGORY_SQL + " WHERE slug=? AND number=?", (slug, number), _CATEGORY,
                   "discussion category not found")


def _topic_flags(topic):
    topic["locked"], topic["hidden"] = bool(topic["locked"]), bool(topic["hidden"])
    return topic


def _topic(conn, slug, number):
    return _topic_flags(_record(conn, _TOPIC_SQL + " WHERE t.slug=? AND t.number=?",
                                (slug, number), _TOPIC, "discussion topic not found"))


def _reply_flags(reply):
    reply["hidden"] = bool(reply["hidden"])
    return reply


def _reply(conn, slug, number, reply_number):
    return _reply_flags(_record(conn, _REPLY_SQL + " WHERE slug=? AND topic_number=? AND number=?",
                                (slug, number, reply_number), _REPLY, "discussion reply not found"))


def _next(conn, table, condition, values, per_scope, total):
    # Table/condition identifiers below are fixed internal literals; all request
    # values are bound. The outer BEGIN IMMEDIATE serializes ID allocation.
    count, highest = conn.execute(
        "SELECT count(*),coalesce(max(number),0) FROM " + table + " WHERE " + condition, values
    ).fetchone()
    if count >= per_scope or conn.execute("SELECT count(*) FROM " + table).fetchone()[0] >= total:
        raise DiscussionConflict("discussion capacity reached")
    fresh = highest + 1
    _number(fresh)
    return fresh


def _emit(conn, slug, kind, author, entity, *, causation, **metadata):
    import forge_events
    # Keep content, credentials, and free-text reasons out of wake payloads.
    proof = {} if causation is None else {"causation": causation}
    forge_events.emit(conn, slug=slug, kind=kind, actor=author, entity=entity, payload=metadata, **proof)


def _audit(conn, slug, number, reply_number, action, actor, reason, now):
    audit = _next(conn, "discussion_moderation", "slug=?", (slug,), MAX_AUDIT_PER_REPO, MAX_AUDIT_TOTAL)
    conn.execute(
        """INSERT INTO discussion_moderation(slug,number,topic_number,reply_number,action,actor,reason,created_at)
           VALUES(?,?,?,?,?,?,?,?)""", (slug, audit, number, reply_number, action, actor, reason, now),
    )
    return audit


class DiscussionStore:
    """Shared auth Store, whose connection owns the SQL state and outbox commit."""

    def __init__(self, store):
        self.store = store

    def categories(self, slug, subject):
        _slug(slug)
        with _db(self.store, snapshot=True) as conn:
            _read_subject(conn, slug, subject)
            return _categories(conn, slug)

    def list(self, slug, subject, *, category_number=None, before=None, limit=20):
        _slug(slug)
        _page(before, limit)
        if category_number is not None:
            _number(category_number)
        with _db(self.store, snapshot=True) as conn:
            _read_subject(conn, slug, subject)
            filters = " WHERE t.slug=? AND t.number<?"
            values = [slug, before if before is not None else MAX_NUMBER + 1]
            if category_number is not None:
                _category(conn, slug, category_number)
                filters += " AND t.category_number=?"
                values.append(category_number)
            rows = conn.execute(_TOPIC_SQL + filters + " ORDER BY t.number DESC LIMIT ?", (*values, limit + 1)).fetchall()
            items = [_topic_flags(dict(zip(_TOPIC, row))) for row in rows[:limit]]
            return {"items": items, "categories": _categories(conn, slug),
                    "next_before": items[-1]["number"] if len(rows) > limit else None}

    def browser_list(self, slug, session_token, *, category_number=None, before=None, q="", sort=""):
        _slug(slug)
        _page(before, PAGE_SIZE)
        selection = Query("discussions", q, sort)
        if category_number is not None:
            _number(category_number)
        with _db(self.store, snapshot=True) as conn:
            name = _human_read(conn, slug, session_token)
            filters, values = " WHERE t.slug=?", [slug]
            if category_number is not None:
                _category(conn, slug, category_number)
                filters += " AND t.category_number=?"
                values.append(category_number)
            if selection.q or category_number is not None:
                filters += " AND t.hidden=0"
            rows = conn.execute(_TOPIC_SQL + filters + " LIMIT ?", (*values, MAX_TOPICS_PER_REPO + 1)).fetchall()
            categories = _categories(conn, slug)
            if len(rows) > MAX_TOPICS_PER_REPO:
                raise ValueError("Discussion list exceeds capacity")
            comments = None
            if selection.needs_comments:
                comments = comment_reader(conn, """
                    SELECT r.number,r.author,r.body FROM discussion_replies r
                    WHERE r.slug=? AND r.topic_number=? AND r.hidden=0 AND EXISTS (
                        SELECT 1 FROM discussion_topics t
                        WHERE t.slug=r.slug AND t.number=r.topic_number AND t.hidden=0
                    )""", slug, MAX_REPLIES_PER_TOPIC)
            candidates = (_topic_flags(dict(zip(_TOPIC, row))) for row in rows)
            items, search = selection.page(candidates, name, before, comments=comments)
        return {"items": items, "categories": categories, "next_before": search["next_before"], "list_search": search}

    def detail(self, slug, number, subject, *, after=None, limit=20):
        _slug(slug)
        _number(number)
        _page(after, limit)
        with _db(self.store, snapshot=True) as conn:
            _read_subject(conn, slug, subject)
            result = _topic(conn, slug, number)
            rows = [] if result["hidden"] else conn.execute(
                _REPLY_SQL + " WHERE slug=? AND topic_number=? AND number>? ORDER BY number LIMIT ?",
                (slug, number, after or 0, limit + 1),
            ).fetchall()
            replies = [_reply_flags(dict(zip(_REPLY, row))) for row in rows[:limit]]
            result.update(replies=replies, next_after=replies[-1]["number"] if len(rows) > limit else None)
            return result

    def audit(self, slug, subject, *, before=None, limit=20):
        _slug(slug)
        _page(before, limit)
        with _db(self.store, snapshot=True) as conn:
            # Browser access to the private audit requires a live owner
            # session, not a configurable level on a non-owner account.
            if type(subject) is MachineCredentials:
                _machine(conn, slug, subject, "discussion.moderate", reading=True)
            else:
                _human_read(conn, slug, subject)
                row = auth._session_row(conn, auth._token_digest(subject), int(time.time()))
                if row is None or auth._access(conn, row[0], slug) != "owner":
                    raise _Missing("discussion audit is not available")
            rows = conn.execute(
                _AUDIT_SQL + " WHERE slug=? AND number<? ORDER BY number DESC LIMIT ?",
                (slug, before if before is not None else MAX_NUMBER + 1, limit + 1),
            ).fetchall()
            items = [dict(zip(_AUDIT, row)) for row in rows[:limit]]
            return {"items": items, "next_before": items[-1]["number"] if len(rows) > limit else None}

    def create_category(self, slug, *, actor, name, kind):
        _slug(slug)
        name = _field(name, "category name", MAX_TITLE_BYTES)
        if not isinstance(kind, str) or kind not in CATEGORY_KINDS:
            raise ValueError("invalid discussion category kind")
        key = name.casefold()
        with _db(self.store, write=True) as conn:
            author, _, proof = _author(conn, slug, actor, "category")
            if conn.execute("SELECT 1 FROM discussion_categories WHERE slug=? AND name_key=?",
                            (slug, key)).fetchone():
                raise DiscussionConflict("discussion category already exists")
            number = _next(conn, "discussion_categories", "slug=?", (slug,), MAX_CATEGORIES_PER_REPO, MAX_CATEGORIES_TOTAL)
            conn.execute("INSERT INTO discussion_categories(slug,number,name,name_key,kind,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                         (slug, number, name, key, kind, author, int(time.time())))
            _emit(conn, slug, "discussion.category.created", author, f"category:{number}", causation=proof, category=number, category_kind=kind)
            return _category(conn, slug, number)

    def create_topic(self, slug, *, actor, category_number, title, body):
        _slug(slug)
        _number(category_number)
        title = _field(title, "title", MAX_TITLE_BYTES)
        body = _field(body, "body", MAX_TOPIC_BYTES, multiline=True)
        with _db(self.store, write=True) as conn:
            author, _, proof = _author(conn, slug, actor, "create")
            _category(conn, slug, category_number)
            number = _next(conn, "discussion_topics", "slug=?", (slug,), MAX_TOPICS_PER_REPO, MAX_TOPICS_TOTAL)
            now = int(time.time())
            conn.execute("""INSERT INTO discussion_topics(slug,number,category_number,title,body,author,created_at,updated_at)
                            VALUES(?,?,?,?,?,?,?,?)""", (slug, number, category_number, title, body, author, now, now))
            _emit(conn, slug, "discussion.topic.created", author, f"topic:{number}", causation=proof, topic=number, category=category_number)
            return _topic(conn, slug, number)

    def reply(self, slug, number, body, *, actor, parent_number=None, mention_agent=None):
        _slug(slug)
        _number(number)
        if parent_number is not None:
            _number(parent_number)
        body = _field(body, "reply", MAX_REPLY_BYTES, multiline=True)
        with _db(self.store, write=True) as conn:
            author, _, proof = _author(conn, slug, actor, "reply")
            topic = _topic(conn, slug, number)
            if topic["locked"] or topic["hidden"]:
                raise DiscussionConflict("the topic does not accept replies")
            depth = 0
            if parent_number is not None:
                parent = _reply(conn, slug, number, parent_number)
                depth = parent["depth"] + 1
                if parent["hidden"] or depth > MAX_REPLY_DEPTH:
                    raise DiscussionConflict("the reply does not accept children")
            reply_number = _next(conn, "discussion_replies", "slug=? AND topic_number=?", (slug, number),
                                 MAX_REPLIES_PER_TOPIC, MAX_REPLIES_TOTAL)
            now = int(time.time())
            conn.execute("""INSERT INTO discussion_replies(slug,topic_number,number,parent_number,depth,body,author,created_at)
                            VALUES(?,?,?,?,?,?,?,?)""", (slug, number, reply_number, parent_number, depth, body, author, now))
            conn.execute("UPDATE discussion_topics SET updated_at=max(updated_at,?) WHERE slug=? AND number=?",
                         (now, slug, number))
            _emit(conn, slug, "discussion.reply.created", author, f"reply:{number}:{reply_number}", causation=proof,
                  topic=number, reply=reply_number, parent=parent_number)
            row = _reply(conn, slug, number, reply_number)
            if mention_agent is not None:
                from forge_agent_mentions import publish as publish_mention
                row["mentioned_agent"] = publish_mention(conn, slug=slug, family="discussion", number=number,
                                                         reply=reply_number, author=author, target=mention_agent,
                                                         causation=proof)
            return row

    def set_answer(self, slug, number, *, actor, reply_number=None):
        _slug(slug)
        _number(number)
        if reply_number is not None:
            _number(reply_number)
        with _db(self.store, write=True) as conn:
            author, owner, proof = _author(conn, slug, actor, "answer")
            topic = _topic(conn, slug, number)
            if topic["hidden"]:
                raise DiscussionConflict("answers are not available on this topic")
            if not (owner or topic["author"] == author):
                raise auth.ActorDenied("only the topic author or owner may select an answer")
            if topic["kind"] != "qa" or topic["locked"]:
                raise DiscussionConflict("answers require an unlocked Q&A topic")
            if reply_number is not None and _reply(conn, slug, number, reply_number)["hidden"]:
                raise DiscussionConflict("a hidden reply cannot be an answer")
            if topic["accepted_reply"] == reply_number:
                return topic
            conn.execute("""UPDATE discussion_topics SET accepted_reply=?,updated_at=max(updated_at,?)
                            WHERE slug=? AND number=?""", (reply_number, int(time.time()), slug, number))
            _emit(conn, slug, "discussion.answer.changed", author, f"topic:{number}", causation=proof, topic=number, answer=reply_number)
            return _topic(conn, slug, number)

    def set_locked(self, slug, number, *, actor, locked, reason=""):
        _slug(slug)
        _number(number)
        if type(locked) is not bool:
            raise ValueError("invalid discussion lock state")
        reason = _field(reason, "moderation reason", MAX_REASON_BYTES, required=False)
        with _db(self.store, write=True) as conn:
            author, _, proof = _author(conn, slug, actor, "moderate")
            topic = _topic(conn, slug, number)
            if topic["hidden"]:
                raise DiscussionConflict("hidden discussions cannot be changed")
            if topic["locked"] == locked:
                return topic
            now = int(time.time())
            audit = _audit(conn, slug, number, None, "locked" if locked else "unlocked", author, reason, now)
            conn.execute("UPDATE discussion_topics SET locked=?,updated_at=max(updated_at,?) WHERE slug=? AND number=?",
                         (int(locked), now, slug, number))
            _emit(conn, slug, "discussion.lock.changed", author, f"topic:{number}", causation=proof, topic=number, locked=locked, audit=audit)
            return _topic(conn, slug, number)

    def hide_topic(self, slug, number, *, actor, reason=""):
        return self._hide(slug, number, None, actor, reason)

    def hide_reply(self, slug, number, reply_number, *, actor, reason=""):
        _number(reply_number)
        return self._hide(slug, number, reply_number, actor, reason)

    def _hide(self, slug, number, reply_number, actor, reason):
        _slug(slug)
        _number(number)
        reason = _field(reason, "moderation reason", MAX_REASON_BYTES, required=False)
        with _db(self.store, write=True) as conn:
            author, _, proof = _author(conn, slug, actor, "moderate")
            topic = _topic(conn, slug, number)
            now = int(time.time())
            if reply_number is None:
                if topic["hidden"]:
                    return topic
                audit = _audit(conn, slug, number, None, "topic-hidden", author, reason, now)
                conn.execute("""UPDATE discussion_topics SET hidden=1,accepted_reply=NULL,updated_at=max(updated_at,?)
                                WHERE slug=? AND number=?""", (now, slug, number))
                _emit(conn, slug, "discussion.content.hidden", author, f"topic:{number}", causation=proof,
                      topic=number, reply=None, audit=audit, cleared_answer=topic["accepted_reply"] is not None)
                return _topic(conn, slug, number)
            if topic["hidden"]:
                raise DiscussionConflict("hidden discussions cannot be changed")
            reply = _reply(conn, slug, number, reply_number)
            if reply["hidden"]:
                return reply
            audit = _audit(conn, slug, number, reply_number, "reply-hidden", author, reason, now)
            accepted = topic["accepted_reply"] == reply_number
            conn.execute("""UPDATE discussion_topics SET accepted_reply=?,updated_at=max(updated_at,?)
                            WHERE slug=? AND number=?""", (None if accepted else topic["accepted_reply"], now, slug, number))
            conn.execute("UPDATE discussion_replies SET hidden=1 WHERE slug=? AND topic_number=? AND number=?",
                         (slug, number, reply_number))
            _emit(conn, slug, "discussion.content.hidden", author, f"reply:{number}:{reply_number}", causation=proof,
                  topic=number, reply=reply_number, audit=audit, cleared_answer=accepted)
            return _reply(conn, slug, number, reply_number)
