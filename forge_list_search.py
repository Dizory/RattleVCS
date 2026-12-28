"""Bounded HTTP list search shared by issues, pulls, and discussions."""
from operator import eq, ge, gt, le, lt
import re
import unicodedata

from forge_auth import good_username
from forge_refs import good_branch

PAGE_SIZE = 20
MAX_QUERY_BYTES = 512
MAX_TOKENS = 24
_STATES = {
    "issues": ("open", "closed"),
    "pulls": ("open", "closed", "merged"),
    "discussions": ("answered", "unanswered", "locked"),
}
_SORTS = frozenset(("newest", "oldest", "comments", "fewest"))
_NUMBER = re.compile(r"#[1-9][0-9]{0,9}", re.ASCII)
_AGENT = re.compile(r"agent:[A-Za-z0-9_-]{22}", re.ASCII)

_COUNT = re.compile(r"(>=|<=|>|<)?([0-9]{1,10})", re.ASCII)
_COUNT_OPERATIONS = {None: eq, ">": gt, ">=": ge, "<": lt, "<=": le}
_FIELDS = frozenset(("title", "body", "comments"))


def _words(query):
    """Yield original tokens and decoded phrases for matching."""
    pos = 0
    while pos < len(query):
        if query[pos] == " ":
            pos += 1
            continue
        start = pos
        value = []
        quoted = False
        while pos < len(query) and query[pos] != " ":
            char = query[pos]
            if char == '"':
                end = query.find('"', pos + 1)
                if end != -1:
                    value.append(query[pos + 1:end])
                    pos = end + 1
                    quoted = True
                    continue
            value.append(char)
            pos += 1
        yield query[start:pos], "".join(value), quoted


def _operator(family, value):
    if _NUMBER.fullmatch(value) and int(value[1:]) <= (1 << 31) - 1:
        return "number", int(value[1:])
    key, sep, word = value.partition(":")
    if not sep:
        return None
    if key == "is" and word in _STATES[family]:
        return key, word
    if key in ("author", "commenter"):
        if word == "@me" or _AGENT.fullmatch(word):
            return key, word
        if word.isascii() and good_username(word.lower()):
            return key, word.lower()
    if key == "in" and word in _FIELDS:
        return key, word
    if key == "comments":
        match = _COUNT.fullmatch(word)
        if match and int(match[2]) <= (1 << 31) - 1:
            return key, (_COUNT_OPERATIONS[match[1]], int(match[2]))
    if family == "pulls" and key in ("head", "base") and good_branch(word):
        return ("source" if key == "head" else "target"), word
    return None


def _term(family, value, quoted):
    if not quoted:
        negative = value.startswith("-")
        operator = _operator(family, value[1:] if negative else value)
        if operator is not None and not (negative and operator[0] == "in"):
            return (*operator, negative)
    return "text", value.lower(), False


def _record_states(family, row):
    if family != "discussions":
        return (row["status"],)
    if row["hidden"]:
        return ()
    states = []
    if row["kind"] == "qa":
        states.append("answered" if row["accepted_reply"] is not None else "unanswered")
    if row["locked"]:
        states.append("locked")
    return states


def excerpt(body, word):
    """Show the matching line, with up to 160 original Unicode characters."""
    # Lowercasing can expand a single scalar (e.g. capital dotted I). Map
    # the matched span back to the original before cropping or highlighting.
    at = body.lower().find(word) if word else -1
    begin = end = 0
    if at >= 0:
        source = [i for i, c in enumerate(body) for _ in c.lower()]
        begin = source[at]
        end = source[at + len(word) - 1] + 1
    left = body.rfind("\n", 0, begin) + 1
    right = body.find("\n", begin)
    if right == -1:
        right = len(body)
    left = max(left, min(begin - min(48, max(0, 160 - (end - begin))), right - 160))
    right = min(right, left + 160)
    prefix = "…" if left else ""
    text = prefix + body[left:right] + ("…" if right < len(body) else "")
    return text, (begin - left + len(prefix), min(end, right) - left + len(prefix))


def comment_reader(conn, select, slug, limit):
    """Stream bounded comment rows, or retrieve a single selected hit."""
    def rows(number, selected=None):
        if selected is not None:
            return conn.execute(select + " AND number=?", (slug, number, selected))
        return conn.execute(select + " ORDER BY number LIMIT ?", (slug, number, limit))
    return rows


class Query:
    def __init__(self, family, q="", sort=""):
        if (not isinstance(q, str) or len(q) > MAX_QUERY_BYTES
                or any(unicodedata.category(ch) in ("Cc", "Cf", "Cs") for ch in q)
                or len(q.encode("utf-8")) > MAX_QUERY_BYTES):
            raise ValueError("Invalid list search query")
        if not isinstance(sort, str) or (sort and sort not in _SORTS):
            raise ValueError("Invalid list sort")
        self.family = family
        self.q = q.strip(" ")
        self.sort = sort or "newest"
        self.state = "all"
        self.author = None
        self.commenter = None
        self.field = None
        self.excluded_states = set()
        self.excluded_authors = set()
        self.excluded_commenters = set()
        self.count_key = "reply_count" if family == "discussions" else "comment_count"
        self.tokens = []
        self.filters = []
        self.terms = []
        for raw, word, quoted in _words(self.q):
            if len(self.tokens) >= MAX_TOKENS:
                raise ValueError("Too many list search terms")
            key, value, negative = _term(family, word, quoted)
            self.tokens.append((raw, key))
            if key == "is":
                if negative:
                    self.excluded_states.add(value)
                else:
                    self.state = value
            elif key == "author":
                if negative:
                    self.excluded_authors.add(value)
                else:
                    self.author = value
            elif key == "commenter":
                if negative:
                    self.excluded_commenters.add(value)
                else:
                    self.commenter = value
            elif key == "in":
                self.field = value
            elif key == "text":
                self.terms.append(value)
            else:
                self.filters.append((key, value, negative))
        self.wants_comment_hit = self.field == "comments" or self.commenter is not None

    @property
    def needs_comments(self):
        return self.wants_comment_hit or bool(self.excluded_commenters)

    def _rewrite(self, key, extra):
        words = [raw for raw, kind in self.tokens if kind != key]
        if extra:
            words.append(extra)
        result = " ".join(words)
        if len(words) <= MAX_TOKENS and len(result.encode("utf-8")) <= MAX_QUERY_BYTES:
            return result
        return None

    def _matches(self, row, username):
        if self.q and row.get("hidden"):
            return False
        if self.author is not None:
            author = username if self.author == "@me" else self.author
            if row["author"] != author:
                return False
        if (row["author"] in self.excluded_authors
                or ("@me" in self.excluded_authors and row["author"] == username)):
            return False
        for key, value, negative in self.filters:
            if key == "comments":
                compare, limit = value
                matched = compare(row[self.count_key], limit)
            else:
                matched = row[key] == value
            if matched == negative:
                return False
        if self.field == "comments" or not self.terms:
            return True
        if self.field is None:
            text = (row["title"] or "") + "\n" + (row["body"] or "")
        else:
            text = row[self.field] or ""
        text = text.lower()
        return all(term in text for term in self.terms)

    def _match_comments(self, rows, username):
        author = username if self.commenter == "@me" else self.commenter
        terms = self.terms if self.field == "comments" else ()
        hit = None
        for number, by, body in rows:
            if by in self.excluded_commenters or ("@me" in self.excluded_commenters and by == username):
                return False, None
            if not self.wants_comment_hit or hit is not None or (author is not None and author != by):
                continue
            text = body.lower() if terms else ""
            if all(term in text for term in terms):
                hit = number
                if not self.excluded_commenters:
                    break
        return not self.wants_comment_hit or hit is not None, hit

    def page(self, rows, username, before, *, comments=None):
        """Return one page plus controls derived from the full filtered set."""
        counts = dict.fromkeys(("all", *_STATES[self.family]), 0)
        result = []
        hits = {}
        for row in rows:
            if not self._matches(row, username):
                continue
            match = None
            if self.needs_comments:
                accepted, match = self._match_comments(comments(row["number"]), username)
                if not accepted:
                    continue
            # Status tabs reset both kinds of status filters.
            counts["all"] += 1
            states = _record_states(self.family, row)
            for state in states:
                counts[state] += 1
            if (self.state == "all" or self.state in states) and self.excluded_states.isdisjoint(states):
                result.append(row)
                if match is not None:
                    hits[row["number"]] = match

        if self.sort in ("newest", "oldest"):
            result.sort(key=lambda row: row["number"], reverse=self.sort == "newest")
        else:
            direction = -1 if self.sort == "comments" else 1
            result.sort(key=lambda row: (direction * row[self.count_key], -row["number"]))

        offset = 0
        has_previous = False
        prev_before = None
        if before is not None:
            if self.sort == "newest":
                offset = next((i for i, row in enumerate(result) if row["number"] < before), len(result))
                has_previous = offset > 0
            else:
                previous = next((i for i, row in enumerate(result) if row["number"] == before), None)
                offset = len(result) if previous is None else previous + 1
                has_previous = True
                if previous is None:
                    result = []
            if result and offset > PAGE_SIZE:
                prev_before = result[offset - PAGE_SIZE - 1]["number"]

        items = result[offset:offset + PAGE_SIZE]
        comment_hits, comment_marks = {}, {}
        word = next((w for w in self.terms if w), "") if self.field == "comments" else ""
        for row in items:
            number = row["number"]
            if number in hits:
                comment, author, body = next(iter(comments(number, hits[number])))
                snippet, comment_marks[number] = excerpt(body, word)
                comment_hits[number] = (comment, author, snippet)
        mine = self.author == "@me" and not self.excluded_authors
        return items, {
            "q": self.q,
            "sort": self.sort,
            "state": "" if self.excluded_states else self.state,
            "counts": counts,
            "has_previous": has_previous,
            "prev_before": prev_before,
            "next_before": items[-1]["number"] if offset + PAGE_SIZE < len(result) else None,
            "state_q": {state: self._rewrite("is", "" if state == "all" else "is:" + state)
                        for state in counts},
            "mine_q": self._rewrite("author", "" if mine else "author:@me"),
            "mine": mine,
            "comment_hits": comment_hits, "comment_marks": comment_marks,
        }
