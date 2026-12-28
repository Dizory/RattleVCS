"""Permalinks and editable quote drafts for repository conversation pages."""
from forge_list_search import PAGE_SIZE

# Leave space for a reply in the 1000 character, 2048 byte comment field.
# HTML measures UTF-16 units. Browsers submit line breaks as CRLF.
_MAX_UNITS = 750
_MAX_BYTES = 1536


def _after(number):
    return number - 1 if number > PAGE_SIZE else None


def comment_suffix(kind, number):
    prefix = {"issues": "issue-comment", "pulls": "pull-comment", "discussions": "discussion-reply"}[kind]
    cursor = _after(number)
    return (f"?after={cursor}" if cursor is not None else "") + f"#{prefix}-{number}"


def page_cursor(query, positive):
    """Quote links carry only the comment number, never a body or an author."""
    if not query:
        return None, None
    if set(query) == {"after"}:
        return positive(query["after"]), None
    if set(query) == {"quote"}:
        number = positive(query["quote"])
        return _after(number), number
    raise ValueError("Invalid thread page")


def _draft(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    prefix = "> "
    size = units = len(prefix)
    for i, char in enumerate(text):
        # A newline includes the next Markdown quote marker.
        size += 4 if char == "\n" else len(char.encode("utf-8"))
        units += 4 if char == "\n" else 1 + (ord(char) > 0xffff)
        if size > _MAX_BYTES or units > _MAX_UNITS:
            return prefix + text[:i].replace("\n", "\n> ") + "…\n\n", True
    return prefix + text.replace("\n", "\n> ") + "\n\n", False


def from_thread(comments, number, *, enabled):
    """Use the same visible rows as the page, including its moderation state."""
    if number is None:
        return None
    if enabled:
        for comment in comments:
            if comment.get("number") == number and not comment.get("hidden") and comment.get("body"):
                body, clipped = _draft(comment["body"])
                return {"number": number, "body": body, "clipped": clipped}
    raise FileNotFoundError()
