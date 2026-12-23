"""Small bounded Markdown preview; the original file is always available.

This is deliberately not a full CommonMark implementation. Only internally
chosen HTML tags are emitted, and every user-controlled character is escaped.
Links, link destinations, images, remote assets, raw HTML and CSS are never
interpreted. Unsupported syntax remains text; an oversized preview is refused.
"""

from html import escape
import re

MAX_SOURCE_BYTES = 64 * 1024
MAX_LINES = 2048
MAX_HTML_CHARS = 512 * 1024
_MAX_DEPTH = 4

_HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.+)$")
_QUOTE = re.compile(r"^ {0,3}>[ \t]?(.*)$")
_LIST = re.compile(r"^( {0,24})([-+*]|[0-9]{1,9}[.)])[ \t]+(\S.*)$")
_FENCE = re.compile(r"^ {0,3}(\x60{3,}|~{3,})(.*)$")
_RULE = re.compile(r"^ {0,3}(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$")
_REFERENCE = re.compile(r"^ {0,3}\[[^\]\r\n]{1,192}\]:[ \t]*\S")
_INLINE = re.compile(
    r"\\(?P<escaped>[\x5c\x60\x2a\x5f\x5b\x5d\x28\x29\x21\x3e\x23])"
    r"|\x60{2}(?P<code_double>[^\r\n]{1,2048}?)\x60{2}"
    r"|\x60(?P<code>[^\x60\r\n]{1,2048})\x60"
    r"|!?\[(?P<link_label>[^\]\r\n]{0,192})\](?:\([^\r\n)]{0,2048}\)|\[[^\]\r\n]{0,192}\])"
    r"|\*\*(?P<strong_star>[^*\r\n]{1,2048})\*\*"
    r"|(?<![\w_])__(?P<strong_under>[^_\r\n]{1,2048})__(?![\w_])"
    r"|\*(?P<em_star>[^*\r\n]{1,2048})\*"
    r"|(?<![\w_])_(?P<em_under>[^_\r\n]{1,2048})_(?![\w_])"
)


def _inline(line):
    out = []
    end = 0
    trusted = {
        "code": "code", "code_double": "code", "strong_star": "strong",
        "strong_under": "strong", "em_star": "em", "em_under": "em",
    }
    for match in _INLINE.finditer(line):
        out.append(escape(line[end:match.start()]))
        kind = match.lastgroup
        value = escape(match.group(kind))
        tag = trusted.get(kind)
        out.append(f"<{tag}>{value}</{tag}>" if tag else value)
        end = match.end()
    out.append(escape(line[end:]))
    return "".join(out)


def _close_fence(line, fence):
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return False
    marker = stripped.rstrip(" \t")
    return len(marker) >= len(fence) and all(ch == fence[0] for ch in marker)


def _ordered(marker):
    return marker[0].isdigit()


def _list(lines, begin, depth):
    first = _LIST.match(lines[begin])
    indent = len(first[1])
    marker = first[2]
    ordered = _ordered(marker)
    tag = "ol" if ordered else "ul"
    start = int(marker[:-1]) if ordered else 1
    out = [f'<ol start="{start}">' if ordered and start != 1 else f"<{tag}>"]
    i = begin
    while i < len(lines):
        item = _LIST.match(lines[i])
        if not item or len(item[1]) != indent or _ordered(item[2]) != ordered:
            break
        out.extend(("<li>", _inline(item[3])))
        i += 1
        while i < len(lines):
            line = lines[i]
            spaces = len(line) - len(line.lstrip(" "))
            if not line.strip() or spaces <= indent:
                break
            nested = _LIST.match(line)
            if nested and depth < _MAX_DEPTH:
                child, i = _list(lines, i, depth + 1)
                out.append(child)
            else:
                out.extend((" ", _inline(line.lstrip(" "))))
                i += 1
        out.append("</li>")
    out.append(f"</{tag}>")
    return "".join(out), i


def _starts_block(line):
    return (
        not line.strip()
        or _HEADING.match(line)
        or _QUOTE.match(line)
        or _LIST.match(line)
        or _FENCE.match(line)
        or _RULE.match(line)
        or _REFERENCE.match(line)
    )


def _blocks(lines, depth=0):
    out = []
    i = 0
    count = len(lines)
    while i < count:
        line = lines[i]
        if not line.strip() or _REFERENCE.match(line):
            i += 1
            continue
        fence = _FENCE.match(line)
        if fence:
            j = i + 1
            while j < count and not _close_fence(lines[j], fence[1]):
                j += 1
            snippet = escape("\n".join(lines[i + 1:j]))
            out.append(f'<pre tabindex="0"><code>{snippet}</code></pre>')
            i = j + 1
            continue
        heading = _HEADING.match(line)
        if heading:
            level = min(6, len(heading[1]) + 2)
            out.append(f"<h{level}>{_inline(heading[2])}</h{level}>")
            i += 1
            continue
        if _RULE.match(line):
            out.append("<hr>")
            i += 1
            continue
        quote = _QUOTE.match(line)
        if quote:
            quoted = []
            j = i
            while j < count:
                row = _QUOTE.match(lines[j])
                if not row:
                    break
                quoted.append(row[1])
                j += 1
            content = (_blocks(quoted, depth + 1) if depth < _MAX_DEPTH
                       else "<p>" + "\n".join(_inline(row) for row in quoted) + "</p>")
            out.extend(("<blockquote>", content, "</blockquote>"))
            i = j
            continue
        if _LIST.match(line):
            part, i = _list(lines, i, depth)
            out.append(part)
            continue
        paragraph = [_inline(line)]
        i += 1
        while i < count and not _starts_block(lines[i]):
            paragraph.append(_inline(lines[i]))
            i += 1
        out.extend(("<p>", "\n".join(paragraph), "</p>"))
    return "".join(out)


def render_markdown(text):
    """Return a safe HTML fragment, or None if the resource caps are exceeded."""
    if not isinstance(text, str) or len(text) > MAX_SOURCE_BYTES:
        return None
    try:
        if len(text.encode("utf-8")) > MAX_SOURCE_BYTES:
            return None
    except UnicodeEncodeError:
        return None
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        return None
    html = _blocks(lines)
    return html if len(html) <= MAX_HTML_CHARS else None
