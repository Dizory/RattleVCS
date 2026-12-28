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


class MarkdownLimit(Exception):
    """The extended Markdown render exceeded a resource limit."""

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


def _comment_continuation(lines, begin, indent, column):
    rows = []
    i = begin
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            next_line = i + 1
            while next_line < len(lines) and not lines[next_line].strip():
                next_line += 1
            if next_line == len(lines) or len(lines[next_line]) - len(lines[next_line].lstrip(" ")) <= indent:
                break
            rows.extend([""] * (next_line - i))
            i = next_line
            continue
        spaces = len(line) - len(line.lstrip(" "))
        if spaces <= indent:
            break
        rows.append(line[min(column, spaces):])
        i += 1
    return rows, i


def _list(lines, begin, depth, renderer, first_line):
    first = _LIST.match(lines[begin])
    indent = len(first[1])
    marker = first[2]
    ordered = _ordered(marker)
    tag = "ol" if ordered else "ul"
    start = int(marker[:-1]) if ordered else 1
    inline = _inline if renderer is None else renderer.inline
    out = []
    task_list = False
    i = begin
    while i < len(lines):
        item = _LIST.match(lines[i])
        if not item or len(item[1]) != indent or _ordered(item[2]) != ordered:
            break
        text = item[3]
        task = None if renderer is None else renderer.task(text, first_line + i)
        if task is None:
            out.append("<li>")
        else:
            checkbox, text = task
            task_list = True
            out.append('<li class="task-list-item">')
            out.append(checkbox + " ")
        out.append(inline(text))
        i += 1
        if renderer is not None:
            # Dedenting strips prefixes, never rows. Keep original line numbers
            # so the form can address exactly the markers rendered here.
            child_line = first_line + i
            nested, i = _comment_continuation(lines, i, indent, item.start(3))
            if nested:
                if depth >= _MAX_DEPTH:
                    raise MarkdownLimit()
                out.append(_blocks(nested, depth + 1, renderer, child_line))
            out.append("</li>")
            continue
        while i < len(lines):
            line = lines[i]
            spaces = len(line) - len(line.lstrip(" "))
            if not line.strip() or spaces <= indent:
                break
            nested = _LIST.match(line)
            if nested and depth < _MAX_DEPTH:
                child, i = _list(lines, i, depth + 1, renderer, first_line)
                out.append(child)
            else:
                out.extend((" ", _inline(line.lstrip(" "))))
                i += 1
        out.append("</li>")
    start_attr = f' start="{start}"' if ordered and start != 1 else ""
    task_attr = ' class="task-list"' if task_list else ""
    out.insert(0, f"<{tag}{start_attr}{task_attr}>")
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


def _code_indent(line):
    if line.startswith("    "):
        return 4
    if line.startswith("\t"):
        return 1
    return 0


def _blocks(lines, depth=0, renderer=None, first_line=0):
    inline = _inline if renderer is None else renderer.inline
    separator = "\n" if renderer is None else "<br>"
    out = []
    i = 0
    count = len(lines)
    while i < count:
        line = lines[i]
        if not line.strip() or _REFERENCE.match(line):
            i += 1
            continue
        if renderer is not None and _code_indent(line):
            code = []
            while i < count and (_code_indent(lines[i]) or not lines[i].strip()):
                code.append(lines[i][_code_indent(lines[i]):])
                i += 1
            while code and not code[-1].strip():
                code.pop()
            snippet = escape("\n".join(code))
            out.append(f'<pre tabindex="0"><code>{snippet}</code></pre>')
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
            out.append(f"<h{level}>{inline(heading[2])}</h{level}>")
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
            if renderer is not None and depth >= _MAX_DEPTH:
                raise MarkdownLimit()
            alert = renderer.alert(quoted[0]) if renderer is not None and depth == 0 else None
            if alert and any(row.strip() for row in quoted[1:]):
                kind, title = alert
                # The marker is part of the source even though the body omits it.
                content = _blocks(quoted[1:], depth + 1, renderer, first_line + i + 1)
                out.extend((f'<div class="markdown-alert markdown-alert-{kind}">',
                            f'<p class="markdown-alert-title">{title}</p>', content, '</div>'))
            else:
                content = (_blocks(quoted, depth + 1, renderer, first_line + i) if depth < _MAX_DEPTH
                           else "<p>" + "\n".join(_inline(row) for row in quoted) + "</p>")
                out.extend(("<blockquote>", content, "</blockquote>"))
            i = j
            continue
        if _LIST.match(line):
            part, i = _list(lines, i, depth, renderer, first_line)
            out.append(part)
            continue
        if renderer is not None:
            table = renderer.table(lines, i)
            if table is not None:
                part, i = table
                out.append(part)
                continue
        paragraph = [inline(line)]
        i += 1
        while i < count and not _starts_block(lines[i]) and not (renderer is not None and _code_indent(lines[i])):
            paragraph.append(inline(lines[i]))
            i += 1
        out.extend(("<p>", separator.join(paragraph), "</p>"))
    return "".join(out)


def render_markdown(text):
    """Return a safe HTML fragment, or None if the resource caps are exceeded."""
    return render_with(text, None)


def render_with(text, renderer):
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
    try:
        html = _blocks(lines, renderer=renderer)
    except MarkdownLimit:
        return None
    return html if len(html) <= MAX_HTML_CHARS else None
