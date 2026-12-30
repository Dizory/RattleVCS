// SPDX-License-Identifier: MIT
//! Bounded, escaped Markdown for repository conversations.
use crate::{
    Locale, Slug, escape,
    readme::{MarkdownRenderer, code_indent, render_with, starts},
};
use std::fmt::Write as _;

const MAX_WORK: usize = 512 * 1024;
const MAX_INLINE_DEPTH: usize = 6;
const MAX_NUMBER: u32 = (1 << 31) - 1;
const MAX_URL_CHARS: usize = 2048;
const URL_TRAILING: [char; 6] = ['.', ',', ':', ';', '!', '?'];

fn word(char: char) -> bool {
    char == '_' || char.is_alphanumeric()
}

fn whitespace(char: char) -> bool {
    char.is_whitespace() || matches!(char, '\u{1c}'..='\u{1f}')
}

fn escapable(byte: u8) -> bool {
    matches!(
        byte,
        b'\\' | b'\x60' | b'*' | b'_' | b'[' | b']' | b'(' | b')' | b'!' | b'>' | b'#' | b'~'
    )
}

fn inline_start(char: char, tail: &str) -> bool {
    matches!(
        char,
        '\\' | '\x60' | '*' | '_' | '[' | '!' | '~' | '#' | '<'
    ) || matches!(char, 'h' | 'H') && http_scheme(tail).is_some()
}

fn capped_end(line: &str, at: usize, count: usize) -> usize {
    line[at..]
        .char_indices()
        .nth(count)
        .map_or(line.len(), |(offset, _)| at + offset)
}

fn http_scheme(value: &str) -> Option<usize> {
    if value
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        Some(8)
    } else if value
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        Some(7)
    } else {
        None
    }
}

fn destination(raw: &str) -> Option<(&str, bool)> {
    let value = raw.trim_matches([' ', '\t']);
    if value.is_empty()
        || value.chars().any(|ch| {
            whitespace(ch) || ch.is_control() || matches!(ch, '\\' | '<' | '>' | '"' | '\'')
        })
    {
        return None;
    }
    if value.starts_with('#') {
        return Some((value, false));
    }
    let scheme = http_scheme(value)?;
    let authority = value[scheme..].split(['/', '#', '?']).next()?;
    (!authority.is_empty()
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')))
    .then_some((value, true))
}

fn anchor(caption: String, target: Option<(&str, bool)>) -> String {
    let Some((uri, external)) = target else {
        return caption;
    };
    let rel = if external {
        r#" rel="nofollow noopener noreferrer""#
    } else {
        ""
    };
    format!(r#"<a href="{}"{rel}>{caption}</a>"#, escape(uri))
}

fn table_alignment(cell: &str) -> Option<&'static str> {
    let left = cell.starts_with(':');
    let core = cell.strip_prefix(':').unwrap_or(cell);
    let right = core.ends_with(':');
    let core = core.strip_suffix(':').unwrap_or(core);
    if core.len() < 3 || !core.bytes().all(|byte| byte == b'-') {
        return None;
    }
    Some(match (left, right) {
        (true, true) => "center",
        (true, false) => "left",
        (false, true) => "right",
        (false, false) => "",
    })
}

struct Renderer {
    prefix: Option<String>,
    locale: Locale,
    done: usize,
    total: usize,
    remaining: usize,
}

impl Renderer {
    fn new(prefix: Option<String>, locale: Locale) -> Self {
        Self {
            prefix,
            locale,
            done: 0,
            total: 0,
            remaining: MAX_WORK,
        }
    }

    fn spend(&mut self, amount: usize) -> Result<(), ()> {
        self.remaining = self.remaining.checked_sub(amount).ok_or(())?;
        Ok(())
    }

    fn table_row(&mut self, line: &str, require_pipe: bool) -> Result<Option<Vec<String>>, ()> {
        let text = line.trim_matches([' ', '\t']);
        if require_pipe && !text.contains('|') {
            return Ok(None);
        }
        self.spend(text.len())?;
        let (mut cells, mut cell) = (Vec::new(), String::new());
        let mut start = 0;
        let (mut escaped, mut has_pipe) = (false, false);
        for (at, byte) in text.bytes().enumerate() {
            if byte == b'|' {
                if escaped {
                    cell.push_str(&text[start..at - 1]);
                    cell.push('|');
                } else {
                    if at != 0 {
                        cell.push_str(&text[start..at]);
                        cells.push(cell.trim_matches([' ', '\t']).to_owned());
                        cell.clear();
                    }
                    has_pipe = true;
                }
                start = at + 1;
            }
            escaped = byte == b'\\' && !escaped;
        }
        if start < text.len() || !has_pipe || !cell.is_empty() {
            cell.push_str(&text[start..]);
            cells.push(cell.trim_matches([' ', '\t']).to_owned());
        }
        Ok((has_pipe || !require_pipe).then_some(cells))
    }

    fn table_cells(
        &mut self,
        out: &mut String,
        cells: &[String],
        alignment: &[&str],
        tag: &str,
    ) -> Result<(), ()> {
        // A short body row may expand to many empty cells under a wide header.
        self.spend(32 * alignment.len())?;
        let scope = if tag == "th" { r#" scope="col""# } else { "" };
        out.push_str("<tr>");
        for (index, direction) in alignment.iter().enumerate() {
            let _ = write!(out, "<{tag}{scope}");
            if !direction.is_empty() {
                let _ = write!(out, r#" class="align-{direction}""#);
            }
            out.push('>');
            if let Some(cell) = cells.get(index) {
                out.push_str(&self.render_inline(cell, 0, true)?);
            }
            let _ = write!(out, "</{tag}>");
        }
        out.push_str("</tr>");
        Ok(())
    }

    fn run(&mut self, line: &str, at: usize, symbol: u8, stop: usize) -> Result<usize, ()> {
        let count = line.as_bytes()[at..stop]
            .iter()
            .take_while(|&&b| b == symbol)
            .count();
        self.spend(count)?;
        Ok(count)
    }

    fn balanced<'a>(
        &mut self,
        line: &'a str,
        start: usize,
        opening: u8,
        closing: u8,
        limit: usize,
    ) -> Result<Option<(usize, &'a str)>, ()> {
        let (mut depth, mut at) = (1, start);
        let stop = capped_end(line, start, limit + 1);
        let bytes = line.as_bytes();
        while at < stop {
            let byte = bytes[at];
            self.spend(1)?;
            if byte == b'\\' && at + 1 < stop && escapable(bytes[at + 1]) {
                at += 2;
                continue;
            }
            if byte == closing {
                depth -= 1;
                if depth == 0 {
                    return Ok(Some((at + 1, &line[start..at])));
                }
            } else if byte == opening {
                depth += 1;
            }
            at += 1;
        }
        Ok(None)
    }

    fn paired<'a>(
        &mut self,
        line: &'a str,
        start: usize,
        symbol: u8,
        count: usize,
    ) -> Result<Option<(usize, &'a str)>, ()> {
        let stop = capped_end(line, start, 2048 + count);
        let mut at = start;
        while at < stop {
            let found = line.as_bytes()[at..stop].iter().position(|&b| b == symbol);
            let Some(found) = found.map(|offset| at + offset) else {
                self.spend(stop - at)?;
                break;
            };
            self.spend(found + 1 - at)?;
            let run = self.run(line, found, symbol, stop)?;
            at = found + run;
            if symbol == b'\x60' {
                if run == count {
                    return Ok(Some((at, &line[start..found])));
                }
            } else if run >= count
                && !(count == 1 && run == 2)
                && found > start
                && !line[..found].chars().next_back().is_some_and(whitespace)
            {
                let slashes = line.as_bytes()[start..found]
                    .iter()
                    .rev()
                    .take_while(|&&byte| byte == b'\\')
                    .count();
                self.spend(slashes)?;
                if slashes % 2 == 0 {
                    return Ok(Some((at, &line[start..at - count])));
                }
            }
        }
        Ok(None)
    }

    fn link(
        &mut self,
        line: &str,
        pos: usize,
        depth: usize,
        links: bool,
    ) -> Result<Option<(usize, String)>, ()> {
        let image = line[pos..].starts_with("![");
        if !line[pos..].starts_with('[') && !image {
            return Ok(None);
        }
        let Some((after, text)) =
            self.balanced(line, pos + if image { 2 } else { 1 }, b'[', b']', 192)?
        else {
            return Ok(None);
        };
        let (end, target) = if line[after..].starts_with('(') {
            let Some((end, raw)) = self.balanced(line, after + 1, b'(', b')', 2048)? else {
                return Ok(None);
            };
            (
                end,
                if links && !image {
                    destination(raw)
                } else {
                    None
                },
            )
        } else if line[after..].starts_with('[') {
            let Some((end, _)) = self.balanced(line, after + 1, b'[', b']', 192)? else {
                return Ok(None);
            };
            (end, None)
        } else {
            return Ok(None);
        };
        let caption = self.render_inline(text, depth + 1, false)?;
        Ok(Some((end, anchor(caption, target))))
    }

    fn autolink(&mut self, line: &str, begin: usize, links: bool) -> Result<(usize, String), ()> {
        let linkable = links
            && line[..begin].chars().next_back().is_none_or(|ch| {
                whitespace(ch) || matches!(ch, '(' | '[' | '{' | ',' | ';' | ':' | '"' | '\'')
            });
        let mut closers = Vec::new();
        let mut end = begin;
        for (count, (offset, ch)) in line[begin..].char_indices().enumerate() {
            if whitespace(ch) || ch.is_control() || matches!(ch, '<' | '>' | '"' | '\'' | '\x60') {
                break;
            }
            match ch {
                '(' => closers.push(')'),
                '[' => closers.push(']'),
                '{' => closers.push('}'),
                ')' | ']' | '}' if closers.pop() != Some(ch) => break,
                _ => {}
            }
            if count >= MAX_URL_CHARS {
                return Err(());
            }
            end = begin + offset + ch.len_utf8();
        }
        self.spend(end - begin)?;
        let raw = line[begin..end].trim_end_matches(URL_TRAILING);
        let target = if linkable { destination(raw) } else { None };
        let mut out = anchor(escape(raw), target);
        out.push_str(&escape(&line[begin + raw.len()..end]));
        Ok((end, out))
    }

    fn angle(
        &mut self,
        line: &str,
        begin: usize,
        links: bool,
    ) -> Result<Option<(usize, String)>, ()> {
        let stop = capped_end(line, begin + 1, MAX_URL_CHARS + 1);
        let close = line[begin + 1..stop]
            .find('>')
            .map(|offset| begin + 1 + offset);
        self.spend(close.map_or(stop, |at| at + 1) - begin)?;
        let Some(close) = close else {
            return Ok(None);
        };
        let raw = &line[begin + 1..close];
        let target =
            if links && http_scheme(raw).is_some() && raw == raw.trim_end_matches([' ', '\t']) {
                destination(raw)
            } else {
                None
            };
        let rendered = if target.is_some() {
            anchor(escape(raw), target)
        } else {
            escape(&line[begin..=close])
        };
        Ok(Some((close + 1, rendered)))
    }

    fn reference(&self, line: &str, at: usize) -> Option<(usize, String)> {
        let prefix = self.prefix.as_deref()?;
        if line[..at]
            .chars()
            .next_back()
            .is_some_and(|ch| !whitespace(ch) && !matches!(ch, '(' | '[' | '{' | ',' | ';'))
        {
            return None;
        }
        let tail = &line[at + 1..];
        if !matches!(tail.as_bytes().first(), Some(b'1'..=b'9')) {
            return None;
        }
        let length = tail.bytes().take_while(u8::is_ascii_digit).take(11).count();
        if length > 10
            || tail[length..]
                .chars()
                .next()
                .is_some_and(|ch| word(ch) || matches!(ch, '-' | '/' | '#'))
        {
            return None;
        }
        let number = &tail[..length];
        if number.parse::<u32>().ok()? > MAX_NUMBER {
            return None;
        }
        let explicit = line[..at]
            .chars()
            .next_back()
            .filter(|&ch| whitespace(ch))
            .and_then(|_| line[..at].split_whitespace().next_back())
            .and_then(|word| match word.to_lowercase().as_str() {
                "issue" | "задача" => Some("issues"),
                "closes" if prefix.ends_with("/pulls/") => Some("issues"),
                "pr" => Some("pulls"),
                _ => None,
            });
        let href = match explicit {
            Some(kind) => {
                let (repo, _) = prefix.trim_end_matches('/').rsplit_once('/')?;
                format!("{repo}/{kind}/{number}")
            }
            None => format!("{prefix}{number}"),
        };
        Some((
            at + 1 + length,
            format!(r#"<a class="comment-reference" href="{href}">#{number}</a>"#),
        ))
    }

    fn formatted(
        &mut self,
        line: &str,
        i: usize,
        depth: usize,
        links: bool,
    ) -> Result<(usize, String), ()> {
        let symbol = line.as_bytes()[i];
        let count = self.run(line, i, symbol, line.len())?;
        let start = i + count;
        let literal = || (start, line[i..start].to_owned());
        if symbol == b'\x60' {
            let Some((end, mut code)) = self.paired(line, start, symbol, count)? else {
                return Ok(literal());
            };
            if code.starts_with(' ') && code.ends_with(' ') && !code.trim_matches(' ').is_empty() {
                code = &code[1..code.len() - 1];
            }
            return Ok((end, format!("<code>{}</code>", escape(code))));
        }
        if (if symbol == b'~' {
            count != 2
        } else {
            count > 3
        }) || line[start..].chars().next().is_none_or(whitespace)
            || (symbol == b'_' && line[..i].chars().next_back().is_some_and(word))
        {
            return Ok(literal());
        }
        let Some((end, text)) = self.paired(line, start, symbol, count)? else {
            return Ok(literal());
        };
        if symbol == b'_' && line[end..].chars().next().is_some_and(word) {
            return Ok(literal());
        }
        let (open, close) = match (symbol, count) {
            (b'~', _) => ("<del>", "</del>"),
            (_, 1) => ("<em>", "</em>"),
            (_, 2) => ("<strong>", "</strong>"),
            _ => ("<strong><em>", "</em></strong>"),
        };
        let text = self.render_inline(text, depth + 1, links)?;
        Ok((end, format!("{open}{text}{close}")))
    }

    fn render_inline(&mut self, line: &str, depth: usize, links: bool) -> Result<String, ()> {
        if depth > MAX_INLINE_DEPTH {
            return Err(());
        }
        self.spend(line.len())?;
        let mut out = String::new();
        let mut i = 0;
        while i < line.len() {
            let tail = &line[i..];
            let parsed = match tail.as_bytes()[0] {
                b'\\' if tail.starts_with("\\<") => self
                    .angle(line, i + 1, false)?
                    .or_else(|| Some((i + 2, "&lt;".to_owned()))),
                b'\\' if tail.as_bytes().get(1).is_some_and(|&b| escapable(b)) => {
                    Some((i + 2, escape(&tail[1..2])))
                }
                b'\x60' | b'*' | b'_' | b'~' => Some(self.formatted(line, i, depth, links)?),
                b'[' | b'!' => self.link(line, i, depth, links)?,
                b'#' if links => self.reference(line, i),
                b'<' => self.angle(line, i, links)?,
                b'h' | b'H' if http_scheme(tail).is_some() => Some(self.autolink(line, i, links)?),
                _ => None,
            };
            let (end, text) = parsed.unwrap_or_else(|| {
                let end = tail
                    .char_indices()
                    .skip(1)
                    .find(|&(at, ch)| inline_start(ch, &tail[at..]))
                    .map_or(line.len(), |(offset, _)| i + offset);
                (end, escape(&line[i..end]))
            });
            out.push_str(&text);
            i = end;
        }
        Ok(out)
    }
}

impl MarkdownRenderer for Renderer {
    fn inline(&mut self, text: &str) -> Option<String> {
        self.render_inline(text, 0, true).ok()
    }

    fn task(&mut self, text: &str) -> Option<(bool, usize)> {
        let bytes = text.as_bytes();
        if !matches!(bytes, [b'[', b' ' | b'x' | b'X', b']', b' ' | b'\t', ..]) {
            return None;
        }
        let checked = bytes[1] != b' ';
        let offset = 3 + bytes[3..]
            .iter()
            .take_while(|&&byte| matches!(byte, b' ' | b'\t'))
            .count();
        self.done += usize::from(checked);
        self.total += 1;
        Some((checked, offset))
    }

    fn comments(&self) -> bool {
        true
    }

    fn alert(&self, marker: &str) -> Option<(&'static str, &'static str)> {
        match marker.trim_end_matches([' ', '\t']) {
            "[!NOTE]" => Some(("note", self.locale.text("wb.alert.note"))),
            "[!TIP]" => Some(("tip", self.locale.text("wb.alert.tip"))),
            "[!IMPORTANT]" => Some(("important", self.locale.text("wb.alert.important"))),
            "[!WARNING]" => Some(("warning", self.locale.text("wb.alert.warning"))),
            "[!CAUTION]" => Some(("caution", self.locale.text("wb.alert.caution"))),
            _ => None,
        }
    }

    fn table(&mut self, lines: &[&str], begin: usize) -> Result<Option<(String, usize)>, ()> {
        let Some(&next) = lines.get(begin + 1).filter(|line| code_indent(line) == 0) else {
            return Ok(None);
        };
        let Some(header) = self.table_row(lines[begin], true)? else {
            return Ok(None);
        };
        let Some(separator) = self.table_row(next, false)? else {
            return Ok(None);
        };
        if header.is_empty() || header.len() != separator.len() {
            return Ok(None);
        }
        let Some(alignment) = separator
            .iter()
            .map(|cell| table_alignment(cell))
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };

        let mut out = String::from(r#"<div class="comment-table" tabindex="0"><table><thead>"#);
        self.table_cells(&mut out, &header, &alignment, "th")?;
        out.push_str("</thead>");
        let mut i = begin + 2;
        while let Some(&line) = lines
            .get(i)
            .filter(|line| !starts(line) && code_indent(line) == 0)
        {
            let Some(cells) = self.table_row(line, true)? else {
                break;
            };
            if i == begin + 2 {
                out.push_str("<tbody>");
            }
            self.table_cells(&mut out, &cells, &alignment, "td")?;
            i += 1;
        }
        if i > begin + 2 {
            out.push_str("</tbody>");
        }
        out.push_str("</table></div>");
        Ok(Some((out, i)))
    }
}

fn fallback(text: &str) -> String {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    format!("<p>{}</p>", escape(&text).replace('\n', "<br>"))
}

pub(crate) fn render(text: &str, slug: Slug<'_>, kind: &str, locale: Locale) -> String {
    let prefix = matches!(kind, "issues" | "pulls" | "discussions")
        .then(|| format!("/r/{}/{kind}/", slug.as_str()));
    render_with(text, &mut Renderer::new(prefix, locale)).unwrap_or_else(|| fallback(text))
}

// A page shows up to 20 replies beside a complete review summary. Dense
// references and tables can expand a short reply into tens of KiB of HTML.
// Keep the full escaped source when the formatted version would crowd out
// the rest of the conversation, including links to later pages.
pub(crate) fn pull_reply(text: &str, slug: Slug<'_>, locale: Locale) -> String {
    pull_text(text, slug, locale, 10 * 1024)
}

pub(crate) fn pull_description(text: &str, slug: Slug<'_>, locale: Locale) -> String {
    pull_text(text, slug, locale, 40 * 1024)
}

fn pull_text(text: &str, slug: Slug<'_>, locale: Locale, limit: usize) -> String {
    let html = render(text, slug, "pulls", locale);
    if html.len() > limit {
        fallback(text)
    } else {
        html
    }
}

pub(crate) fn task_progress(text: &str) -> (usize, usize) {
    if !["[ ]", "[x]", "[X]"]
        .iter()
        .any(|marker| text.contains(marker))
    {
        return (0, 0);
    }
    // Render against the longest legal reference URL to ensure this count
    // remains valid even when rendering for the largest repository slug.
    let mut renderer = Renderer::new(Some(format!("/r/{}/discussions/", "x".repeat(63))), Locale::Ru);
    if render_with(text, &mut renderer).is_some() {
        (renderer.done, renderer.total)
    } else {
        (0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readme::{MAX_SOURCE_BYTES, render as render_readme};

    fn comment(text: &str, kind: &str) -> String {
        render(text, Slug::from_catalog("project-one").unwrap(), kind, Locale::En)
    }

    #[test]
    fn formats_plain_text_and_routes_local_references_by_kind() {
        let raw = "## Готово\n\nВетка feature-ветка, @агент. **жирный и *курсив***, ~~старое~~.\n<script>alert(1)</script> & #123\n\n> заметка #2";
        for kind in ["issues", "pulls", "discussions"] {
            let html = comment(raw, kind);
            assert!(html.contains("<h4>Готово</h4>"));
            assert!(html.contains("<strong>жирный и <em>курсив</em></strong>"));
            assert!(html.contains("<del>старое</del>"));
            assert!(html.contains("feature-ветка, @агент."));
            assert!(html.contains("<br>&lt;script&gt;alert(1)&lt;/script&gt; &amp;"));
            assert!(html.contains(&format!(r#"href="/r/project-one/{kind}/123">#123</a>"#)));
            assert!(html.contains(&format!(r#"href="/r/project-one/{kind}/2">#2</a>"#)));
            assert_eq!(html.matches("<a ").count(), 2);
        }
        assert!(comment("#14", "unknown").contains("<p>#14</p>"));
    }

    #[test]
    fn explicit_issue_and_pull_references_work_across_conversations() {
        let raw = "- [x] Issue #1 and PR #2. Задача #3\n- [ ] `Issue #4`\n\n<script>#5</script> and #6.";
        for kind in ["issues", "pulls", "discussions"] {
            let html = comment(raw, kind);
            assert!(html.contains(r#"class="task-checkbox checked""#));
            assert!(html.contains(r#"href="/r/project-one/issues/1""#));
            assert!(html.contains(r#"href="/r/project-one/pulls/2""#));
            assert!(html.contains(r#"href="/r/project-one/issues/3""#));
            assert!(html.contains("<code>Issue #4</code>"));
            assert!(html.contains("&lt;script&gt;#5&lt;/script&gt;"));
            assert!(html.contains(&format!(r#"href="/r/project-one/{kind}/6""#)));
            assert_eq!(html.matches("<a ").count(), 4);
        }
    }

    #[test]
    fn tasks_and_progress_use_the_same_nested_block_and_code_rules() {
        let raw = concat!(
            "- [x] Родитель #1\n",
            "  \x60\x60\x60text\n  - [x] in a fence #2\n  \x60\x60\x60\n",
            "    - [ ] Дочерняя \x60#3 [x]\x60\n\n",
            "9. [X] Продолжение\n10. [ ] Открыта\n\n",
            "        - [x] indented code #4\n\n",
            "> - [ ] В цитате #5\n",
        );
        let html = comment(raw, "issues");
        assert!(html.contains(r#"<ul class="task-list">"#));
        assert!(html.contains(r#"<ol start="9" class="task-list">"#));
        assert!(html.contains(
            r#"<li class="task-list-item"><span class="task-checkbox checked">☑</span> "#
        ));
        assert!(html.contains(r#"<span class="task-checkbox">☐</span>"#));
        assert!(html.contains("<code>- [x] in a fence #2</code>"));
        assert!(html.contains("<code>- [x] indented code #4</code>"));
        assert!(html.contains("<code>#3 [x]</code>"));
        assert_eq!(html.matches("<a ").count(), 2);
        assert!(html.contains(r#"href="/r/project-one/issues/1""#));
        assert!(html.contains(r#"href="/r/project-one/issues/5""#));
        assert_eq!(task_progress(raw), (2, 5));
        assert!(!html.contains("<input"));
        assert!(!html.contains("<form"));
    }

    #[test]
    fn only_safe_link_destinations_and_non_nested_anchors_are_emitted() {
        let raw = concat!(
            "[ok & safe](HTTPS://example.test/a_(b)?x=1&y=2) [local](#note)\n",
            "[outer [inner #3](https://hidden.test/)](https://visible.test/)\n",
            "[javascript](javAScript:alert(1)) [data](data:text/html,x) [file](file:///etc/hosts)\n",
            "[relative](docs/readme.md) [network](//example.test) [credential](https://u:p@some.test/)\n",
            "[backslash](https://a.test/\\foo) [broken](https://a.test/ x)\n",
            "![alt #7](https://evil.test/image) [ref #6][id]\n",
            "<svg onload='x'> <img src='http://attacker.test/' onerror='x'>\n",
            "\x60#10\x60 #11 \\#12 feature-#13 repo#14 #01 #0 #2147483648 #17word",
        );
        let html = comment(raw, "issues");
        assert_eq!(html.matches("<a ").count(), 4, "{html}");
        assert_eq!(html.matches("</a>").count(), 4);
        assert!(html.contains(r#"<a href="HTTPS://example.test/a_(b)?x=1&amp;y=2" rel="nofollow noopener noreferrer">ok &amp; safe</a>"#));
        assert!(html.contains(r#"<a href="https://visible.test/" rel="nofollow noopener noreferrer">outer inner #3</a>"#));
        assert!(html.contains(r##"<a href="#note">local</a>"##));
        assert!(html.contains(r#"<code>#10</code> <a class="comment-reference" href="/r/project-one/issues/11">#11</a>"#));
        assert!(html.contains("&lt;svg onload=&#x27;x&#x27;&gt;"));
        assert!(html.contains("alt #7"));
        assert!(html.contains("#12 feature-#13 repo#14 #01 #0 #2147483648 #17word"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<svg"));
        assert!(!html.contains("href=\"javascript"));
    }

    #[test]
    fn limits_fall_back_to_escaped_text_and_suppress_progress() {
        let prefix = "- [x] #12\r\n";
        let slug = "x".repeat(63);
        for raw in [
            format!("{prefix}<div>{}", "x".repeat(MAX_SOURCE_BYTES)),
            format!("{prefix}{}", "\n".repeat(2048)),
            format!("{prefix}{}", "#1 ".repeat(8000)),
            format!("{prefix}>>>>>> - [x] too deep"),
        ] {
            let html = render(&raw, Slug::from_catalog(&slug).unwrap(), "discussions", Locale::En);
            assert!(html.starts_with("<p>- [x] #12<br>"));
            assert!(!html.contains("<a "));
            assert!(!html.contains("<div>"));
            assert!(!html.contains("task-checkbox"));
            assert_eq!(task_progress(&raw), (0, 0));
        }
    }

    #[test]
    fn dense_replies_keep_all_text_without_expanding_each_link() {
        let name = "x".repeat(63);
        let slug = Slug::from_catalog(&name).unwrap();
        let raw = format!("**Start** <tag>\n{}end", "#1 ".repeat(310));
        assert!(render(&raw, slug, "pulls", Locale::En).len() > 30 * 1024);
        let page = pull_reply(&raw, slug, Locale::En);
        assert_eq!(page, fallback(&raw));
        assert_eq!(
            pull_description(&raw, slug, Locale::En),
            render(&raw, slug, "pulls", Locale::En)
        );
        let long = raw.repeat(2);
        assert_eq!(pull_description(&long, slug, Locale::En), fallback(&long));
        assert!(page.contains("&lt;tag&gt;<br>"));
        assert!(page.ends_with("end</p>"));
        let normal = pull_reply("**Start** #1", slug, Locale::En);
        assert!(normal.contains("<strong>Start</strong>"));
        assert!(normal.contains(&format!("href=\"/r/{name}/pulls/1\"")));
    }

    #[test]
    fn pasted_urls_respect_punctuation_and_remaining_inline_contexts() {
        let raw = concat!(
            "Docs https://example.com/doc?a=1&b=2. <https://example.com/doc#19> ",
            "(https://example.com/a_(b)#22), [http://example.test/a].\n\n",
            "\x60https://code.test/#9\x60 [label https://label.test/#8](#note) ",
            "![alt https://image.test/#7](https://img.test/x)\n\n",
            "\\<https://escaped.test/#6> \\https://escaped.test/#5 embedhttps://no.test/#4 ",
            "https://bad:user@host.test/#3 <https://bad:user@host.test/#2>\n\n",
            "\x60\x60\x60\nhttps://fenced.test/#1\n\x60\x60\x60",
        );
        let html = comment(raw, "issues");
        let links = html
            .split("href=\"")
            .skip(1)
            .map(|part| part.split('"').next().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            links,
            [
                "https://example.com/doc?a=1&amp;b=2",
                "https://example.com/doc#19",
                "https://example.com/a_(b)#22",
                "http://example.test/a",
                "#note",
            ]
        );
        assert!(html.contains("https://example.com/doc?a=1&amp;b=2</a>."));
        assert!(html.contains("https://example.com/a_(b)#22</a>),"));
        assert!(html.contains("&lt;https://escaped.test/#6&gt;"));
        assert!(html.contains("<code>https://code.test/#9</code>"));
        assert!(html.contains("<code>https://fenced.test/#1</code>"));
        assert!(html.contains("alt https://image.test/#7"));
        assert!(html.contains("label https://label.test/#8</a>"));
    }

    #[test]
    fn tables_use_bounded_safe_markup_and_preserve_escaped_pipes() {
        let raw = concat!(
            "| Тема | Состояние | Ссылка | Обычная |\n",
            "| :--- | :----: | ---: | --- |\n",
            "| \x60a\\|b\x60 | **готово** | https://example.test/(p)#5 | <script> |\n",
            "| one\\|two | #14 |\n",
            "| enough | c | d | e | surplus cell |\n\n",
            "A | B\n--- | ---:\nx | y\n\n- [x] #1",
        );
        let html = comment(raw, "issues");
        assert_eq!(
            html.matches(r#"<div class="comment-table" tabindex="0"><table>"#)
                .count(),
            2
        );
        assert!(html.contains(r#"<th scope="col" class="align-left">Тема</th>"#));
        assert!(html.contains(r#"<th scope="col" class="align-center">Состояние</th>"#));
        assert!(html.contains(r#"<th scope="col" class="align-right">Ссылка</th>"#));
        assert!(html.contains(r#"<th scope="col">Обычная</th>"#));
        assert!(html.contains(r#"<td class="align-left"><code>a|b</code></td>"#));
        assert!(html.contains(r#"<td class="align-left">one|two</td>"#));
        assert!(html.contains(r#"<td class="align-right"></td><td></td>"#));
        assert!(html.contains("<td>&lt;script&gt;</td>"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("surplus cell"));
        assert!(!html.contains("style="));
        let links = html
            .split("href=\"")
            .skip(1)
            .map(|part| part.split('"').next().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            links,
            [
                "https://example.test/(p)#5",
                "/r/project-one/issues/14",
                "/r/project-one/issues/1"
            ]
        );
        assert_eq!(task_progress(raw), (1, 1));
        assert!(!comment("a | b\n--- | --\nc | d", "issues").contains("<table>"));
        assert!(
            !comment("\x60\x60\x60\na | b\n--- | ---\n\x60\x60\x60", "issues").contains("<table>")
        );
    }

    #[test]
    fn wide_tables_fall_back_without_changing_readme() {
        let wide = format!(
            "- [x] #1\n\n|{}\n|{}\n{}",
            " h |".repeat(1400),
            " --- |".repeat(1400),
            "| data |\n".repeat(60)
        );
        assert!(comment(&wide, "issues").starts_with("<p>- [x] #1<br>"));
        assert_eq!(task_progress(&wide), (0, 0));
        let readme = render_readme(
            "https://example.test/a <https://example.test/b>\n\n| a |\n| --- |\n| b |",
        )
        .unwrap();
        assert!(!readme.contains("<a "));
        assert!(!readme.contains("<table>"));
    }

    #[test]
    fn alert_titles_are_fixed_and_readme_keeps_an_ordinary_quote() {
        for title in ["Note", "Tip", "Important", "Warning", "Caution"] {
            let marker = format!("[!{}]", title.to_ascii_uppercase());
            let source = format!("  > {marker} \t\n> Use **care** #8\n>\n> <script>x</script>");
            let class = title.to_ascii_lowercase();
            let opening = format!(
                r#"<div class="markdown-alert markdown-alert-{class}"><p class="markdown-alert-title">{title}</p>"#
            );
            for kind in ["issues", "pulls", "discussions"] {
                let html = comment(&source, kind);
                assert!(html.starts_with(&opening), "{html}");
                assert!(html.contains("<p>Use <strong>care</strong> "));
                assert!(html.contains(&format!(r#"href="/r/project-one/{kind}/8""#)));
                assert!(html.ends_with("<p>&lt;script&gt;x&lt;/script&gt;</p></div>"));
                assert!(!html.contains("<blockquote>"));
            }
            let readme = render_readme(&source).unwrap();
            assert!(readme.contains(&format!("<blockquote><p>{marker}")));
            assert!(!readme.contains("markdown-alert"));
        }
    }

    #[test]
    fn alerts_are_top_level_standalone_first_lines_and_leave_code_opaque() {
        for source in [
            "> [!NOTE]",
            "> [!NOTE]\n>  \n>",
            "> [!TIP] trailing\n> body",
            "> ordinary\n>\n> [!NOTE]\n> body",
            ">\n> [!NOTE]\n> body",
            "> > [!IMPORTANT]\n> > body",
            "- parent\n  > [!TIP]\n  > body",
            "> [!danger]\n> body",
            "> [!note]\n> body",
            ">     [!CAUTION]\n>     body",
        ] {
            let html = comment(source, "issues");
            assert!(!html.contains("markdown-alert"), "{source}: {html}");
            assert!(html.contains("<blockquote>"));
            assert!(html.contains("[!"));
        }

        let source = concat!(
            "\x60\x60\x60md\n> [!CAUTION]\n> literal\n\x60\x60\x60\n\n",
            "> [!WARNING]\n> \x60\x60\x60md\n> > [!TIP]\n> \x60\x60\x60\n>\n> First\n>\n> Second\n>\n",
            "> > [!IMPORTANT]\n> > nested\n\n> ordinary\n>\n> quote",
        );
        let html = comment(source, "issues");
        assert_eq!(html.matches(r#"<div class="markdown-alert "#).count(), 1);
        assert!(html.contains("<code>&gt; [!CAUTION]\n&gt; literal</code>"));
        assert!(html.contains("<code>&gt; [!TIP]</code></pre><p>First</p><p>Second</p>"));
        assert!(html.contains("<blockquote><p>[!IMPORTANT]<br>nested</p></blockquote></div>"));
        assert!(html.ends_with("<blockquote><p>ordinary</p><p>quote</p></blockquote>"));
    }

    #[test]
    fn alert_checklists_keep_order_and_exclude_fenced_markers_from_progress() {
        let source = concat!(
            "Начало\r\n\r\n> [!TIP]\r\n>\r\n",
            "> - [ ] пример α\r\n>   - [X] дочерний #2\r\n>\r\n",
            "> \x60\x60\x60\r\n> - [ ] code\r\n> \x60\x60\x60\r\n>\r\n",
            "> > [!NOTE]\r\n> >\r\n> > - [ ] чужой\r\n\r\n- [ ] после",
        );
        let html = comment(source, "issues");
        assert_eq!(task_progress(source), (1, 4));
        assert_eq!(html.matches(r#"class="task-list-item""#).count(), 4);
        let labels = ["пример α", "дочерний", "чужой", "после"];
        assert!(
            labels
                .windows(2)
                .all(|pair| html.find(pair[0]) < html.find(pair[1]))
        );
        assert!(html.contains("<code>- [ ] code</code>"));
        assert_eq!(html.matches(r#"<div class="markdown-alert "#).count(), 1);
    }

    #[test]
    fn readme_still_escapes_html_and_keeps_links_and_tasks_inert() {
        let raw = "- [x] #2 [link](https://example.test)\n\n<svg onload=fail>";
        assert_eq!(
            render_readme(raw).as_deref(),
            Some("<ul><li>[x] #2 link</li></ul><p>&lt;svg onload=fail&gt;</p>")
        );
    }
}
