// SPDX-License-Identifier: MIT
//! Numbered file previews. The gutter has its own layer so a selection
//! across lines is still one uninterrupted copy of the source.
use crate::{escape, Locale};
use std::fmt::Write as _;

pub(super) const MAX_LINE_LINKS: usize = 4096;
// Leave room for chrome and history within the browser's 1 MiB page limit.
// The storage reader accepts at most 128 KiB of text.
const PREVIEW_BYTES: usize = 896 * 1024;
const _: () = assert!(128 * 1024 * 5 + MAX_LINE_LINKS * 63 + 512 <= PREVIEW_BYTES);

fn line_count(text: &str) -> usize {
    // Match HTML's treatment of CR and CRLF, including a final empty line.
    let bytes = text.as_bytes();
    let mut count = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' || (b == b'\r' && bytes.get(i + 1) != Some(&b'\n')) {
            count += 1;
        }
    }
    count + usize::from(!text.is_empty() && !text.ends_with(['\n', '\r']))
}

pub(super) fn grouped_bytes(digits: &str) -> String {
    let mut result = String::new();
    for (i, digit) in digits.bytes().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            result.push('\u{202f}');
        }
        result.push(digit as char);
    }
    result
}

pub(super) fn stats(locale: Locale, text: &str) -> String {
    let n = line_count(text);
    let key = match locale {
        Locale::Ru if !(11..=14).contains(&(n % 100)) => match n % 10 {
            1 => "code.lines_one",
            2..=4 => "code.lines_few",
            _ => "code.lines_other",
        },
        _ if n == 1 => "code.lines_one",
        _ => "code.lines_other",
    };
    escape(
        &locale
            .text(key)
            .replace("{count}", &n.to_string())
            .replace("{size}", &grouped_bytes(&text.len().to_string())),
    )
}

// Only for the text node inside <code>. Quotes are ordinary text here.
// Bounding the expansion to 5 bytes leaves room for all 4096 line links.
pub(super) fn code_text(text: &str) -> String {
    let mut body = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => body.push_str("&amp;"),
            '<' => body.push_str("&lt;"),
            '>' => body.push_str("&gt;"),
            _ => body.push(ch),
        }
    }
    body
}

pub(super) fn numbered(locale: Locale, text: &str) -> String {
    if text.is_empty() {
        return format!(
            r#"<p class="panel-note">{}</p>"#,
            locale.tr("code.file_empty")
        );
    }
    let body = code_text(text);
    let lines = line_count(text).min(MAX_LINE_LINKS);
    // Localized links use at most 96 bytes each in either locale. Dense
    // previews use the number itself as the link's accessible name (<=63 B).
    let compact = body.len() + lines * 96 + 512 > PREVIEW_BYTES;
    let mut html = format!(
        r#"<pre class="source numbered" tabindex="0" aria-label="{}"><span class="source-lines">"#,
        locale.tr("code.file_content"),
    );
    for n in 1..=lines {
        if compact {
            write!(
                html,
                r##"<span id="L{n}"><a href="#L{n}" tabindex="-1">{n}</a></span>"##
            )
            .unwrap();
            continue;
        }
        let label = locale.named("search.line", "{line}", &n.to_string());
        write!(
            html,
            r##"<span id="L{n}"><a href="#L{n}" tabindex="-1" aria-label="{label}"></a></span>"##
        )
        .unwrap();
    }
    html.push_str("</span><code>");
    html.push_str(&body);
    // Keep the last line break when copying a selection in Chromium.
    if text.ends_with(['\n', '\r']) {
        html.push_str(r#"<br aria-hidden="true">"#);
    }
    html.push_str("</code></pre>");
    html
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_endings_and_localized_file_sizes() {
        for (text, lines) in [
            ("", 0),
            ("\r", 1),
            ("\n", 1),
            ("a\r\n", 1),
            ("\n\n", 2),
            ("a\r\n\r\nb", 3),
            ("a\rb\nc", 3),
        ] {
            assert_eq!(line_count(text), lines);
        }
        assert_eq!(stats(Locale::Ru, "Ж\n"), "1 строка · 3 Б");
        assert_eq!(
            stats(Locale::En, &"a".repeat(1024)),
            "1 line · 1\u{202f}024 B"
        );
        for (n, word) in [
            (0, "строк"),
            (2, "строки"),
            (11, "строк"),
            (14, "строк"),
            (21, "строка"),
            (24, "строки"),
            (112, "строк"),
        ] {
            assert_eq!(
                stats(Locale::Ru, &"\n".repeat(n)),
                format!("{n} {word} · {n} Б")
            );
        }
    }

    #[test]
    fn links_are_bounded_without_truncating_the_source() {
        for ch in ["\n", "'", "&", "<"] {
            let text = "\n".repeat(4095) + &ch.repeat(128 * 1024 - 4095);
            for locale in [Locale::Ru, Locale::En] {
                let html = numbered(locale, &text);
                assert!(html.len() <= PREVIEW_BYTES);
                assert!(html.contains(&format!("<code>{}", code_text(&text))));
                assert!(html.contains(r#"id="L1""#));
                assert!(html.contains(r#"id="L4096""#));
                assert!(!html.contains(r#"id="L4097""#));
            }
        }
    }

    #[test]
    fn quotes_stay_text_and_cannot_end_the_code_element() {
        assert_eq!(
            code_text(r#"'"</code>&lt;>"#),
            r#"'"&lt;/code&gt;&amp;lt;&gt;"#
        );
    }
}
