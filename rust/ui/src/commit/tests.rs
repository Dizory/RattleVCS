// SPDX-License-Identifier: MIT
use super::*;

#[test]
fn preference_forms_fit_the_request_and_encoded_body_limits() {
    assert!(can_return(&"x".repeat(MAX_RETURN_TO)));
    assert!(!can_return(&"x".repeat(MAX_RETURN_TO + 1)));
    assert!(!can_return(&"+".repeat(2800)));
    assert!(can_return(&"%20".repeat(1200)));
}

fn review(l: Locale, before: &str, after: &str, line: &str, layout: Option<Layout>) -> Preview {
    let notes = pr::Annotations {
        selected: Some(pr::Line::parse(line).unwrap()),
        ..Default::default()
    };
    Preview::preview(l, before, after, None, Some((&notes, 1)), layout)
}

#[test]
fn one_thread_below_the_pair_with_context_and_independent_numbering() {
    let old = "width = 80\n2\n3\n4\n<&>\n6\n7\n8\n9\n10\n11\nheight = 40";
    let new = "width = 82\nradius = 4\n2\n3\n4\n<&>\n6\n7\n8\n9\n10\n11\nheight = 45\n";
    for locale in [Locale::Ru, Locale::En] {
        for side in ["L12", "R13"] {
            let query = format!("file=1&line={side}");
            let view = review(locale, old, new, &query, Some(Layout::Split));
            assert_eq!(view.layout, Layout::Split);
            assert_eq!(view.counts, Some((3, 2)));
            assert_eq!(view.html.matches(r#"aria-current="true""#).count(), 1);
            assert!(
                view.html
                    .contains(&format!(r#"id="{side}" aria-current="true""#))
            );
            assert_eq!(view.html.matches(" &lt;&amp;&gt;").count(), 2);
            assert_eq!(view.html.matches("review-eof").count(), 1);
            assert_eq!(view.html.matches("review-context").count(), 1);
            assert!(view.html.contains(r##"href="#hunk-2""##));
            assert_eq!(view.line_end, Some(view.html.len()));
            let left = view
                .html
                .rsplit_once(r#"<div class="review-pair">"#)
                .unwrap()
                .1;
            assert!(left.contains(r#"id="L12""#) && left.contains(r#"id="R13""#));
            assert!(left.contains("height = 4<mark>0</mark>"));
            assert!(left.contains("height = 4<mark>5</mark>"));
            let unified = review(locale, old, new, &query, Some(Layout::Unified));
            assert_eq!(unified.counts, view.counts);
            assert!(unified.html[..unified.line_end.unwrap()].contains(&format!(r#"id="{side}""#)));
            assert_eq!(unified.html.matches(" &lt;&amp;&gt;").count(), 1);
            assert_eq!(unified.html.matches("<mark>").count(), 4);
        }
    }
}

#[test]
fn context_is_bounded_and_never_opens_comment_targets() {
    let extra: String = (1..=250).map(|i| format!("start {i}\n")).collect();
    let old = format!("{extra}before\n{extra}");
    let new = format!("{extra}after\n{extra}");
    for layout in [Layout::Unified, Layout::Split] {
        let view = review(Locale::Ru, &old, &new, "file=1&line=R251", Some(layout));
        let end = view.line_end.unwrap();
        assert_eq!(view.html.matches("review-context").count(), 2);
        assert_eq!(view.html.matches("review-skipped").count(), 2);
        assert_eq!(view.html.matches(r#"href="?file="#).count(), 2);
        assert!(view.html[..end].contains(r#"id="R251""#));
        assert!(view.html[end..].contains("start 19"));
        assert!(!view.html.contains("start 111"));
        assert!(
            review(Locale::Ru, &old, &new, "file=1&line=R249", Some(layout))
                .line_end
                .is_none()
        );
    }
}

#[test]
fn large_split_falls_back_without_removing_a_citable_line() {
    let shared = "&".repeat(55_000);
    let old = format!("{shared}\nold\n");
    let new = format!("{shared}\nnew\n");
    let line = "file=1&line=R2";
    let original = review(Locale::En, &old, &new, line, None);
    let requested = review(Locale::En, &old, &new, line, Some(Layout::Split));
    assert_eq!(requested.layout, Layout::Unified);
    assert!(!requested.limited);
    assert!(requested.line_end.is_some());
    assert_eq!(original.html, requested.html);
    assert_eq!(requested.line_end, original.line_end);
    let mut bar = String::new();
    requested.controls(
        Locale::En,
        Controls {
            layout: Layout::Split,
            token: Csrf::from_session(&"A".repeat(43)).unwrap(),
            return_to: "/r/demo/pulls/42/files?file=1&line=R2",
        },
        &mut bar,
    );
    assert!(bar.contains("review-fallback") && !bar.contains("checkbox\" checked"));
}

#[test]
fn split_does_not_change_raw_code_or_activate_html() {
    let old = "let x = \"<&old>\";\t🚲\r\n";
    let new = "let x = \"<&new>\";\t🚙\r\n";
    for mode in [Layout::Unified, Layout::Split] {
        let view = review(Locale::En, old, new, "file=1&line=L1", Some(mode));
        assert!(!view.html.contains("<&"));
        let plain = view.html.replace("<mark>", "").replace("</mark>", "");
        assert!(plain.contains("-let x = \"&lt;&amp;old&gt;\";\t🚲␍"));
        assert!(plain.contains("+let x = \"&lt;&amp;new&gt;\";\t🚙␍"));
        assert!(view.html.contains("<mark>🚙</mark>"));
        assert!(view.html.contains("<mark>new</mark>"));
    }
}
