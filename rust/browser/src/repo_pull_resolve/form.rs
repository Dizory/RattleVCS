// SPDX-License-Identifier: MIT
//! Text is indexed by the owner's ordered conflict regions. The browser
//! never accepts file names, offsets, branch names or arbitrary blob IDs.
use super::*;
use rv_git::{ConflictFile, ResolutionChunk};
use rv_ui::pr::resolve::Choice;
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Action {
    Preview,
    Edit,
    Commit,
}

struct Selection {
    mode: String,
    text: String,
}

pub(super) struct Form {
    pub number: u32,
    pub revision: Option<u32>,
    pub action: Action,
    pub csrf: String,
    pub source: String,
    pub target: String,
    pub ancestor: String,
    pub tree: Option<String>,
    selections: Vec<Selection>,
    marked: usize,
}

fn oid(value: String) -> Option<String> {
    rv_git::hex_id(value.as_bytes()).then_some(value)
}

impl Form {
    pub fn parse(slug: &str, raw: &[u8]) -> Option<Self> {
        if raw.len() > 65536 {
            return None;
        }
        let mut fields = BTreeMap::new();
        for part in raw.split(|b| *b == b'&') {
            let at = part.iter().position(|b| *b == b'=')?;
            let key = std::str::from_utf8(&part[..at]).ok()?;
            // Nine fixed fields including revision, 24 choice/text pairs, eight files.
            if fields.len() >= 65 || key.is_empty() || key.len() > 18 {
                return None;
            }
            let limit = if key.starts_with("text_") { 32768 } else { 63 };
            let value = browser_issue::unquote(&part[at + 1..], limit)?;
            if fields.insert(key, value).is_some() {
                return None;
            }
        }
        let csrf = fields.remove("csrf")?;
        let number = u32::try_from(copy_lease::decimal(&fields.remove("id")?)?).ok()?;
        let revision = match fields.remove("revision") {
            Some(raw) => Some(repo_pull_versions::number(&raw)?),
            None => None,
        };
        if fields.remove("slug")? != slug
            || !(1..=i32::MAX as u32).contains(&number)
            || csrf.len() != 43
            || !csrf.bytes().all(alnum)
        {
            return None;
        }
        let action = match fields.remove("step")?.as_str() {
            "preview" => Action::Preview,
            "edit" => Action::Edit,
            "commit" => Action::Commit,
            _ => return None,
        };
        let source = oid(fields.remove("expected_source")?)?;
        let target = oid(fields.remove("expected_target")?)?;
        let ancestor = oid(fields.remove("expected_ancestor")?)?;
        let tree = if action == Action::Preview {
            None
        } else {
            Some(oid(fields.remove("expected_tree")?)?)
        };
        let mut selections = Vec::new();
        for n in 1..=24 {
            let Some(mode) = fields.remove(format!("choice_{n}").as_str()) else {
                break;
            };
            if !matches!(mode.as_str(), "source" | "target" | "both" | "manual") {
                return None;
            }
            // Native form submission expands a newline to CRLF. Keep all
            // whitespace and distinguish an empty edit from one blank line.
            let text = fields
                .remove(format!("text_{n}").as_str())?
                .replace("\r\n", "\n");
            if text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
            {
                return None;
            }
            selections.push(Selection { mode, text });
        }
        let mut marked = 0;
        for n in 1..=8 {
            let Some(value) = fields.remove(format!("done_{n}").as_str()) else {
                break;
            };
            if value != "1" {
                return None;
            }
            marked += 1;
        }
        if !fields.is_empty() || marked == 0 || selections.is_empty() {
            return None;
        }
        Some(Self {
            number,
            revision,
            action,
            csrf,
            source,
            target,
            ancestor,
            tree,
            selections,
            marked,
        })
    }

    pub fn choices(&self) -> Vec<Choice<'_>> {
        self.selections
            .iter()
            .map(|s| Choice {
                mode: &s.mode,
                text: &s.text,
            })
            .collect()
    }

    pub fn replacements(&self, files: &[ConflictFile]) -> Option<Vec<String>> {
        if files.len() != self.marked {
            return None;
        }
        let mut result = Vec::new();
        for file in files {
            for (index, chunk) in file.chunks.iter().enumerate() {
                let ResolutionChunk::Conflict { source, target } = chunk else {
                    continue;
                };
                let selection = self.selections.get(result.len())?;
                let mut value = match selection.mode.as_str() {
                    "source" => source.clone(),
                    "target" => target.clone(),
                    "both" => {
                        let mut text = source.clone();
                        if !text.is_empty() && !text.ends_with('\n') && !target.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(target);
                        text
                    }
                    "manual" => selection.text.clone(),
                    _ => return None,
                };
                if index + 1 < file.chunks.len() && !value.is_empty() && !value.ends_with('\n') {
                    value.push('\n');
                }
                result.push(value);
            }
        }
        (result.len() == self.selections.len()).then_some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fields() -> String {
        format!("slug=demo&id=3&csrf={}&expected_source={}&expected_target={}&expected_ancestor={}&step=preview&choice_1=manual&text_1=%0D%0A++%3C%26%3E+&done_1=1",
                "x".repeat(43), "1".repeat(40), "2".repeat(40), "3".repeat(40))
    }
    fn parse(s: &str) -> Option<Form> {
        Form::parse("demo", s.as_bytes())
    }
    fn file() -> ConflictFile {
        ConflictFile {
            path: "a".into(),
            chunks: vec![
                ResolutionChunk::Conflict {
                    source: "one".into(),
                    target: "two".into(),
                },
                ResolutionChunk::Common("tail".into()),
            ],
        }
    }

    #[test]
    fn versioned_confirmations_fit_all_files_and_blocks() {
        let raw = fields().replace("preview", "commit");
        let mut full = format!("{raw}&revision=31&expected_tree={}", "d".repeat(40));
        for n in 2..=24 {
            full.push_str(&format!("&choice_{n}=target&text_{n}="));
        }
        for n in 2..=8 {
            full.push_str(&format!("&done_{n}=1"));
        }
        assert_eq!(parse(&full).unwrap().revision, Some(31));
        for bad in ["0", "01", "33", "1&revision=1"] {
            assert!(parse(&full.replace("revision=31", &format!("revision={bad}"))).is_none());
        }
    }
    #[test]
    fn exact_choices_are_required_for_every_region_and_file() {
        let raw = fields();
        let data = parse(&raw).unwrap();
        assert_eq!(data.choices()[0].text, "\n  <&> ");
        assert_eq!(data.replacements(&[file()]).unwrap(), ["\n  <&> \n"]);
        assert!(data.replacements(&[file(), file()]).is_none());
        let extra = parse(&(raw.clone() + "&choice_2=target&text_2=")).unwrap();
        assert!(extra.replacements(&[file()]).is_none());
        for key in raw.split('&') {
            assert!(parse(&raw.replace(key, "")).is_none());
            assert!(parse(&format!("{raw}&{key}")).is_none());
        }
        for field in [
            "path=test.txt",
            "expected_tree=bad",
            "force=1",
            "choice_2=target",
            "done_3=1",
            "user=owner",
        ] {
            assert!(parse(&format!("{raw}&{field}")).is_none());
        }
        for (old, bad) in [
            ("id=3", "id=03"),
            ("id=3", "id=0"),
            ("id=3", "id=2147483648"),
            ("slug=demo", "slug=other"),
            ("manual", "mine"),
            ("manual", ""),
            ("text_1=", "text_1=%00"),
            ("text_1=", "text_1=%FF"),
            ("done_1=1", "done_1=0"),
            ("choice_1=", "choice_01="),
            ("preview", "commit"),
            ("preview", "edit"),
        ] {
            assert!(parse(&raw.replace(old, bad)).is_none());
        }
        for next in ["edit", "commit"] {
            assert!(parse(&format!(
                "{}&expected_tree={}",
                raw.replace("preview", next),
                "d".repeat(40)
            ))
            .is_some());
        }
    }
    #[test]
    fn keep_both_in_source_order_and_do_not_join_lines() {
        let raw = fields();
        let data = parse(&raw.replace("manual", "both")).unwrap();
        let mut sample = file();
        assert_eq!(
            data.replacements(&[sample.clone()]).unwrap(),
            ["one\ntwo\n"]
        );
        sample.chunks.pop();
        assert_eq!(data.replacements(&[sample]).unwrap(), ["one\ntwo"]);
        let empty = parse(&raw.replace("%0D%0A++%3C%26%3E+", "")).unwrap();
        assert_eq!(empty.replacements(&[file()]).unwrap(), [""]);
    }
}
