// SPDX-License-Identifier: MIT
//! Discover literal version ranges without reserializing the file. Changing a
//! pin never expands a URL, runs package code, or consults a public registry.
use super::*;
use std::ops::Range;

pub(super) fn version(text: &str) -> Option<[u32; 3]> {
    let mut parts = text.split('.');
    let mut nums = [0; 3];
    for n in &mut nums {
        let s = parts.next()?;
        if s.is_empty()
            || (s.len() > 1 && s.starts_with('0'))
            || !s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        *n = s.parse().ok()?;
    }
    parts.next().is_none().then_some(nums)
}

pub(super) fn valid_name(tool: &str, name: &str) -> bool {
    fn part(s: &str, dotted: bool) -> bool {
        s.as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric())
            && s.as_bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-') || dotted && b == b'.'
            })
    }
    !name.is_empty()
        && name.len() <= 96
        && match tool {
            "cargo" => part(name, false),
            "pip" => part(name, true),
            "npm" => {
                !name.bytes().any(|b| b.is_ascii_uppercase())
                    && name
                        .strip_prefix('@')
                        .and_then(|v| v.split_once('/'))
                        .map_or_else(
                            || part(name, true),
                            |(scope, package)| part(scope, true) && part(package, true),
                        )
            }
            _ => false,
        }
}

pub(super) fn manifest(path: &str) -> Option<&'static str> {
    if !rv_git::valid_edit_path(path) || path.contains(['\\', ':']) || path.trim() != path {
        return None;
    }
    match path.rsplit('/').next()? {
        "Cargo.toml" => Some("cargo"),
        "requirements.txt" => Some("pip"),
        "package.json" => Some("npm"),
        _ => None,
    }
}

#[derive(Debug)]
pub(super) struct Pin<'a> {
    pub name: &'a str,
    pub current: &'a str,
    pub range: Range<usize>,
}

fn remember<'a>(out: &mut Vec<Pin<'a>>, tool: &str, body: &str, name: &'a str, value: &'a str) {
    if !valid_name(tool, name) || version(value).is_none() {
        return;
    }
    // Each slice was produced from this exact UTF-8 input.
    let at = value.as_ptr() as usize - body.as_ptr() as usize;
    out.push(Pin {
        name,
        current: value,
        range: at..at + value.len(),
    });
}

fn lines<'a>(tool: &str, body: &'a str) -> Vec<Pin<'a>> {
    let mut out = Vec::new();
    if tool == "cargo" && (body.contains("\"\"\"") || body.contains("'''")) {
        return out;
    }
    let mut section = tool == "pip";
    let mut continued = false;
    for raw in body.lines() {
        let line = raw.split_once('#').map_or(raw, |p| p.0).trim();
        if tool == "pip" {
            let ignore = continued || line.ends_with('\\');
            continued = line.ends_with('\\');
            if ignore {
                continue;
            }
        } else if line.starts_with('[') {
            section = matches!(
                line,
                "[dependencies]"
                    | "[dev-dependencies]"
                    | "[build-dependencies]"
                    | "[workspace.dependencies]"
            );
            continue;
        }
        if !section {
            continue;
        }
        if tool == "pip" {
            let Some((name, raw_value)) = line.split_once("==") else {
                continue;
            };
            remember(&mut out, tool, body, name.trim(), raw_value.trim())
        } else {
            let Some((name, raw_value)) = line.split_once('=') else {
                continue;
            };
            let text = raw_value.trim();
            let Some(quote @ ('"' | '\'')) = text.chars().next() else {
                continue;
            };
            let Some(value) = text[1..].strip_suffix(quote) else {
                continue;
            };
            remember(
                &mut out,
                tool,
                body,
                name.trim(),
                value.strip_prefix('=').unwrap_or(value),
            )
        }
    }
    out
}

// SQLite validates strict JSON, including nesting and escapes. Check duplicate
// keys before locating offsets in the original file so unrelated fields with
// identical values are never modified. Escaped keys and values are skipped.
fn npm<'a>(db: &Db, body: &'a str) -> Result<Vec<Pin<'a>>> {
    let mut out = Vec::new();
    if db.number(b"SELECT json_valid(?1)", &[T(body)]) != Some(1) {
        return Ok(out);
    }
    if db.number(b"SELECT EXISTS(SELECT 1 FROM json_tree(?1) WHERE typeof(key)='text' GROUP BY parent,key HAVING count(*)>1)", &[T(body)])!=Some(0){
        return Ok(out)
    }
    let bytes = body.as_bytes();
    let mut pos = 0;
    let mut depth = 0usize;
    let mut section = false;
    let mut key = "";
    while let Some(&b) = bytes.get(pos) {
        pos += 1;
        match b {
            b'{' | b'[' => {
                if depth == 1 {
                    section = b == b'{'
                        && matches!(
                            key,
                            "dependencies"
                                | "devDependencies"
                                | "optionalDependencies"
                                | "peerDependencies"
                        );
                }
                depth += 1;
                key = "";
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1).ok_or(Error::Invalid)?;
                if depth < 2 {
                    section = false
                }
                key = "";
            }
            b',' => key = "",
            b'"' => {
                let start = pos;
                while pos < bytes.len() && bytes[pos] != b'"' {
                    pos += if bytes[pos] == b'\\' { 2 } else { 1 };
                }
                let s = body.get(start..pos).ok_or(Error::Invalid)?;
                pos += 1;
                let s = if s.contains('\\') { "" } else { s };
                if body
                    .get(pos..)
                    .ok_or(Error::Invalid)?
                    .trim_start()
                    .starts_with(':')
                {
                    key = s;
                } else if depth == 2 && section {
                    remember(&mut out, "npm", body, key, s);
                    key = "";
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

pub(super) fn parse<'a>(db: &Db, tool: &str, body: &'a str) -> Result<Vec<Pin<'a>>> {
    if !rv_git::editable_text(body) {
        return Ok(vec![]);
    }
    match tool {
        "cargo" | "pip" => Ok(lines(tool, body)),
        "npm" => npm(db, body),
        _ => Err(Error::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_numeric_pins_are_changed_and_surrounding_bytes_stay_intact() {
        for value in [
            "1.0",
            "1.01.2",
            "v1.0.0",
            "^0.1.0",
            "1.0.0-beta",
            "1.0.0+build",
            "1.0.0.1",
            "1.0.4294967296",
        ] {
            assert!(version(value).is_none())
        }
        assert!(version("1.11.0") > version("1.9.9"));
        let db = store::test_db();
        for (tool,body,name) in [
            ("cargo","[package]\nversion=\"1.0.0\"\n[dependencies]\nparser = \"=1.0.0\" # 1.0.0\nopt = { version = \"2.0.0\" }\n[lib]\nname=\"1.0.0\"\n","parser"),
            ("pip","# sample\r\nlib-test == 1.0.0  # 1.0.0\r\nOther==1.0.0; python_version < '3'\r\nmore>=1.2.3\r\n","lib-test"),
            ("npm",r#"{"name":"привет","version":"1.0.0","x":{"dependencies":{"a":"1.0.0"}},"scripts":{"demo":"1.0.0"},"dependencies":{"@dev/parser":"1.0.0","a":"^1.0.0","b":"file:../dir"},"extra":"\"1.0.0\""}"#,"@dev/parser"),
        ]{
            let pins=parse(&db,tool,body).unwrap();
            assert_eq!(pins.len(),1,"{tool}");
            let pin=&pins[0];
            assert_eq!(pin.name,name);
            let mut s=body.to_owned();
            assert_eq!(&s[pin.range.clone()],"1.0.0");
            s.replace_range(pin.range.clone(),"1.1.0");
            assert!(s.split_once(name).unwrap().1.contains("1.1.0"));
            assert_eq!(s.replace("1.1.0","1.0.0"),body);
        }
        for bad in [
            r#"{"dependencies":{"dep":"1.2.3","dep":"1.2.4"}}"#,
            r#"{"dependencies":{"dep":"1.2.3""#,
            r#"{"dependencies":{"d\u0065p":"1.2.3"}}"#,
        ] {
            assert!(npm(&db, bad).unwrap().is_empty())
        }
    }
}
