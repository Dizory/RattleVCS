// SPDX-License-Identifier: MIT
//! Plain unified patches, including empty files, CRLF and missing final LF.
//! All entries are text and each hunk spans an entire bounded source file.
use super::*;

fn quoted(side: &str, path: &str) -> String {
    format!(
        "\"{side}/{}\"",
        path.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

fn lines(out: &mut String, prefix: char, contents: &str) {
    for line in contents.split_inclusive('\n') {
        out.push(prefix);
        out.push_str(line);
        if !line.ends_with('\n') {
            out.push_str("\n\\ No newline at end of file\n");
        }
    }
}

pub(super) fn export(tree: &SourceSnapshot, delta: &Overlay) -> Result<String> {
    let mut out = String::new();
    for (name, body) in delta {
        let old = original(tree, name);
        let before = old.map(text).transpose()?;
        let after = body.as_deref();
        if before == after || !valid(name) {
            return Err(Error::Conflict);
        }
        let a = quoted("a", name);
        let b = quoted("b", name);
        let _ = writeln!(out, "diff --git {a} {b}");
        if before.is_none() {
            out.push_str("new file mode 100644\n");
        } else if after.is_none() {
            let mode = if old.is_some_and(|f| f.executable) {
                "100755"
            } else {
                "100644"
            };
            let _ = writeln!(out, "deleted file mode {mode}");
        }
        let x = before.unwrap_or_default();
        let y = after.unwrap_or_default();
        if x.is_empty() && y.is_empty() {
            continue;
        }
        let left = if before.is_some() {
            a.as_str()
        } else {
            "/dev/null"
        };
        let right = if after.is_some() {
            b.as_str()
        } else {
            "/dev/null"
        };
        let span = |s: &str| {
            format!(
                "{},{}",
                u8::from(!s.is_empty()),
                s.split_inclusive('\n').count()
            )
        };
        let _ = writeln!(
            out,
            "--- {left}\n+++ {right}\n@@ -{} +{} @@",
            span(x),
            span(y)
        );
        lines(&mut out, '-', x);
        lines(&mut out, '+', y);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn represents_mixed_endings_executables_and_zero_length_additions() {
        let tree = SourceSnapshot {
            oid: "1".repeat(40),
            files: vec![SourceFile {
                name: "dir/x".into(),
                executable: true,
                bytes: b"line\r\nend".to_vec(),
            }],
        };
        let delta = Overlay::from([
            ("dir/x".into(), None),
            ("empty".into(), Some(String::new())),
        ]);
        let result = export(&tree, &delta).unwrap();
        assert!(result.contains("deleted file mode 100755\n"));
        assert!(result.contains("@@ -1,2 +0,0 @@\n-line\r\n-end\n\\ No newline at end of file\n"));
        assert!(result.ends_with("new file mode 100644\n"));
    }
}
