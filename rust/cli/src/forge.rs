// SPDX-License-Identifier: MIT
//! CLI for the authenticated remote Forge. A scoped bearer is read from stdin.
mod https;
mod import;

use super::{as_str, invalid};
use rv_mcp_gateway::{api_bearer, bearer, rest_read::decode_tool, rest_write::Receipt, Reply};
use std::{ffi::OsString, io::{self, Read, Write}, path::Path, process::ExitCode};

const HELP: &str = "Usage: rv forge [--ca FILE] https://HOST[:PORT] REPO COMMAND
       rv forge check-import COMMIT_OID < source.pack

check-import reads a complete, single-tip Git PACK v2 from stdin. It verifies
the graph against the ordinary initial push profile locally, without credentials,
network access or a checkout. It writes the resulting size report as JSON.

Read one Forge bearer from stdin and write the result as JSON.
Required scopes for API credentials:
  repo.read:  repo, branches, browse [BRANCH [PATH [SECTION]]], search BRANCH TIP QUERY
  issue.read: issues, issue NUMBER
  issue.write: open-issue TITLE [BODY], comment-issue NUMBER BODY, close-issue NUMBER, reopen-issue NUMBER
  pr.read: pulls, pull NUMBER
  pr.write: open-pull SOURCE SOURCE_OID TARGET TARGET_OID TITLE [BODY],
            review-pull NUMBER SOURCE_OID TARGET_OID SEEN VERDICT [BODY],
            review-comment NUMBER BODY, close-pull NUMBER
  wake.consume (with event read enabled): events [AFTER]
open-pull also accepts an MCP credential with pr.write.
For review-pull, use the pull request's current comment_count for SEEN.
VERDICT may be comment, approve, changes, or withdraw.

Use the system CA store or select a specific trusted CA file with --ca.";

fn quoted(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c <= '\u{1f}' => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn number(value: &str) -> Option<i32> {
    value.parse::<i32>().ok().filter(|n| *n > 0 && n.to_string() == value)
}

fn object(fields: &[(&str, &str)]) -> String {
    let pairs = fields.iter().map(|(key, value)| format!("\"{key}\":{}", quoted(value))).collect::<Vec<_>>();
    format!("{{{}}}", pairs.join(","))
}

struct Operation {
    path: String,
    body: Option<String>,
    mcp_path: Option<String>,
    receipt: Option<Receipt>,
}

impl Operation {
    fn parse(repo: &str, args: &[&str]) -> Option<Self> {
        let base = format!("/repos/{repo}/api/v1");
        let (endpoint, body, receipt) = match args {
            ["repo"] => return Some(Self { path: base, body: None, mcp_path: None, receipt: None }),
            ["events"] => return Some(Self { path: format!("{base}/events"), body: None, mcp_path: None, receipt: None }),
            ["events", after] => {
                let n = after.parse::<i64>().ok().filter(|n| *n >= 0 && n.to_string() == *after)?;
                return Some(Self { path: format!("{base}/events?after={n}"), body: None, mcp_path: None, receipt: None });
            }
            ["branches"] => ("repo_branches", "{}".into(), None),
            ["browse", rest @ ..] if rest.len() <= 3 => {
                let keys = ["branch", "path", "section"];
                ("repo_browse", object(&keys.into_iter().zip(rest.iter().copied()).collect::<Vec<_>>()), None)
            }
            ["search", branch, tip, query] => ("repo_search", object(&[("branch", branch), ("expected_tip", tip), ("query", query)]), None),
            ["issues"] => ("issue_list", "{}".into(), None),
            ["pulls"] => ("pr_list", "{}".into(), None),
            ["issue", n] => ("issue_get", format!(r#"{{"number":{}}}"#, number(n)?), None),
            ["pull", n] => ("pr_get", format!(r#"{{"number":{}}}"#, number(n)?), None),
            ["open-issue", title, rest @ ..] if rest.len() <= 1 => {
                ("issue_create", object(&[("title", title), ("body", rest.first().copied().unwrap_or(""))]),
                 Some(Receipt::Issue { number: None, open: true }))
            }
            ["comment-issue", n, body] => {
                let issue = number(n)?;
                ("issue_comment", format!(r#"{{"number":{issue},"body":{}}}"#, quoted(body)),
                 Some(Receipt::IssueComment { issue }))
            }
            [verb @ ("close-issue" | "reopen-issue"), n] => {
                let issue = number(n)?;
                let open = *verb == "reopen-issue";
                let endpoint = if open { "issue_reopen" } else { "issue_close" };
                (endpoint, format!(r#"{{"number":{issue}}}"#), Some(Receipt::Issue { number: Some(issue), open }))
            }
            ["review-comment", n, body] => {
                let pull = number(n)?;
                ("pr_comment", format!(r#"{{"number":{pull},"body":{}}}"#, quoted(body)),
                 Some(Receipt::PullComment { pull }))
            }
            ["review-pull", n, from, base, seen, verdict, rest @ ..] if rest.len() <= 1 => {
                let pull = number(n)?;
                let count = seen.parse::<u32>().ok().filter(|n| *n <= 128 && n.to_string() == *seen)?;
                if !matches!(*verdict, "comment" | "approve" | "changes" | "withdraw") {
                    return None;
                }
                let body = rest.first().copied().unwrap_or("");
                let args = format!(
                    r#"{{"number":{pull},"expected_source":{},"expected_target":{},"seen":{count},"verdict":{},"body":{}}}"#,
                    quoted(from), quoted(base), quoted(verdict), quoted(body),
                );
                let receipt = Receipt::PullReview {
                    pull, from: (*from).into(), base: (*base).into(), verdict: (*verdict).into(),
                };
                ("pr_review", args, Some(receipt))
            }
            ["close-pull", n] => {
                let pull = number(n)?;
                ("pr_close", format!(r#"{{"number":{pull}}}"#), Some(Receipt::PullClose { pull }))
            }
            ["open-pull", source, source_oid, target, target_oid, title, rest @ ..] if rest.len() <= 1 => {
                let fields = object(&[
                    ("source", source), ("expected_source", source_oid), ("target", target),
                    ("expected_target", target_oid), ("title", title), ("body", rest.first().copied().unwrap_or("")),
                ]);
                let receipt = Receipt::PullOpen {
                    source: (*source).into(), source_oid: (*source_oid).into(),
                    target: (*target).into(), target_oid: (*target_oid).into(),
                };
                return Some(Self {
                    path: format!("{base}/pr_open"), body: Some(fields),
                    mcp_path: Some(format!("/repos/{repo}/mcp")), receipt: Some(receipt),
                });
            }
            _ => return None,
        };
        Some(Self { path: format!("{base}/{endpoint}"), body: Some(body), mcp_path: None, receipt })
    }

    fn wire(&self, authority: &str, bearer: &str, mcp: bool) -> Vec<u8> {
        let method = if self.body.is_some() { "POST" } else { "GET" };
        let path = self.mcp_path.as_deref().filter(|_| mcp).unwrap_or(&self.path);
        let mut wire = format!(
            "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n",
        ).into_bytes();
        if mcp {
            wire.extend_from_slice(b"Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\n");
        } else {
            wire.extend_from_slice(b"Accept: application/json\r\n");
        }
        if let Some(body) = &self.body {
            let rpc;
            let body = if mcp {
                rpc = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"pr_open","arguments":{body}}}}}"#);
                &rpc
            } else {
                body
            };
            wire.extend_from_slice(format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes());
            wire.extend_from_slice(body.as_bytes());
        } else {
            wire.extend_from_slice(b"\r\n");
        }
        wire
    }
}

pub(super) fn run(args: &[OsString]) -> io::Result<ExitCode> {
    if args.is_empty() || args == [OsString::from("--help")] {
        println!("{HELP}");
        return Ok(ExitCode::SUCCESS);
    }
    let values = args.iter().map(|arg| as_str(arg)).collect::<io::Result<Vec<_>>>()?;
    if let ["check-import", tip] = values.as_slice() {
        return import::run(tip);
    }
    let (ca, positionals) = match values.as_slice() {
        ["--ca", file, rest @ ..] => (Some(Path::new(file)), rest),
        rest => (None, rest),
    };
    let [base, repo, commands @ ..] = positionals else { return Err(invalid("Expected HTTPS origin, repository and command")); };
    let origin = https::Origin::parse(base).ok_or_else(|| invalid("Expected an HTTPS origin with a DNS name"))?;
    if !rv_mcp_gateway::route(&format!("/repos/{repo}/mcp"), repo) {
        return Err(invalid("Invalid repository name"));
    }
    let op = Operation::parse(repo, commands).ok_or_else(|| invalid("Unknown Forge command or invalid arguments. See rv forge --help"))?;
    if op.body.as_ref().is_some_and(|body| body.len() > 32000) {
        return Err(invalid("Forge request too large"));
    }
    let mut raw = Vec::new();
    io::stdin().take(55).read_to_end(&mut raw)?;
    let token = std::str::from_utf8(&raw).ok().map(|value| {
        value.strip_suffix("\r\n").or_else(|| value.strip_suffix('\n')).unwrap_or(value)
    });
    let mcp = token.is_some_and(bearer) && op.mcp_path.is_some();
    let token = token.filter(|token| mcp || api_bearer(token));
    let wire = token.map(|token| op.wire(origin.authority, token, mcp));
    raw.fill(0);
    let mut wire = wire.ok_or_else(|| invalid("Expected one scoped Forge bearer on stdin"))?;
    let (status, body) = https::exchange(&origin, ca, &mut wire)?;
    if status != 200 { return Err(io::Error::other(format!("Forge returned HTTP {status}"))); }
    let body = if mcp {
        let reply = decode_tool(Reply { status, body }).ok_or_else(|| invalid("Invalid MCP result"))?;
        if reply.status != 200 { return Err(io::Error::other(format!("Forge refused the MCP operation ({})", reply.status))); }
        reply.body
    } else {
        body
    };
    if !mcp && op.receipt.as_ref().is_some_and(|receipt| !receipt.validates(repo, &body)) {
        return Err(invalid("Unexpected Forge write result. Read the current object before retrying"));
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&body)?;
    stdout.write_all(b"\n")?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_remote_command_bodies() {
        let op = Operation::parse("shop", &["comment-issue", "1", "safe \"quoted\"\nbody"]).unwrap();
        assert_eq!(op.body.as_deref(), Some(r#"{"number":1,"body":"safe \"quoted\"\u000abody"}"#));
        assert!(Operation::parse("shop", &["issue", "01"]).is_none());
        assert_eq!(Operation::parse("shop", &["events", "12"]).unwrap().path, "/repos/shop/api/v1/events?after=12");
    }

    #[test]
    fn pull_open_wire_uses_the_presented_audience_only() {
        let op = Operation::parse("shop", &["open-pull", "work", &"1".repeat(40),
            "main", &"2".repeat(40), "Title"]).unwrap();
        let api = String::from_utf8(op.wire("example.invalid", "synthetic", false)).unwrap();
        assert!(api.starts_with("POST /repos/shop/api/v1/pr_open HTTP/1.1\r\n"));
        assert!(!api.contains("jsonrpc"));
        let mcp = String::from_utf8(op.wire("example.invalid", "synthetic", true)).unwrap();
        assert!(mcp.starts_with("POST /repos/shop/mcp HTTP/1.1\r\n"));
        assert!(mcp.contains(r#""name":"pr_open","arguments":{"source":"work""#));
    }
}
