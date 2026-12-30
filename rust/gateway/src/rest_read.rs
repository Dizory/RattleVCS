// SPDX-License-Identifier: MIT
//! REST adapters for the already authorized native reader operations.
use super::{encode, id, json, no_auth, obj, reader_socket::ReaderSocket, text, unavailable, value, Field, Reply, MAX};
use std::time::Instant;

pub const SCOPES: u16 = 1 | 2 | 32 | 128;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Request {
    tool: &'static str,
    verb: &'static str,
}

impl Request {
    pub fn from_path(path: &str, slug: &str) -> Option<Self> {
        let tail = path.strip_prefix("/repos/")?.strip_prefix(slug)?.strip_prefix("/api/v1")?;
        let (tool, verb) = match tail {
            "" => ("repo_info", "GET"),
            "/repo_info" => ("repo_info", "POST"),
            "/repo_branches" => ("repo_branches", "POST"),
            "/repo_browse" => ("repo_browse", "POST"),
            "/repo_search" => ("repo_search", "POST"),
            "/discussion_list" | "/discussions/list" => ("discussion_list", "POST"),
            "/discussion_get" | "/discussions/get" => ("discussion_get", "POST"),
            "/issue_list" => ("issue_list", "POST"),
            "/issue_get" => ("issue_get", "POST"),
            "/pr_list" => ("pr_list", "POST"),
            "/pr_get" => ("pr_get", "POST"),
            _ => return None,
        };
        Some(Self { tool, verb })
    }

    pub fn method(self) -> &'static str {
        self.verb
    }

    fn body(self, raw: &[u8]) -> Option<String> {
        let fields = if self.verb == "GET" && raw.is_empty() { Vec::new() } else { json::params(raw)? };
        let mut call = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{}","arguments":"#,
            self.tool,
        );
        encode(&Field::Object(fields), &mut call);
        call.push_str("}}");
        (call.len() <= MAX).then_some(call)
    }
}

pub fn decode_tool(reply: Reply) -> Option<Reply> {
    if reply.status != 200 {
        return match reply.status {
            401 => Some(no_auth()),
            503 => Some(unavailable()),
            _ => None,
        };
    }
    let envelope = json::response(&reply.body)?;
    if text(&envelope, "jsonrpc") != Some("2.0") || id(&envelope)?.as_str() != "1" {
        return None;
    }
    let result = obj(&envelope, "result")?;
    match value(result, "isError")? {
        Field::Bool(false) => {
            let Field::Object(_) = value(result, "structuredContent")? else { return None };
            let mut out = String::new();
            encode(value(result, "structuredContent")?, &mut out);
            Some(Reply::new(200, &out))
        }
        Field::Bool(true) => {
            let Field::Array(content) = value(result, "content")? else { return None };
            let [Field::Object(item)] = content.as_slice() else { return None };
            Some(match text(item, "text")? {
                "Repository service unavailable." => unavailable(),
                "Response too large; request a smaller page or subtree." => Reply::new(413, r#"{"error":"request a smaller page or subtree"}"#),
                _ => Reply::new(403, r#"{"error":"not permitted, invalid arguments or object unavailable"}"#),
            })
        }
        _ => None,
    }
}

pub fn invoke(reader: &ReaderSocket, request: Request, token: &str, raw: &[u8], until: Instant) -> Reply {
    let Some(call) = request.body(raw) else { return Reply::new(400, r#"{"error":"invalid JSON object"}"#) };
    reader.invoke_api(token, call.as_bytes(), until).and_then(decode_tool).unwrap_or_else(unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_exact_routes_and_plain_result() {
        let info = Request::from_path("/repos/shop/api/v1", "shop").unwrap();
        assert_eq!(info.method(), "GET");
        let call = info.body(b"").unwrap();
        assert!(json::params(call.as_bytes()).is_some());
        assert!(Request::from_path("/repos/shop/api/v1?x=y", "shop").is_none());
        assert!(Request::from_path("/repos/shop/api/v1/pr_comment", "shop").is_none());
        assert!(Request::from_path("/repos/shop/api/v1", "other").is_none());
        assert_eq!(Request::from_path("/repos/shop/api/v1/discussions/list", "shop").unwrap().method(), "POST");
        let r = decode_tool(Reply::new(200, r#"{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"number":4}}}"#)).unwrap();
        assert_eq!(r, Reply::new(200, r#"{"number":4}"#));
    }
}
