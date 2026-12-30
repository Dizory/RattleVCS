// SPDX-License-Identifier: MIT
//! Git LFS locking API on the registered native LFS lane.
use super::{
    lfs_json::{self, Params, Value},
    Fail, Result,
};
use rv_owner_custody::lfs_locks::{self as catalog, Lock, Mutation, Page, Query};
use std::fmt::Write as _;

pub const CAP: usize = 8192;
const DEFAULT_PAGE: i64 = 100;
pub enum Operation<'a> {
    List(Option<&'a str>),
    Create,
    Verify,
    Unlock(&'a str),
}
impl<'a> Operation<'a> {
    pub fn from_request(method: &str, target: &'a str) -> Result<Self> {
        let (path, query) = target
            .split_once('?')
            .map_or((target, None), |(p, q)| (p, Some(q)));
        match (method, path, query) {
            ("GET", "locks", query) => Ok(Self::List(query)),
            ("POST", "locks", None) => Ok(Self::Create),
            ("POST", "locks/verify", None) => Ok(Self::Verify),
            ("POST", path, None) => {
                let id = path
                    .strip_prefix("locks/")
                    .and_then(|v| v.strip_suffix("/unlock"))
                    .ok_or(Fail(404))?;
                if !catalog::valid_id(id) {
                    return Err(Fail(404));
                }
                Ok(Self::Unlock(id))
            }
            (_, "locks" | "locks/verify", _) => Err(Fail(405)),
            _ => Err(Fail(404)),
        }
    }

    pub fn writes(&self) -> bool {
        matches!(self, Self::Create | Self::Unlock(_))
    }
}

fn field<'a>(params: &'a Params, name: &str) -> Option<&'a Value> {
    params
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn optional<'a>(params: &'a Params, name: &str) -> Result<Option<&'a str>> {
    match field(params, name) {
        None => Ok(None),
        Some(Value::Str(v)) => Ok(Some(v)),
        _ => Err(Fail(400)),
    }
}

fn with_fields(params: &Params, keys: &[&str]) -> Result<()> {
    if params.iter().any(|(key, _)| !keys.contains(&key.as_str())) {
        return Err(Fail(400));
    }
    if let Some(value) = field(params, "ref") {
        match value {
            Value::Obj(r) if r.len() == 1 && optional(r, "name")?.is_some_and(reference) => {}
            _ => return Err(Fail(400)),
        }
    }
    Ok(())
}
fn reference(v: &str) -> bool {
    v.len() <= 256 && !v.chars().any(|c| c.is_control() || c.is_whitespace())
}
fn decimal(v: &str) -> Result<i64> {
    let n = v.parse::<i64>().map_err(|_| Fail(400))?;
    if n < 0 || n.to_string() != v {
        return Err(Fail(400));
    }
    Ok(n)
}
fn limit(v: Option<&str>) -> Result<i64> {
    Ok(match v.filter(|v| !v.is_empty()) {
        None => DEFAULT_PAGE,
        Some(v) => decimal(v)?.max(1).min(catalog::LOCKS_PER_REPO),
    })
}
fn cursor(v: Option<&str>) -> Result<i64> {
    v.filter(|v| !v.is_empty())
        .map(decimal)
        .transpose()
        .map(|n| n.unwrap_or(0))
}

pub fn body(raw: &[u8]) -> Result<Params> {
    lfs_json::params(raw).ok_or(Fail(400))
}

pub fn create(params: &Params) -> Result<Mutation<'_>> {
    with_fields(params, &["path", "ref"])?;
    let path = optional(params, "path")?
        .filter(|v| catalog::valid_path(v))
        .ok_or(Fail(400))?;
    Ok(Mutation::Create(path))
}
pub fn unlock<'a>(id: &'a str, params: &Params) -> Result<Mutation<'a>> {
    with_fields(params, &["force", "ref"])?;
    let force = match field(params, "force") {
        None => false,
        Some(Value::Bool(v)) => *v,
        _ => return Err(Fail(400)),
    };
    Ok(Mutation::Unlock { id, force })
}
pub fn verify(params: &Params) -> Result<Query<'_>> {
    with_fields(params, &["cursor", "limit", "ref"])?;
    let size = match field(params, "limit") {
        None => None,
        Some(Value::Number(n)) => Some(n.as_str()),
        _ => return Err(Fail(400)),
    };
    Ok(Query {
        after: cursor(optional(params, "cursor")?)?,
        limit: limit(size)?,
        ..Default::default()
    })
}

fn decode(value: &str) -> Result<String> {
    let hex = |b| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut raw = value.bytes();
    let mut decoded = Vec::new();
    while let Some(b) = raw.next() {
        decoded.push(match b {
            b'+' => b' ',
            b'%' => {
                let a = raw.next().and_then(hex).ok_or(Fail(400))?;
                let b = raw.next().and_then(hex).ok_or(Fail(400))?;
                a * 16 + b
            }
            _ => b,
        });
    }
    String::from_utf8(decoded).map_err(|_| Fail(400))
}
#[derive(Default)]
pub struct Filters {
    path: String,
    id: String,
    after: i64,
    limit: i64,
}
impl Filters {
    pub fn parse(query: Option<&str>) -> Result<Self> {
        let mut fields = std::collections::BTreeMap::new();
        for pair in query
            .filter(|q| !q.is_empty())
            .into_iter()
            .flat_map(|q| q.split('&'))
        {
            let (key, value) = pair.split_once('=').ok_or(Fail(400))?;
            if !matches!(key, "path" | "id" | "cursor" | "limit" | "refspec")
                || fields.insert(key, decode(value)?).is_some()
            {
                return Err(Fail(400));
            }
        }
        let path = fields.remove("path").unwrap_or_default();
        let id = fields.remove("id").unwrap_or_default();
        if (!path.is_empty() && !catalog::valid_path(&path))
            || (!id.is_empty() && !catalog::valid_id(&id))
            || fields.get("refspec").is_some_and(|v| !reference(v))
        {
            return Err(Fail(400));
        }
        Ok(Self {
            path,
            id,
            after: cursor(fields.get("cursor").map(String::as_str))?,
            limit: limit(fields.get("limit").map(String::as_str))?,
        })
    }
    pub fn query(&self) -> Query<'_> {
        Query {
            path: &self.path,
            id: &self.id,
            after: self.after,
            limit: self.limit,
        }
    }
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0}'..='\u{1f}' => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}
fn lock(row: &Lock) -> String {
    format!(
        r#"{{"id":{},"path":{},"locked_at":{},"owner":{{"name":{}}}}}"#,
        quote(&row.id),
        quote(&row.path),
        quote(&row.timestamp),
        quote(&row.owner)
    )
}
pub fn receipt(row: &Lock) -> String {
    format!(r#"{{"lock":{}}}"#, lock(row))
}
pub fn response(page: Page, verifier: Option<&str>) -> String {
    let suffix = page
        .next_after
        .map_or_else(String::new, |n| format!(r#","next_cursor":"{n}""#));
    if let Some(user) = verifier {
        let (ours, theirs): (Vec<_>, Vec<_>) = page.locks.iter().partition(|row| row.owner == user);
        let array = |rows: Vec<&Lock>| rows.into_iter().map(lock).collect::<Vec<_>>().join(",");
        format!(
            r#"{{"ours":[{}],"theirs":[{}]{suffix}}}"#,
            array(ours),
            array(theirs)
        )
    } else {
        format!(
            r#"{{"locks":[{}]{suffix}}}"#,
            page.locks.iter().map(lock).collect::<Vec<_>>().join(",")
        )
    }
}
pub fn error(error: catalog::Error) -> Result<(u16, String)> {
    use catalog::Error::*;
    Err(match error {
        Unavailable => Fail(503),
        Invalid => Fail(400),
        Missing => Fail(404),
        Denied => Fail(403),
        Full => Fail(507),
        Conflict(row) => {
            return Ok((
                409,
                format!(r#"{{"message":"already locked","lock":{}}}"#, lock(&row)),
            ))
        }
    })
}
