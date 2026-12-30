// SPDX-License-Identifier: MIT
//! Private working copies. Keep an immutable Git base and a bounded text
//! overlay per owner. The workspace never checks files out onto the server.
//! Builds consume exactly this in-memory tree, without a shell or network.
use super::*;
use rv_git::{checks, SourceFile, SourceSnapshot};
use std::time::{Duration, Instant};
mod patch;
mod view;
pub(super) use view::view;

const MAX_FILES: usize = 32;
const MAX_SPACES: i64 = 6;
const MAX_TEXT: usize = 128 * 1024;
type Overlay = BTreeMap<String, Option<String>>;

struct Environment {
    id: i64,
    name: String,
    branch: String,
    oid: String,
    version: i64,
    running: bool,
    source: String,
    manifest: String,
    script: String,
    result: String,
    log: String,
}

fn load(c: &Context, id: i64) -> Result<Environment> {
    let [name,branch,oid,version,running,source,manifest,script,result,log] = c.get(
        "SELECT name,branch,oid,version,running,source,manifest,script,result,log FROM ws.environments
        WHERE id=?1 AND slug=?2 AND owner=?3", &[N(id),T(c.slug),T(&c.actor.name)],1
    )?.pop().ok_or(Error::Missing)?;
    if !rv_git::hex_id(oid.as_bytes()) || !rv_git::valid_branch(branch.as_bytes()) {
        return Err(Error::Io);
    }
    Ok(Environment {
        id,
        name,
        branch,
        oid,
        version: number(&version)?,
        running: running == "1",
        source,
        manifest,
        script,
        result,
        log,
    })
}

impl Environment {
    fn path(&self, c: &Context) -> String {
        format!("{}?id={}", c.base(), self.id)
    }
    fn current(&self, c: &Context) -> bool {
        c.branches
            .iter()
            .any(|(b, o)| *b == self.branch && *o == self.oid)
    }
    fn files(&self, c: &Context) -> Result<SourceSnapshot> {
        if !self.running {
            return Err(Error::Conflict);
        }
        c.repo
            .ok_or(Error::Missing)?
            .snapshot(&self.branch, &self.oid, None)
            .map_err(archive::error)
    }
    fn changes(&self, c: &Context) -> Result<Overlay> {
        let mut delta = Overlay::new();
        for [path, removed, text] in c.get(
            "SELECT path,removed,body FROM ws.changes WHERE environment=?1 ORDER BY path",
            &[N(self.id)],
            MAX_FILES,
        )? {
            if !valid(&path) || !rv_git::editable_text(&text) || removed == "1" && !text.is_empty()
            {
                return Err(Error::Io);
            }
            delta.insert(path, (removed != "1").then_some(text));
        }
        Ok(delta)
    }
    fn form(&self, c: &Context, act: &'static str) -> String {
        format!(
            "{}{}{}",
            c.form(act),
            num_field("id", self.id),
            num_field("version", self.version)
        )
    }
    fn check(&self, f: &mut Fields) -> Result<()> {
        if self.version != f.id("version")? {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

fn valid(path: &str) -> bool {
    rv_git::valid_edit_path(path) && !path.contains(['\\', ':']) && path.trim() == path
}

fn text(file: &SourceFile) -> Result<&str> {
    std::str::from_utf8(&file.bytes)
        .ok()
        .filter(|s| rv_git::editable_text(s))
        .ok_or(Error::Invalid)
}

fn original<'a>(tree: &'a SourceSnapshot, path: &str) -> Option<&'a SourceFile> {
    tree.files.iter().find(|f| f.name == path)
}

fn overlay(mut tree: SourceSnapshot, delta: &Overlay) -> Result<SourceSnapshot> {
    for (name, update) in delta {
        if !valid(name) {
            return Err(Error::Invalid);
        }
        let found = tree.files.iter().position(|f| f.name == *name);
        if let Some(i) = found {
            text(&tree.files[i])?;
        }
        match (found, update) {
            (Some(i), Some(body)) => tree.files[i].bytes = body.as_bytes().to_vec(),
            (Some(i), None) => {
                tree.files.remove(i);
            }
            (None, Some(body)) => {
                let prefix = format!("{name}/");
                if tree.files.iter().any(|f| {
                    f.name.starts_with(&prefix)
                        || name
                            .strip_prefix(&f.name)
                            .is_some_and(|s| s.starts_with('/'))
                }) {
                    return Err(Error::Conflict);
                }
                tree.files.push(SourceFile {
                    name: name.clone(),
                    executable: false,
                    bytes: body.as_bytes().to_vec(),
                })
            }
            (None, None) => return Err(Error::Conflict),
        }
    }
    tree.files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(tree)
}

fn initialize(c: &Context, f: &mut Fields) -> Result<String> {
    let name = f.name("name", 64)?;
    let (branch, oid) = release::selection(c, f)?;
    c.repo
        .ok_or(Error::Missing)?
        .snapshot(&branch, &oid, None)
        .map_err(archive::error)?;
    let id = create(c, &name, &branch, &oid)?;
    Ok(format!("{}?id={id}", c.base()))
}

fn create(c: &Context, name: &str, branch: &str, oid: &str) -> Result<i64> {
    let args = [T(c.slug), T(&c.actor.name)];
    if c.n(
        "SELECT count(*) FROM ws.environments WHERE slug=?1 AND owner=?2",
        &args,
    )? >= MAX_SPACES
        || c.n("SELECT count(*) FROM ws.environments", &[])? >= 96
    {
        return Err(Error::Full);
    }
    if c.n(
        "SELECT count(*) FROM ws.environments WHERE slug=?1 AND owner=?2 AND name=?3",
        &[T(c.slug), T(&c.actor.name), T(name)],
    )? > 0
    {
        return Err(Error::Conflict);
    }
    c.change("INSERT INTO ws.environments(slug,owner,name,branch,oid,version,running,updated) VALUES(?1,?2,?3,?4,?5,1,1,?6)",
       &[T(c.slug),T(&c.actor.name),T(name),T(branch),T(oid),N(c.now)])?;
    c.n("SELECT last_insert_rowid()", &[])
}

// Called only for a recomputed edit of one existing file in a verified tree.
// Both records belong to the same guarded workspace transaction.
pub(super) fn from_update(
    c: &Context,
    name: &str,
    branch: &str,
    oid: &str,
    path: &str,
    body: &str,
) -> Result<String> {
    if !c.can_write() || !valid(path) || !rv_git::editable_text(body) || name.chars().count() > 64 {
        return Err(Error::Invalid);
    }
    let id = create(c, name, branch, oid)?;
    c.change(
        "INSERT INTO ws.changes(environment,path,removed,body) VALUES(?1,?2,0,?3)",
        &[N(id), T(path), T(body)],
    )?;
    Ok(format!(
        "/r/{}/environments?id={id}&file={}",
        c.slug,
        repo_editor::pct(path)
    ))
}

fn edit(c: &Context, space: &Environment, act: &str, f: &mut Fields) -> Result<String> {
    let path = f.take("path")?;
    if !valid(&path) {
        return Err(Error::Invalid);
    }
    let tree = space.files(c)?;
    let mut delta = space.changes(c)?;
    let file = original(&tree, &path);
    let initial = file.map(text).transpose()?;
    let before = delta.get(&path).map_or(initial, |b| b.as_deref());
    let mut next = None;
    let discard = match act {
        "restore" if delta.contains_key(&path) => true,
        "delete" if before.is_some() => initial.is_none(),
        "add" | "save" if (act == "add") == before.is_none() => {
            if act == "add"
                && (initial.is_some()
                    || delta.contains_key(&path)
                    || tree.files.iter().any(|f| {
                        f.name.starts_with(&format!("{path}/"))
                            || path.starts_with(&format!("{}/", f.name))
                    }))
            {
                return Err(Error::Conflict);
            }
            let mut body = f
                .take("contents")?
                .replace("\r\n", "\n")
                .replace('\r', "\n");
            if initial.is_some_and(|s| s.contains("\r\n")) {
                body = body.replace('\n', "\r\n")
            }
            if !rv_git::editable_text(&body) {
                return Err(Error::Invalid);
            }
            let same = Some(body.as_str()) == initial;
            next = Some(body);
            same
        }
        _ => return Err(Error::Conflict),
    };
    if discard {
        delta.remove(&path);
        c.exec(
            "DELETE FROM ws.changes WHERE environment=?1 AND path=?2",
            &[N(space.id), T(&path)],
        )?;
    } else {
        delta.insert(path.clone(), next.clone());
        if delta.len() > MAX_FILES
            || delta.values().flatten().map(String::len).sum::<usize>() > MAX_TEXT
        {
            return Err(Error::Full);
        }
        // Validate the effective tree, including file/directory collisions,
        // before storing a new path or hiding an existing one.
        overlay(tree, &delta)?;
        c.change(
            "INSERT INTO ws.changes(environment,path,removed,body) VALUES(?1,?2,?3,?4)
          ON CONFLICT(environment,path) DO UPDATE SET removed=excluded.removed,body=excluded.body",
            &[
                N(space.id),
                T(&path),
                N(next.is_none().into()),
                T(next.as_deref().unwrap_or("")),
            ],
        )?;
    }
    c.change("UPDATE ws.environments SET version=version+1,updated=?1,manifest='',result='',log='' WHERE id=?2 AND version=?3",
        &[N(c.now),N(space.id),N(space.version)])?;
    let home = space.path(c);
    Ok(if matches!(act, "save" | "add") {
        format!("{home}&file={}", repo_editor::pct(&path))
    } else {
        home
    })
}

pub(super) fn apply(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    if act == "create" {
        return initialize(c, f);
    }
    let space = load(c, f.id("id")?)?;
    space.check(f)?;
    let id = space.id;
    let v = space.version;
    match act {
        "stop" | "start" if (act == "stop") == space.running => {
            if act == "start" {
                c.repo
                    .ok_or(Error::Missing)?
                    .snapshot(&space.branch, &space.oid, None)
                    .map_err(archive::error)?;
            }
            c.change("UPDATE ws.environments SET running=?1,version=version+1,updated=?2 WHERE id=?3 AND version=?4",
                &[N((act=="start").into()),N(c.now),N(id),N(v)])?;
        }
        "remove" if !space.running => {
            c.change(
                "DELETE FROM ws.environments WHERE id=?1 AND version=?2 AND running=0",
                &[N(id), N(v)],
            )?;
            return Ok(c.base());
        }
        "add" | "save" | "delete" | "restore" if space.running => return edit(c, &space, act, f),
        "check" if space.running => {
            let script = f.take("script")?.replace("\r\n", "\n");
            let run = checks::parse(&script).ok_or(Error::Invalid)?;
            let tree = overlay(space.files(c)?, &space.changes(c)?)?;
            let report = run.run(&tree, Instant::now() + Duration::from_secs(3));
            c.change("UPDATE ws.environments SET script=?1,result=?2,log=?3,version=version+1,updated=?4 WHERE id=?5 AND version=?6",
              &[T(&script),T(report.status),T(&report.log),N(c.now),N(id),N(v)])?;
        }
        "build" if space.running => {
            let source = f.take("source")?;
            let tree = overlay(space.files(c)?, &space.changes(c)?)?;
            let digest = pages::preview(tree, &source)?;
            c.change("UPDATE ws.environments SET source=?1,manifest=?2,version=version+1,updated=?3 WHERE id=?4 AND version=?5",
              &[T(&source),T(&digest),N(c.now),N(id),N(v)])?;
        }
        "sync" if space.running => {
            let (branch, oid) = release::selection(c, f)?;
            if branch != space.branch || oid == space.oid {
                return Err(Error::Conflict);
            }
            let old = space.files(c)?;
            let new = c
                .repo
                .ok_or(Error::Missing)?
                .snapshot(&branch, &oid, None)
                .map_err(archive::error)?;
            let delta = space.changes(c)?;
            for name in delta.keys() {
                fn file(f: &SourceFile) -> (bool, &[u8]) {
                    (f.executable, f.bytes.as_slice())
                }
                if original(&old, name).map(file) != original(&new, name).map(file) {
                    return Err(Error::Conflict);
                }
            }
            overlay(new, &delta)?;
            c.change("UPDATE ws.environments SET oid=?1,version=version+1,updated=?2,manifest='',result='',log='' WHERE id=?3 AND version=?4",
                &[T(&oid),N(c.now),N(id),N(v)])?;
        }
        "remove" | "start" | "stop" | "save" | "add" | "delete" | "restore" | "sync" | "check"
        | "build" => return Err(Error::Conflict),
        _ => return Err(Error::Invalid),
    }
    Ok(space.path(c))
}

pub(super) fn download(c: &Context, q: &mut Fields) -> Result<archive::Export> {
    let id = q.id("download")?;
    let space = load(c, id)?;
    space.check(q)?;
    let tree = space.files(c)?;
    let delta = space.changes(c)?;
    match q.take("format")?.as_str() {
        "source" => Ok(archive::Export::Tree {
            id,
            files: overlay(tree, &delta)?,
        }),
        "patch" if !delta.is_empty() => Ok(archive::Export::Patch {
            id,
            bytes: patch::export(&tree, &delta)?.into_bytes(),
        }),
        "site" if !space.manifest.is_empty() => pages::artifact(
            id,
            &space.name,
            overlay(tree, &delta)?,
            &space.source,
            &space.manifest,
        ),
        _ => Err(Error::Missing),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overrides_are_private_and_retain_mode() {
        let tree = || SourceSnapshot {
            oid: "1".repeat(40),
            files: vec![
                SourceFile {
                    name: "a".into(),
                    executable: true,
                    bytes: b"hello\n".to_vec(),
                },
                SourceFile {
                    name: "notes/b".into(),
                    executable: false,
                    bytes: vec![],
                },
            ],
        };
        let delta = Overlay::from([
            ("a".into(), Some("new".into())),
            ("z".into(), Some(String::new())),
            ("notes/b".into(), None),
        ]);
        let result = overlay(tree(), &delta).unwrap();
        assert_eq!(result.files.len(), 2);
        assert!(result.files[0].executable);
        assert_eq!(result.files[0].bytes, b"new");
        for name in [
            "notes",
            "a/b",
            "a/.git/x",
            "../escape",
            "path:file",
            "/absolute",
        ] {
            assert!(overlay(tree(), &Overlay::from([(name.into(), Some("x".into()))])).is_err());
        }
    }
}
