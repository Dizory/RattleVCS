// SPDX-License-Identifier: MIT
//! Drafts can move. A published version and its asset membership cannot.
//! Packages use Git as immutable storage: the registry pins one reachable
//! file, its SHA-256, branch and commit, and verifies the bytes on download.
use super::*;
use archive::Export;

fn version(x: &str) -> bool {
    (1..=64).contains(&x.len())
        && x.as_bytes()[0].is_ascii_alphanumeric()
        && x.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !x.contains("..")
        && !x.ends_with('.')
        && !x.ends_with(".lock")
        && x != "HEAD"
}
pub(super) fn selection(c: &Context, f: &mut Fields) -> Result<(String, String)> {
    let pin = f.take("pin")?;
    let (oid, branch) = pin.split_once(':').ok_or(Error::Invalid)?;
    if !rv_git::hex_id(oid.as_bytes()) || !rv_git::valid_branch(branch.as_bytes()) {
        return Err(Error::Invalid);
    }
    if !c.branches.iter().any(|(b, o)| b == branch && o == oid) {
        return Err(Error::Conflict);
    }
    Ok((branch.into(), oid.into()))
}
fn stable_name(name: &str, ver: &str, path: &str) -> String {
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|s| s.rsplit_once('.'))
        .map(|(_, x)| x)
        .filter(|s| !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or("bin");
    format!("{name}-{ver}.{ext}")
}
fn package(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    let s = c.slug;
    match act {
        "publish-package" => {
            let name = f.take("name")?;
            let ver = f.take("version")?;
            if !version(&name) || !version(&ver) {
                return Err(Error::Invalid);
            }
            let path = f.take("path")?;
            let (branch, oid) = selection(c, f)?;
            if c.n("SELECT count(*) FROM ws.packages WHERE slug=?1", &[T(s)])? >= 512 {
                return Err(Error::Full);
            }
            let snapshot = c
                .repo
                .ok_or(Error::Io)?
                .snapshot(&branch, &oid, Some(&path))
                .map_err(archive::error)?;
            let file = snapshot.files.first().ok_or(Error::Missing)?;
            // A pointer is not a distributable binary. LFS retains its own auth path.
            if file
                .bytes
                .starts_with(b"version https://git-lfs.github.com/spec/v1\n")
            {
                return Err(Error::Invalid);
            }
            let hash = archive::digest(&file.bytes)?;
            c.change("INSERT OR IGNORE INTO ws.packages(slug,name,version,path,branch,oid,digest,size,publisher,created)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",&[T(s),T(&name),T(&ver),T(&path),T(&branch),T(&oid),T(&hash),
                 N(file.bytes.len() as i64),T(&c.actor.name),N(c.now)])?;
            let id = c.n("SELECT last_insert_rowid()", &[])?;
            c.audit(
                "package.published",
                &id.to_string(),
                &format!("{name} {ver}"),
            )?;
            Ok(format!("{}#package-{id}", c.base()))
        }
        "withdraw" if c.owner() => {
            let id = f.id("package")?;
            let digest = f.take("digest")?;
            c.change("UPDATE ws.packages SET withdrawn=?4 WHERE slug=?1 AND id=?2 AND digest=?3 AND withdrawn=0
                AND NOT EXISTS(SELECT 1 FROM ws.release_files a JOIN ws.releases r ON a.release=r.id AND a.slug=r.slug
                WHERE a.slug=?1 AND a.package=?2 AND r.channel!='draft')",&[T(s),N(id),T(&digest),N(c.now)])?;
            c.exec(
                "DELETE FROM ws.release_files WHERE slug=?1 AND package=?2",
                &[T(s), N(id)],
            )?;
            c.audit("package.withdrawn", &id.to_string(), "")?;
            Ok(c.base())
        }
        "withdraw" => Err(Error::Denied),
        _ => Err(Error::Invalid),
    }
}
pub(super) fn apply(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    if c.op == "packages" {
        return package(c, act, f);
    }
    let s = c.slug;
    let base = c.base();
    if matches!(act, "draft" | "edit") {
        let tag = f.take("tag")?;
        if !version(&tag) {
            return Err(Error::Invalid);
        }
        let title = f.name("title", 120)?;
        let notes = field(&f.opt("notes"), true).ok_or(Error::Invalid)?;
        let (branch, oid) = selection(c, f)?;
        let id = if act == "draft" {
            if c.n("SELECT count(*) FROM ws.releases WHERE slug=?1", &[T(s)])? >= 256 {
                return Err(Error::Full);
            }
            c.change("INSERT OR IGNORE INTO ws.releases(slug,tag,title,notes,branch,oid,channel,author,created,published,version)
             VALUES(?1,?2,?3,?4,?5,?6,'draft',?7,?8,0,1)",&[T(s),T(&tag),T(&title),T(&notes),T(&branch),T(&oid),T(&c.actor.name),N(c.now)])?;
            c.n("SELECT last_insert_rowid()", &[])?
        } else {
            let id = f.id("id")?;
            let v = f.id("version")?;
            c.change("UPDATE OR IGNORE ws.releases SET tag=?2,title=?3,notes=?4,branch=?5,oid=?6,version=version+1
                 WHERE slug=?1 AND id=?7 AND version=?8 AND channel='draft'",
                 &[T(s),T(&tag),T(&title),T(&notes),T(&branch),T(&oid),N(id),N(v)])?;
            id
        };
        return Ok(format!("{base}?edit={id}"));
    }
    let id = f.id("id")?;
    let v = f.id("version")?;
    let args = [T(s), N(id), N(v)];
    match act {
        "publish" => {
            let channel = f.take("channel")?;
            if !matches!(channel.as_str(), "stable" | "preview") {
                return Err(Error::Invalid);
            }
            let [tag,branch,oid]=c.get("SELECT tag,branch,oid FROM ws.releases WHERE slug=?1 AND id=?2 AND version=?3 AND channel='draft'",&args,1)?.pop().ok_or(Error::Conflict)?;
            if !c.branches.iter().any(|(b, o)| b == &branch && o == &oid) {
                return Err(Error::Conflict);
            }
            c.change("UPDATE ws.releases SET channel=?4,published=?5,version=version+1 WHERE slug=?1 AND id=?2 AND version=?3 AND channel='draft'",
                &[T(s),N(id),N(v),T(&channel),N(c.now)])?;
            c.audit("release.published", &id.to_string(), &tag)?;
            return Ok(format!("{base}?id={id}"));
        }
        "discard" => {
            c.change("DELETE FROM ws.releases WHERE slug=?1 AND id=?2 AND version=?3 AND channel='draft'",&args)?;
            return Ok(base);
        }
        "attach" | "detach" => {
            let pid = f.id("package")?;
            if c.n("SELECT count(*) FROM ws.releases WHERE slug=?1 AND id=?2 AND version=?3 AND channel='draft'",&args)?!=1{return Err(Error::Conflict)}
            if act == "attach" {
                if c.n(
                    "SELECT count(*) FROM ws.release_files WHERE slug=?1 AND release=?2",
                    &args[..2],
                )? >= 16
                {
                    return Err(Error::Full);
                }
                c.change(
                    "INSERT OR IGNORE INTO ws.release_files(slug,release,package)
                   SELECT slug,?2,id FROM ws.packages WHERE slug=?1 AND id=?3 AND withdrawn=0",
                    &[T(s), N(id), N(pid)],
                )?;
            } else {
                c.change(
                    "DELETE FROM ws.release_files WHERE slug=?1 AND release=?2 AND package=?3",
                    &[T(s), N(id), N(pid)],
                )?;
            }
            c.change("UPDATE ws.releases SET version=version+1 WHERE slug=?1 AND id=?2 AND version=?3 AND channel='draft'",&args)?;
        }
        _ => return Err(Error::Invalid),
    }
    Ok(format!("{base}?edit={id}"))
}
pub(super) fn export(c: &Context, mut q: Fields) -> Result<Export> {
    let s = c.slug;
    let out = match c.op {
        "pages" => pages::download(c,q.id("download")?)?,
        "archive.zip" => {
            let branch = q.take("branch")?;
            let oid = q.take("oid")?;
            if !rv_git::valid_branch(branch.as_bytes()) || !rv_git::hex_id(oid.as_bytes()) {
                return Err(Error::Invalid);
            }
            Export::Zip { branch, oid }
        }
        "actions" => {
            let id=q.id("download")?;
            let [oid,branch,status,log]=c.get("SELECT oid,branch,status,log FROM ws.runs WHERE slug=?1 AND id=?2",&[T(s),N(id)],1)?.pop().ok_or(Error::Missing)?;
            Export::Report{id,bytes:format!("{s} / {branch} @ {oid}\n{status}\n\n{log}").into_bytes()}
        }
        "releases" => {
            let id = q.id("download")?;
            let [branch,oid]=c.get("SELECT branch,oid FROM ws.releases WHERE slug=?1 AND id=?2 AND (channel!='draft' OR ?3)",
                &[T(s),N(id),N(i64::from(c.can_write()))],1)?.pop().ok_or(Error::Missing)?;
            Export::Zip { branch, oid }
        }
        "packages" => {
            let id = q.id("download")?;
            let [branch, oid, path, expected, name, ver] = c
                .get(
                    "SELECT branch,oid,path,digest,name,version FROM ws.packages
                 WHERE slug=?1 AND id=?2 AND withdrawn=0",
                    &[T(s), N(id)],
                    1,
                )?
                .pop()
                .ok_or(Error::Missing)?;
            Export::File {
                branch,
                oid,
                name: stable_name(&name, &ver, &path),
                path,
                expected,
            }
        }
        _ => return Err(Error::Missing),
    };
    q.done()?;
    Ok(out)
}

pub(super) fn pins(c: &Context, prefer: &str) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        r#"<label>{}<select name="pin" required>"#,
        c.t("Ветка и коммит", "Branch and commit")
    );
    for (branch, oid) in c.branches {
        if !rv_git::hex_id(oid.as_bytes()) {
            continue;
        }
        out.push_str(&option(
            &format!("{oid}:{branch}"),
            &format!("{branch} · {}", &oid[..10]),
            branch == prefer,
        ));
    }
    out.push_str("</select></label>");
    out
}
fn package_view(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let offset = q.filter("offset")?;
    q.done()?;
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Пакеты", "Packages");
    let base = c.base();
    let mut html = heading(
        title,
        &format!(
            r#"<a class="btn" href="/r/{}/releases">{}</a>"#,
            c.slug,
            t("Релизы", "Releases")
        ),
    );
    if c.can_write() && !c.branches.is_empty() {
        let _=write!(html,r#"<details class="ws-panel"><summary>{}</summary><p>{}</p>{}<label>{}<input name="name" required maxlength="64" placeholder="rattle-cli"></label><label>{}<input name="version" required maxlength="64" placeholder="1.0.0"></label>{}<label>{}<input name="path" required maxlength="1024" placeholder="dist/rv.zip"></label>{}</form></details>"#,
            t("Опубликовать пакет","Publish package"),
            t("Укажите файл из репозитория. Forge закрепит его версию и контрольную сумму SHA-256.","Choose a versioned file in this repository. Forge records its exact revision and SHA-256."),
            c.form("publish-package"),t("Имя","Name"),t("Версия","Version"),pins(c,"main"),t("Путь к файлу","File path"),button(t("Опубликовать","Publish"),true));
    }
    let mut rows = c.get::<10>(
        "SELECT id,name,version,path,oid,digest,size,publisher,created,withdrawn FROM ws.packages
            WHERE slug=?1 AND (withdrawn=0 OR ?2) ORDER BY id DESC LIMIT 25 OFFSET ?3",
        &[T(c.slug), N(i64::from(c.owner())), N(offset)],
        25,
    )?;
    let more = rows.len() > 24;
    rows.truncate(24);
    if rows.is_empty() {
        html.push_str(&empty(t("Пакетов пока нет.", "No packages yet.")))
    }
    html.push_str(r#"<div class="ws-feed">"#);
    for [id, name, ver, path, oid, hash, size, publisher, created, withdrawn] in rows {
        let _ = write!(
            html,
            r#"<article class="ws-item" id="package-{id}"><div><span class="ws-title">{} <code>{}</code></span><small>{} · {} · {} · {size} {}</small><small>{} · {}</small><code class="ws-digest">SHA-256 {}</code></div><div class="ws-tools">"#,
            e(&name),
            e(&ver),
            e(&path),
            e(oid.get(..10).ok_or(Error::Io)?),
            e(&publisher),
            t("байт", "bytes"),
            t("Опубликовано", "Published"),
            stamp(&created),
            e(&hash)
        );
        if withdrawn == "0" {
            let _ = write!(
                html,
                r#"<a class="btn" href="{base}?download={id}">{}</a>"#,
                t("Скачать", "Download")
            );
            if c.owner() {
                let _ = write!(
                    html,
                    r#"<details><summary>{}</summary>{}{}{}{}</form></details>"#,
                    t("Отозвать", "Withdraw"),
                    c.form("withdraw"),
                    hidden("package", &id),
                    hidden("digest", hash),
                    button(t("Подтвердить отзыв", "Confirm withdrawal"), false)
                );
            }
        } else {
            html.push_str(t("Отозван", "Withdrawn"))
        }
        html.push_str("</div></article>");
    }
    html.push_str("</div>");
    pages(c, &mut html, offset, 24, more);
    Ok((title.into(), html))
}
fn pages(c: &Context, out: &mut String, offset: i64, n: i64, more: bool) {
    if offset > 0 {
        let _ = write!(
            out,
            r#"<a class="btn" href="{}?offset={}">{}</a>"#,
            c.base(),
            (offset - n).max(0),
            c.t("Назад", "Previous")
        );
    }
    if more {
        let _ = write!(
            out,
            r#"<a class="btn" href="{}?offset={}">{}</a>"#,
            c.base(),
            offset + n,
            c.t("Далее", "Next")
        );
    }
}
fn editor(c: &Context, id: i64) -> Result<(String, String)> {
    if !c.can_write() {
        return Err(Error::Denied);
    }
    if c.branches.is_empty() {
        return Err(Error::Missing);
    }
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let base = c.base();
    let key = [T(c.slug), N(id)];
    let [tag, title, notes, branch, oid, v] = if id == 0 {
        [
            "".into(),
            "".into(),
            "".into(),
            "main".into(),
            "".into(),
            "".into(),
        ]
    } else {
        c.get("SELECT tag,title,notes,branch,oid,version FROM ws.releases WHERE slug=?1 AND id=?2 AND channel='draft'",&key,1)?.pop().ok_or(Error::Missing)?
    };
    let heading_text = if id == 0 {
        t("Новый релиз", "New release")
    } else {
        t("Черновик релиза", "Release draft")
    };
    let mut out = heading(
        heading_text,
        &format!(
            r#"<a class="btn" href="{base}">{}</a>"#,
            t("К релизам", "All releases")
        ),
    );
    let rev = if id > 0 {
        hidden("id", id) + &hidden("version", &v)
    } else {
        String::new()
    };
    if id > 0 && !c.branches.iter().any(|(b, o)| b == &branch && o == &oid) {
        let _ = write!(
            out,
            r#"<p class="ws-warning" role="alert">{}</p>"#,
            t(
                "Ветка изменилась. Выберите коммит заново и сохраните черновик.",
                "The branch moved. Choose the revision again and save the draft."
            )
        );
    }
    let _ = write!(
        out,
        r#"<div class="ws-edit ws-release">{}{rev}<label>{}<input name="tag" value="{}" required maxlength="64" placeholder="v1.0.0"></label>{}<label>{}<input name="title" value="{}" required maxlength="120"></label><label>{}<textarea name="notes" rows="8" maxlength="1000">{}</textarea></label>{}</form></div>"#,
        c.form(if id == 0 { "draft" } else { "edit" }),
        t("Версия", "Version"),
        e(&tag),
        pins(c, &branch),
        t("Название", "Title"),
        e(&title),
        t("Описание изменений", "Release notes"),
        e(&notes),
        button(t("Сохранить черновик", "Save draft"), true)
    );
    if id > 0 {
        let _ = write!(
            out,
            r#"<section class="ws-panel"><h2>{}</h2>"#,
            t("Файлы релиза", "Release assets")
        );
        let mut available = String::new();
        for [pid,name,ver,attached] in c.get::<4>("SELECT p.id,p.name,p.version,
            EXISTS(SELECT 1 FROM ws.release_files f WHERE f.package=p.id AND f.release=?2 AND f.slug=p.slug)
            FROM ws.packages p WHERE p.slug=?1 AND p.withdrawn=0 ORDER BY p.id DESC",&key,512)?{
            let label=format!("{name} {ver}");
            if attached=="1"{
                let _=write!(out,r#"{}{rev}{}<span>{}</span>{}</form>"#,c.form("detach"),hidden("package",pid),e(&label),button(t("Снять","Detach"),false));
            }else{available.push_str(&option(&pid,&label,false))}
        }
        if !available.is_empty() {
            let _ = write!(
                out,
                r#"{}{rev}<select name="package" aria-label="{}">{available}</select>{}</form>"#,
                c.form("attach"),
                t("Пакет", "Package"),
                button(t("Прикрепить", "Attach"), false)
            );
        }
        let _ = write!(
            out,
            r#"<a href="/r/{}/packages">{}</a></section><div class="ws-tools">{}{rev}<select name="channel" aria-label="{}"><option value="stable">{}</option><option value="preview">{}</option></select>{}</form><details><summary>{}</summary>{}{rev}{}</form></details></div>"#,
            c.slug,
            t("Открыть пакеты", "Manage packages"),
            c.form("publish"),
            t("Тип релиза", "Release type"),
            t("Стабильный", "Stable"),
            t("Предварительный", "Pre-release"),
            button(
                t("Опубликовать сохранённую версию", "Publish saved version"),
                true
            ),
            t("Удалить черновик", "Discard draft"),
            c.form("discard"),
            button(t("Подтвердить удаление", "Confirm deletion"), false)
        );
    }
    Ok((heading_text.into(), out))
}
pub(super) fn view(c: &Context, mut q: Fields) -> Result<(String, String)> {
    if c.op == "packages" {
        return package_view(c, q);
    }
    if q.0.contains_key("edit") {
        let id = q.number("edit")?;
        q.done()?;
        return editor(c, id);
    }
    let offset = q.filter("offset")?;
    let id = q.filter("id")?;
    q.done()?;
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Релизы", "Releases");
    let base = c.base();
    let mut actions = format!(
        r#"<a class="btn" href="/r/{}/packages">{}</a>"#,
        c.slug,
        t("Пакеты", "Packages")
    );
    if c.can_write() && !c.branches.is_empty() {
        let _ = write!(
            actions,
            r#"<a class="btn btn-primary" href="{base}?edit=0">{}</a>"#,
            t("Новый релиз", "New release")
        );
    }
    let mut html = heading(title, &actions);
    let mut items=c.get::<10>("SELECT id,tag,title,notes,branch,oid,channel,author,created,published FROM ws.releases
        WHERE slug=?1 AND (channel!='draft' OR ?2) AND (?3=0 OR id=?3) ORDER BY channel='draft' DESC,published DESC,id DESC LIMIT 11 OFFSET ?4",
        &[T(c.slug),N(i64::from(c.can_write())),N(id),N(offset)],11)?;
    if id != 0 && items.is_empty() {
        return Err(Error::Missing);
    }
    if items.is_empty() {
        html.push_str(&empty(t(
            "Здесь появятся опубликованные версии и исходные архивы.",
            "Published versions and source archives will appear here.",
        )))
    }
    let more = items.len() > 10;
    items.truncate(10);
    for [rid, tag, title, notes, branch, oid, channel, author, created, published] in items {
        let (label, color) = match channel.as_str() {
            "draft" => (t("Черновик", "Draft"), "gray"),
            "preview" => (t("Предварительный", "Pre-release"), "orange"),
            _ => (t("Стабильный", "Stable"), "green"),
        };
        let _ = write!(
            html,
            r#"<article class="ws-panel"><h2><a href="{base}?id={rid}">{}</a> {}</h2><div class="ws-meta">{} · {} · <code>{} @ {}</code> · {}</div><p class="ws-notes">{}</p><div class="ws-tools"><a class="btn" href="{base}?download={rid}">{}</a>"#,
            e(&title),
            projects::chip(color, label),
            e(&tag),
            e(&author),
            e(&branch),
            e(oid.get(..12).ok_or(Error::Io)?),
            stamp(if channel == "draft" {
                &created
            } else {
                &published
            }),
            e(&notes),
            t("Исходники (ZIP)", "Source code (ZIP)")
        );
        if channel == "draft" {
            let _ = write!(
                html,
                r#"<a class="btn" href="{base}?edit={rid}">{}</a>"#,
                t("Редактировать", "Edit")
            );
        }
        for [package,name,ver] in c.get::<3>("SELECT p.id,p.name,p.version FROM ws.release_files a JOIN ws.packages p ON p.id=a.package AND p.slug=a.slug
             WHERE a.slug=?1 AND a.release=?2 AND p.withdrawn=0 ORDER BY p.name",&[T(c.slug),N(number(&rid)?)],16)?{
            let _=write!(html,r#"<a class="btn" href="/r/{}/packages?download={package}">{} {}</a>"#,c.slug,e(&name),e(&ver));
        }
        html.push_str("</div></article>");
    }
    pages(c, &mut html, offset, 10, more);
    Ok((title.into(), html))
}
