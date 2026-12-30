// SPDX-License-Identifier: MIT
//! Private Pages. A build pins a Git tree and a digest over the ordered
//! Markdown inputs. Deploys only move the versioned pointer. The web preview
//! and exported site share the same allowlisted renderer and file list.
use super::*;
use release::{pins, selection};
use rv_git::{SourceFile, SourceSnapshot};
const MAX_DOCS: usize = 32;
const MAX_INPUT: usize = 384 * 1024;
const MAX_BODY: usize = 192 * 1024;
const STYLE: &str = include_str!("site.css");
struct Document {
    path: String,
    title: String,
    body: String,
}
struct Site {
    manifest: String,
    docs: Vec<Document>,
}
struct Build {
    title: String,
    oid: String,
    site: Site,
}
fn input(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 384
        && path.split('/').all(|part| {
            !part.is_empty()
                && !matches!(part, "." | "..")
                && !part.eq_ignore_ascii_case(".git")
                && !part
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\\' | ':'))
        })
}
fn build(snapshot: SourceSnapshot, source: &str) -> Result<Site> {
    if !input(source) {
        return Err(Error::Invalid);
    }
    let prefix = format!("{source}/");
    let mut files = snapshot
        .files
        .into_iter()
        .filter(|f| {
            (f.name == source || f.name.starts_with(&prefix))
                && f.name.to_ascii_lowercase().ends_with(".md")
        })
        .collect::<Vec<_>>();
    if files.is_empty() {
        return Err(Error::Missing);
    }
    if files.len() > MAX_DOCS {
        return Err(Error::Full);
    }
    files.sort_by_cached_key(|f| {
        let name = f.name.strip_prefix(&prefix).unwrap_or(&f.name);
        let pos = if name.eq_ignore_ascii_case("index.md") {
            0
        } else if name.eq_ignore_ascii_case("readme.md") {
            1
        } else {
            2
        };
        (pos, f.name.clone())
    });
    let mut docs = Vec::new();
    let mut manifest = Vec::new();
    for file in files {
        if file.bytes.len() > 64 * 1024 || file.name.len() > 512 {
            return Err(Error::Full);
        }
        for bytes in [file.name.as_bytes(), &file.bytes] {
            manifest.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            manifest.extend_from_slice(bytes);
        }
        if manifest.len() > MAX_INPUT {
            return Err(Error::Full);
        }
        let text = str::from_utf8(&file.bytes).map_err(|_| Error::Invalid)?;
        if text.contains('\0') {
            return Err(Error::Invalid);
        }
        let title = text
            .lines()
            .take(24)
            .find_map(|s| {
                s.strip_prefix("# ")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| file.name.strip_prefix(&prefix).unwrap_or(&file.name))
            .chars()
            .take(90)
            .collect();
        let body = ui::workspace::document_body(text).ok_or(Error::Full)?;
        if body.len() > MAX_BODY {
            return Err(Error::Full);
        }
        docs.push(Document {
            path: file.name,
            title,
            body,
        });
    }
    Ok(Site {
        manifest: archive::digest(&manifest)?,
        docs,
    })
}
fn compile(c: &Context, branch: &str, oid: &str, path: &str) -> Result<Site> {
    if !input(path) {
        return Err(Error::Invalid);
    }
    let repo = c.repo.ok_or(Error::Io)?;
    let snap = repo.snapshot(branch, oid, None).map_err(archive::error)?;
    build(snap, path)
}
fn current(c: &Context) -> Result<(i64, i64)> {
    let Some([id, v]) = c
        .get(
            "SELECT coalesce(build,0),version FROM ws.sites WHERE slug=?1",
            &[T(c.slug)],
            1,
        )?
        .pop()
    else {
        return Ok((0, 0));
    };
    Ok((number(&id)?, number(&v)?))
}
fn load(c: &Context, id: i64) -> Result<Build> {
    if !c.can_write() && id != current(c)?.0 {
        return Err(Error::Missing);
    }
    let [title, branch, oid, path, manifest] = c
        .get(
            "SELECT title,branch,oid,path,manifest FROM ws.page_builds WHERE slug=?1 AND id=?2",
            &[T(c.slug), N(id)],
            1,
        )?
        .pop()
        .ok_or(Error::Missing)?;
    let site = compile(c, &branch, &oid, &path)?;
    if site.manifest != manifest {
        return Err(Error::Conflict);
    }
    Ok(Build { title, oid, site })
}
pub(super) fn apply(c: &Context, act: &str, f: &mut Fields) -> Result<String> {
    let slug = c.slug;
    match act {
        "build" => {
            let (branch, oid) = selection(c, f)?;
            let path = f.name("path", 384)?;
            let title = f.name("title", 90)?;
            if c.n("SELECT count(*) FROM ws.page_builds WHERE slug=?1 AND oid=?2 AND path=?3 AND title=?4",&[T(slug),T(&oid),T(&path),T(&title)])?!=0{return Err(Error::Conflict)}
            if c.n(
                "SELECT count(*) FROM ws.page_builds WHERE slug=?1",
                &[T(slug)],
            )? >= 64
            {
                return Err(Error::Full);
            }
            let site = compile(c, &branch, &oid, &path)?;
            c.change("INSERT INTO ws.page_builds(slug,title,branch,oid,path,manifest,documents,author,created) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
      &[T(slug),T(&title),T(&branch),T(&oid),T(&path),T(&site.manifest),N(site.docs.len() as i64),T(&c.actor.name),N(c.now)])?;
            let id = c.n("SELECT last_insert_rowid()", &[])?;
            c.audit("pages.build", &format!("site:{id}"), &title)?;
            Ok(format!("{}?preview={id}", c.base()))
        }
        "deploy" | "unpublish" => {
            if !c.owner() {
                return Err(Error::Denied);
            }
            let id = f.id("build")?;
            let version = f.number("version")?;
            let (active, now) = current(c)?;
            if now != version || (active == id) != (act == "unpublish") {
                return Err(Error::Conflict);
            }
            let (build, title, kind) = if act == "deploy" {
                (id, load(c, id)?.title, "pages.publish")
            } else {
                (0, String::new(), "pages.unpublish")
            };
            c.change("INSERT INTO ws.sites(slug,build,version,publisher,published) VALUES(?1,nullif(?2,0),?3,?4,?5)
     ON CONFLICT(slug) DO UPDATE SET version=excluded.version,build=excluded.build,publisher=excluded.publisher,published=excluded.published",
     &[T(slug),N(build),N(now+1),T(&c.actor.name),N(c.now)])?;
            c.audit(kind, &format!("site:{id}"), &title)?;
            Ok(c.base())
        }
        "delete-build" if c.owner() => {
            let id = f.id("build")?;
            c.change("DELETE FROM ws.page_builds WHERE slug=?1 AND id=?2 AND NOT EXISTS(SELECT 1 FROM ws.sites WHERE slug=?1 AND build=?2)",
   &[T(slug),N(id)])?;
            c.audit("pages.delete", &format!("site:{id}"), "")?;
            Ok(format!("{}?manage=1", c.base()))
        }
        _ => Err(Error::Invalid),
    }
}
fn file(index: usize) -> String {
    if index == 0 {
        "index.html".into()
    } else {
        format!("page-{}.html", index + 1)
    }
}
fn render(site: &Site, doc: usize, link: impl Fn(usize) -> String) -> Result<String> {
    let mut out = String::from(r#"<div class="ws-site">"#);
    if site.docs.len() > 1 {
        out.push_str(r#"<nav class="ws-docs">"#);
        for (i, p) in site.docs.iter().enumerate() {
            let _ = write!(
                out,
                r#"<a href="{}"{}>{}</a>"#,
                e(&link(i)),
                if i == doc {
                    r#" aria-current="page""#
                } else {
                    ""
                },
                e(&p.title)
            );
        }
        out.push_str("</nav>");
    }
    let page = site.docs.get(doc).ok_or(Error::Missing)?;
    let _ = write!(
        out,
        r#"<article class="readme-markdown"><small>{}</small>{}</article></div>"#,
        e(&page.path),
        page.body
    );
    Ok(out)
}
pub(super) fn download(c: &Context, id: i64) -> Result<archive::Export> {
    let Build { title, site, oid } = load(c, id)?;
    package(id, &title, site, oid)
}

pub(super) fn preview(tree: SourceSnapshot, path: &str) -> Result<String> {
    build(tree, path).map(|site|site.manifest)
}

pub(super) fn artifact(id:i64, title: &str, tree: SourceSnapshot, path:&str, manifest:&str) -> Result<archive::Export> {
    let oid = tree.oid.clone();
    let site = build(tree, path)?;
    if site.manifest != manifest { return Err(Error::Conflict); }
    package(id, title, site, oid)
}

fn package(id: i64, title: &str, site: Site, oid: String) -> Result<archive::Export> {
    let mut files = vec![SourceFile {
        name: "site.css".into(),
        executable: false,
        bytes: STYLE.as_bytes().into(),
    }];
    for (i, doc) in site.docs.iter().enumerate() {
        let body = render(&site, i, file)?;
        let page = format!(
            r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'"><link rel="stylesheet" href="site.css"><title>{} · {}</title></head><body><header><a href="index.html">{}</a></header><main>{body}</main></body></html>"#,
            e(&doc.title),
            e(&title),
            e(&title)
        );
        files.push(SourceFile {
            name: file(i),
            executable: false,
            bytes: page.into_bytes(),
        });
    }
    Ok(archive::Export::Site {
        id,
        files: SourceSnapshot { oid, files },
    })
}
fn deploy_form(c: &Context, id: i64, version: i64, live: bool) -> String {
    let label = if live {
        c.t("Снять с публикации", "Unpublish")
    } else {
        c.t("Опубликовать", "Publish")
    };
    format!(
        "{}{}{}{}</form>",
        c.form(if live { "unpublish" } else { "deploy" }),
        num_field("build", id),
        num_field("version", version),
        button(label, !live)
    )
}
fn manage(c: &Context, active: i64, version: i64) -> Result<(String, String)> {
    let t = |a: &'static str, b: &'static str| c.t(a, b);
    let title = t("Сборки сайта", "Page builds");
    let base = c.base();
    let mut html = heading(
        title,
        &format!(
            r#"<a class="btn" href="{base}">{}</a>"#,
            t("Открыть сайт", "View site")
        ),
    );
    if c.branches.is_empty() {
        html.push_str(&empty(t("Сначала отправьте код.", "Push a commit first.")));
    } else {
        let _=write!(html,r#"<section class="ws-panel"><h2>{}</h2><p>{}</p>{}<label>{}<input name="title" value="{}" maxlength="90" required></label>{}<label>{}<input name="path" value="README.md" maxlength="384" required></label>{}</form></section>"#,
  t("Новая сборка","New build"),
  t("Выберите Markdown-файл или каталог с документацией. До 32 файлов по 64 КиБ, суммарно до 384 КиБ. Сайт виден только участникам репозитория.",
    "Choose a Markdown file or a directory of documentation. Up to 32 files of 64 KiB each, 384 KiB in total. Only repository members can view the site."),
  c.form("build"),t("Название","Title"),e(c.slug),pins(c,"main"),t("Файл или каталог","File or directory"),button(t("Собрать","Build"),true));
    }
    let entries=c.get::<8>("SELECT id,title,branch,oid,path,documents,author,created FROM ws.page_builds WHERE slug=?1 ORDER BY id DESC LIMIT 64",&[T(c.slug)],64)?;
    if entries.is_empty() {
        html.push_str(&empty(t("Сборок пока нет.", "No builds yet.")))
    }
    html.push_str(r#"<div class="ws-feed">"#);
    for [id, title, branch, oid, path, count, author, ts] in entries {
        let n = number(&id)?;
        let _ = write!(
            html,
            r#"<article class="ws-item"><div><a class="ws-title" href="{base}?preview={n}">{} #{n}</a><small>{} · <code>{}</code> · {} · {} {count}</small><small>{} · {}</small></div><div class="ws-tools">"#,
            e(&title),
            e(&branch),
            e(oid.get(..10).ok_or(Error::Io)?),
            e(&path),
            t("Страниц", "Pages"),
            e(&author),
            stamp(&ts)
        );
        if active == n {
            let _ = write!(
                html,
                r#"<span class="ws-pass">{}</span>"#,
                t("Опубликовано", "Live")
            );
        }
        if c.owner() {
            if active != n {
                html.push_str(&deploy_form(c, n, version, false));
            }
            let _ = write!(html, "<details><summary>{}</summary>", t("Ещё", "More"));
            if active == n {
                html.push_str(&deploy_form(c, n, version, true));
            } else {
                let _ = write!(
                    html,
                    "{}{}{}</form>",
                    c.form("delete-build"),
                    num_field("build", n),
                    button(t("Удалить сборку", "Delete build"), false)
                );
            }
            html.push_str("</details>");
        }
        html.push_str("</div></article>");
    }
    html.push_str("</div>");
    Ok((title.into(), html))
}
pub(super) fn view(c: &Context, mut q: Fields) -> Result<(String, String)> {
    let (active, v) = current(c)?;
    let admin = q.filter("manage")?;
    let preview = q.filter("preview")?;
    let doc = q.filter("doc")? as usize;
    q.done()?;
    if (admin > 0 || preview > 0) && !c.can_write() {
        return Err(Error::Missing);
    }
    if admin > 1 || admin != 0 && (preview != 0 || doc != 0) {
        return Err(Error::Invalid);
    }
    let base = c.base();
    if admin == 1 || active == 0 && preview == 0 && c.can_write() {
        return manage(c, active, v);
    }
    if active == 0 && preview == 0 {
        return Ok((
            c.t("Сайт", "Pages").into(),
            empty(c.t(
                "Сайт пока не опубликован.",
                "This site has not been published yet.",
            )),
        ));
    }
    let id = if preview > 0 { preview } else { active };
    let Build { title, site, .. } = load(c, id)?;
    let mut tools = format!(
        r#"<a class="btn" href="{base}?download={id}">{}</a>"#,
        c.t("Скачать ZIP", "Download ZIP")
    );
    if c.can_write() {
        let _ = write!(
            tools,
            r#"<a class="btn" href="{base}?manage=1">{}</a>"#,
            c.t("Все сборки", "Builds")
        );
    }
    if c.owner() && preview != 0 && active != id {
        tools.push_str(&deploy_form(c, id, v, false));
    }
    let mut html = heading(&title, &tools);
    if preview != 0 {
        let _ = write!(
            html,
            r#"<p class="ws-note">{} #{preview}</p>"#,
            c.t("Предпросмотр", "Preview")
        );
    }
    let prefix = if preview > 0 {
        format!("{base}?preview={id}&")
    } else {
        format!("{base}?")
    };
    html.push_str(&render(&site, doc, |i| format!("{prefix}doc={i}"))?);
    Ok((title, html))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(name: &str, body: &str) -> SourceFile {
        SourceFile {
            name: name.into(),
            executable: false,
            bytes: body.as_bytes().to_vec(),
        }
    }
    #[test]
    fn markdown_site_is_bounded_deterministic_and_never_renders_raw_html() {
        let tree = || SourceSnapshot {
            oid: "a".repeat(40),
            files: vec![
                file("README.md", "Outside"),
                file("docs/start.md", "# Hello <svg>\n<script>bad()</script>"),
                file("docs/index.md", "# First"),
                file("docs/assets.txt", "Nope"),
            ],
        };
        let site = build(tree(), "docs").unwrap();
        assert_eq!(site.manifest, build(tree(), "docs").unwrap().manifest);
        assert_eq!(site.docs.len(), 2);
        assert_eq!(site.docs[0].title, "First");
        let page = render(&site, 1, |i| format!("page{i}")).unwrap();
        assert!(
            page.contains("page0")
                && !page.contains("<script>")
                && !page.contains("<svg>")
                && !page.contains("Outside")
        );
        assert_eq!(build(tree(), "../docs").err(), Some(Error::Invalid));
        assert_eq!(build(tree(), "none").err(), Some(Error::Missing));
        assert_eq!(
            render(&site, 9, |_| String::new()).err(),
            Some(Error::Missing)
        );
    }
}
