// SPDX-License-Identifier: MIT
//! Session-scoped view of the same locks used by Git LFS and native receive.
use super::*;
#[path = "../../../lfs_lock_model.rs"]
mod model;

fn exists(c: &Context) -> Result<bool> {
    Ok(c.n(
        "SELECT count(*) FROM ws.sqlite_schema WHERE type='table' AND name='lfs_locks'",
        &[],
    )? == 1)
}

pub(super) fn view(c: &Context, fields: Fields) -> Result<(String, String)> {
    fields.done()?;
    let rows = if exists(c)? {
        c.get::<4>(
            "SELECT id,path,owner,strftime('%Y-%m-%dT%H:%M:%SZ',created,'unixepoch')
            FROM ws.lfs_locks WHERE slug=?1 ORDER BY sequence",
            &[T(c.slug)],
            model::LOCKS_PER_REPO as usize,
        )?
    } else {
        Vec::new()
    };
    let title = c.t("Блокировки Git LFS", "Git LFS locks").to_owned();
    if rows.is_empty() {
        return Ok((
            title,
            format!(
                r#"<p>{}</p>"#,
                c.t("Активных блокировок нет.", "No active locks.")
            ),
        ));
    }
    let mut html = String::from(r#"<ul class="lfs-lock-list">"#);
    for [id, path, owner, time] in rows {
        if !model::valid_id(&id) || !model::valid_path(&path) {
            return Err(Error::Io);
        }
        let _ = write!(
            html,
            r#"<li><div><strong><bdi>{}</bdi></strong>
            <p><bdi>{}</bdi> · <time datetime="{}">{}</time></p></div>"#,
            e(&path),
            e(&owner),
            e(&time),
            e(&time)
        );
        if c.can_write() && (owner == c.actor.name || c.owner()) {
            let force = owner != c.actor.name;
            let _ = write!(
                html,
                r#"{}{}{}<button class="btn" type="submit">{}</button></form>"#,
                c.form("unlock"),
                hidden("id", &id),
                hidden("force", if force { "1" } else { "0" }),
                if force {
                    c.t("Снять принудительно", "Force unlock")
                } else {
                    c.t("Снять блокировку", "Unlock")
                }
            );
        }
        html.push_str("</li>");
    }
    html.push_str("</ul>");
    Ok((title, html))
}

pub(super) fn apply(c: &Context, action: &str, f: &mut Fields) -> Result<String> {
    if action != "unlock" {
        return Err(Error::Invalid);
    }
    let id = f.take("id")?;
    let force = match f.take("force")?.as_str() {
        "1" => true,
        "0" => false,
        _ => return Err(Error::Invalid),
    };
    if !model::valid_id(&id) {
        return Err(Error::Invalid);
    }
    if !exists(c)? {
        return Err(Error::Missing);
    }
    let args = [T(c.slug), T(&id)];
    let rows = c.get::<1>(
        "SELECT owner FROM ws.lfs_locks WHERE slug=?1 AND id=?2",
        &args,
        1,
    )?;
    let Some([owner]) = rows.first() else {
        return Err(Error::Missing);
    };
    if owner != &c.actor.name && !(c.owner() && force) {
        return Err(Error::Denied);
    }
    c.change("DELETE FROM ws.lfs_locks WHERE slug=?1 AND id=?2", &args)?;
    Ok(c.base())
}
