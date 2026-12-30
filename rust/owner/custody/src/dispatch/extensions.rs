// SPDX-License-Identifier: MIT
//! Process authoritatively recorded issue events. All changes, the audit
//! entry and the subscription cursor are committed together under the same
//! publication gate as a manual board edit.
use super::*;
use crate::pr_sql::changes;
use rv_automation::extensions::App;

pub(super) struct Install {
    slug: String,
    app: App,
    author: String,
    permissions: i64,
    target: i64,
    keyword: String,
    cursor: i64,
    version: i64,
}

pub(super) fn active(db: &Db) -> Option<Vec<Install>> {
    let q=db.pr_stmt(b"SELECT slug,app,author,permissions,target,keyword,cursor,version FROM extensions AS e
        WHERE enabled=1 AND NOT EXISTS (SELECT 1 FROM repository_archives a WHERE a.slug=e.slug AND a.archived=1)
        ORDER BY slug,app LIMIT 25",&[],true)?;
    let mut list = Vec::new();
    loop {
        match q.step() {
            ROW if list.len() < 24 => list.push(Install {
                slug: q.text_pr(0, 128)?,
                app: App::from_id(&q.text_pr(1, 32)?)?,
                author: q.text_pr(2, 64)?,
                permissions: q.integer(3)?,
                target: q.integer(4)?,
                keyword: q.text_pr(5, 256)?.to_lowercase(),
                cursor: q.integer(6)?,
                version: q.integer(7)?,
            }),
            DONE => break,
            _ => return None,
        }
    }
    q.finish()?;
    Some(list)
}

impl Install {
    fn apply(&self, db: &Db, number: i64, event: &str, ts: i64) -> Option<bool> {
        if !self.app.accepts(self.permissions, event) || self.target <= 0 {
            return Some(false);
        }
        let slug = self.slug.as_str();
        let target = self.target;
        let actor = format!("app/{}", self.app.id());
        let keys = [T(slug), N(number), N(target), T(&actor), N(ts)];
        match self.app {
            App::Labels => {
                act(
                    db,
                    b"INSERT OR IGNORE INTO tags(slug,issue,label)
                    SELECT ?1,?2,id FROM labels WHERE slug=?1 AND id=?3
                    AND (SELECT count(*) FROM tags WHERE slug=?1 AND issue=?2)<8",
                    &keys[..3],
                )?;
                if changes(db)? == 0 {
                    return Some(false);
                }
                act(db,b"INSERT INTO tickets(slug,issue,version,assignee,milestone,priority,changed_by,changed)
                     VALUES(?1,?2,1,'',0,0,?3,?4)
                     ON CONFLICT(slug,issue) DO UPDATE SET version=version+1,changed_by=excluded.changed_by,changed=excluded.changed",
                     &[T(slug),N(number),T(&actor),N(ts)])?;
            }
            App::Board => {
                if event == "issue.opened" {
                    act(db,b"INSERT OR IGNORE INTO cards(slug,project,issue,stage,version,changed_by,changed)
                        SELECT ?1,?3,?2,1,1,?4,?5 FROM stages WHERE slug=?1 AND project=?3 AND position=1",&keys)?;
                } else {
                    let stage = if event == "issue.closed" {
                        n(db,b"SELECT coalesce(max(position),0) FROM stages WHERE slug=?1 AND project=?2",&[T(slug),N(target)])?
                    } else {
                        1
                    };
                    if stage < 1 {
                        return Some(false);
                    }
                    act(
                        db,
                        b"UPDATE cards SET stage=?6,version=version+1,changed_by=?4,changed=?5
                            WHERE slug=?1 AND issue=?2 AND project=?3 AND stage<>?6",
                        &[T(slug), N(number), N(target), T(&actor), N(ts), N(stage)],
                    )?;
                }
            }
            App::Milestones => {
                act(db,b"INSERT INTO tickets(slug,issue,version,assignee,milestone,priority,changed_by,changed)
                    SELECT ?1,?2,1,'',id,0,?4,?5 FROM milestones WHERE slug=?1 AND id=?3 AND closed=0
                    ON CONFLICT(slug,issue) DO UPDATE SET version=version+1,milestone=excluded.milestone,
                    changed_by=excluded.changed_by,changed=excluded.changed WHERE milestone=0",&keys)?;
            }
        }
        if changes(db)? != 1 {
            return Some(false);
        }
        act(db,b"INSERT INTO activity(slug,kind,actor,subject,detail,stamp) VALUES(?1,'extension.applied',?2,?3,?4,?5)",
            &[T(slug),T(&actor),T(&format!("issue:{number}")),T(&target.to_string()),N(ts)])?;
        act(db,b"DELETE FROM activity WHERE slug=?1 AND id<=(SELECT id FROM activity WHERE slug=?1 ORDER BY id DESC LIMIT 1 OFFSET 4096)",&[T(slug)])?;
        Some(true)
    }
    pub(super) fn handle(&self, db: &Db, auth: &Db, ts: i64) -> Option<bool> {
        let id = self.app.id();
        if !self.app.authorized(self.permissions) ||
            n(auth,b"SELECT count(*) FROM repositories r JOIN users u ON u.username=?1 AND u.role='owner' WHERE r.slug=?2",
                &[T(&self.author),T(&self.slug)])?!=1{
            act(db,b"UPDATE extensions SET enabled=0,permissions=0,keyword='',target=0,version=version+1,changed=?1 WHERE slug=?2 AND app=?3",
                &[N(ts),T(&self.slug),T(id)])?;
            return Some(false)
        }
        let q=auth.pr_stmt(b"SELECT e.sequence,e.kind,i.number,i.title FROM forge_events e
           JOIN issues i ON e.slug=i.slug AND i.number=CAST(substr(e.entity,7) AS INTEGER) AND e.entity='issue:'||i.number
           WHERE e.slug=?1 AND e.sequence>?2 AND e.kind IN ('issue.opened','issue.closed','issue.reopened')
           ORDER BY e.sequence LIMIT 24",&[T(&self.slug),N(self.cursor)],true)?;
        let mut cursor = self.cursor;
        let mut count = 0;
        let mut actions = 0;
        loop {
            match q.step() {
                ROW => (),
                DONE => break,
                _ => return None,
            }
            count += 1;
            cursor = q.integer(0)?;
            let event = q.text_pr(1, 80)?;
            if self.app.accepts(self.permissions, &event)
                && (self.keyword.is_empty()
                    || q.text_pr(3, 4096)?.to_lowercase().contains(&self.keyword))
                && self.apply(db, q.integer(2)?, &event, ts)?
            {
                actions += 1;
            }
        }
        q.finish()?;
        if cursor != self.cursor {
            act(db,b"UPDATE extensions SET cursor=?1,applied=applied+?2 WHERE slug=?3 AND app=?4 AND enabled=1 AND version=?5 AND cursor=?6",
                &[N(cursor),N(actions),T(&self.slug),T(id),N(self.version),N(self.cursor)])?;
            if changes(db)? != 1 {
                return None;
            }
        }
        Some(count == 24)
    }
}
