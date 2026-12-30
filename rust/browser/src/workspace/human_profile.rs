// SPDX-License-Identifier: MIT
//! Voluntary profile fields and publicly readable Forge activity. The caller
//! supplies the visitor's already attested repository catalogue selection.
use super::*;
use human_auth::account;
use rv_ui::account::ActivityKind;

const TABLE: &[u8] = b"CREATE TABLE IF NOT EXISTS ws.human_profiles (
 username TEXT PRIMARY KEY NOT NULL, display_name TEXT NOT NULL, bio TEXT NOT NULL,
 version INTEGER NOT NULL CHECK(version>0), changed INTEGER NOT NULL CHECK(changed>=0)
) STRICT";
const RECENT: usize = 20;

#[derive(Default)]
pub struct Profile {
    pub display_name: String,
    pub bio: String,
    pub version: i64,
}

pub fn clean(display: &str, bio: &str) -> Option<(String, String)> {
    let display = display.trim();
    let bio = bio.replace("\r\n", "\n").replace('\r', "\n");
    let bio = bio.trim();
    let hidden = |c: char| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    if display.len() > 320
        || display.chars().count() > 80
        || display.chars().any(|c| c.is_control() || hidden(c))
        || bio.len() > 1280
        || bio.chars().count() > 320
        || bio
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t') || hidden(c))
    {
        return None;
    }
    Some((display.to_owned(), bio.to_owned()))
}

pub fn read(db: &Db, attached: bool, username: &str) -> Option<Profile> {
    if !attached
        || db.number(
            b"SELECT count(*) FROM ws.sqlite_schema WHERE name='human_profiles' AND type='table'",
            &[],
        )? == 0
    {
        return Some(Profile::default());
    }
    let Some([display_name, bio, version]) = store::query::<3>(
        db,
        "SELECT display_name,bio,version FROM ws.human_profiles WHERE username=?1",
        &[T(username)],
        1,
    )
    .ok()?
    .pop() else {
        return Some(Profile::default());
    };
    let version = version.parse().ok().filter(|n| *n > 0)?;
    let normalized = clean(&display_name, &bio)?;
    if normalized != (display_name.clone(), bio.clone()) {
        return None;
    }
    Some(Profile {
        display_name,
        bio,
        version,
    })
}

pub enum Updated {
    Done,
    Conflict,
    Denied,
}

pub fn edit(
    f: &volume::Fence,
    digest: &[u8; 32],
    csrf: &str,
    profile: &Profile,
) -> Option<Updated> {
    // Store initialization can write a new sidecar. Authorize the caller
    // before initialization and again in the update transaction.
    let checked = Db::open(f, false)?;
    checked.check_schema(f, false)?;
    let allowed = account::current(&checked, digest)?.filter(|a| account::confirms(a, csrf));
    human_auth::finish(f, checked)?;
    let Some(before) = allowed else {
        return Some(Updated::Denied);
    };
    let db = store::open(f, true)?;
    if account::current(&db, digest)?.as_ref() != Some(&before) {
        return Some(Updated::Denied);
    }
    let saved = read(&db, true, &before.name)?;
    if saved.version != profile.version {
        return Some(Updated::Conflict);
    }
    db.control(TABLE)?;
    db.exec(b"INSERT INTO ws.human_profiles(username,display_name,bio,version,changed) VALUES(?1,?2,?3,?4,?5)
      ON CONFLICT(username) DO UPDATE SET display_name=excluded.display_name,bio=excluded.bio,version=excluded.version,changed=excluded.changed",
      &[T(&before.name), T(&profile.display_name), T(&profile.bio), N(profile.version.checked_add(1)?), N(human_auth::now()?)])?;
    store::finish(db, f)?;
    Some(Updated::Done)
}

pub struct Activity {
    pub slug: String,
    pub kind: ActivityKind,
    pub number: Option<u32>,
    pub title: String,
    pub when: i64,
    order: i64,
}

// Select only currently visible objects. In particular a moderation event or
// a hidden reply does not appear through the profile's activity view.
const EVENTS: &str = "SELECT e.kind,coalesce(i.number,p.number,t.number),coalesce(i.title,p.title,t.title),e.created_at,e.sequence
 FROM main.forge_events e
 LEFT JOIN main.issues i ON i.slug=e.slug AND e.entity='issue:'||CAST(substr(e.entity,7) AS INTEGER)
  AND i.number=CAST(substr(e.entity,7) AS INTEGER)
  AND e.kind IN ('issue.opened','issue.reply.created','issue.closed','issue.reopened')
 LEFT JOIN main.pull_requests p ON p.slug=e.slug AND e.entity='pr:'||CAST(substr(e.entity,4) AS INTEGER)
  AND p.number=CAST(substr(e.entity,4) AS INTEGER)
  AND e.kind IN ('pr.opened','pr.reply.created','pr.merged','pr.closed')
 LEFT JOIN main.discussion_replies r ON r.slug=e.slug AND r.hidden=0 AND e.kind='discussion.reply.created'
  AND (r.topic_number,r.number)=(CASE WHEN json_valid(e.payload) THEN json_extract(e.payload,'$.topic') END,
                                CASE WHEN json_valid(e.payload) THEN json_extract(e.payload,'$.reply') END)
  AND e.entity='reply:'||r.topic_number||':'||r.number
 LEFT JOIN main.discussion_topics t ON t.slug=e.slug AND t.hidden=0 AND t.number=CASE
  WHEN e.kind='discussion.topic.created' AND e.entity='topic:'||CAST(substr(e.entity,7) AS INTEGER) THEN CAST(substr(e.entity,7) AS INTEGER)
  WHEN e.kind='discussion.reply.created' THEN r.topic_number END
 WHERE e.slug=?1 AND e.actor=?2 AND e.origin_agent IS NULL AND (i.number IS NOT NULL OR p.number IS NOT NULL OR t.number IS NOT NULL)
 ORDER BY e.created_at DESC,e.sequence DESC LIMIT 20";

pub fn activity(
    db: &Db,
    attached: bool,
    username: &str,
    visible: &[String],
) -> Option<Vec<Activity>> {
    let mut activity = Vec::new();
    for slug in visible {
        for [kind, number, title, when, order] in
            store::query::<5>(db, EVENTS, &[T(slug), T(username)], RECENT).ok()?
        {
            let kind = match kind.as_str() {
                "issue.opened" => ActivityKind::IssueOpened,
                "issue.reply.created" => ActivityKind::IssueComment,
                "issue.closed" => ActivityKind::IssueClosed,
                "issue.reopened" => ActivityKind::IssueReopened,
                "pr.opened" => ActivityKind::PullOpened,
                "pr.reply.created" => ActivityKind::PullComment,
                "pr.merged" => ActivityKind::PullMerged,
                "pr.closed" => ActivityKind::PullClosed,
                "discussion.topic.created" => ActivityKind::DiscussionStarted,
                "discussion.reply.created" => ActivityKind::DiscussionReply,
                _ => return None,
            };
            let number = number
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=i32::MAX as u32).contains(n))?;
            activity.push(Activity {
                slug: slug.clone(),
                kind,
                number: Some(number),
                title,
                when: when.parse().ok()?,
                order: order.parse().ok()?,
            });
        }
        if attached {
            let pushes = store::query::<3>(db,
                "SELECT subject,stamp,id FROM ws.activity WHERE slug=?1 AND actor=?2 AND kind='git.push' ORDER BY stamp DESC,id DESC LIMIT 20",
                &[T(slug), T(username)], RECENT).ok()?;
            for [branch, when, order] in pushes {
                if rv_git::valid_branch(branch.as_bytes()) {
                    activity.push(Activity {
                        slug: slug.clone(),
                        kind: ActivityKind::Push,
                        number: None,
                        title: branch,
                        when: when.parse().ok()?,
                        order: order.parse().ok()?,
                    });
                }
            }
        }
    }
    activity.sort_by(|a, b| (b.when, b.order, &b.slug).cmp(&(a.when, a.order, &a.slug)));
    activity.truncate(RECENT);
    Some(activity)
}
