// SPDX-License-Identifier: MIT
//! Repository checks run only after a witnessed ref publication. All entry
//! points require the same publication gate. No untrusted command execution.
//! The policy lookup happens before creating any ref transaction and fails
//! closed. Reports are secondary data: losing a report cannot undo Git and
//! can never substitute for a successful, exact-version check.
use super::{
    core, now,
    pr_sql::{
        act, n,
        V::{N, T},
    },
    Admission, Db, Oid, DONE, READONLY, READWRITE, ROW,
};
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::Path;
use std::time::{Duration, Instant};
#[path = "../../../review_gate.rs"]
mod review_gate;
#[path = "../../../release_name.rs"]
mod release_name;
mod deploy;

pub struct PublishedRelease {
    pub tag: String,
    pub branch: String,
    pub pin: Oid,
}

/// A read-only release snapshot for the admitted repository. The transport
/// checks the caller's live Git grant and each pin's reachability separately.
pub fn published_releases(claim: &Admission, until: Instant) -> io::Result<Vec<PublishedRelease>> {
    use rv_kernel::ordinary_limits::RELEASE_TAGS;
    let rows = (|| {
        claim.verify().ok()?;
        core::time(until).ok()?;
        let Some(db) = catalog(claim, false)? else { return Some(Vec::new()); };
        let query = db.pr_stmt(
            b"SELECT tag,branch,oid FROM releases WHERE slug=?1 AND channel IN ('stable','preview') AND published>0 ORDER BY tag COLLATE BINARY LIMIT ?2\0",
            &[T(claim.slug()), N(RELEASE_TAGS as i64 + 1)], true,
        )?;
        let mut rows: Vec<PublishedRelease> = Vec::new();
        loop {
            core::time(until).ok()?;
            match query.step() {
                DONE => break,
                ROW if rows.len() < RELEASE_TAGS => {},
                _ => return None,
            }
            let tag = query.text_pr(0, 64)?;
            let branch = query.text_pr(1, 192)?;
            let pin = core::oid(query.text_pr(2, 40)?.as_bytes())?;
            if !release_name::valid(&tag) || !rv_git::valid_branch(branch.as_bytes()) ||
               rows.last().is_some_and(|previous| previous.tag >= tag) { return None; }
            rows.push(PublishedRelease { tag, branch, pin });
        }
        query.finish()?;
        db.signed_id()?;
        claim.verify().ok()?;
        Some(rows)
    })();
    rows.ok_or_else(|| io::Error::other("published release catalogue unavailable"))
}

pub(crate) fn catalog(claim: &Admission, write: bool) -> Option<Option<Db>> {
    catalog_at(claim.auth_path().ok()?, write)
}

pub(crate) fn catalog_at(auth: &Path, write: bool) -> Option<Option<Db>> {
    let dir = auth.parent()?;
    let path = dir.join("workspace.sqlite3");
    let m = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
        Ok(m) => m,
    };
    let parent = fs::symlink_metadata(dir).ok()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != parent.uid()
        || m.gid() != parent.gid()
        || m.dev() != parent.dev()
        || m.mode() & 0o7777 != 0o600
        || !(100..=16 * 1024 * 1024).contains(&m.len())
    {
        return None;
    }
    let binding = fs::read_to_string(dir.join(".rv-lfs-instance-v1")).ok()?;
    let binding = binding.strip_suffix('\n')?;
    if binding.len() != 64 || !binding.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let db = Db::open(
        &CString::new(path.as_os_str().as_bytes()).ok()?,
        if write { READWRITE } else { READONLY },
    )?;
    if write {
        db.exec("PRAGMA synchronous=FULL;BEGIN IMMEDIATE")?
    } else {
        db.exec("PRAGMA query_only=ON;BEGIN")?
    }
    db.signed_id()?;
    if db.integer(b"PRAGMA user_version")? != 1
        || db.integer(b"PRAGMA application_id")? != 1381381971
        || n(
            &db,
            b"SELECT count(*) FROM instance WHERE binding=?1",
            &[T(binding)],
        )? != 1
    {
        return None;
    }
    Some(Some(db))
}

pub(crate) fn direct(claim: &Admission, branch: &str) -> Option<bool> {
    let Some(db) = catalog(claim, false)? else {
        return Some(true);
    };
    Some(!super::repository_archive::stored(&db,claim.slug())? &&
        n(
            &db,
            b"SELECT count(*) FROM rules WHERE slug=?1 AND branch=?2",
            &[T(claim.slug()), T(branch)],
        )? == 0,
    )
}

pub(crate) fn merge(
    claim: &Admission,
    auth: &Db,
    branch: &str,
    number: u32,
    version: u32,
    source: Oid,
    target: Oid,
) -> Option<bool> {
    let Some(db) = catalog(claim, false)? else {
        return Some(true);
    };
    let slug = claim.slug();
    if super::repository_archive::stored(&db,slug)? { return Some(false); }
    let q = db.pr_stmt(
        b"SELECT approvals,check_id FROM rules WHERE slug=?1 AND branch=?2",
        &[T(slug), T(branch)],
        true,
    )?;
    match q.step() {
        DONE => return Some(true),
        ROW => {}
        _ => return None,
    }
    let needed = q.integer(0)?;
    let check = q.integer(1)?;
    if q.step() != DONE {
        return None;
    }
    q.finish()?;
    let from = core::hex(&source);
    if check != 0
        && n(
            &db,
            b"SELECT coalesce((SELECT r.status='success' FROM runs r
 JOIN workflows w ON w.id=r.workflow AND w.slug=r.slug AND w.version=r.version AND w.enabled=1
 WHERE r.slug=?1 AND r.workflow=?2 AND r.oid=?3 ORDER BY r.id DESC LIMIT 1),0)",
            &[T(slug), N(check), T(&from)],
        )? != 1
    {
        return Some(false);
    }
    if needed == 0 {
        return Some(true);
    }
    let q = auth.pr_stmt(
        review_gate::QUERY.as_bytes(),
        &[T(slug), N(number.into())],
        true,
    )?;
    let mut rows = Vec::new();
    loop {
        match q.step() {
            ROW => rows.push((q.text_pr(0, 128)?, q.text_pr(1, 2048)?)),
            DONE => break,
            _ => return None,
        }
    }
    q.finish()?;
    Some(review_gate::approved(
        &rows,
        version,
        &from,
        &core::hex(&target),
        needed,
    ))
}

fn snapshot(
    claim: &Admission,
    branch: &str,
    oid: &str,
    until: Instant,
) -> Option<rv_git::SourceSnapshot> {
    let root = || File::open(claim.repo_path()).ok();
    let prepare =
        rv_git::prepare_snapshot(root()?, claim.registration(), branch, oid, None, until).ok()?;
    prepare.finish(root()?, claim.registration(), until).ok()
}
fn record(claim: &Admission, branch: &str, oid: &str, user: &str) -> Option<()> {
    let Some(db) = catalog(claim, true)? else {
        return Some(());
    };
    let slug = claim.slug();
    let q = db.pr_stmt(
        b"SELECT id,version,name,script FROM workflows WHERE slug=?1 AND enabled=1
 AND (trigger_branch='*' OR trigger_branch=?2) ORDER BY id LIMIT 9",
        &[T(slug), T(branch)],
        true,
    )?;
    let mut jobs = Vec::new();
    loop {
        match q.step() {
            ROW if jobs.len() < 8 => jobs.push((
                q.integer(0)?,
                q.integer(1)?,
                q.text_pr(2, 240)?,
                q.text_pr(3, 2048)?,
            )),
            DONE => break,
            _ => return None,
        }
    }
    q.finish()?;
    let ts = now()?;
    let event = |kind: &str, subject: &str, detail: &str| {
        act(
            &db,
            b"INSERT INTO activity(slug,kind,actor,subject,detail,stamp) VALUES(?1,?2,?3,?4,?5,?6)",
            &[T(slug), T(kind), T(user), T(subject), T(detail), N(ts)],
        )
    };
    event("git.push", branch, oid)?;
    let start = Instant::now();
    let until = start + Duration::from_secs(3);
    let tree = (!jobs.is_empty())
        .then(|| snapshot(claim, branch, oid, until))
        .flatten();
    for (id, version, name, script) in jobs {
        let report = rv_git::checks::execute(&script, tree.as_ref(), until);
        act(&db,b"INSERT INTO runs(slug,workflow,version,name,branch,oid,actor,trigger,started,duration_ms,status,script,log)
     VALUES(?1,?2,?3,?4,?5,?6,?7,'push',?8,?9,?10,?11,?12)",
     &[T(slug),N(id),N(version),T(&name),T(branch),T(oid),T(user),N(ts),N(start.elapsed().as_millis() as i64),T(report.status),T(&script),T(&report.log)])?;
        let run = n(&db, b"SELECT last_insert_rowid()", &[])?;
        let signing=db.pr_stmt(b"SELECT version,sealed FROM report_keys WHERE slug=?1 AND sealed<>''",&[T(slug)],true)?;
        match signing.step(){
          ROW=>{
            let version=signing.integer(0)?;
            let sealed=signing.text_pr(1,570)?;
            let scope=format!("reports/{slug}/{version}");
            let bytes=rv_automation::report(slug,branch,oid,report.status,&report.log);
            let mac=rv_automation::vault::sign(claim.auth_path().ok()?.parent()?,&scope,&sealed,&bytes)?;
            act(&db,b"INSERT INTO signatures(run,slug,version,mac) VALUES(?1,?2,?3,?4)",&[N(run),T(slug),N(version),T(&mac)])?;
          }
          DONE=>{}
          _=>return None,
        }
        signing.finish()?;
        event(
            "actions.run",
            &format!("run:{run}"),
            &format!("{name} · {}", report.status),
        )?;
        if report.status == "success" {
            if let Some(tree) = tree.as_ref() {
                deploy::publish(&db,slug,branch,user,ts,id,version,run,tree)?;
            }
        }
    }
    act(&db,b"DELETE FROM runs WHERE slug=?1 AND id<=(SELECT id FROM runs WHERE slug=?1 ORDER BY id DESC LIMIT 1 OFFSET 64)",&[T(slug)])?;
    act(&db,b"DELETE FROM activity WHERE slug=?1 AND id<=(SELECT id FROM activity WHERE slug=?1 ORDER BY id DESC LIMIT 1 OFFSET 4096)",&[T(slug)])?;
    if db
        .integer(b"PRAGMA page_size")?
        .checked_mul(db.integer(b"PRAGMA page_count")?)?
        > 16 * 1024 * 1024
    {
        return None;
    }
    db.signed_id()?;
    db.exec("COMMIT")?;
    db.finalize()
}
pub(crate) fn pushed(claim: &Admission, branch: &str, new: Oid, user: &str) {
    if record(claim, branch, &core::hex(&new), user).is_none() {
        eprintln!("Forge: automatic checks unavailable for published revision; run manually");
    }
}
