// SPDX-License-Identifier: MIT
//! Push-only delivery. The immutable snapshot and successful check are from
//! the same publication, while the repository gate is still held. Neither a
//! manual run nor a replay of an old commit can advance a deployment.
use super::*;
use rv_git::SourceSnapshot;

struct Target {
    id: i64,
    kind: String,
    title: String,
    path: String,
    preview: bool,
    author: String,
}

struct Job<'a> {
    db: &'a Db,
    slug: &'a str,
    branch: &'a str,
    user: &'a str,
    at: i64,
    run: i64,
    tree: &'a SourceSnapshot,
}

impl Job<'_> {
    fn policy(&self, workflow: i64, version: i64) -> Option<Vec<Target>> {
        let mut targets = Vec::new();
        // An older catalogue without the additive delivery tables has no
        // automation enabled. A browser transaction installs the tables.
        if n(
            self.db,
            b"SELECT count(*) FROM sqlite_schema WHERE name='deployment_targets' AND type='table'",
            &[],
        )? == 0
        {
            return Some(targets);
        }
        let q = self.db.pr_stmt(
            b"SELECT id,kind,title,path,preview,author FROM deployment_targets
               WHERE slug=?1 AND branch=?2 AND workflow=?3 AND version=?4 ORDER BY id LIMIT 3",
            &[T(self.slug), T(self.branch), N(workflow), N(version)],
            true,
        )?;
        loop {
            match q.step() {
                ROW if targets.len() < 2 => targets.push(Target {
                    id: q.integer(0)?,
                    kind: q.text_pr(1, 8)?,
                    title: q.text_pr(2, 360)?,
                    path: q.text_pr(3, 384)?,
                    preview: q.integer(4)? == 1,
                    author: q.text_pr(5, 128)?,
                }),
                DONE => break,
                _ => return None,
            }
        }
        q.finish()?;
        Some(targets)
    }

    fn pages(&self, target: &Target) -> Option<i64> {
        let db = self.db;
        let site = rv_automation::site::build(self.tree, &target.path).ok()?;
        if n(
            db,
            b"SELECT count(*) FROM page_builds WHERE slug=?1",
            &[T(self.slug)],
        )? >= 64
        {
            return None;
        }
        act(
            db,
            b"INSERT INTO page_builds(slug,title,branch,oid,path,manifest,documents,author,created)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            &[
                T(self.slug),
                T(&target.title),
                T(self.branch),
                T(&self.tree.oid),
                T(&target.path),
                T(&site.manifest),
                N(site.docs.len() as i64),
                T(self.user),
                N(self.at),
            ],
        )?;
        let build = n(db, b"SELECT last_insert_rowid()", &[])?;
        if !target.preview {
            // The owner who installed the rule authorizes publication.
            // Keep the push actor separately as author and in the run log.
            act(
                db,
                b"INSERT INTO sites(slug,build,version,publisher,published) VALUES(?1,?2,1,?3,?4)
                ON CONFLICT(slug) DO UPDATE SET version=sites.version+1,build=excluded.build,
                    publisher=excluded.publisher,published=excluded.published",
                &[T(self.slug), N(build), T(&target.author), N(self.at)],
            )?;
        }
        Some(build)
    }

    fn package(&self, target: &Target) -> Option<i64> {
        if target.preview || !release_name::valid(&target.title) {
            return None;
        }
        let version = format!("git-{}", self.tree.oid);
        if !release_name::valid(&version) {
            return None;
        }
        let file = self.tree.files.iter().find(|f| f.name == target.path)?;
        if file
            .bytes
            .starts_with(b"version https://git-lfs.github.com/spec/v1\n")
        {
            return None;
        }
        let digest = rv_automation::digest(&file.bytes)?;
        if n(
            self.db,
            b"SELECT count(*) FROM packages WHERE slug=?1",
            &[T(self.slug)],
        )? >= 512
        {
            return None;
        }
        act(
            self.db,
            b"INSERT INTO packages(slug,name,version,path,branch,oid,digest,size,publisher,created)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            &[
                T(self.slug),
                T(&target.title),
                T(&version),
                T(&target.path),
                T(self.branch),
                T(&self.tree.oid),
                T(&digest),
                N(file.bytes.len() as i64),
                T(self.user),
                N(self.at),
            ],
        )?;
        n(self.db, b"SELECT last_insert_rowid()", &[])
    }

    fn perform(&self, target: Target) -> Option<()> {
        // A missing file, archive quota or broken documentation is a failed
        // deployment, never a partial pointer move or a lost CI report.
        self.db.exec("SAVEPOINT publish_artifact")?;
        let artifact = match target.kind.as_str() {
            "pages" => self.pages(&target),
            "package" => self.package(&target),
            _ => None,
        };
        let (state, event) = if artifact.is_none() {
            self.db.exec("ROLLBACK TO publish_artifact")?;
            ("failed", "actions.deploy_failed")
        } else if target.preview {
            ("preview", "pages.build")
        } else if target.kind == "pages" {
            ("published", "pages.publish")
        } else {
            ("published", "package.published")
        };
        self.db.exec("RELEASE publish_artifact")?;
        let id = artifact.unwrap_or(0);
        act(
            self.db,
            b"INSERT INTO deployments(run,slug,kind,target,result,artifact,title,path)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            &[
                N(self.run),
                T(self.slug),
                T(&target.kind),
                N(target.id),
                T(state),
                N(id),
                T(&target.title),
                T(&target.path),
            ],
        )?;
        let subject = if artifact.is_none() {
            format!("run:{}", self.run)
        } else if target.kind == "pages" {
            format!("site:{id}")
        } else {
            id.to_string()
        };
        act(
            self.db,
            b"INSERT INTO activity(slug,kind,actor,subject,detail,stamp) VALUES(?1,?2,?3,?4,?5,?6)",
            &[
                T(self.slug),
                T(event),
                T(self.user),
                T(&subject),
                T(&target.title),
                N(self.at),
            ],
        )
    }
}

pub(super) fn publish(
    db: &Db,
    slug: &str,
    branch: &str,
    user: &str,
    at: i64,
    workflow: i64,
    version: i64,
    run: i64,
    tree: &SourceSnapshot,
) -> Option<()> {
    let job = Job {
        db,
        slug,
        branch,
        user,
        at,
        run,
        tree,
    };
    for rule in job.policy(workflow, version)? {
        job.perform(rule)?
    }
    Some(())
}
