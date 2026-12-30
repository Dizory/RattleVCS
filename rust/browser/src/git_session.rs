// SPDX-License-Identifier: MIT
//! A browser read keeps the publication gate from the first session check
//! through rendering. The cold profile already holds an exclusive copy lease.
use super::{copy_lease, repo_facts as facts, volume, workspace};
use rv_git::{json::Params, prepare_read, PreparedRead, ReadError, ReadOp, SearchReport};
use rv_ui as ui;
use std::fs::File;
use std::time::{Duration, Instant};

pub(super) struct ReadGate<'a> {
    fence: &'a volume::Fence,
    _lock: Option<File>,
}

impl<'a> ReadGate<'a> {
    pub fn acquire(fence: &'a volume::Fence) -> Result<Self, ReadError> {
        let h = fence.maintenance().ok_or(ReadError::Unavailable)?;
        let lock = h.hot_gate().ok_or(ReadError::Unavailable)?;
        Ok(Self { fence, _lock: lock })
    }
}

pub(super) struct Repository<'a> {
    fence: &'a volume::Fence,
    slug: &'a str,
    session: &'a [u8; 32],
    pub actor: facts::Actor,
    _gate: Option<ReadGate<'a>>,
    registration: Vec<u8>,
    until: Instant,
}

impl<'a> Repository<'a> {
    pub fn open(
        fence: &'a volume::Fence,
        slug: &'a str,
        session: &'a [u8; 32],
        timeout: Duration,
    ) -> Result<Self, ReadError> {
        Self::open_with(fence, slug, session, timeout, || {
            facts::code_actor(fence, slug, session).map(|p| p.map(|actor| (actor, ())))
        })
        .map(|(repo, ())| repo)
    }

    /// Share a publication gate across the repositories in a single view.
    pub fn under_gate(
        gate: &'a ReadGate<'a>,
        slug: &'a str,
        session: &'a [u8; 32],
        timeout: Duration,
    ) -> Result<Self, ReadError> {
        let fence = gate.fence;
        Self::open_locked(fence, slug, session, timeout, None, || {
            facts::code_actor(fence, slug, session).map(|p| p.map(|actor| (actor, ())))
        })
        .map(|(repo, ())| repo)
    }

    /// Keep a PR row and its corresponding refs under the same owner gate.
    pub fn pull_page(
        fence: &'a volume::Fence,
        slug: &'a str,
        session: &'a [u8; 32],
        page: facts::Page,
    ) -> Result<(Self, facts::Data), ReadError> {
        Self::open_with(fence, slug, session, Duration::from_secs(4), || {
            facts::read(fence, slug, page, session)
        })
    }

    fn open_with<T>(
        fence: &'a volume::Fence,
        slug: &'a str,
        session: &'a [u8; 32],
        timeout: Duration,
        read: impl FnOnce() -> Option<Option<(facts::Actor, T)>>,
    ) -> Result<(Self, T), ReadError> {
        let gate = ReadGate::acquire(fence)?;
        Self::open_locked(fence, slug, session, timeout, Some(gate), read)
    }

    fn open_locked<T>(
        fence: &'a volume::Fence,
        slug: &'a str,
        session: &'a [u8; 32],
        timeout: Duration,
        gate: Option<ReadGate<'a>>,
        read: impl FnOnce() -> Option<Option<(facts::Actor, T)>>,
    ) -> Result<(Self, T), ReadError> {
        let h = fence.maintenance().ok_or(ReadError::Unavailable)?;
        if h.is_hot() && h.agent_grants(slug).is_none() && !h.browser_peer(slug) {
            return Err(ReadError::Denied);
        }
        let (actor, data) = read()
            .ok_or(ReadError::Unavailable)?
            .filter(|(a, _)| {
                (1..=3).contains(&a.access) && a.visible.iter().any(|name| name == slug)
            })
            .ok_or(ReadError::Denied)?;
        let root =
            copy_lease::dir(&h.repos, &format!("{slug}.git")).ok_or(ReadError::Unavailable)?;
        let registration =
            copy_lease::read(&root, ".rv-forge-registration", 128).ok_or(ReadError::Unavailable)?;
        if !registration
            .strip_prefix(format!("{slug}:").as_bytes())
            .is_some_and(copy_lease::code)
        {
            return Err(ReadError::Unavailable);
        }
        Ok((
            Self {
                fence,
                slug,
                session,
                actor,
                _gate: gate,
                registration,
                until: Instant::now() + timeout,
            },
            data,
        ))
    }

    fn root(&self) -> Result<File, ReadError> {
        let h = self.fence.maintenance().ok_or(ReadError::Unavailable)?;
        let file = copy_lease::dir(&h.repos, &format!("{}.git", self.slug))
            .ok_or(ReadError::Unavailable)?;
        if copy_lease::read(&file, ".rv-forge-registration", 128).as_ref()
            != Some(&self.registration)
        {
            return Err(ReadError::Denied);
        }
        Ok(file)
    }

    fn prepare(&self, op: ReadOp, args: &Params) -> Result<PreparedRead, ReadError> {
        prepare_read(self.root()?, &self.registration, op, args, self.until)
    }

    pub fn authorized(&self) -> Option<bool> {
        if Instant::now() >= self.until {
            return None;
        }
        self.fence.live()?;
        let valid = facts::authorized(self.fence, self.slug, self.session, &self.actor)?;
        (Instant::now() < self.until).then_some(valid)
    }

    fn read(&self, op: ReadOp, args: &Params) -> Result<String, ReadError> {
        self.prepare(op, args)?
            .finish(self.root()?, &self.registration, self.until, || {
                self.authorized() == Some(true)
            })
    }

    pub fn branches(&self) -> Result<Vec<(String, String)>, ReadError> {
        let json = self.read(ReadOp::Branches, &vec![])?;
        facts::decode_branches(&json).ok_or(ReadError::Unavailable)
    }

    pub fn history(&self, branch: rv_git::BranchPin<'_>) -> Result<Vec<rv_git::HistoryCommit>, ReadError> {
        rv_git::prepare_branch_history(self.root()?, &self.registration, branch, self.until)?
            .finish(self.root()?, &self.registration, self.until, || self.authorized() == Some(true))
    }

    pub fn commit_routes(&self) -> bool {
        self.fence.maintenance().is_some_and(|h| {
            !h.is_hot() || self.slug == self.fence.slug || h.active_member(self.slug)
        })
    }

    /// The caller holds the session and gate and has an open schema-6
    /// transaction. Recheck that actor there, never open a second SQLite
    /// descriptor while the first one still owns POSIX locks.
    pub fn snapshot(
        &self, branch: &str, commit: &str, path: Option<&str>,
    ) -> Result<rv_git::SourceSnapshot, ReadError> {
        rv_git::prepare_snapshot(self.root()?,&self.registration,branch,commit,path,self.until)?
            .finish(self.root()?,&self.registration,self.until)
    }

    pub fn browse(&self, args: &Params) -> Option<String> {
        self.read(ReadOp::Browse, args).ok()
    }

    pub fn commit(
        &self,
        branch: &str,
        tip: &str,
        oid: &str,
        file: Option<usize>,
        path: Option<&str>,
    ) -> Result<rv_git::CommitReport, ReadError> {
        let root = self.root()?;
        let prepared = match (path, file) {
            (Some(p), None) => rv_git::prepare_commit_for_path(
                root,
                &self.registration,
                branch,
                tip,
                oid,
                p,
                self.until,
            ),
            (None, _) => {
                rv_git::prepare_commit(root, &self.registration, branch, tip, oid, file, self.until)
            }
            _ => Err(ReadError::Invalid),
        }?;
        prepared.finish(self.root()?, &self.registration, self.until, || {
            self.authorized() == Some(true)
        })
    }

    pub fn previews_merges(&self) -> bool {
        self.slug == self.fence.slug
            && self
                .fence
                .maintenance()
                .is_some_and(|h| h.pr_merge_commit())
    }

    pub fn pull_action(
        &self,
        source: &str,
        target: &str,
        draft: bool,
    ) -> Result<ui::compare::Pull<'static>, ReadError> {
        use ui::compare::Pull;
        if let Some(number) =
            facts::open_pull(self.fence, self.slug, source, target).ok_or(ReadError::Unavailable)?
        {
            return Ok(Pull::Existing(number.get()));
        }
        let permitted = self.actor.access >= 2
            && self.actor.role != ui::Role::Reader
            && self.slug == self.fence.slug
            && self.fence.maintenance().is_some_and(|h| h.pr_open())
            && !workspace::repository_archive::read(self.fence, self.slug).ok_or(ReadError::Unavailable)?.archived;
        Ok(if !permitted {
            Pull::None
        } else if draft {
            Pull::Compose(None)
        } else {
            Pull::New
        })
    }

    pub fn compare(
        &self,
        base: rv_git::BranchPin<'_>,
        head: rv_git::BranchPin<'_>,
        mode: rv_git::CompareMode,
        file: Option<usize>,
    ) -> Result<rv_git::BranchComparison, ReadError> {
        let prepared = rv_git::prepare_comparison(
            self.root()?,
            &self.registration,
            base,
            head,
            mode,
            file,
            self.until,
        )?;
        prepared.finish(self.root()?, &self.registration, self.until, || {
            self.authorized() == Some(true)
        })
    }

    pub fn resolution(
        &self,
        row: &facts::Pull,
    ) -> Result<(rv_git::ResolutionPlan, bool), ReadError> {
        if !self.previews_merges() || self.actor.access < 2 || self.actor.role == ui::Role::Reader {
            return Err(ReadError::Denied);
        }
        let plan = rv_git::prepare_resolution(
            self.root()?,
            &self.registration,
            rv_git::BranchPin { name: &row.target, tip: &row.dst },
            rv_git::BranchPin { name: &row.source, tip: &row.src },
            self.until,
        )?;
        plan.finish(self.root()?, &self.registration, self.until, || {
            self.previews_merges() && self.authorized() == Some(true)
        })
    }

    pub fn pull_review(
        &self,
        base: rv_git::BranchPin<'_>,
        head: rv_git::BranchPin<'_>,
        mode: rv_git::CompareMode,
        file: Option<usize>,
    ) -> Result<rv_git::BranchComparison, ReadError> {
        self.archived_review(base, head, mode, file, [None; 2])
    }

    pub fn archived_review(
        &self,
        base: rv_git::BranchPin<'_>,
        head: rv_git::BranchPin<'_>,
        mode: rv_git::CompareMode,
        file: Option<usize>,
        archives: [Option<rv_git::ArchivedBranch>; 2],
    ) -> Result<rv_git::BranchComparison, ReadError> {
        rv_git::prepare_archived_review(
            self.root()?,
            &self.registration,
            base,
            head,
            mode,
            file,
            self.until,
            archives,
        )?
        .finish(self.root()?, &self.registration, self.until, || {
            self.authorized() == Some(true)
        })
    }

    pub fn file_history(
        &self,
        branch: &str,
        tip: &str,
        path: &str,
        base: Option<&str>,
        revision: Option<&str>,
        blame: bool,
    ) -> Result<rv_git::FileHistory, ReadError> {
        let root = self.root()?;
        let read = match (base, revision, blame) {
            (None, Some(selected), true) => rv_git::prepare_file_blame(
                root,
                &self.registration,
                branch,
                tip,
                path,
                selected,
                self.until,
            ),
            (Some(old), Some(new), false) => rv_git::prepare_file_comparison(
                root,
                &self.registration,
                branch,
                tip,
                path,
                old,
                new,
                self.until,
            ),
            (None, _, false) => rv_git::prepare_file_history(
                root,
                &self.registration,
                branch,
                tip,
                path,
                revision,
                self.until,
            ),
            _ => return Err(ReadError::Invalid),
        }?;
        read.finish(self.root()?, &self.registration, self.until, || {
            self.authorized() == Some(true)
        })
    }

    pub fn search(&self, args: &Params) -> Result<SearchReport, ReadError> {
        self.search_until(args, self.until)
    }

    pub fn search_until(&self, args: &Params, until: Instant) -> Result<SearchReport, ReadError> {
        let until = until.min(self.until);
        prepare_read(self.root()?, &self.registration, ReadOp::SearchPage, args, until)?.finish_search(
            self.root()?,
            &self.registration,
            until,
            || self.authorized() == Some(true),
        )
    }
}

pub(super) fn chrome<'a>(
    actor: &'a facts::Actor,
    visible: &'a [ui::Slug<'a>],
    slug: &'a str,
    branch: &'a str,
    locale: ui::Locale,
    active: ui::RepoTab,
) -> Option<(ui::Chrome<'a>, ui::RepoChrome<'a>)> {
    let slug = ui::Slug::from_catalog(slug)?;
    let csrf = ui::Csrf::from_session(&actor.csrf)?;
    let account = ui::Account {
        name: &actor.name,
        role: actor.role,
    };
    let chrome = ui::Chrome {
        diff_layout: Default::default(),
        locale,
        session: ui::Session {
            actor: account,
            csrf,
        },
        visible_repos: visible,
        query: "",
        notice: None,
    };
    let features = ui::RepoFeatures {
        search: true,
        discussions: true,
        admin: actor.access == 3 && actor.role == ui::Role::Owner,
        ..Default::default()
    };
    let repo = ui::RepoChrome {
        slug,
        active,
        features,
        detail: false,
        branch: Some(branch),
    };
    Some((chrome, repo))
}
