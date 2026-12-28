// SPDX-License-Identifier: MIT
//! Explicit Docker Application profile. The operator pins the stores, grants,
//! scope and origin offline. Namespace-local mount IDs and the direct proxy
//! address are the only parts rediscovered on replacement.
use super::*;

pub const FILE: &str = "/etc/rattlevcs/docker-application.v1";
pub const STOP: &str = "/srv/rattlevcs/shutdown";
pub const PROXY: &str = "dokploy-traefik";

fn isolated(table: &[u8], path: &str, mid: u64, read_only: bool) -> Option<()> {
    let rows = std::str::from_utf8(table).ok()?;
    let mut found = None;
    for row in rows.lines() {
        let v: Vec<_> = row.split_ascii_whitespace().collect();
        if v.len() < 10 {
            return None;
        }
        if v[4] == path {
            let mode = |m| v[5].split(',').any(|s| s == m);
            if positive(v[0])? != mid
                || !valid_backing(v[3])
                || mode("ro") != read_only
                || mode("rw") == read_only
                || found.replace((v[2], v[3])).is_some()
            {
                return None;
            }
        } else if nested(v[4], path) {
            return None;
        }
    }
    let (dev, backing) = found?;
    for row in rows.lines() {
        let v: Vec<_> = row.split_ascii_whitespace().collect();
        if v[2] == dev
            && v[4] != path
            && (!valid_backing(v[3]) || nested(v[3], backing) || nested(backing, v[3]))
        {
            return None;
        }
    }
    Some(())
}

pub struct Inputs<'a> {
    pub config: &'a [u8],
    pub file: ObservedConfig,
    pub table: &'a [u8],
    pub stats: &'a [ObservedStat; 15],
    pub mids: &'a [u64; 15],
    pub auth: Identity,
    pub journal: &'a [u8],
    pub registry: &'a [u8],
    pub host: &'a str,
    pub peer: Ipv4Addr,
    pub bind: Ipv4Addr,
    pub owner: Hash,
    pub reader: Hash,
    pub programs: [Hash; 3],
}

pub fn approve(input: Inputs, records: &mut [Vec<u8>]) -> Option<(String, Vec<String>)> {
    let Inputs {
        config,
        file,
        table,
        stats,
        mids,
        auth,
        journal,
        registry,
        host,
        peer,
        bind,
        owner,
        reader,
        programs,
    } = input;
    if records.len() != 11 || table.len() > MAX_MOUNTINFO {
        return None;
    }
    config_file_ok(config, file, FILE, table)?;
    isolated(table, "/etc/rattlevcs", file.mount_id, true)?;
    isolated(table, STOP, mids[14], false)?;
    let mut fields = lines(config)?;
    if fields.next()? != "RATTLEVCS-DOCKER-APPLICATION-V1"
        || field(&mut fields, "profile")? != "anchor-full-native-340-merge-lfs"
    {
        return None;
    }
    let anchor = field(&mut fields, "slug")?;
    if !slug(anchor)
        || !authority(host)
        || host.contains(':')
        || field(&mut fields, "authority")? != host
        || field(&mut fields, "proxy")? != PROXY
        || peer == bind
        || !peer.is_private()
        || !bind.is_private()
    {
        return None;
    }
    let binding_sha = hash(field(&mut fields, "binding")?)?;
    if journal.len() > 512
        || journal != registry
        || binding_sha != sha(journal)?
        || !journal
            .starts_with(format!("RattleVCS Registered isolated cutover v1\n{anchor}\n").as_bytes())
    {
        return None;
    }
    let mut ids = BTreeSet::new();
    for (i, s) in stats.iter().enumerate() {
        let expected = identity(field(&mut fields, &format!("mount-{i}"))?, ':')?;
        if expected != s.id
            || !s.is_dir
            || s.uid != 65532
            || s.gid != 65532
            || s.mode & 0o7777 != 0o700
            || (i != 4 && !ids.insert(s.id))
        {
            return None;
        }
    }
    if stats[1].id != stats[4].id
        || stats[6].id != auth
        || mids.iter().collect::<BTreeSet<_>>().len() != 15
    {
        return None;
    }
    for (i, record) in records.iter().enumerate() {
        if hash(field(&mut fields, &format!("record-{i}"))?)? != sha(record)? {
            return None;
        }
    }
    if fields.next().is_some() {
        return None;
    }
    let mounts = parse_mountinfo(table)?;
    if mounts.iter().zip(mids).any(|(m, &id)| m.mid != id) {
        return None;
    }
    let all = parse_full_mounts(table, &mounts, mids[6..13].try_into().ok()?)?;
    browser_mount(table, &all, mids[13])?;

    // Each consumer also verifies the sealed record before interpreting it.
    for (n, role) in [(1, EXTRA[1]), (4, BROWSER), (9, PATHS[5])] {
        let std::borrow::Cow::Owned(resolved) =
            crate::docker_enrollment::resolve(&records[n], Path::new(role))?
        else {
            return None;
        };
        records[n] = resolved;
    }
    let base = Matched {
        plan: Plan {
            slug: anchor.to_owned(),
            volumes: std::array::from_fn(|i| stats[i].id),
            owner_sha: owner,
            reader_sha: reader,
            binding_sha,
            authority: host.to_owned(),
            port: 18080,
        },
    };
    let full = FullV2Plan {
        core: FullPlan {
            base: sha(config)?,
            extra: std::array::from_fn(|i| stats[i + 6].id),
            programs,
            mcp: 340,
            api: 340,
            merge: true,
            uploads: true,
            bind,
            peer,
            port: 18081,
        },
        browser: stats[13].id,
        issue_merge: true,
    };
    reader_manifest(&records[9], &base.plan, mids[4])?;
    grants(&records[..10], &base, &all, &full.core, &records[9])?;
    marker_ok(
        &full,
        Some(sha(&records[10])?),
        Some(&records[10]),
        anchor,
        &records[9],
    )?;
    let mut args = v2_argv(&base, &full)?;
    args[0] = "--verified-stop".into();
    Some((anchor.to_owned(), args))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_handoff_and_readonly_configuration() {
        let m = format!("40 1 1:1 /app/config /etc/rattlevcs ro - ext4 x rw\n41 1 1:1 /app/stop {STOP} rw - ext4 x rw\n");
        assert!(isolated(m.as_bytes(), STOP, 41, false).is_some());
        assert!(isolated(m.as_bytes(), "/etc/rattlevcs", 40, true).is_some());
        assert!(isolated(m.as_bytes(), STOP, 40, false).is_none());
        assert!(isolated(m.as_bytes(), "/etc/rattlevcs", 40, false).is_none());
        for alias in ["/app", "/app/stop", "/app/stop/a"] {
            let changed = format!("{m}45 1 1:1 {alias} /other rw - ext4 x rw\n");
            assert!(isolated(changed.as_bytes(), STOP, 41, false).is_none());
        }
    }
}
