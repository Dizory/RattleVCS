// SPDX-License-Identifier: MIT
//! One Application, one writer. Refuse a missing or uncertain clean stop.
//! No privileged helper, Docker socket or enrollment at container startup.
use super::*;
use contract::full::{self, v2, v2::docker as policy};
use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::Write,
    net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket},
    os::unix::fs::OpenOptionsExt,
};
const UID: u32 = 65532;

#[derive(PartialEq, Eq)]
struct Snapshot {
    process: contract::ProcessWitness,
    network: contract::Identity,
    endpoints: (Ipv4Addr, Ipv4Addr),
    config: Vec<u8>,
    grants: Vec<contract::ObservedConfig>,
    mounts: Vec<u8>,
    slug: String,
    argv: Vec<String>,
}

fn peer() -> io::Result<(Ipv4Addr, Ipv4Addr)> {
    let mut addrs = (policy::PROXY, 18081)
        .to_socket_addrs()?
        .filter_map(|s| match s.ip() {
            IpAddr::V4(v) => Some(v),
            _ => None,
        });
    let remote = addrs.next().ok_or_else(bad)?;
    if !remote.is_private() || addrs.any(|a| a != remote) {
        return Err(bad());
    }
    // UDP connect selects a route without sending application traffic.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect((remote, 18081))?;
    let IpAddr::V4(local) = socket.local_addr()?.ip() else {
        return Err(bad());
    };
    Ok((remote, local))
}

fn observe(lock: &File, endpoints: (Ipv4Addr, Ipv4Addr)) -> io::Result<Snapshot> {
    let process = contract::observe_pid1().ok_or_else(bad)?;
    let network = id(&fs::metadata("/proc/self/ns/net")?);
    let (cfg, file) = config(policy::FILE)?;
    let mounts = proc_read("/proc/self/mountinfo", 1 << 20)?;
    let dirs = contract::PATHS
        .into_iter()
        .chain(v2::EXTRA)
        .chain([policy::STOP])
        .map(fixed_dir)
        .collect::<io::Result<Vec<_>>>()?;
    let mut stats = Vec::new();
    let mut mids = Vec::new();
    for dir in &dirs {
        let m = dir.metadata()?;
        stats.push(contract::ObservedStat {
            is_dir: m.is_dir(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode(),
            id: id(&m),
        });
        mids.push(mount_id(dir)?);
    }
    let auth = leaf(&dirs[4], OsStr::new("auth"), DIRECTORY)?;
    let a = auth.metadata()?;
    if !a.is_dir()
        || a.uid() != UID
        || a.gid() != UID
        || a.mode() & 0o7777 != 0o700
        || mount_id(&auth)? != mids[4]
        || id(&lock.metadata()?) != stats[14].id
        || mount_id(lock)? != mids[14]
    {
        return Err(bad());
    }
    if fs::read_dir(format!("/proc/self/fd/{}", dirs[12].as_raw_fd()))?
        .next()
        .is_some()
    {
        return Err(bad());
    }
    let journal = side(&dirs[2], "binding", 512)?;
    let registry = side(&dirs[3], ".rv-native-registered-binding", 512)?;
    let mut bytes = GrantBytes(Vec::new());
    let mut grants = vec![file];
    for (i, name, cap) in v2::RECORDS.into_iter().chain([(13, v2::MARK, 512)]) {
        let (mut value, w) = read_verified(&dirs[i], OsStr::new(name), cap, UID, UID, &[0o600])?;
        if w.mount_id != mids[i] {
            value.fill(0);
            return Err(bad());
        }
        bytes.0.push(value);
        grants.push(w);
    }
    let programs = full::programs()
        .iter()
        .map(|p| pin::source_digest(Path::new(p)))
        .collect::<io::Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| bad())?;
    let owner = pin::source_digest(Path::new("/usr/local/bin/rv-owner-service"))?;
    let reader = pin::source_digest(Path::new("/usr/local/bin/rv-mcp-reader"))?;
    let host = std::env::var("RV_PUBLIC_HOST").map_err(|_| bad())?;
    let (peer, bind) = endpoints;
    let args = policy::Inputs {
        config: &cfg,
        file,
        table: &mounts,
        stats: stats.as_slice().try_into().map_err(|_| bad())?,
        mids: mids.as_slice().try_into().map_err(|_| bad())?,
        auth: id(&a),
        journal: &journal,
        registry: &registry,
        host: &host,
        peer,
        bind,
        owner,
        reader,
        programs,
    };
    let (slug, argv) = policy::approve(args, &mut bytes.0).ok_or_else(bad)?;
    if mounts != proc_read("/proc/self/mountinfo", 1 << 20)?
        || network != id(&fs::metadata("/proc/self/ns/net")?)
        || process != contract::observe_pid1().ok_or_else(bad)?
    {
        return Err(bad());
    }
    Ok(Snapshot {
        process,
        network,
        endpoints,
        config: cfg,
        grants,
        mounts,
        slug,
        argv,
    })
}

fn clean_state(slug: &str) -> io::Result<Vec<u8>> {
    let until = Instant::now() + Duration::from_secs(30);
    let digest = rv_owner_custody::with_inspected_application_state(slug, until, |claim, forge| {
        rv_owner_lfs::with_stopped_application_lfs_proof(
            claim,
            Path::new(full::EXTRA[2]),
            Path::new(full::EXTRA[3]),
            Path::new(full::EXTRA[4]),
            until,
            |lfs| rv_owner_custody::combine_stopped_full_anchor_digests(forge, lfs),
        )
    })
    .map_err(|e| {
        if let Some(stage) = rv_owner_custody::full_stopped_inspection_stage(&e) {
            eprintln!("Stopped inspection refused at {stage}.");
        }
        e
    })?;
    let hex = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok(format!("{hex}\n").into_bytes())
}

unsafe extern "C" {
    fn flock(fd: i32, op: i32) -> i32;
}
fn acquire() -> io::Result<File> {
    let dir = fixed_dir(policy::STOP)?;
    // SAFETY: the live directory descriptor stays open for this PID1's lifetime.
    if unsafe { flock(dir.as_raw_fd(), 2 | 4) } != 0 {
        return Err(bad());
    }
    Ok(dir)
}
fn only(dir: &File, name: &str) -> io::Result<Vec<u8>> {
    let mut files = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    if files.next().transpose()?.ok_or_else(bad)?.file_name() != name || files.next().is_some() {
        return Err(bad());
    }
    let (body, file) = read_verified(dir, OsStr::new(name), 65, UID, UID, &[0o600])?;
    if file.mount_id != mount_id(dir)? {
        return Err(bad());
    }
    Ok(body)
}
fn publish(dir: &File, previous: &[u8], state: &[u8]) -> io::Result<()> {
    if only(dir, "active")? != previous {
        return Err(bad());
    }
    let root = Path::new(policy::STOP);
    let mut next = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("next"))?;
    next.write_all(state)?;
    next.sync_all()?;
    fs::remove_file(root.join("active"))?;
    fs::rename(root.join("next"), root.join("ready"))?;
    dir.sync_all()
}

pub fn run(merge_commit: bool, ssh_port: Option<u16>) -> io::Result<()> {
    if std::process::id() != 1 || linux::uid() != UID || unsafe { getegid() } != UID {
        return Err(bad());
    }
    linux::initialize()?;
    let start = Instant::now();
    let dir = acquire()?;
    let first = observe(&dir, peer()?)?;
    let previous = only(&dir, "ready")?;
    if previous != clean_state(&first.slug)? {
        eprintln!("Stopped store receipt does not match.");
        return Err(bad());
    }
    let second = observe(&dir, peer()?)?;
    if first != second || start.elapsed() >= WAIT || linux::stopped() {
        return Err(bad());
    }
    // Separate image opt-in for human PRs, in addition to the complete
    // Docker profile's pinned, live PR and browser permissions.
    let mut argv = second.argv;
    argv.extend(["--live-repositories".into(), "1".into()]);
    if merge_commit {
        argv.extend(["--browser-merge-commit".into(), "1".into()]);
    }
    if let Some(port) = ssh_port {
        argv.extend(["--ssh-port".into(), port.to_string()]);
    }
    let config = crate::parse(argv)?;
    if !config.verified_stop || config.epochs.is_some() || config.edge.is_none() {
        return Err(bad());
    }
    let health = crate::compose::Readiness::bind()?;
    let root = Path::new(policy::STOP);
    if only(&dir, "ready")? != previous {
        return Err(bad());
    }
    fs::rename(root.join("ready"), root.join("active"))?;
    dir.sync_all()?;
    if crate::run(config, Some(&health))?.is_none() {
        return Err(bad());
    }
    drop(health);
    let current = clean_state(&second.slug)?;
    // The proxy may already be offline at shutdown. Recheck the namespace,
    // pinned addresses and grants without requiring a live DNS server.
    if first != observe(&dir, first.endpoints)? {
        return Err(bad());
    }
    publish(&dir, &previous, &current)?;
    eprintln!("Docker handoff verified.");
    Ok(())
}
