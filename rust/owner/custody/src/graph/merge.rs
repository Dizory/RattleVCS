// SPDX-License-Identifier: MIT
//! Publication under the existing exclusive repository gate. Only the owner
//! computes canonical objects. HTTP never supplies object bytes or paths.
use super::{
    bad, core, files, get, inventory, loose, Id, Kind, COMPRESSED, STORED_BYTES, STORED_COUNT,
};
use crate::ledger::Journal;
use rv_kernel::merge::{self, Plan, Publication};
use std::io;

pub(crate) fn prepare_merge(
    j: &Journal<'_>,
    roots: impl Iterator<Item = Id>,
    target: Id,
    source: Id,
) -> io::Result<Plan> {
    j.f.no_merge_overrides()?;
    let objects = j.f.objects();
    let read = |id, tag: &[u8]| {
        let kind = match tag {
            b"blob" => Kind::Blob,
            b"tree" => Kind::Tree,
            b"commit" => Kind::Commit,
            _ => return None,
        };
        let (mut raw, _, start) =
            get(objects, j.f.mid, id, kind, j.guest, j.packs, j.until).ok()?;
        Some(raw.split_off(start))
    };
    merge::prepare(roots, target, source, read, j.until).map_err(|_| bad())
}

pub(crate) struct MergeRecord {
    pub source: Id,
    pub tree: Id,
    pub message: Vec<u8>,
}

/// RPP2's distinct result id binds the ordered pair through the immutable
/// commit. RPP1 is still verified by exact equality with the source tip.
pub(crate) fn merge_record(j: &Journal<'_>, target: Id, result: Id) -> io::Result<MergeRecord> {
    if result == target {
        return Err(bad());
    }
    let (raw, _, start) = get(
        j.f.objects(),
        j.f.mid,
        result,
        Kind::Commit,
        j.guest,
        j.packs,
        j.until,
    )?;
    let links = j.guest.call(b"LC", &raw[start..], 345, j.until)?;
    if links.len() != 65 || links[4] != 2 || links[25..45] != target {
        return Err(bad());
    }
    let source = links[45..65].try_into().map_err(|_| bad())?;
    if source == target || source == result {
        return Err(bad());
    }
    let offset = u32::from_be_bytes(links[..4].try_into().map_err(|_| bad())?) as usize;
    let message = raw[start..].get(offset..).ok_or_else(bad)?.to_vec();
    Ok(MergeRecord {
        source,
        tree: links[5..25].try_into().map_err(|_| bad())?,
        message,
    })
}

/// Check the entire storage budget and existing bytes before the first
/// installation. Never shadow a verified pack or overwrite a loose object.
/// A crash here can leave only unreferenced complete Git objects.
pub(crate) fn install_merge(j: &Journal<'_>, publication: &Publication) -> io::Result<()> {
    let objects = j.f.objects();
    let mid = j.f.mid;
    let (mut count, mut bytes) = inventory(objects, mid, j.packs, j.until)?;
    let mut pending = Vec::new();
    for (&id, raw) in &publication.additions {
        core::time(j.until)?;
        let kind = match rv_kernel::canonical_parts(raw).ok_or_else(bad)?.0 {
            b'B' => Kind::Blob,
            b'T' => Kind::Tree,
            b'C' => Kind::Commit,
            _ => return Err(bad()),
        };
        if j.guest.call(b"H", raw, 20, j.until)? != id {
            return Err(bad());
        }
        let existing = loose(objects, mid, id)?;
        if existing.is_some() || j.packs.contains(&id) {
            if &get(objects, mid, id, kind, j.guest, j.packs, j.until)?.0 != raw {
                return Err(bad());
            }
            if let Some(fd) = existing {
                fd.sync_all()?;
                files::directory(objects, &core::hex(&id)[..2], mid)?.sync_all()?;
            }
            continue;
        }
        let compressed = rv_kernel::zlib::encode(raw).ok_or_else(bad)?;
        count += 1;
        bytes += compressed.len() as u64;
        if count > STORED_COUNT || bytes > STORED_BYTES || compressed.len() > COMPRESSED {
            return Err(bad());
        }
        pending.push((id, kind, raw, compressed));
    }
    // Link children before the new commit. No named temporary files.
    pending.sort_by_key(|(_, kind, _, _)| *kind == Kind::Commit);
    for (id, kind, raw, compressed) in pending {
        core::time(j.until)?;
        let name = core::hex(&id);
        let fan = match files::directory(objects, &name[..2], mid) {
            Ok(fan) => fan,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                files::mkdir(objects, &name[..2], mid)?
            }
            Err(e) => return Err(e),
        };
        let dev = files::inode(&fan, true, mid)?.0;
        if !files::install_loose(&fan, &name[2..], dev, &compressed)? {
            // An existing object is reusable only after a fresh byte check.
            let file = files::at(&fan, &name[2..], files::RD)?;
            files::owned(&file, false, mid)?;
            file.sync_all()?;
            fan.sync_all()?;
        }
        if &get(objects, mid, id, kind, j.guest, j.packs, j.until)?.0 != raw {
            return Err(bad());
        }
    }
    objects.sync_all()?;
    j.packs.verify_live(objects, j.until)
}
