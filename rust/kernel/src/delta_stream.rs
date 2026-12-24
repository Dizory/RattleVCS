// Forge-only Git delta instruction interpreter, separate from the legacy engines.
// Input is one *already decompressed* delta program and a private, immutable raw
// base file staged by the caller.  Output remains provisional until exit 0.
// PACK framing, object identity, storage authorization and deadlines belong to
// the caller.  This interpreter never reads Git refs or object directories.
use std::{env, io};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::process::ExitCode;

const MAX_OBJECT: usize = 32 * 1024 * 1024;
const MAX_DELTA: usize = 4 * 1024 * 1024;
const MAX_COMMANDS: usize = 262144;
const IN_BUF: usize = 8192;
const COPY_BUF: usize = 16384;

// Linux UAPI differs between x86-64 and AArch64: on AArch64 0400000 is O_LARGEFILE.
#[cfg(target_arch="x86_64")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch="aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(any(target_arch="aarch64", target_arch="x86_64")))]
compile_error!("target fcntl ABI not validated");

const O_NONBLOCK: i32 = 0o4000;

struct Program {
    source: io::Stdin,
    buf: [u8; IN_BUF],
    at: usize,
    end: usize,
    used: usize,
}

fn next(p: &mut Program) -> Option<usize> {
    if p.used >= MAX_DELTA { return None; }
    if p.at == p.end {
        p.at = 0;
        p.end = p.source.read(&mut p.buf).ok()?;
        if p.end == 0 { return None; }
    }
    let byte = p.buf[p.at] as usize;
    p.at += 1;
    p.used += 1;
    Some(byte)
}

// Beyond reaching the declared output size, require stdin EOF.  Check it even
// at MAX_DELTA: surplus bytes must not be hidden by next()'s budget check.
fn at_eof(p: &mut Program) -> Option<()> {
    if p.at != p.end { return None; }
    let mut extra = [0u8; 1];
    if p.source.read(&mut extra).ok()? != 0 { return None; }
    Some(())
}

// Git delta has two little-endian 7-bit size varints.  Four groups suffice
// for the supported range, so no unbounded shifts or oversized accumulators.
fn delta_size(p: &mut Program) -> Option<usize> {
    let mut size = 0usize;
    let mut group = 0;
    while group < 4 {
        let x = next(p)?;
        size |= (x & 127) << (7 * group);
        if x & 128 == 0 {
            if size > MAX_OBJECT || (group != 0 && x == 0) { return None; }
            return Some(size);
        }
        group += 1;
    }
    None
}

// CP operand bytes selected by opcode bits 0..3 (offset), 4..6 (size);
// omitted bytes are zero, with size zero denoting exactly 64 KiB in Git.
fn fields(p: &mut Program, mask: usize, n: usize) -> Option<usize> {
    let mut value = 0usize;
    let mut i = 0;
    while i < n {
        if mask & (1 << i) != 0 { value |= next(p)? << (8 * i); }
        i += 1;
    }
    Some(value)
}

fn apply(p: &mut Program, base: &File, base_size: usize,
         target_size: usize, sink: &mut io::Stdout) -> Option<()> {
    if delta_size(p)? != base_size || delta_size(p)? != target_size { return None; }
    let mut remaining = target_size;
    let mut commands = 0usize;
    let mut buf = [0u8; COPY_BUF];
    while remaining != 0 {
        if commands == MAX_COMMANDS { return None; }
        commands += 1;
        let opcode = next(p)?;
        if opcode == 0 { return None; }
        if opcode & 128 == 0 {
            let count = opcode;
            if count > remaining { return None; }
            let mut j = 0;
            while j < count {
                buf[j] = next(p)? as u8;
                j += 1;
            }
            sink.write_all(&buf[..count]).ok()?;
            remaining -= count;
        } else {
            let offset = fields(p, opcode, 4)?;
            let encoded = fields(p, opcode >> 4, 3)?;
            let count = if encoded == 0 { 65536 } else { encoded };
            if offset > base_size || count > base_size - offset || count > remaining {
                return None;
            }
            let mut pos = offset;
            let stop = offset + count;
            while pos < stop {
                let left = stop - pos;
                let n = if left < COPY_BUF { left } else { COPY_BUF };
                base.read_exact_at(&mut buf[..n], pos as u64).ok()?;
                sink.write_all(&buf[..n]).ok()?;
                pos += n;
            }
            remaining -= count;
        }
    }
    at_eof(p)?;
    Some(())
}

fn decimal(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.len() == 0 || bytes.len() > 8 || (bytes.len() > 1 && bytes[0] == 48) {
        return None;
    }
    let mut n = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c < 48 || c > 57 { return None; }
        n = n * 10 + (c - 48) as usize;
        if n > MAX_OBJECT { return None; }
        i += 1;
    }
    Some(n)
}

fn run() -> Option<()> {
    let mut args = env::args();
    args.next()?;
    if args.next()? != "--apply" { return None; }
    let path = args.next()?;
    if path.len() == 0 || path.len() > 4096 || path.as_bytes()[0] != 47 { return None; }
    let base_size = decimal(&args.next()?)?;
    let target_size = decimal(&args.next()?)?;
    if args.next().is_some() { return None; }
    // The parent directory must be trusted/private.  O_NOFOLLOW rejects the
    // final symlink and O_NONBLOCK ensures a wrong-kind FIFO cannot stall open.
    let base = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(&path).ok()?;
    let initial = base.metadata().ok()?;
    if !initial.is_file() || initial.len() != base_size as u64 ||
       initial.nlink() != 1 || initial.mode() & 0o077 != 0 { return None; }
    let mut program = Program { source: io::stdin(), buf: [0; IN_BUF], at: 0, end: 0, used: 0 };
    let mut out = io::stdout();
    apply(&mut program, &base, base_size, target_size, &mut out)?;
    let final_meta = base.metadata().ok()?;
    if final_meta.len() != initial.len() || final_meta.nlink() != 1 ||
       final_meta.mtime() != initial.mtime() || final_meta.mtime_nsec() != initial.mtime_nsec() ||
       final_meta.ctime() != initial.ctime() || final_meta.ctime_nsec() != initial.ctime_nsec() {
        return None;
    }
    out.flush().ok()?;
    Some(())
}

fn main() -> ExitCode {
    if run().is_some() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
