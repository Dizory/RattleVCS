// SPDX-License-Identifier: MIT
// Rattle Rust dialect; compile with the pinned Rattle toolchain, not rustc.
// This guest makes pure decisions. No filesystem paths, socket or credentials.
use std::io::{self, Read, Write};
use std::process::ExitCode;

const MAX_NAME: usize = 192;
const MAX_WIRE: usize = 203;
const MAX_COMPONENT: usize = 64;
const MAX_DEPTH: usize = 8;
const MAX_BRANCHES: usize = 128;
const MAX_LARGE_BRANCHES: usize = 16;
const MAX_DIRS: usize = 1280;
const MAX_LARGE_ENTRIES: usize = 144;
const MAX_BATCH: usize = 256;
const MAX_FRAME: usize = 272 * 1024;
const PREFIX: &[u8] = b"refs/heads/";

fn alnum(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z')
}

pub fn good_short(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_NAME || name == b"HEAD" { return false; }
    let mut components = 1;
    let mut size = 0;
    for &b in name {
        if b == b'/' {
            if size == 0 || components == MAX_DEPTH { return false; }
            size = 0;
            components += 1;
        } else {
            if size == MAX_COMPONENT || (!alnum(b) && (size == 0 || (b != b'_' && b != b'-'))) {
                return false;
            }
            size += 1;
        }
    }
    size != 0
}

fn starts(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && &data[..prefix.len()] == prefix
}

pub fn good_wire(name: &[u8]) -> bool {
    starts(name, PREFIX) && good_short(&name[PREFIX.len()..])
}

fn parent_of(parent: &[u8], child: &[u8]) -> bool {
    child.len() > parent.len() && child[parent.len()] == b'/' && starts(child, parent)
}

pub fn collision(name: &[u8], prior: &[u8]) -> bool {
    parent_of(name, prior) || parent_of(prior, name)
}

struct Frame<'a> {
    left: &'a [u8],
}

impl<'a> Frame<'a> {
    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.left.len() < len { return None; }
        let input = self.left;
        self.left = &input[len..];
        Some(&input[..len])
    }
    fn count(&mut self, cap: usize) -> Option<usize> {
        let n = self.bytes(2)?;
        let value = (n[0] as usize) * 256 + n[1] as usize;
        if value > cap { return None; }
        Some(value)
    }
    fn name(&mut self, max: usize) -> Option<&'a [u8]> {
        let size = self.count(max)?;
        self.bytes(size)
    }
    fn names(&mut self, cap: usize) -> Option<Vec<&'a [u8]>> {
        let count = self.count(cap)?;
        let mut names = Vec::new();
        for _ in 0..count {
            let name = self.name(MAX_NAME)?;
            if !good_short(name) { return None; }
            names.push(name);
        }
        Some(names)
    }
}

fn contains(names: &[&[u8]], candidate: &[u8]) -> bool {
    names.iter().any(|item| *item == candidate)
}
fn has_collision(names: &[&[u8]], candidate: &[u8]) -> bool {
    names.iter().any(|item| collision(item, candidate))
}

fn unique(names: &[&[u8]]) -> bool {
    let mut at = 0;
    while at < names.len() {
        if contains(&names[..at], names[at]) { return false; }
        at += 1;
    }
    true
}

fn inventory(branches: &[&[u8]], directories: &[&[u8]]) -> bool {
    for (i, name) in branches.iter().enumerate() {
        if contains(directories, name) || has_collision(&branches[..i], name) { return false; }
    }
    true
}

fn large(candidate: &[u8], current: &[&[u8]], directories: &[&[u8]], locks: &[&[u8]], own: bool) -> u8 {
    if !good_short(candidate) { return 4; }
    if contains(directories, candidate) || has_collision(current, candidate)
        || (!own && contains(locks, candidate)) || has_collision(locks, candidate) { return 1; }
    if current.len() >= MAX_LARGE_BRANCHES && !contains(current, candidate) { return 2; }
    if candidate != b"main" && !contains(current, b"main") { return 3; }
    0
}

fn decide(input: &[u8]) -> Option<Vec<u8>> {
    let mut f = Frame { left: input };
    if f.bytes(4)? != b"RBP1" { return None; }
    let op = f.bytes(1)?[0];
    let mut out = b"RBP1".to_vec();
    if op == b'V' || op == b'W' {
        let count = f.count(MAX_BATCH)?;
        for _ in 0..count {
            let value = f.name(MAX_WIRE)?;
            let valid = if op == b'V' { good_short(value) } else { good_wire(value) };
            out.push(if valid { 1 } else { 0 });
        }
    } else if op == b'I' {
        let branches = f.names(MAX_BRANCHES)?;
        let directories = f.names(MAX_DIRS)?;
        if !unique(&branches) { return None; }
        out.push(if inventory(&branches, &directories) { 1 } else { 0 });
    } else if op == b'C' {
        let candidate = f.name(MAX_NAME)?;
        if !good_short(candidate) { return None; }
        let current = f.names(MAX_BRANCHES)?;
        out.push(if has_collision(&current, candidate) { 1 } else { 0 });
    } else if op == b'L' {
        let candidate = f.name(MAX_WIRE)?;
        let own = f.bytes(1)?[0];
        if own > 1 { return None; }
        let current = f.names(MAX_LARGE_BRANCHES)?;
        let directories = f.names(MAX_LARGE_ENTRIES)?;
        let locks = f.names(MAX_LARGE_ENTRIES)?;
        if current.len() + directories.len() + locks.len() > MAX_LARGE_ENTRIES || !unique(&current) { return None; }
        out.push(large(candidate, &current, &directories, &locks, own == 1));
    } else {
        return None;
    }
    if !f.left.is_empty() { return None; }
    Some(out)
}

fn main() -> io::Result<ExitCode> {
    let mut buf = Vec::new();
    io::stdin().take((MAX_FRAME + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > MAX_FRAME { return Ok(ExitCode::from(2)); }
    match decide(&buf) {
        Some(reply) => {
            io::stdout().write_all(&reply)?;
            Ok(ExitCode::SUCCESS)
        }
        None => Ok(ExitCode::from(2)),
    }
}
