// SPDX-License-Identifier: MIT
// Rattle x86-64 guest. Pure Smart HTTP framing: no repository, socket, or key.
use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

const MAX_BODY: usize = 256 * 1024;
const MAX_LINE: usize = 2048;
const MAX_WANTS: usize = 128;
const MAX_HAVES: usize = 4096;
const OID: usize = 40;
const ZERO: &[u8] = b"0000000000000000000000000000000000000000";
const SYMREF: &[u8] = b"symref=HEAD:refs/heads/main";
const NAK_ROUND: &[u8] = b"R0008NAK\n";
const NAK_FINAL: &[u8] = b"F0008NAK\n";

fn hex_lower(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f')
}

fn valid_oid(bytes: &[u8]) -> bool {
    if bytes.len() != OID || bytes == ZERO { return false; }
    for &b in bytes {
        if !hex_lower(b) { return false; }
    }
    true
}

fn digit(b: u8) -> Option<usize> {
    if b >= b'0' && b <= b'9' { Some((b - b'0') as usize) }
    else if b >= b'a' && b <= b'f' { Some((b - b'a') as usize + 10) }
    else if b >= b'A' && b <= b'F' { Some((b - b'A') as usize + 10) }
    else { None }
}

fn pkt(out: &mut Vec<u8>, message: &[u8]) {
    // Called only with fixed constants or one previously validated 40-byte OID.
    let n = message.len() + 4;
    let alphabet = b"0123456789abcdef";
    out.extend_from_slice(&[
        alphabet[(n >> 12) & 15], alphabet[(n >> 8) & 15],
        alphabet[(n >> 4) & 15], alphabet[n & 15],
    ]);
    out.extend_from_slice(message);
}

fn advertisement(version: &[u8], pin: &[u8]) -> Option<Vec<u8>> {
    if version != b"0" && version != b"1" { return None; }
    let unborn = pin == b"-";
    if !unborn && !valid_oid(pin) { return None; }
    let mut out = Vec::new();
    pkt(&mut out, b"# service=git-upload-pack\n");
    out.extend_from_slice(b"0000");
    if version == b"1" { pkt(&mut out, b"version 1\n"); }
    if unborn {
        let mut line = ZERO.to_vec();
        line.extend_from_slice(b" capabilities^{}\0\n");
        pkt(&mut out, &line);
    } else {
        let mut line = pin.to_vec();
        line.extend_from_slice(b" HEAD\0");
        line.extend_from_slice(SYMREF);
        line.push(b'\n');
        pkt(&mut out, &line);
        let mut main = pin.to_vec();
        main.extend_from_slice(b" refs/heads/main\n");
        pkt(&mut out, &main);
    }
    out.extend_from_slice(b"0000");
    Some(out)
}

enum Decision {
    Round,
    Final,
    OtherTip,
}

fn starts(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && &data[..prefix.len()] == prefix
}

fn plan(raw: &[u8], pin: &[u8]) -> Option<Decision> {
    if raw.is_empty() || raw.len() > MAX_BODY || !valid_oid(pin) { return None; }
    // Phase 0 wants; 1 optional haves; 2 a terminal flush or done.
    let mut pos = 0;
    let mut phase = 0;
    let mut wants = 0;
    let mut haves = 0;
    let mut anchored = true;
    let mut done = false;
    while pos < raw.len() {
        if phase == 2 || raw.len() - pos < 4 { return None; }
        let size = (digit(raw[pos])? << 12) | (digit(raw[pos + 1])? << 8)
                 | (digit(raw[pos + 2])? << 4) | digit(raw[pos + 3])?;
        if size == 0 {
            if phase == 0 && wants > 0 { phase = 1; }
            else if phase == 1 { phase = 2; }
            else { return None; }
            pos += 4;
            continue;
        }
        if size <= 4 || size > MAX_LINE + 4 || size > raw.len() - pos { return None; }
        let mut line = &raw[pos + 4..pos + size];
        pos += size;
        if line[line.len() - 1] == b'\n' { line = &line[..line.len() - 1]; }
        if phase == 0 && starts(line, b"want ") {
            if wants >= MAX_WANTS || line.len() < 5 + OID { return None; }
            let oid = &line[5..5 + OID];
            let rest = &line[5 + OID..];
            if !valid_oid(oid) { return None; }
            if !rest.is_empty() && (wants != 0 || !starts(rest, b" ") || &rest[1..] != SYMREF) {
                return None;
            }
            if oid != pin { anchored = false; }
            wants += 1;
        } else if phase == 1 && starts(line, b"have ") {
            if haves >= MAX_HAVES || !valid_oid(&line[5..]) { return None; }
            haves += 1; // Even duplicate hints are charged and never influence the plan.
        } else if phase == 1 && line == b"done" {
            phase = 2;
            done = true;
        } else {
            return None;
        }
    }
    if phase == 0 || (phase == 1 && haves != 0) { return None; }
    if !anchored { return Some(Decision::OtherTip); }
    if done { Some(Decision::Final) } else { Some(Decision::Round) }
}

fn main() -> io::Result<ExitCode> {
    let args: Vec<String> = env::args().collect();
    if args.len() == 4 && args[1] == "advertise" {
        if let Some(out) = advertisement(args[2].as_bytes(), args[3].as_bytes()) {
            io::stdout().write_all(&out)?;
            return Ok(ExitCode::SUCCESS);
        }
    } else if args.len() == 3 && args[1] == "plan" {
        let pin = args[2].as_bytes();
        if !valid_oid(pin) { return Ok(ExitCode::from(2)); }
        let mut raw = Vec::new();
        io::stdin().take((MAX_BODY + 1) as u64).read_to_end(&mut raw)?;
        match plan(&raw, pin) {
            Some(Decision::Round) => {
                io::stdout().write_all(NAK_ROUND)?;
                return Ok(ExitCode::SUCCESS);
            }
            Some(Decision::Final) => {
                io::stdout().write_all(NAK_FINAL)?;
                return Ok(ExitCode::SUCCESS);
            }
            Some(Decision::OtherTip) => return Ok(ExitCode::from(3)),
            None => {}
        }
    }
    Ok(ExitCode::from(2))
}
