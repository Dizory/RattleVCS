// SPDX-License-Identifier: MIT
// Rattle x86-64 packet framing only. No repository, network, or key access.
use std::env;
use std::io::{self, Read, Write};
use std::process::ExitCode;

const OID: usize = 40;
const ZERO: &[u8] = b"0000000000000000000000000000000000000000";
const MAIN: &[u8] = b"refs/heads/main";
const CAPS: &[u8] = b"\0report-status no-thin object-format=sha1\n";
const MAX_COMMAND: usize = 2048;
const MAX_PACK: usize = 16 * 1024 * 1024 + 20;
const MAX_OBJECTS: u32 = 2048;
const MALFORMED: u8 = 2;
const STALE: u8 = 3;
const OUTSIDE_SCOPE: u8 = 4;

fn oid_shape(bytes: &[u8]) -> bool {
    if bytes.len() != OID { return false; }
    for &b in bytes {
        if !(b >= b'0' && b <= b'9') && !(b >= b'a' && b <= b'f') { return false; }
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
    // Only known fixed strings and one previously checked 40-byte pin.
    let n = message.len() + 4;
    let alphabet = b"0123456789abcdef";
    out.extend_from_slice(&[
        alphabet[(n >> 12) & 15], alphabet[(n >> 8) & 15],
        alphabet[(n >> 4) & 15], alphabet[n & 15],
    ]);
    out.extend_from_slice(message);
}

fn advertisement(pin: &[u8]) -> Option<Vec<u8>> {
    let unborn = pin == b"-";
    if !unborn && (!oid_shape(pin) || pin == ZERO) { return None; }
    let mut out = Vec::new();
    pkt(&mut out, b"# service=git-receive-pack\n");
    out.extend_from_slice(b"0000");
    let mut refline = if unborn { ZERO.to_vec() } else { pin.to_vec() };
    refline.push(b' ');
    refline.extend_from_slice(if unborn { b"capabilities^{}" } else { MAIN });
    refline.extend_from_slice(CAPS);
    pkt(&mut out, &refline);
    out.extend_from_slice(b"0000");
    Some(out)
}

fn packet_size(raw: &[u8; 4]) -> Option<usize> {
    let n = (digit(raw[0])? << 12) | (digit(raw[1])? << 8)
          | (digit(raw[2])? << 4) | digit(raw[3])?;
    if n <= 4 || n > MAX_COMMAND { return None; }
    Some(n)
}

fn cap_flags(caps: &[u8]) -> Option<u8> {
    let mut rest = caps;
    // Stock send-pack writes a leading space after the command/caps NUL.
    if !rest.is_empty() && rest[0] == b' ' { rest = &rest[1..]; }
    if rest.is_empty() { return None; }
    let mut flags = 0u8;
    for part in rest.split(|b| *b == b' ') {
        let bit = if part == b"report-status" { 1 }
                  else if part == b"object-format=sha1" { 2 }
                  else { return None; };
        if flags & bit != 0 { return None; }
        flags |= bit;
    }
    if flags & 1 == 0 { return None; }
    Some(flags)
}

fn parse_command<'a>(raw: &'a [u8], pin: &[u8]) -> Result<(&'a [u8], u8), u8> {
    if raw.len() < 83 || raw[40] != b' ' || raw[81] != b' ' { return Err(MALFORMED); }
    let old = &raw[..40];
    let new = &raw[41..81];
    if !oid_shape(old) || !oid_shape(new) { return Err(MALFORMED); }
    let mut remain = &raw[82..];
    if !remain.is_empty() && remain[remain.len() - 1] == b'\n' {
        remain = &remain[..remain.len() - 1];
    }
    let mut split = remain.split(|b| *b == 0);
    let reference = split.next().ok_or(MALFORMED)?;
    let flags = cap_flags(split.next().ok_or(MALFORMED)?).ok_or(MALFORMED)?;
    if split.next().is_some() { return Err(MALFORMED); }
    if reference != MAIN || new == ZERO || old == new { return Err(OUTSIDE_SCOPE); }
    let expected = if pin == b"-" { ZERO } else { pin };
    if old != expected { return Err(STALE); }
    if old == ZERO { return Err(OUTSIDE_SCOPE); } // no first-ref creation in this proof
    Ok((new, flags))
}

fn fresh_plan(pin: &[u8]) -> Result<Vec<u8>, u8> {
    if pin != b"-" && (!oid_shape(pin) || pin == ZERO) { return Err(MALFORMED); }
    let mut stdin = io::stdin();
    let mut header = [0u8; 4];
    stdin.read_exact(&mut header).map_err(|_| MALFORMED)?;
    let n = packet_size(&header).ok_or(MALFORMED)?;
    let mut command = [0u8; MAX_COMMAND - 4];
    stdin.read_exact(&mut command[..n - 4]).map_err(|_| MALFORMED)?;
    stdin.read_exact(&mut header).map_err(|_| MALFORMED)?;
    if &header != b"0000" { return Err(MALFORMED); }
    let (new, caps) = parse_command(&command[..n - 4], pin)?;
    let mut pack = [0u8; 12];
    stdin.read_exact(&mut pack).map_err(|_| MALFORMED)?;
    if &pack[..8] != b"PACK\0\0\0\x02" { return Err(MALFORMED); }
    let count = u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]);
    if count == 0 || count > MAX_OBJECTS { return Err(MALFORMED); }

    // Count the remaining bytes without retaining or interpreting PACK content.
    // The host, not this framing guest, verifies every object and the trailer.
    let mut scratch = [0u8; 32768];
    let mut size = pack.len();
    loop {
        let take = (MAX_PACK + 1 - size).min(scratch.len());
        let read = stdin.read(&mut scratch[..take]).map_err(|_| MALFORMED)?;
        if read == 0 { break; }
        size += read;
        if size > MAX_PACK { return Err(MALFORMED); }
    }
    if size < 32 + count as usize { return Err(MALFORMED); }

    // Internal non-wire plan. Successful parse is not accepted push.
    let mut response = b"RVP1".to_vec();
    response.push(caps);
    response.extend_from_slice(pin);
    response.extend_from_slice(new);
    response.extend_from_slice(&((n + 4) as u32).to_be_bytes());
    response.extend_from_slice(&(size as u32).to_be_bytes());
    response.extend_from_slice(&count.to_be_bytes());
    Ok(response)
}

fn main() -> io::Result<ExitCode> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 { return Ok(ExitCode::from(MALFORMED)); }
    let pin = args[2].as_bytes();
    let result = if args[1] == "advertise" {
        advertisement(pin).ok_or(MALFORMED)
    } else if args[1] == "plan" {
        fresh_plan(pin)
    } else {
        Err(MALFORMED)
    };
    match result {
        Ok(bytes) => {
            io::stdout().write_all(&bytes)?;
            Ok(ExitCode::SUCCESS)
        }
        Err(code) => Ok(ExitCode::from(code)),
    }
}
