// SPDX-License-Identifier: MIT
// Branch-only wire planning from one host-captured snapshot. No FS, ACL or commits.
#[path="branch_rule.rs"] mod branch_policy;

use std::io::Read;
use branch_policy::{collision, good_short, good_wire};

const ROOT: &[u8] = b"refs/heads/";
const MAIN: &[u8] = b"main";
const SYM: &[u8] = b"symref=HEAD:refs/heads/main";
const UPLOAD_CAPS: &[u8] = b"symref=HEAD:refs/heads/main multi_ack_detailed";
const ZERO: &[u8] = b"0000000000000000000000000000000000000000";
const RECEIVE_CAPS: &[u8] = b"report-status ofs-delta object-format=sha1";
const RECEIVE_DELETE_CAPS: &[u8] = b"report-status delete-refs ofs-delta object-format=sha1";
const MAX_REFS: usize = 128;
const MAX_ENTRIES: usize = 1280;
const MAX_SNAPSHOT: usize = 272 * 1024;
const MAX_UPLOAD: usize = 256 * 1024;
const MAX_CONTROL: usize = 2048;
pub(crate) const MAX_HAVES: usize = 4096;
use rv_kernel::ordinary_limits::{GRAPH_OBJECTS, INCOMING_PACK as MAX_PACK, RELEASE_TAGS};
use rv_owner_custody::PublishedRelease;
pub(crate) const MAX_WANTS:usize=MAX_REFS+RELEASE_TAGS;
const BAD: u8 = 2;
const UNPUBLISHED: u8 = 3;
const POLICY: u8 = 4;

fn oid(bytes: &[u8], allow_zero: bool) -> bool {
    if bytes.len() != 40 || (!allow_zero && bytes == ZERO) { return false; }
    for &b in bytes {
        if !(b'0' <= b && b <= b'9') && !(b'a' <= b && b <= b'f') { return false; }
    }
    true
}

fn starts(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && &data[..prefix.len()] == prefix
}

fn hex(b: u8) -> Option<usize> {
    if b'0' <= b && b <= b'9' { Some((b - b'0') as usize) }
    else if b'a' <= b && b <= b'f' { Some((b - b'a') as usize + 10) }
    else if b'A' <= b && b <= b'F' { Some((b - b'A') as usize + 10) }
    else { None }
}

fn packet_size(data: &[u8]) -> Option<usize> {
    if data.len() < 4 { return None; }
    Some((hex(data[0])? << 12) | (hex(data[1])? << 8) | (hex(data[2])? << 4) | hex(data[3])?)
}

fn pkt(out: &mut Vec<u8>, line: &[u8]) {
    // Only bounded, already validated local names and fixed metadata reach here.
    let n = line.len() + 4;
    let h = b"0123456789abcdef";
    out.extend_from_slice(&[h[(n>>12)&15], h[(n>>8)&15], h[(n>>4)&15], h[n&15]]);
    out.extend_from_slice(line);
}

struct Frame<'a> { left: &'a [u8] }

impl<'a> Frame<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        if count > self.left.len() { return None; }
        let data = self.left;
        self.left = &data[count..];
        Some(&data[..count])
    }
    fn count(&mut self, limit: usize) -> Option<usize> {
        let raw = self.take(2)?;
        let n = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        if n > limit { return None; }
        Some(n)
    }
    fn name(&mut self) -> Option<&'a [u8]> {
        let n = self.count(192)?;
        let name = self.take(n)?;
        if !good_short(name) { return None; }
        Some(name)
    }
}

#[derive(Clone, Copy)]
struct RefRow<'a> { name: &'a [u8], value: &'a [u8] }

struct Snapshot<'a> {
    refs: Vec<RefRow<'a>>,
    dirs: Vec<&'a [u8]>,
    locks: Vec<&'a [u8]>,
}

impl<'a> Snapshot<'a> {
    fn tip(&self, name: &[u8]) -> Option<&'a [u8]> {
        for row in &self.refs {
            if row.name == name { return Some(row.value); }
        }
        None
    }
    fn contains_tip(&self, value: &[u8]) -> bool {
        self.refs.iter().any(|row| row.value == value)
    }
}

fn rows<'a>(frame: &mut Frame<'a>, count: usize, packed: bool) -> Option<Vec<RefRow<'a>>> {
    let mut result: Vec<RefRow<'a>> = Vec::new();
    for _ in 0..count {
        let name = frame.name()?;
        if packed && name.contains(&b'/') { return None; }
        let value = frame.take(40)?;
        if !oid(value, false) { return None; }
        if let Some(last) = result.last() {
            if last.name >= name { return None; }
        }
        result.push(RefRow { name, value });
    }
    Some(result)
}

fn names<'a>(frame: &mut Frame<'a>, count: usize) -> Option<Vec<&'a [u8]>> {
    let mut result: Vec<&'a [u8]> = Vec::new();
    for _ in 0..count {
        let name = frame.name()?;
        if let Some(last) = result.last() {
            if *last >= name { return None; }
        }
        result.push(name);
    }
    Some(result)
}

fn listed(names: &[&[u8]], name: &[u8]) -> bool {
    names.iter().any(|value| *value == name)
}

fn parents_listed(name: &[u8], dirs: &[&[u8]]) -> bool {
    for (i, &b) in name.iter().enumerate() {
        if b == b'/' && !listed(dirs, &name[..i]) { return false; }
    }
    true
}

fn effective<'a>(packed: &[RefRow<'a>], loose: &[RefRow<'a>]) -> Option<Vec<RefRow<'a>>> {
    let mut refs: Vec<RefRow<'a>> = Vec::new();
    let mut p = 0;
    let mut l = 0;
    while p < packed.len() || l < loose.len() {
        if refs.len() == MAX_REFS { return None; }
        let chosen;
        if l == loose.len() || (p < packed.len() && packed[p].name < loose[l].name) {
            chosen = packed[p];
            p += 1;
        } else {
            chosen = loose[l];
            l += 1;
            if p < packed.len() && packed[p].name == chosen.name { p += 1; }
        }
        if refs.iter().any(|prior| collision(prior.name, chosen.name)) { return None; }
        refs.push(chosen);
    }
    Some(refs)
}

fn snapshot(data: &[u8]) -> Option<Snapshot<'_>> {
    let mut frame = Frame { left: data };
    let p = frame.count(MAX_REFS)?;
    let l = frame.count(MAX_REFS)?;
    let d = frame.count(MAX_ENTRIES)?;
    let k = frame.count(MAX_ENTRIES)?;
    if l + d + k > MAX_ENTRIES { return None; }
    let packed = rows(&mut frame, p, true)?;
    let loose = rows(&mut frame, l, false)?;
    let dirs = names(&mut frame, d)?;
    let locks = names(&mut frame, k)?;
    if !frame.left.is_empty() { return None; }
    for dir in &dirs {
        if dir.len() + 2 > 192 || dir.iter().filter(|b| **b == b'/').count() >= 7
            || !parents_listed(dir, &dirs) { return None; }
    }
    for row in &loose {
        if !parents_listed(row.name, &dirs) { return None; }
    }
    for lock in &locks {
        if !parents_listed(lock, &dirs) { return None; }
    }
    let refs = effective(&packed, &loose)?;
    // An actual namespace directory cannot simultaneously be a branch, even
    // if that branch comes only from packed-refs. Parent closure was checked.
    if refs.iter().any(|row| listed(&dirs, row.name)) { return None; }
    let snap = Snapshot { refs, dirs, locks };
    if !snap.refs.is_empty() && snap.tip(MAIN).is_none() { return None; }
    Some(snap)
}

fn one_ref(out: &mut Vec<u8>, value: &[u8], reference: &[u8], caps: Option<&[u8]>) {
    let mut row = value.to_vec();
    row.push(b' ');
    row.extend_from_slice(reference);
    if let Some(cap) = caps {
        row.push(0);
        row.extend_from_slice(cap);
    }
    row.push(b'\n');
    pkt(out, &row);
}

fn advertise(s: &Snapshot, upload: bool, v1: bool, tags: &[PublishedRelease]) -> Vec<u8> {
    advertise_with_delete(s, upload, v1, tags, false)
}

fn advertise_with_delete(s: &Snapshot, upload: bool, v1: bool, tags: &[PublishedRelease], deletion: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let receive_caps = if deletion { RECEIVE_DELETE_CAPS } else { RECEIVE_CAPS };
    pkt(&mut out, if upload { b"# service=git-upload-pack\n" } else { b"# service=git-receive-pack\n" });
    out.extend_from_slice(b"0000");
    if v1 { pkt(&mut out, b"version 1\n"); }
    if s.refs.is_empty() {
        one_ref(&mut out, ZERO, b"capabilities^{}", Some(if upload { b"" } else { receive_caps }));
    } else {
        if upload {
            if let Some(main) = s.tip(MAIN) {
                one_ref(&mut out, main, b"HEAD", Some(UPLOAD_CAPS));
            }
        }
        for (i, row) in s.refs.iter().enumerate() {
            let mut reference = ROOT.to_vec();
            reference.extend_from_slice(row.name);
            one_ref(&mut out, row.value, &reference, if !upload && i == 0 { Some(receive_caps) } else { None });
        }
        if upload {
            for tag in tags {
                one_ref(&mut out, crate::gitread::hex(&tag.pin).as_bytes(),
                    format!("refs/tags/{}",tag.tag).as_bytes(), None);
            }
        }
    }
    out.extend_from_slice(b"0000");
    out
}

fn no_lf(line: &[u8]) -> &[u8] {
    if !line.is_empty() && line[line.len()-1] == b'\n' { &line[..line.len()-1] } else { line }
}

fn upload(input: &[u8], s: &Snapshot, tags: &[PublishedRelease]) -> Result<Vec<u8>,u8> {
    if input.is_empty() || input.len() > MAX_UPLOAD { return Err(BAD); }
    let pins=tags.iter().map(|tag|crate::gitread::hex(&tag.pin)).collect::<Vec<_>>();
    let mut pos = 0;
    let mut stage = 0;
    let mut seen = 0;
    let mut haves = Vec::new();
    let mut finished = false;
    let mut detailed = false;
    let mut allowed = true;
    let mut unique: Vec<&[u8]> = Vec::new();
    while pos < input.len() {
        if stage == 2 { return Err(BAD); }
        let n = packet_size(&input[pos..]).ok_or(BAD)?;
        if n == 0 {
            if stage == 0 && seen > 0 { stage = 1; }
            else if stage == 1 { stage = 2; }
            else { return Err(BAD); }
            pos += 4;
            continue;
        }
        if n <= 4 || n > MAX_CONTROL + 4 || n > input.len() - pos { return Err(BAD); }
        let line = no_lf(&input[pos + 4..pos + n]);
        pos += n;
        if stage == 0 && starts(line, b"want ") {
            if line.len() < 45 || seen >= MAX_WANTS { return Err(BAD); }
            let value = &line[5..45];
            if !oid(value, false) { return Err(BAD); }
            let rest = &line[45..];
            if !rest.is_empty() {
                let mut symref = false;
                if seen != 0 || s.tip(MAIN).is_none() || !starts(rest, b" ") { return Err(BAD); }
                for cap in rest[1..].split(|b| *b == b' ') {
                    match cap {
                        b"multi_ack_detailed" if !detailed => detailed = true,
                        SYM if !symref => symref = true,
                        _ => return Err(BAD),
                    }
                }
            }
            if !s.contains_tip(value) && !pins.iter().any(|id|id.as_bytes()==value) { allowed = false; }
            if !listed(&unique, value) { unique.push(value); }
            seen += 1;
        } else if stage == 1 && starts(line, b"have ") {
            if haves.len() >= MAX_HAVES || !oid(&line[5..], false) { return Err(BAD); }
            haves.push(&line[5..]);
        } else if stage == 1 && line == b"done" {
            finished = true;
            stage = 2;
        } else { return Err(BAD); }
    }
    if stage == 0 || (stage == 1 && !haves.is_empty()) { return Err(BAD); }
    if !allowed { return Err(UNPUBLISHED); }
    let mut out = b"RNU2".to_vec();
    out.push(match (finished, detailed) {
        (true, true) => b'D',
        (true, false) => b'F',
        (false, true) => b'C',
        (false, false) => b'R',
    });
    out.extend_from_slice(&(unique.len() as u16).to_be_bytes());
    out.extend_from_slice(&(haves.len() as u16).to_be_bytes());
    for value in unique { out.extend_from_slice(value); }
    for value in haves { out.extend_from_slice(value); }
    Ok(out)
}

fn caps(data: &[u8]) -> Option<u8> {
    let input = if starts(data, b" ") { &data[1..] } else { data };
    let mut bits = 0;
    for field in input.split(|b| *b == b' ') {
        let bit = if field == b"report-status" { 1 }
                  else if field == b"object-format=sha1" { 2 }
                  else if field == b"quiet" { 4 }
                  else { return None; };
        if bits & bit != 0 { return None; }
        bits |= bit;
    }
    if bits & 1 == 0 { return None; }
    Some(bits)
}

fn command<'a>(raw: &'a [u8], s: &Snapshot, deletion: bool)
    -> Result<(u8,u8,&'a [u8],&'a [u8],&'a [u8]),u8> {
    let raw = no_lf(raw);
    if raw.len() < 83 || raw[40] != b' ' || raw[81] != b' ' { return Err(BAD); }
    let old = &raw[..40];
    let new = &raw[41..81];
    if !oid(old, true) || !oid(new, true) { return Err(BAD); }
    let mut parts = raw[82..].split(|b| *b == 0);
    let name = parts.next().ok_or(BAD)?;
    let flags = caps(parts.next().ok_or(BAD)?).ok_or(BAD)?;
    if parts.next().is_some() { return Err(BAD); }
    if !good_wire(name) || old == new || (!deletion && new == ZERO) { return Err(POLICY); }
    let short = &name[ROOT.len()..];
    if s.locks.iter().any(|lock| *lock == short || collision(lock, short)) { return Err(POLICY); }
    let mode = if let Some(expected) = s.tip(short) {
        if old != expected { return Err(UNPUBLISHED); }
        if new == ZERO { b'D' } else { b'U' }
    } else {
        if old != ZERO { return Err(UNPUBLISHED); }
        if s.refs.len() >= MAX_REFS || (short != MAIN && s.tip(MAIN).is_none())
            || listed(&s.dirs, short) || s.refs.iter().any(|row| collision(row.name, short)) { return Err(POLICY); }
        b'C'
    };
    Ok((mode, flags, short, old, new))
}

fn pack_framing(input: &mut impl Read) -> Result<(usize,u32),u8> {
    let mut header = [0u8;12];
    let first = input.read(&mut header[..1]).map_err(|_| BAD)?;
    if first == 0 { return Ok((0,0)); }
    input.read_exact(&mut header[1..]).map_err(|_| BAD)?;
    if &header[..8] != b"PACK\0\0\0\x02" { return Err(BAD); }
    let count = u32::from_be_bytes([header[8],header[9],header[10],header[11]]);
    if count as usize > GRAPH_OBJECTS { return Err(BAD); }
    let mut total = header.len();
    let mut block = [0u8;32768];
    loop {
        let take = (MAX_PACK + 1 - total).min(block.len());
        let got = input.read(&mut block[..take]).map_err(|_| BAD)?;
        if got == 0 { break; }
        total += got;
        if total > MAX_PACK { return Err(BAD); }
    }
    if total < 32 + count as usize || (count == 0 && total != 32) { return Err(BAD); }
    Ok((total,count))
}

fn receive(input: &mut impl Read, s: &Snapshot, deletion: bool) -> Result<Vec<u8>,u8> {
    let mut size = [0u8;4];
    input.read_exact(&mut size).map_err(|_| BAD)?;
    let n = packet_size(&size).ok_or(BAD)?;
    if n <= 4 || n > MAX_CONTROL { return Err(BAD); }
    let mut raw = [0u8;MAX_CONTROL - 4];
    input.read_exact(&mut raw[..n-4]).map_err(|_| BAD)?;
    input.read_exact(&mut size).map_err(|_| BAD)?;
    if &size != b"0000" { return Err(BAD); }
    let (mode, flags, name, old, new) = command(&raw[..n-4], s, deletion)?;
    let (total, count) = pack_framing(input)?;
    if mode == b'D' && total != 0 { return Err(BAD); }
    let mut out = b"RNW1".to_vec();
    out.extend_from_slice(&[mode,flags]);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(old);
    out.extend_from_slice(new);
    out.extend_from_slice(&((n+4) as u32).to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    Ok(out)
}

pub fn run(op: &str, bytes:&[u8], tags: &[PublishedRelease]) -> Result<Vec<u8>,u8> {
    if tags.len()>RELEASE_TAGS { return Err(BAD); }
    let mut stdin = std::io::Cursor::new(bytes);
    let mut header = [0u8;8];
    stdin.read_exact(&mut header).map_err(|_| BAD)?;
    if &header[..4] != b"RNR1" { return Err(BAD); }
    let size = u32::from_be_bytes([header[4],header[5],header[6],header[7]]) as usize;
    if size < 8 || size > MAX_SNAPSHOT { return Err(BAD); }
    let mut raw = vec![0u8;size];
    stdin.read_exact(&mut raw).map_err(|_| BAD)?;
    let s = snapshot(&raw).ok_or(BAD)?;
    if op == "plan-upload" {
        let mut wire = Vec::new();
        stdin.take((MAX_UPLOAD+1) as u64).read_to_end(&mut wire).map_err(|_| BAD)?;
        upload(&wire, &s,tags)
    } else if matches!(op, "plan-receive" | "plan-receive-delete") {
        receive(&mut stdin, &s, op == "plan-receive-delete")
    } else {
        let mut trailing = [0u8;1];
        if stdin.read(&mut trailing).map_err(|_| BAD)? != 0 { return Err(BAD); }
        if op == "advertise-upload-v0" { Ok(advertise(&s,true,false,tags)) }
        else if op == "advertise-upload-v1" { Ok(advertise(&s,true,true,tags)) }
        else if op == "advertise-receive" { Ok(advertise(&s,false,false,&[])) }
        else if op == "advertise-receive-delete" { Ok(advertise_with_delete(&s,false,false,&[],true)) }
        else { Err(BAD) }
    }
}


#[cfg(test)]mod one_step_branch_wire_tests{
 use super::*;

 #[test]fn release_pins_only_enter_upload_advertisement_and_wants(){
  let tip=[b'1';40];
  let s=Snapshot{refs:vec![RefRow{name:b"main",value:&tip}],dirs:vec![],locks:vec![]};
  let tags=[PublishedRelease{tag:"v1.0".into(),branch:"main".into(),pin:[0x22;20]}];
  let read=advertise(&s,true,false,&tags);
  let write=advertise(&s,false,false,&tags);
  let tag=b"refs/tags/v1.0";
  assert!(read.windows(tag.len()).any(|x|x==tag));
  assert!(!write.windows(tag.len()).any(|x|x==tag));
  let pin=crate::gitread::hex(&tags[0].pin);
  let mut request=Vec::new();pkt(&mut request,format!("want {pin}\n").as_bytes());
  request.extend_from_slice(b"0000");pkt(&mut request,b"done\n");
  assert!(upload(&request,&s,&tags).is_ok());
  assert_eq!(upload(&request,&s,&[]),Err(UNPUBLISHED));
  let update=format!("{} {} refs/tags/v1.0\0report-status", "0".repeat(40),pin);
  assert_eq!(command(update.as_bytes(),&s,false),Err(POLICY));
 }

 #[test]fn detailed_negotiation_preserves_have_candidates_in_both_rounds(){
  let tip=[b'1';40];let other=[b'2';40];
  let snapshot=Snapshot{refs:vec![RefRow{name:b"main",value:&tip}],dirs:vec![],locks:vec![]};
  let mut request=Vec::new();
  pkt(&mut request,&[&b"want "[..],&tip,b" multi_ack_detailed\n"].concat());
  request.extend_from_slice(b"0000");
  pkt(&mut request,&[&b"have "[..],&other,b"\n"].concat());
  let mut round=request.clone();round.extend_from_slice(b"0000");
  let mut done=request;pkt(&mut done,b"done\n");
  for (input,marker) in [(round,b'C'),(done,b'D')]{
   let plan=upload(&input,&snapshot,&[]).unwrap();
   assert_eq!(&plan[..9],&[b'R',b'N',b'U',b'2',marker,0,1,0,1]);
   assert_eq!(&plan[9..],&[tip,other].concat());
  }
 }

 #[test]fn existing_snapshot_still_requires_absent_ref_and_no_collision(){
  let old=[b'1';40];let new=[b'2';40];
  let s=Snapshot{refs:vec![RefRow{name:b"main",value:&old},RefRow{name:b"feature",value:&old}],dirs:vec![],locks:vec![]};
  let packet=|old:&[u8],new:&[u8],branch:&str|->Vec<u8>{
   let mut b=old.to_vec();b.push(b' ');b.extend_from_slice(new);b.extend_from_slice(format!(" refs/heads/{branch}\0report-status").as_bytes());b
  };
  let valid=packet(ZERO,&new,"topic/child");
  assert_eq!(command(&valid,&s,false).unwrap().0,b'C');
  for branch in ["main","feature","feature/child"]{
   assert!(command(&packet(ZERO,&new,branch),&s,false).is_err());
  }
  assert!(command(&packet(&old,&new,"topic"),&s,false).is_err());
  assert!(command(&packet(&old,ZERO,"main"),&s,false).is_err());
  let locked=Snapshot{refs:s.refs,dirs:vec![],locks:vec![b"topic"]};
  assert!(command(&valid,&locked,false).is_err());
 }

 #[test]fn deletion_uses_one_exact_existing_ref_and_no_pack(){
  let old=[b'1';40];
  let snap=Snapshot{refs:vec![RefRow{name:b"feature",value:&old},RefRow{name:b"main",value:&old}],dirs:vec![],locks:vec![]};
  let mut bytes=Vec::new();
  pkt(&mut bytes,&[&old[..],b" ",ZERO,b" refs/heads/feature\0report-status"].concat());
  bytes.extend_from_slice(b"0000");
  assert_eq!(receive(&mut bytes.as_slice(),&snap,false),Err(POLICY));
  assert_eq!(&receive(&mut bytes.as_slice(),&snap,true).unwrap()[..5],b"RNW1D");
  bytes.extend_from_slice(b"PACK\0\0\0\x02\0\0\0\0");
  bytes.extend_from_slice(&[0;20]);
  assert_eq!(receive(&mut bytes.as_slice(),&snap,true),Err(BAD));
 }
}
