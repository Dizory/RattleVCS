// SPDX-License-Identifier: MIT
//! Find the end of one Git receive pack on the bidirectional SSH stream.
//! The owner independently checks hashes, CRCs, delta bases, reachability,
//! authorization and publication. This reader forwards the exact wire bytes.

use super::invalid;
use rv_kernel::ordinary_limits::{GRAPH_OBJECTS, INCOMING_PACK};
use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use std::io::{self, BufRead, Read};

const MAX_INFLATED: usize = 64 * 1024 * 1024;

pub fn pkt(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = [0; 4];
    if input.read(&mut prefix[..1])? == 0 { return Ok(None); }
    input.read_exact(&mut prefix[1..])?;
    let width = std::str::from_utf8(&prefix).ok().and_then(|s| usize::from_str_radix(s, 16).ok())
        .ok_or_else(invalid)?;
    if width == 0 { return Ok(Some(prefix.to_vec())); }
    if !(5..=2052).contains(&width) { return Err(invalid()); }
    let mut data = vec![0; width];
    data[..4].copy_from_slice(&prefix);
    input.read_exact(&mut data[4..])?;
    Ok(Some(data))
}

fn append(input: &mut impl Read, out: &mut Vec<u8>, size: usize, cap: usize) -> io::Result<()> {
    let start = out.len();
    let end = start.checked_add(size).filter(|n| *n <= cap).ok_or_else(invalid)?;
    out.resize(end, 0);
    input.read_exact(&mut out[start..end])
}

fn byte(input: &mut impl Read, out: &mut Vec<u8>, cap: usize) -> io::Result<u8> {
    append(input, out, 1, cap)?;
    Ok(out[out.len() - 1])
}

pub fn pack(input: &mut impl BufRead, out: &mut Vec<u8>) -> io::Result<()> {
    if input.fill_buf()?.is_empty() { return Ok(()); }
    let start = out.len();
    let cap = start + INCOMING_PACK;
    append(input, out, 12, cap)?;
    let header = &out[start..];
    if &header[..8] != b"PACK\0\0\0\x02" { return Err(invalid()); }
    let count = u32::from_be_bytes(header[8..].try_into().map_err(|_| invalid())?) as usize;
    if count > GRAPH_OBJECTS { return Err(invalid()); }
    let mut remaining = MAX_INFLATED;
    for _ in 0..count {
        let mut next = byte(input, out, cap)?;
        let kind = (next >> 4) & 7;
        let mut size = usize::from(next & 15);
        let mut shift = 4;
        while next & 0x80 != 0 {
            if shift > 25 { return Err(invalid()); }
            next = byte(input, out, cap)?;
            size |= usize::from(next & 127) << shift;
            shift += 7;
        }
        if size > rv_kernel::zlib::MAX_CANONICAL { return Err(invalid()); }
        remaining = remaining.checked_sub(size).ok_or_else(invalid)?;
        match kind {
            1..=4 => {},
            6 => {
                let mut ended = false;
                for _ in 0..5 {
                    if byte(input, out, cap)? & 0x80 == 0 { ended = true; break; }
                }
                if !ended { return Err(invalid()); }
            }
            7 => append(input, out, 20, cap)?,
            _ => return Err(invalid()),
        }
        inflate_member(input, out, size, cap)?;
    }
    append(input, out, 20, cap)
}

#[repr(C)]
struct ZStream {
    next_in: *const u8,
    avail_in: c_uint,
    total_in: c_ulong,
    next_out: *mut u8,
    avail_out: c_uint,
    total_out: c_ulong,
    msg: *mut c_char,
    state: *mut c_void,
    alloc: Option<unsafe extern "C" fn(*mut c_void, c_uint, c_uint) -> *mut c_void>,
    free: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    opaque: *mut c_void,
    data_type: c_int,
    adler: c_ulong,
    reserved: c_ulong,
}

#[link(name = "libz.so.1", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn zlibVersion() -> *const c_char;
    fn inflateInit_(stream: *mut ZStream, version: *const c_char, size: c_int) -> c_int;
    fn inflate(stream: *mut ZStream, flush: c_int) -> c_int;
    fn inflateEnd(stream: *mut ZStream) -> c_int;
}

struct Inflater(Box<ZStream>);

impl Inflater {
    fn new() -> io::Result<Self> {
        // All pointer and integer fields support zero initialization. Null
        // callbacks use zlib's allocator. The allocation stays at one address
        // from inflateInit_ through inflateEnd, as required by zlib.
        let mut stream: Box<ZStream> = Box::new(unsafe { std::mem::zeroed() });
        let status = unsafe { inflateInit_(&mut *stream, zlibVersion(), std::mem::size_of::<ZStream>() as c_int) };
        if status != 0 { return Err(invalid()); }
        Ok(Self(stream))
    }
}

impl Drop for Inflater {
    fn drop(&mut self) {
        unsafe { inflateEnd(&mut *self.0) };
    }
}

fn inflate_member(input: &mut impl BufRead, out: &mut Vec<u8>, expected: usize, cap: usize) -> io::Result<()> {
    let mut stream = Inflater::new()?;
    let mut expanded = 0;
    let mut scratch = [0; 16384];
    loop {
        let read = input.fill_buf()?;
        let offered = read.len().min(cap - out.len());
        if offered == 0 { return Err(invalid()); }
        let (used, written, status) = {
            let z = &mut *stream.0;
            z.next_in = read.as_ptr();
            z.avail_in = offered as c_uint;
            z.next_out = scratch.as_mut_ptr();
            z.avail_out = scratch.len() as c_uint;
            let status = unsafe { inflate(z, 0) };
            let used = offered - z.avail_in as usize;
            let written = scratch.len() - z.avail_out as usize;
            z.next_in = std::ptr::null();
            z.next_out = std::ptr::null_mut();
            (used, written, status)
        };
        expanded += written;
        if expanded > expected || !matches!(status, 0 | 1) || (status == 0 && used == 0 && written == 0) {
            return Err(invalid());
        }
        out.extend_from_slice(&read[..used]);
        input.consume(used);
        if status == 1 {
            return (expanded == expected).then_some(()).ok_or_else(invalid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    #[test]
    fn receive_pack_stops_at_trailer_without_waiting_for_eof() {
        let bytes = b"blob 5\0hello";
        let mut data = 1u32.to_be_bytes().to_vec();
        data.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        data.extend_from_slice(bytes);
        let pack_data = rv_kernel::pack_writer::write(&data).unwrap();
        let mut all = pack_data.clone();
        all.extend_from_slice(b"next protocol data");
        let mut actual = Vec::new();
        let mut reader = BufReader::with_capacity(2, Cursor::new(all));
        pack(&mut reader, &mut actual).unwrap();
        assert_eq!(actual, pack_data);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"next protocol data");
        assert!(pack(&mut BufReader::new(Cursor::new(&pack_data[..pack_data.len() - 1])), &mut Vec::new()).is_err());
    }
}
