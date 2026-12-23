// SHA-1 for local Git object names and DIRC v2 checksums, not authentication.
// Direct implementation of FIPS 180-4 §§4.1.1, 4.2.1, 5 and 6.1.2:
// https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
const MAX_DIGEST_INPUT: usize = 16 * 1024 * 1024 + 32;

fn block(state: &mut [u32; 5], bytes: &[u8]) {
    let mut w = [0u32; 80];
    let mut i = 0;
    while i < 16 {
        let j = 4 * i;
        w[i] = ((bytes[j] as u32) << 24) | ((bytes[j + 1] as u32) << 16)
            | ((bytes[j + 2] as u32) << 8) | (bytes[j + 3] as u32);
        i += 1;
    }
    while i < 80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        i += 1;
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    i = 0;
    while i < 80 {
        let (f, k) = if i < 20 {
            ((b & c) | (!b & d), 0x5a827999u32)
        } else if i < 40 {
            (b ^ c ^ d, 0x6ed9eba1u32)
        } else if i < 60 {
            ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32)
        } else {
            (b ^ c ^ d, 0xca62c1d6u32)
        };
        let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e)
            .wrapping_add(k).wrapping_add(w[i]);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = t;
        i += 1;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

fn digest(bytes: &[u8]) -> [u32; 5] {
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut offset = 0;
    while bytes.len() - offset >= 64 {
        block(&mut state, &bytes[offset..offset + 64]);
        offset += 64;
    }
    let mut last = [0u8; 64];
    let rem = bytes.len() - offset;
    let mut i = 0;
    while i < rem {
        last[i] = bytes[offset + i];
        i += 1;
    }
    last[rem] = 128;
    if rem >= 56 {
        block(&mut state, &last);
        last = [0u8; 64];
    }
    let bits = (bytes.len() as u64) * 8;
    i = 0;
    while i < 8 {
        last[63 - i] = (bits >> (8 * i)) as u8;
        i += 1;
    }
    block(&mut state, &last);
    state
}

// Internal raw helper. Callers must bound memory and input size themselves
// (H <=16 MiB, Pack writer <=65 MiB, well below the SHA-1 bit-length limit).
pub fn digest_bytes(bytes: &[u8]) -> [u8; 20] {
    let words = digest(bytes);
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 5 {
        let w = words[i];
        let j = i * 4;
        out[j] = (w >> 24) as u8;
        out[j + 1] = (w >> 16) as u8;
        out[j + 2] = (w >> 8) as u8;
        out[j + 3] = w as u8;
        i += 1;
    }
    out
}

// H<canonical bytes> -> '+' + a 20-byte digest. Hash raw bytes with no
// interpretation; callers supply the Git object header or index contents.
pub fn packet(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() > MAX_DIGEST_INPUT { return None; }
    let mut out = Vec::new();
    out.push(43);
    let d=digest_bytes(bytes); let mut j=0; while j<20 {out.push(d[j]);j+=1;}
    Some(out)
}
