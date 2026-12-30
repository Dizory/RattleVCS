// SPDX-License-Identifier: MIT
//! Local-only QR encoding. No URI is sent to another process or host.
use super::{screen, Secret};
use std::ffi::{c_char, c_int};
use std::sync::Mutex;

static ENCODER: Mutex<()> = Mutex::new(());
#[repr(C)]
struct Code {
    version: c_int,
    width: c_int,
    data: *mut u8,
}

#[link(name = "qrencode")]
unsafe extern "C" {
    fn QRcode_encodeString8bit(text: *const c_char, version: c_int, level: c_int) -> *mut Code;
    fn QRcode_free(code: *mut Code);
}

pub(super) fn create(origin: &str, name: &str, key: &str) -> Option<screen::Matrix> {
    let host = origin.strip_prefix("https://")?.split(':').next()?;
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        || key.len() != 32
        || !key.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    let issuer = format!("RattleVCS%20{host}");
    let payload=Secret(format!("otpauth://totp/{issuer}:{name}?secret={key}&issuer={issuer}&algorithm=SHA1&digits=6&period=30\0").into_bytes());
    let _guard = ENCODER.lock().ok()?;
    // SAFETY: libqrencode accepts a NUL-terminated string, version 0 for
    // automatic sizing and QR_ECLEVEL_M (1). Its allocation owns width^2
    // bytes until QRcode_free. Only bit 0 represents the visible modules.
    let code = unsafe { QRcode_encodeString8bit(payload.0.as_ptr().cast(), 0, 1) };
    let data = unsafe { code.as_ref() }?;
    let result = if (21..=97).contains(&data.width) && !data.data.is_null() {
        let width = data.width as usize;
        let pixels = unsafe { std::slice::from_raw_parts(data.data, width * width) };
        Some(screen::Matrix {
            width,
            modules: pixels.iter().map(|b| b & 1 != 0).collect(),
        })
    } else {
        None
    };
    unsafe { QRcode_free(code) };
    result
}
