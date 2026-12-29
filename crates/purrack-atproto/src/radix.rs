// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The base32 and base64 digits of RFC 4648.

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Append the unpadded digits of `bytes`, each of which carries `width` bits.
fn encode(digits: &[u8], width: u32, bytes: &[u8], out: &mut String) {
    let mask = (1 << width) - 1;
    let mut digit = |value: u32| out.push(char::from(digits[(value & mask) as usize]));
    // `held` low bits of `bits` wait for a digit.
    let (mut bits, mut held) = (0_u32, 0);
    for &byte in bytes {
        bits = (bits << 8) | u32::from(byte);
        held += 8;
        while held >= width {
            held -= width;
            digit(bits >> held);
        }
    }
    if held > 0 {
        digit(bits << (width - held));
    }
}

/// Read unpadded digits of `width` bits. Return the bytes, and whether the bits
/// after the last byte are all zero.
///
/// `None` means a character that is no digit, or a length that no byte
/// sequence has.
fn decode(text: &[u8], width: u32, value: impl Fn(u8) -> Option<u8>) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::with_capacity(text.len() * width as usize / 8);
    let (mut bits, mut held) = (0_u32, 0);
    for &byte in text {
        bits = (bits << width) | u32::from(value(byte)?);
        held += width;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held).to_le_bytes()[0]);
        }
    }
    (held < width).then(|| (out, bits & ((1 << held) - 1) == 0))
}

/// Append `bytes` in lowercase base32 without padding.
pub(crate) fn push_base32(bytes: &[u8], out: &mut String) {
    encode(BASE32, 5, bytes, out);
}

/// Read lowercase base32 without padding. Unused final bits must be zero, so
/// that each byte sequence has one spelling.
pub(crate) fn read_base32(text: &str) -> Option<Vec<u8>> {
    let (bytes, exact) = decode(text.as_bytes(), 5, |byte| match byte {
        b'a'..=b'z' => Some(byte - b'a'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    })?;
    exact.then_some(bytes)
}

/// Append `bytes` in standard base64 without padding.
pub(crate) fn push_base64(bytes: &[u8], out: &mut String) {
    encode(BASE64, 6, bytes, out);
}

/// Read standard base64, whose padding is optional in the AT data model.
///
/// Unused final bits are ignored, as RFC 4648 section 3.5 permits. The
/// protocol's interoperability cases hold valid values that set them.
pub(crate) fn read_base64(text: &str) -> Option<Vec<u8>> {
    let digits = text.trim_end_matches('=');
    let padding = text.len() - digits.len();
    if padding > 0 && (padding > 2 || !text.len().is_multiple_of(4)) {
        return None;
    }
    let (bytes, _) = decode(digits.as_bytes(), 6, |byte| match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    })?;
    Some(bytes)
}
