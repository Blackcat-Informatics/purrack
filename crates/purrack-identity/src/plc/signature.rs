// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The text form of a signature: 64 bytes in base64url without padding.
//!
//! `purrdf_gts::compact` also reads base64url. It accepts bits after the last byte
//! that are not zero, so one signature could have several spellings there.

const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Read a signature. The four bits after the last
/// byte must be zero, so that a signature has one spelling.
pub(super) fn read(text: &str) -> Option<[u8; 64]> {
    if text.len() != 86 {
        return None;
    }
    let mut bytes = [0; 64];
    let mut place = bytes.iter_mut();
    let (mut bits, mut held) = (0_u32, 0);
    for digit in text.bytes() {
        let value = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            *place.next()? = (bits >> held).to_le_bytes()[0];
        }
    }
    (bits.trailing_zeros() >= 4).then_some(bytes)
}

/// Write a signature.
pub(super) fn write(bytes: &[u8; 64]) -> String {
    let digit = |bits: u32| char::from(DIGITS[(bits & 63) as usize]);
    let mut text = String::with_capacity(86);
    let (mut bits, mut held) = (0_u32, 0);
    for &byte in bytes {
        bits = (bits << 8) | u32::from(byte);
        held += 8;
        while held >= 6 {
            held -= 6;
            text.push(digit(bits >> held));
        }
    }
    // 512 bits are 85 digits and two bits.
    text.push(digit(bits << (6 - held)));
    text
}
