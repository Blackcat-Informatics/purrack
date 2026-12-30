// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Base64 with the alphabet for URLs and no padding, as RFC 7515 uses it.

use thin_rust_base64::{Whitespace, decode_to_slice, encode_to_slice, encoded_len};

/// The text of `bytes`, or `None` if its length does not fit in `usize`.
pub(crate) fn encode(bytes: &[u8]) -> Option<String> {
    let mut text = vec![0; encoded_len(bytes.len())?];
    encode_to_slice(bytes, &mut text).ok()?;
    let digits = text.iter().filter(|&&byte| byte != b'=');
    Some(
        digits
            .map(|&byte| match byte {
                b'+' => '-',
                b'/' => '_',
                other => char::from(other),
            })
            .collect(),
    )
}

/// The text of `bytes` in the usual alphabet with padding, as `Basic` uses it.
pub(crate) fn standard(bytes: &[u8]) -> Option<String> {
    let mut text = vec![0; encoded_len(bytes.len())?];
    encode_to_slice(bytes, &mut text).ok()?;
    String::from_utf8(text).ok()
}

/// The bytes of `text`, or `None` if it is not in this form. Padding and the
/// digits of the other alphabet are refused.
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let mut standard = Vec::with_capacity(text.len().checked_add(3)?);
    for byte in text.bytes() {
        standard.push(match byte {
            b'-' => b'+',
            b'_' => b'/',
            b'+' | b'/' | b'=' => return None,
            other => other,
        });
    }
    standard.resize(text.len().next_multiple_of(4), b'=');
    let mut bytes = vec![0; standard.len()];
    let len = decode_to_slice(&standard, Whitespace::Refuse, &mut bytes).ok()?;
    bytes.truncate(len);
    Some(bytes)
}
