// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Base64 with the alphabet for URLs and no padding, as RFC 7515 uses it.

use thin_rust_base64::{
    decode_url_to_slice, decoded_url_len, encode_to_slice, encode_url_to_slice, encoded_len,
    encoded_url_len,
};

/// The text of `bytes`, or `None` if its length does not fit in `usize`.
pub(crate) fn encode(bytes: &[u8]) -> Option<String> {
    let mut text = vec![0; encoded_url_len(bytes.len())?];
    encode_url_to_slice(bytes, &mut text).ok()?;
    String::from_utf8(text).ok()
}

/// The text of `bytes` in the usual alphabet with padding, as `Basic` uses it.
pub(crate) fn standard(bytes: &[u8]) -> Option<String> {
    let mut text = vec![0; encoded_len(bytes.len())?];
    encode_to_slice(bytes, &mut text).ok()?;
    String::from_utf8(text).ok()
}

/// The bytes of `text`, or `None` if it is not in this form. Padding, the digits of the
/// other alphabet and unused bits that are not zero are refused.
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let mut bytes = vec![0; decoded_url_len(text.as_bytes()).ok()?];
    decode_url_to_slice(text.as_bytes(), &mut bytes).ok()?;
    Some(bytes)
}
