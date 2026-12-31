// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Base64 with the alphabet for URLs and no padding, and the digest in that form.

use thin_rust_base64::{
    decode_url_to_slice, decoded_url_len, encode_url_to_slice, encoded_url_len,
};
use thin_rust_sha2::Sha256;

/// The text of `bytes`, or `None` if its length does not fit in `usize`.
pub(crate) fn encode(bytes: &[u8]) -> Option<String> {
    let mut text = vec![0; encoded_url_len(bytes.len())?];
    encode_url_to_slice(bytes, &mut text).ok()?;
    String::from_utf8(text).ok()
}

/// The bytes of `text`, or `None` if it is empty or not in this form.
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let mut bytes = vec![0; decoded_url_len(text.as_bytes()).ok()?];
    decode_url_to_slice(text.as_bytes(), &mut bytes).ok()?;
    (!bytes.is_empty()).then_some(bytes)
}

/// The SHA-256 digest of `text`, as text.
pub(crate) fn digest(text: &str) -> String {
    // 32 bytes always have a text.
    encode(&Sha256::digest(text.as_bytes())).unwrap_or_default()
}
