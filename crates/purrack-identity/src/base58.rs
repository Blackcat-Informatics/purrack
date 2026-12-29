// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The base58 digits of Bitcoin, for values of a fixed length.

const DIGITS: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Read exactly `N` bytes, the first of which is not zero.
///
/// The work is bounded by `N`, because a longer text overflows and is refused.
pub(crate) fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    // A leading `1` stands for a leading zero byte.
    if text.starts_with('1') {
        return None;
    }
    let mut bytes = [0; N];
    for digit in text.bytes() {
        let value = DIGITS.iter().position(|&known| known == digit)?;
        let mut carry = u32::try_from(value).ok()?;
        for byte in bytes.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        if carry != 0 {
            return None;
        }
    }
    (bytes.first() != Some(&0)).then_some(bytes)
}

/// Append the digits of `bytes`, the first of which is not zero.
pub(crate) fn push(bytes: &[u8], out: &mut String) {
    // The digits, least significant first.
    let mut digits: Vec<u8> = Vec::new();
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58).to_le_bytes()[0];
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58).to_le_bytes()[0]);
            carry /= 58;
        }
    }
    let digits = digits.iter().rev();
    out.extend(digits.map(|&digit| char::from(DIGITS[usize::from(digit)])));
}
