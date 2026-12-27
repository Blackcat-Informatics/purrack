// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Content identifiers.

use core::fmt;
use core::str::FromStr;

use thin_rust_sha2::Sha256;

use crate::error::DataError;
use crate::radix;

const VERSION: u8 = 1;
const SHA_256: u8 = 0x12;
const DIGEST_LEN: u8 = 32;
/// The base32 digits of 36 bytes, after the prefix `b`.
const DIGITS: usize = 58;

/// The kind of content that a [`Cid`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Codec {
    /// Uninterpreted bytes, such as a blob.
    Raw,
    /// A DRISL-CBOR data object.
    Drisl,
}

impl Codec {
    const fn code(self) -> u8 {
        match self {
            Self::Raw => 0x55,
            Self::Drisl => 0x71,
        }
    }
}

/// A content identifier of the one form that AT Protocol links use: version 1,
/// the codec DRISL or raw, and a SHA-256 digest.
///
/// Its text is lowercase base32 with the prefix `b`, and each identifier has
/// exactly one spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cid {
    codec: Codec,
    digest: [u8; 32],
}

impl Cid {
    /// Identify `content` by its digest.
    #[must_use]
    pub fn of(codec: Codec, content: &[u8]) -> Self {
        Self {
            codec,
            digest: Sha256::digest(content),
        }
    }

    /// The kind of content that this names.
    #[must_use]
    pub const fn codec(&self) -> Codec {
        self.codec
    }

    /// The SHA-256 digest of the content.
    #[must_use]
    pub const fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The binary form, without the zero byte that a CBOR link puts before it.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 36] {
        let mut out = [0; 36];
        let (head, digest) = out.split_at_mut(4);
        head.copy_from_slice(&[VERSION, self.codec.code(), SHA_256, DIGEST_LEN]);
        digest.copy_from_slice(&self.digest);
        out
    }

    /// Read the binary form.
    ///
    /// # Errors
    /// [`DataError::InvalidLink`] for any other version, codec, hash or length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DataError> {
        let Some((&[VERSION, codec, SHA_256, DIGEST_LEN], digest)) = bytes.split_first_chunk()
        else {
            return Err(DataError::InvalidLink);
        };
        let codec = [Codec::Raw, Codec::Drisl]
            .into_iter()
            .find(|known| known.code() == codec);
        match (codec, digest.as_array()) {
            (Some(codec), Some(&digest)) => Ok(Self { codec, digest }),
            _ => Err(DataError::InvalidLink),
        }
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = String::with_capacity(1 + DIGITS);
        text.push('b');
        radix::push_base32(&self.to_bytes(), &mut text);
        f.pad(&text)
    }
}

impl FromStr for Cid {
    type Err = DataError;

    fn from_str(text: &str) -> Result<Self, DataError> {
        text.strip_prefix('b')
            .filter(|digits| digits.len() == DIGITS)
            .and_then(radix::read_base32)
            .ok_or(DataError::InvalidLink)
            .and_then(|bytes| Self::from_bytes(&bytes))
    }
}
