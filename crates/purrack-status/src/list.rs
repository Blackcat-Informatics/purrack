// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The list of RFC 10100, section 4, and the values of section 7.

use core::fmt;

use thin_rust_base64::{decode_url_to_slice, decoded_url_len};
use thin_rust_deflate::{ErrorKind, zlib};

use crate::error::StatusError;

/// What a list says about one credential.
///
/// It adds to the other checks of the credential and replaces none: an expired credential
/// with the status [`Valid`](Self::Valid) is expired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// `VALID`, 0. An index that the issuer has not used can have this value too.
    Valid,
    /// `INVALID`, 1: revoked, annulled, taken back or cancelled.
    Invalid,
    /// `SUSPENDED`, 2: not valid for now.
    Suspended,
    /// Another value. 3 and 12 to 15 belong to the application, and the rest are reserved.
    /// It is not a statement that the credential is valid.
    Other(u8),
}

impl From<u8> for Status {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Valid,
            1 => Self::Invalid,
            2 => Self::Suspended,
            other => Self::Other(other),
        }
    }
}

/// The statuses of many credentials, decompressed.
#[derive(Clone, PartialEq, Eq)]
pub struct StatusList {
    bits: u8,
    bytes: Vec<u8>,
}

/// Shows no status.
impl fmt::Debug for StatusList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatusList")
            .field("bits", &self.bits)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

impl StatusList {
    /// Read the members `bits` and `lst` of a list. A list that grows to more than
    /// `max_bytes` is refused before the rest of it is decompressed.
    ///
    /// A list on its own carries no signature. [`StatusListToken`](crate::StatusListToken)
    /// reads one that is signed.
    ///
    /// # Errors
    /// [`StatusError::Bits`], [`StatusError::List`] or [`StatusError::TooLong`].
    pub fn read(bits: u8, lst: &str, max_bytes: u64) -> Result<Self, StatusError> {
        if !matches!(bits, 1 | 2 | 4 | 8) {
            return Err(StatusError::Bits);
        }
        let packed = decode(lst).ok_or(StatusError::List)?;
        let bytes = zlib::decompress_with_limit(&packed, max_bytes);
        let bytes = bytes.map_err(|error| match error.kind() {
            ErrorKind::LimitExceeded { .. } => StatusError::TooLong,
            _ => StatusError::List,
        })?;
        Ok(Self { bits, bytes })
    }

    pub(crate) const fn bits(&self) -> u8 {
        self.bits
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The status at `index`.
    ///
    /// The list has whole bytes, so it can reach a few indexes further than its issuer
    /// meant. Nothing in it shows that.
    ///
    /// # Errors
    /// [`StatusError::NoSuchIndex`] if the list ends before `index`.
    pub fn status(&self, index: u64) -> Result<Status, StatusError> {
        let in_byte = u64::from(8 / self.bits);
        let at = usize::try_from(index / in_byte).ok();
        let byte = at.and_then(|at| self.bytes.get(at));
        let byte = byte.ok_or(StatusError::NoSuchIndex)?;
        // The first status of a byte is in its least significant bits.
        let shift = index % in_byte * u64::from(self.bits);
        let mask = u8::MAX >> (8 - self.bits);
        Ok(Status::from((byte >> shift) & mask))
    }
}

/// The bytes of a base64url text without padding.
fn decode(text: &str) -> Option<Vec<u8>> {
    let mut bytes = vec![0; decoded_url_len(text.as_bytes()).ok()?];
    decode_url_to_slice(text.as_bytes(), &mut bytes).ok()?;
    Some(bytes)
}
