// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Private keys and what they may sign.

use core::fmt;

use crate::key::PublicKey;

/// What a private key is asked to sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Purpose {
    /// A commit of a repository.
    Commit,
    /// An operation of a `did:plc`. It can give the account to someone else.
    PlcOperation,
    /// The agreement on shared secrets in Spaces, with the private part of a
    /// [`KemKey`](crate::KemKey). A key with this purpose signs nothing, so
    /// [`SecretKey::sign`] refuses it. The crate does no key agreement or
    /// decapsulation: the host does both.
    SpacesKem,
}

/// A private key that the host holds for some purposes. A host whose key is in a secure device
/// implements this trait, so the crate never sees the key. [`MemoryKey`](crate::MemoryKey)
/// implements it for a key in memory.
pub trait SecretKey {
    /// The public key that belongs to it.
    fn public_key(&self) -> PublicKey;

    /// Sign `message` with ECDSA and SHA-256: the 32 bytes of `r`, then the 32 bytes of `s`
    /// in the lower half of its range.
    ///
    /// # Errors
    /// [`SignError`] if the key does not serve `purpose`, if it is a key for
    /// [`Purpose::SpacesKem`], or if the host cannot sign now.
    fn sign(&self, purpose: Purpose, message: &[u8]) -> Result<[u8; 64], SignError>;
}

/// The host did not sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The key does not serve this purpose.
    Purpose(Purpose),
    /// The host cannot use the key now.
    Unavailable,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Purpose(Purpose::Commit) => "the key does not sign commits",
            Self::Purpose(Purpose::PlcOperation) => "the key does not sign operations of a DID",
            Self::Purpose(Purpose::SpacesKem) => "a key for Spaces secrets does not sign",
            Self::Unavailable => "the host cannot use the key",
        })
    }
}

impl core::error::Error for SignError {}
