// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrdf_lex::json::{Object, Value, write_compact};
use thin_rust_ecdsa::p256::SigningKey;
use thin_rust_sha2::Sha256;

use crate::base64url;

/// The key that signs proofs. A caller whose key is in a secure device implements this
/// trait, so the crate never sees its private part. [`P256ProofKey`] implements it for a
/// key that the host holds in memory.
pub trait ProofKey {
    /// The public part of the key.
    fn public_key(&self) -> PublicKey;

    /// Sign `message` with ECDSA over P-256 and SHA-256. The implementation
    /// hashes the message. The result is `r` and then `s`, each in 32 bytes with
    /// the most significant first.
    ///
    /// Proofs repeat exactly only if this gives the same signature for the same
    /// message, as RFC 6979 does.
    ///
    /// # Errors
    /// [`SignError`] if the holder of the key does not sign.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError>;
}

/// The holder of the key did not sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignError;

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the holder of the proof key did not sign")
    }
}

impl core::error::Error for SignError {}

/// A public key on the curve P-256, as the coordinates of its point. Each has
/// 32 bytes, with the most significant first.
///
/// Whether the point is on the curve is not checked. A server refuses a proof
/// whose point is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// The first coordinate.
    pub x: [u8; 32],
    /// The second coordinate.
    pub y: [u8; 32],
}

impl PublicKey {
    /// The SHA-256 thumbprint of RFC 7638. A token that is bound to this key
    /// carries it, in base64url, as `cnf.jkt`.
    #[must_use]
    pub fn thumbprint(&self) -> [u8; 32] {
        // RFC 7638 fixes the order of the members and leaves no space.
        let [x, y] = self.coordinates();
        let members = Object::new()
            .with("crv", "P-256")
            .with("kty", "EC")
            .with("x", x)
            .with("y", y);
        Sha256::digest(write_compact(&Value::Object(members)).as_bytes())
    }

    /// The JSON Web Key, with its members in the order of the examples of RFC 9449.
    pub(crate) fn jwk(&self) -> Value {
        let [x, y] = self.coordinates();
        Value::Object(
            Object::new()
                .with("kty", "EC")
                .with("x", x)
                .with("y", y)
                .with("crv", "P-256"),
        )
    }

    fn coordinates(&self) -> [String; 2] {
        // 32 bytes always have a text.
        [&self.x, &self.y].map(|bytes| base64url::encode(bytes).unwrap_or_default())
    }
}

/// The scalar of a P-256 key is zero or not below the order of the curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidScalar;

impl fmt::Display for InvalidScalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the scalar is zero or not below the order of the curve")
    }
}

impl core::error::Error for InvalidScalar {}

/// A P-256 key that this crate signs with, for a host that keeps its key in memory.
///
/// Signing is deterministic by RFC 6979, so a repeated message gives the same signature.
/// Dropping the key overwrites its scalar in the storage that the library holds. Copies
/// made while the key is moved or used, and the array that the caller passed, are not
/// cleared. The limits of `thin-rust-ecdsa` apply.
pub struct P256ProofKey {
    signing: SigningKey,
    public: PublicKey,
}

/// Shows the public key alone.
impl fmt::Debug for P256ProofKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256ProofKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl P256ProofKey {
    /// The key whose private part is the big-endian integer `scalar`.
    ///
    /// # Errors
    /// [`InvalidScalar`] if `scalar` is zero or not below the order of the curve.
    pub fn from_scalar(scalar: &[u8; 32]) -> Result<Self, InvalidScalar> {
        let signing = SigningKey::from_bytes(scalar).map_err(|_key_error| InvalidScalar)?;
        let (x, y) = signing.verifying_key().coordinates();
        Ok(Self {
            signing,
            public: PublicKey { x, y },
        })
    }
}

impl ProofKey for P256ProofKey {
    fn public_key(&self) -> PublicKey {
        self.public
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError> {
        Ok(self.signing.sign(message).to_bytes())
    }
}
