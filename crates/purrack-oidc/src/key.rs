// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrdf_lex::json::{Object, Value, write_compact};
use thin_rust_sha2::Sha256;

use crate::base64url;

/// The key that signs proofs. The caller holds it, for example in a secure
/// device, and this crate never sees its private part.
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
