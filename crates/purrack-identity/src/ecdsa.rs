// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! ECDSA with SHA-256 on the two curves of the protocol.

use core::fmt;

use thin_rust_ecdsa::{p256, secp256k1};

use crate::key::{Curve, PublicKey};
use crate::secret::{Purpose, SecretKey, SignError};

/// Whether `signature` is one of `key` over `message`, by the
/// [cryptography](https://atproto.com/specs/cryptography) of the protocol.
///
/// It serves as a [`VerifySignature`](crate::VerifySignature). It refuses the upper of the
/// two values of `s`, and a key whose point is not on its curve.
#[must_use]
pub fn verify_signature(key: &PublicKey, message: &[u8], signature: &[u8; 64]) -> bool {
    match key.curve() {
        Curve::P256 => p256::VerifyingKey::from_bytes(key.point()).is_ok_and(|key| {
            let signature = p256::Signature::from_bytes(signature);
            key.verify(message, &signature).is_ok()
        }),
        Curve::K256 => secp256k1::VerifyingKey::from_bytes(key.point()).is_ok_and(|key| {
            let signature = secp256k1::Signature::from_bytes(signature);
            key.verify(message, &signature).is_ok()
        }),
    }
}

/// The coordinates of a compressed point, or `None` if it is not on `curve`.
pub(crate) fn coordinates(curve: Curve, point: &[u8; 33]) -> Option<([u8; 32], [u8; 32])> {
    match curve {
        Curve::P256 => {
            let key = p256::VerifyingKey::from_bytes(point).ok()?;
            Some(key.coordinates())
        }
        Curve::K256 => {
            let key = secp256k1::VerifyingKey::from_bytes(point).ok()?;
            Some(key.coordinates())
        }
    }
}

/// The scalar of a private key is zero or not below the order of its curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidScalar;

impl fmt::Display for InvalidScalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the scalar is zero or not below the order of the curve")
    }
}

impl core::error::Error for InvalidScalar {}

/// A private key in memory that signs for the purposes that the host names, and for no
/// other one. A key that the host names [`Purpose::SpacesKem`] for signs nothing.
///
/// Signing is deterministic by RFC 6979, so a repeated message gives the same signature.
/// Dropping the key overwrites its scalar in the storage that the library holds. Copies
/// made while the key is moved or used, and the array that the caller passed, are not
/// cleared. The limits of `thin-rust-ecdsa` apply.
pub struct MemoryKey {
    scalar: Scalar,
    public: PublicKey,
    purposes: Vec<Purpose>,
}

enum Scalar {
    P256(p256::SigningKey),
    K256(secp256k1::SigningKey),
}

/// Shows the public key and the purposes alone.
impl fmt::Debug for MemoryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKey")
            .field("public", &self.public)
            .field("purposes", &self.purposes)
            .finish_non_exhaustive()
    }
}

impl MemoryKey {
    /// The key on `curve` whose private part is the big-endian integer `scalar`. It signs
    /// for `purposes`.
    ///
    /// # Errors
    /// [`InvalidScalar`] if `scalar` is zero or not below the order of the curve.
    pub fn from_scalar(
        curve: Curve,
        scalar: &[u8; 32],
        purposes: &[Purpose],
    ) -> Result<Self, InvalidScalar> {
        let (scalar, point) = match curve {
            Curve::P256 => {
                let key = p256::SigningKey::from_bytes(scalar);
                let key = key.map_err(|_key_error| InvalidScalar)?;
                let point = key.verifying_key().to_bytes();
                (Scalar::P256(key), point)
            }
            Curve::K256 => {
                let key = secp256k1::SigningKey::from_bytes(scalar);
                let key = key.map_err(|_key_error| InvalidScalar)?;
                let point = key.verifying_key().to_bytes();
                (Scalar::K256(key), point)
            }
        };
        Ok(Self {
            scalar,
            public: PublicKey::of_point(curve, point),
            purposes: purposes.to_vec(),
        })
    }
}

impl SecretKey for MemoryKey {
    fn public_key(&self) -> PublicKey {
        self.public
    }

    fn sign(&self, purpose: Purpose, message: &[u8]) -> Result<[u8; 64], SignError> {
        let kem = self.purposes.contains(&Purpose::SpacesKem);
        if kem || !self.purposes.contains(&purpose) {
            return Err(SignError::Purpose(purpose));
        }
        Ok(match &self.scalar {
            Scalar::P256(key) => key.sign(message).to_bytes(),
            Scalar::K256(key) => key.sign(message).to_bytes(),
        })
    }
}
