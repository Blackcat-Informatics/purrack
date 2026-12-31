// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Public keys, their text forms and their roles.

use core::fmt;

use crate::base58;
use crate::ecdsa;

/// An elliptic curve of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Curve {
    /// NIST P-256, also called secp256r1.
    P256,
    /// secp256k1.
    K256,
}

impl Curve {
    /// Half the order of the curve, rounded down.
    const fn half_order(self) -> [u8; 32] {
        let (high, low): (u128, u128) = match self {
            Self::P256 => (
                0x7FFF_FFFF_8000_0000_7FFF_FFFF_FFFF_FFFF,
                0xDE73_7D56_D38B_CF42_79DC_E561_7E31_92A8,
            ),
            Self::K256 => (
                0x7FFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
                0x5D57_6E73_57A4_501D_DFE9_2F46_681B_20A0,
            ),
        };
        let (high, low) = (high.to_be_bytes(), low.to_be_bytes());
        let mut bytes = [0; 32];
        let mut at = 0;
        while at < 16 {
            bytes[at] = high[at];
            bytes[at + 16] = low[at];
            at += 1;
        }
        bytes
    }

    /// The multicodec prefix of a compressed public key.
    const fn codec(self) -> [u8; 2] {
        match self {
            Self::P256 => [0x80, 0x24],
            Self::K256 => [0xE7, 0x01],
        }
    }
}

/// A public key: a curve and a point in compressed form.
///
/// The form of a compressed point is checked. Whether the point is on the curve is
/// not, so a signature check must refuse one that is not. An uncompressed point must
/// be on the curve, since the compressed form does not hold all of it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey {
    curve: Curve,
    point: [u8; 33],
}

/// A text is not a public key of a supported curve and form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyError;

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the text is not a P-256 or secp256k1 public key")
    }
}

impl core::error::Error for KeyError {}

/// A check of an ECDSA signature: the key, the message and the 64 bytes of `r`
/// and `s`.
///
/// It hashes the message with SHA-256 and refuses a point that is not on the
/// curve of the key. [`verify_signature`](crate::verify_signature) is one.
pub type VerifySignature<'a> = &'a dyn Fn(&PublicKey, &[u8], &[u8; 64]) -> bool;

impl PublicKey {
    /// Whether `signature` is one of this key over `message`.
    ///
    /// Of the two values of `s` that fit a signature, the protocol permits the
    /// lower. This refuses the other one and leaves the rest to `verify`.
    #[must_use]
    pub fn verifies(
        &self,
        message: &[u8],
        signature: &[u8; 64],
        verify: VerifySignature<'_>,
    ) -> bool {
        signature[32..] <= self.curve.half_order()[..] && verify(self, message, signature)
    }

    /// Read the multikey form, such as `zDnae…`.
    ///
    /// # Errors
    /// [`KeyError`] for another encoding, curve or length.
    pub fn from_multikey(text: &str) -> Result<Self, KeyError> {
        let read = || {
            let bytes: [u8; 35] = base58::decode(text.strip_prefix('z')?)?;
            let (codec, point) = bytes.split_first_chunk::<2>()?;
            let curve = [Curve::P256, Curve::K256]
                .into_iter()
                .find(|curve| curve.codec() == *codec)?;
            Self::compressed(curve, point.try_into().ok()?)
        };
        read().ok_or(KeyError)
    }

    /// Read a `did:key` identifier.
    ///
    /// # Errors
    /// [`KeyError`] for another DID method, encoding, curve or length.
    pub fn from_did_key(text: &str) -> Result<Self, KeyError> {
        Self::from_multikey(text.strip_prefix("did:key:").ok_or(KeyError)?)
    }

    /// Read the multibase form of older DID documents, which names no curve.
    /// The point may be compressed or not.
    ///
    /// # Errors
    /// [`KeyError`] for another encoding or length, or an uncompressed point that is
    /// not on the curve.
    pub fn from_legacy(curve: Curve, text: &str) -> Result<Self, KeyError> {
        let read = || {
            let digits = text.strip_prefix('z')?;
            if let Some(point) = base58::decode(digits) {
                return Self::compressed(curve, point);
            }
            let bytes: [u8; 65] = base58::decode(digits)?;
            let (&form, coordinates) = bytes.split_first()?;
            if form != 4 {
                return None;
            }
            // The compressed form holds x, and whether y is odd.
            let mut point = [2 | (bytes[64] & 1); 33];
            point[1..].copy_from_slice(&coordinates[..32]);
            let (x, y) = ecdsa::coordinates(curve, &point)?;
            ([x, y].as_flattened() == coordinates).then_some(Self { curve, point })
        };
        read().ok_or(KeyError)
    }

    /// The key with a point that a private key gave.
    pub(crate) const fn of_point(curve: Curve, point: [u8; 33]) -> Self {
        Self { curve, point }
    }

    fn compressed(curve: Curve, point: [u8; 33]) -> Option<Self> {
        matches!(point[0], 2 | 3).then_some(Self { curve, point })
    }

    /// The curve.
    #[must_use]
    pub const fn curve(&self) -> Curve {
        self.curve
    }

    /// The compressed point: `2` or `3`, then the x coordinate.
    #[must_use]
    pub const fn point(&self) -> &[u8; 33] {
        &self.point
    }

    /// The `did:key` form.
    #[must_use]
    pub fn to_did_key(&self) -> String {
        format!("did:key:{self}")
    }
}

impl core::str::FromStr for PublicKey {
    type Err = KeyError;

    /// Read the multikey form.
    fn from_str(text: &str) -> Result<Self, KeyError> {
        Self::from_multikey(text)
    }
}

/// Writes the multikey form.
impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = [0; 35];
        bytes[..2].copy_from_slice(&self.curve.codec());
        bytes[2..].copy_from_slice(&self.point);
        let mut text = String::from("z");
        base58::push(&bytes, &mut text);
        f.pad(&text)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({self})")
    }
}

/// The key that signs the commits of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SigningKey(pub PublicKey);

/// The key with which an account agrees on secrets in Spaces, always on P-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KemKey(PublicKey);

impl KemKey {
    /// Take `key` for this role.
    ///
    /// # Errors
    /// [`KeyError`] if it is not on P-256.
    pub fn new(key: PublicKey) -> Result<Self, KeyError> {
        match key.curve {
            Curve::P256 => Ok(Self(key)),
            Curve::K256 => Err(KeyError),
        }
    }

    /// The public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.0
    }
}
