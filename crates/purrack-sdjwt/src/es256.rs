// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! ES256: ECDSA with SHA-256 over P-256, by RFC 7518, section 3.4.

use core::fmt;

use purrdf_lex::json::{Object, Value};
use thin_rust_ecdsa::p256;

use crate::base64url;
use crate::jws::{Jws, SignError, SigningKey};

const ALGORITHM: &str = "ES256";

/// The bytes or the JSON Web Key are not a key for ES256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidKey;

impl fmt::Display for InvalidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("this is not a key for ES256")
    }
}

impl core::error::Error for InvalidKey {}

/// A public key for ES256. Its point is on the curve.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Es256PublicKey(p256::VerifyingKey);

/// Shows no key, since the key of a holder identifies the holder.
impl fmt::Debug for Es256PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Es256PublicKey").finish_non_exhaustive()
    }
}

impl Es256PublicKey {
    /// Read a JSON Web Key (RFC 7517) with the members of RFC 7518, section 6.2.1.
    ///
    /// # Errors
    /// [`InvalidKey`] if a name is repeated, if the type or the curve is another one, if a
    /// coordinate has not exactly 32 bytes, if the point is not on the curve, if the
    /// private member `d` is there, or if `alg`, `use` or `key_ops` permits no check of an
    /// ES256 signature.
    pub fn from_jwk(jwk: &Value) -> Result<Self, InvalidKey> {
        Self::read(jwk).ok_or(InvalidKey)
    }

    fn read(jwk: &Value) -> Option<Self> {
        let jwk = jwk.as_object()?;
        let text = |name| jwk.get(name).and_then(Value::as_str);
        let absent_or = |name, expected| !jwk.contains_key(name) || text(name) == Some(expected);
        let may_verify = jwk.get("key_ops").is_none_or(|operations| {
            let Value::Array(operations) = operations else {
                return false;
            };
            operations
                .iter()
                .any(|name| name.as_str() == Some("verify"))
        });
        let is_usable = jwk.first_duplicate().is_none()
            && text("kty") == Some("EC")
            && text("crv") == Some("P-256")
            && !jwk.contains_key("d")
            && absent_or("alg", ALGORITHM)
            && absent_or("use", "sig")
            && may_verify;
        if !is_usable {
            return None;
        }
        let coordinate = |name| <[u8; 32]>::try_from(base64url::decode(text(name)?)?).ok();
        let (x, y) = (coordinate("x")?, coordinate("y")?);
        let mut compressed = [0; 33];
        let (sign, rest) = compressed.split_first_mut()?;
        *sign = 2 | (y.last()? & 1);
        rest.copy_from_slice(&x);
        let key = p256::VerifyingKey::from_bytes(&compressed).ok()?;
        // The compressed form holds one bit of `y`. The rest must be that of the point.
        (key.coordinates() == (x, y)).then_some(Self(key))
    }

    /// The JSON Web Key, for the member `jwk` of the claim `cnf`.
    #[must_use]
    pub fn to_jwk(&self) -> Object {
        let (x, y) = self.0.coordinates();
        // 32 bytes always have a text.
        let text = |bytes: &[u8; 32]| base64url::encode(bytes).unwrap_or_default();
        Object::new()
            .with("kty", "EC")
            .with("crv", "P-256")
            .with("x", text(&x))
            .with("y", text(&y))
    }

    /// Whether this key signed `signed` with ES256. A signed part that states another
    /// algorithm gives `false`.
    ///
    /// This says nothing about whose key it is. A check in [`Policy`](crate::Policy) must
    /// also decide that the key belongs to the issuer.
    #[must_use]
    pub fn has_signed(&self, signed: &Jws<'_>) -> bool {
        let Ok(signature) = <&[u8; 64]>::try_from(signed.signature()) else {
            return false;
        };
        // RFC 7518 permits both values of `s`.
        let signature = p256::Signature::from_bytes(signature);
        signed.algorithm() == ALGORITHM && self.0.verify_any_s(signed.message(), &signature).is_ok()
    }
}

/// Whether the key in the member `jwk` of `cnf` signed `proof` with ES256. It is a check for
/// the member `holder` of [`KeyBinding::Required`](crate::KeyBinding::Required).
///
/// A claim `cnf` that names its key in another way gives `false`, and so does one with a
/// second `jwk`, or with a member `jwe` or `jku` beside it: RFC 7800, section 3.1, permits
/// one key.
#[must_use]
pub fn es256_holder(proof: &Jws<'_>, cnf: &Value) -> bool {
    let Some(cnf) = cnf.as_object() else {
        return false;
    };
    let keys: usize = ["jwk", "jwe", "jku"]
        .map(|name| cnf.count(name))
        .iter()
        .sum();
    let key = cnf.get("jwk").map(Es256PublicKey::from_jwk);
    keys == 1 && key.is_some_and(|key| key.is_ok_and(|key| key.has_signed(proof)))
}

/// A signing key for ES256, for a host that keeps its key in memory.
///
/// Signing is deterministic by RFC 6979, so a repeated message gives the same signature.
/// Dropping the key overwrites its scalar in the storage that the library holds. Copies
/// made while the key is moved or used, and the array that the caller passed, are not
/// cleared. The limits of `thin-rust-ecdsa` apply.
pub struct Es256SigningKey(p256::SigningKey);

/// Shows no key.
impl fmt::Debug for Es256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Es256SigningKey").finish_non_exhaustive()
    }
}

impl Es256SigningKey {
    /// The key whose private part is the big-endian integer `scalar`.
    ///
    /// # Errors
    /// [`InvalidKey`] if `scalar` is zero or not below the order of the curve.
    pub fn from_scalar(scalar: &[u8; 32]) -> Result<Self, InvalidKey> {
        let key = p256::SigningKey::from_bytes(scalar);
        key.map(Self).map_err(|_key_error| InvalidKey)
    }

    /// The public part, computed at each call.
    #[must_use]
    pub fn public_key(&self) -> Es256PublicKey {
        Es256PublicKey(self.0.verifying_key())
    }
}

impl SigningKey for Es256SigningKey {
    fn algorithm(&self) -> &str {
        ALGORITHM
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }
}
