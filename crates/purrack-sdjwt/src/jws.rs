// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A signed part, read and not yet trusted.

use core::fmt;

use purrdf_lex::json::{self, Limits, Object, Value, write_compact};

use crate::base64url;
use crate::disclose::MAX_DEPTH;
use crate::error::SdJwtError;

/// A JSON Web Signature whose signature the caller is asked to check.
///
/// Until that check, its header and its claims are statements of whoever sent it. They
/// serve to find the key, and for nothing else.
pub struct Jws<'a> {
    message: &'a str,
    signature: Vec<u8>,
    header: Object,
    claims: Object,
}

/// Shows no claim and no signature.
impl fmt::Debug for Jws<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jws").finish_non_exhaustive()
    }
}

impl<'a> Jws<'a> {
    /// Read the compact form in `text`, and check that its algorithm is one of `algorithms`.
    /// `none` is refused even if it is there. The signature is not checked.
    ///
    /// # Errors
    /// [`SdJwtError::Form`], [`SdJwtError::Algorithm`] or [`SdJwtError::Critical`].
    pub fn read(text: &'a str, algorithms: &[&str]) -> Result<Self, SdJwtError> {
        let form = SdJwtError::Form;
        let (message, signature) = text.rsplit_once('.').ok_or(form)?;
        let (header, claims) = message.split_once('.').ok_or(form)?;
        let read = Self {
            message,
            signature: base64url::decode(signature).ok_or(form)?,
            header: object(header)?,
            claims: object(claims)?,
        };
        let algorithm = read.algorithm();
        if algorithm.eq_ignore_ascii_case("none") || !algorithms.contains(&algorithm) {
            return Err(SdJwtError::Algorithm);
        }
        if read.header.contains_key("crit") {
            return Err(SdJwtError::Critical);
        }
        Ok(read)
    }

    /// The bytes that the signature covers.
    #[must_use]
    pub const fn message(&self) -> &[u8] {
        self.message.as_bytes()
    }

    /// The signature, in the form of its algorithm. For ES256 that is `r` and then `s`,
    /// each in 32 bytes.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The algorithm. It is one that the policy accepts.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        self.header("alg").unwrap_or_default()
    }

    /// The header, which can name the key.
    #[must_use]
    pub const fn protected_header(&self) -> &Object {
        &self.header
    }

    /// The claims as they were signed, with digests in place of hidden claims.
    #[must_use]
    pub const fn claims(&self) -> &Object {
        &self.claims
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.header.get(name).and_then(Value::as_str)
    }

    /// The header and the claims.
    pub(crate) fn into_parts(self) -> (Object, Object) {
        (self.header, self.claims)
    }
}

/// The key of an issuer or a holder. A caller whose key is in a secure device implements this
/// trait, so the crate never sees its private part.
/// [`Es256SigningKey`](crate::Es256SigningKey) implements it for a key that the host holds in
/// memory.
pub trait SigningKey {
    /// The algorithm for the header, such as `ES256`.
    fn algorithm(&self) -> &str;

    /// Sign `message` in the form that [`Jws::signature`] describes.
    ///
    /// # Errors
    /// [`SignError`] if there is no signature.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError>;
}

/// The key did not sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignError;

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the key did not sign")
    }
}

impl core::error::Error for SignError {}

/// The compact form of a new signed part. The algorithm is added to `header`.
pub(crate) fn sign(
    mut header: Object,
    claims: &Value,
    key: &impl SigningKey,
) -> Result<String, SdJwtError> {
    let algorithm = key.algorithm();
    if algorithm.is_empty() || algorithm.eq_ignore_ascii_case("none") {
        return Err(SdJwtError::Algorithm);
    }
    header.push("alg", algorithm);
    let part =
        |value: &Value| base64url::encode(write_compact(value).as_bytes()).ok_or(SdJwtError::Limit);
    let message = format!("{}.{}", part(&Value::Object(header))?, part(claims)?);
    let signature = key.sign(message.as_bytes());
    let signature = signature.map_err(|SignError| SdJwtError::NotSigned)?;
    if signature.is_empty() {
        return Err(SdJwtError::NotSigned);
    }
    let signature = base64url::encode(&signature).ok_or(SdJwtError::Limit)?;
    Ok(format!("{message}.{signature}"))
}

fn object(part: &str) -> Result<Object, SdJwtError> {
    match read_json(part)? {
        Value::Object(ref mut object) => Ok(core::mem::take(object)),
        _ => Err(SdJwtError::Form),
    }
}

/// The JSON in a base64url text. Readers differ on which of two equal names counts, so a
/// repeated name is refused.
pub(crate) fn read_json(part: &str) -> Result<Value, SdJwtError> {
    let read = || {
        let text = String::from_utf8(base64url::decode(part)?).ok()?;
        let limits = Limits {
            unique_members: true,
            ..Limits::with_depth(MAX_DEPTH)
        };
        json::read_with(&text, limits).ok()
    };
    read().ok_or(SdJwtError::Form)
}
