// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What an issuer does with its claims, by RFC 9901, section 4.

use core::fmt;
use std::collections::BTreeMap;

use purrack_exchange::Entropy;
use purrdf_lex::json::{Object, Value, write_compact};
use purrdf_lex::json_pointer::{array_index, tokens};

use crate::base64url;
use crate::disclose::{DIGESTS, ELEMENT, HASH, MAX_DEPTH, SHA_256, is_reserved, process};
use crate::error::SdJwtError;
use crate::jws::{Jws, SigningKey, sign};
use crate::parse::SdJwt;

/// The claims that decide whether a credential is valid, by RFC 9901, section 9.7, and by the
/// draft of SD-JWT VC. Nothing in them can be hidden. The claim `aud` has a rule of its own.
pub const NEVER_HIDEABLE: [&str; 8] = [
    "iss",
    "exp",
    "nbf",
    "cnf",
    "vct",
    "vct#integrity",
    "aka_vcts",
    "status",
];

/// A credential that an issuer is about to sign.
#[derive(Clone)]
pub struct Issuance<'a> {
    /// The type for the header parameter `typ`, such as `dc+sd-jwt`.
    pub kind: &'a str,
    /// Other header parameters, such as `kid` or `x5c`, which name the key.
    pub header: Object,
    /// All claims, in clear.
    pub claims: Object,
    /// The JSON Pointer in `claims` to each claim or array element that the holder can keep
    /// hidden. One can lie inside another. A repeated pointer counts once.
    pub hideable: &'a [&'a str],
}

/// Shows no claim.
impl fmt::Debug for Issuance<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issuance")
            .field("kind", &self.kind)
            .field("hideable", &self.hideable.len())
            .finish_non_exhaustive()
    }
}

impl Issuance<'_> {
    /// Hide the claims, sign the rest, and give the credential with all its disclosures.
    ///
    /// Each disclosure has its own salt of 128 random bits. The digests of an object are in
    /// the order of their text, which says nothing about the order of the claims.
    ///
    /// # Errors
    /// - [`SdJwtError::NoSuchClaim`] for a pointer that leads to no claim.
    /// - [`SdJwtError::MustStayVisible`] for a claim that decides whether the credential is
    ///   valid. The entries of `aud` can be hidden, and `aud` itself cannot.
    /// - [`SdJwtError::Reserved`] if a claim has a name that is reserved for digests, or
    ///   `header` has `alg`, `typ` or `crit`.
    /// - [`SdJwtError::NoEntropy`] and [`SdJwtError::NotSigned`] if the host fails.
    /// - [`SdJwtError::Algorithm`] if the key has the algorithm `none`.
    /// - [`SdJwtError::Limit`] or [`SdJwtError::Form`] if [`SdJwt::parse`] or a verifier would
    ///   refuse the result for its size, its depth or a repeated name.
    pub fn sign(self, key: &impl SigningKey, entropy: &impl Entropy) -> Result<SdJwt, SdJwtError> {
        let mut header = self.header;
        if ["alg", "typ", "crit"]
            .iter()
            .any(|name| header.contains_key(name))
        {
            return Err(SdJwtError::Reserved);
        }
        header.push("typ", self.kind);
        let mut claims = Value::Object(self.claims);
        check_names(&claims, 1)?;

        let mut places = BTreeMap::new();
        for (index, &pointer) in self.hideable.iter().enumerate() {
            let missing = SdJwtError::NoSuchClaim(index);
            let path = tokens(pointer).ok_or(missing)?;
            let top = path.first().ok_or(missing)?;
            if claims.pointer(pointer).is_none() {
                return Err(missing);
            }
            if NEVER_HIDEABLE.contains(&top.as_ref()) || pointer == "/aud" {
                return Err(SdJwtError::MustStayVisible(index));
            }
            places.insert((path.len(), pointer), missing);
        }
        let mut disclosures = Vec::with_capacity(places.len());
        // The deepest claim is first, so that an outer disclosure holds the digest of an
        // inner one.
        for (&(_, pointer), &missing) in places.iter().rev() {
            disclosures.push(hide(&mut claims, pointer, entropy)?.ok_or(missing)?);
        }
        sort_digests(&mut claims);
        if let Some(claims) = claims.as_object_mut() {
            claims.push(HASH, SHA_256);
        }

        let mut text = sign(header, &claims, key)?;
        // What a verifier does with the result is done here once, before anyone relies on it.
        let signed = Jws::read(&text, &[key.algorithm()])?;
        process(
            signed.into_parts().1,
            disclosures.iter().map(String::as_str),
        )?;
        text.push('~');
        for disclosure in &disclosures {
            text.push_str(disclosure);
            text.push('~');
        }
        SdJwt::parse(&text)
    }
}

/// Put a digest in the place of what `pointer` leads to, and give the disclosure. `None` if
/// it leads to nothing.
fn hide(
    claims: &mut Value,
    pointer: &str,
    entropy: &impl Entropy,
) -> Result<Option<String>, SdJwtError> {
    let Some((parent, _)) = pointer.rsplit_once('/') else {
        return Ok(None);
    };
    let Some(name) = tokens(pointer).and_then(|mut path| path.pop()) else {
        return Ok(None);
    };
    let mut salt = [0; 16];
    let filled = entropy.fill(&mut salt);
    filled.map_err(|_unavailable| SdJwtError::NoEntropy)?;
    let salt = Value::from(base64url::encode(&salt).ok_or(SdJwtError::Limit)?);
    match claims.pointer_mut(parent) {
        Some(Value::Object(object)) => {
            let Some(mut value) = object.remove(&name) else {
                return Ok(None);
            };
            sort_digests(&mut value);
            let (text, digest) = disclosure(vec![salt, name.as_ref().into(), value])?;
            match object.get_mut(DIGESTS).and_then(Value::as_array_mut) {
                Some(digests) => digests.push(digest),
                None => object.push(DIGESTS, Value::array([digest])),
            }
            Ok(Some(text))
        }
        Some(Value::Array(items)) => {
            let Some(item) = array_index(&name).and_then(|index| items.get_mut(index)) else {
                return Ok(None);
            };
            let mut value = item.take();
            sort_digests(&mut value);
            let (text, digest) = disclosure(vec![salt, value])?;
            *item = Value::Object(Object::new().with(ELEMENT, digest));
            Ok(Some(text))
        }
        _ => Ok(None),
    }
}

/// The text of a disclosure and its digest.
fn disclosure(parts: Vec<Value>) -> Result<(String, Value), SdJwtError> {
    let text = write_compact(&Value::Array(parts));
    let text = base64url::encode(text.as_bytes()).ok_or(SdJwtError::Limit)?;
    let digest = base64url::digest(&text).into();
    Ok((text, digest))
}

/// Sort the digests of every object in `value`.
fn sort_digests(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if let Some(digests) = object.get_mut(DIGESTS).and_then(Value::as_array_mut) {
                digests.sort_by(|one, other| one.as_str().cmp(&other.as_str()));
            }
            object.values_mut().for_each(sort_digests);
        }
        Value::Array(items) => items.iter_mut().for_each(sort_digests),
        _ => {}
    }
}

/// Refuse a claim whose name is reserved, and claims that nest too deeply.
fn check_names(value: &Value, depth: usize) -> Result<(), SdJwtError> {
    if depth > MAX_DEPTH && (value.as_object().is_some() || value.as_array().is_some()) {
        return Err(SdJwtError::Limit);
    }
    match value {
        Value::Object(object) => object.iter().try_for_each(|(name, value)| {
            if is_reserved(name) {
                return Err(SdJwtError::Reserved);
            }
            check_names(value, depth + 1)
        }),
        Value::Array(items) => items
            .iter()
            .try_for_each(|item| check_names(item, depth + 1)),
        _ => Ok(()),
    }
}
