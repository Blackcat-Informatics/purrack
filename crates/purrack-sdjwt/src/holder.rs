// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What a holder does with a credential, by RFC 9901, section 7.2.

use core::fmt;

use purrack_exchange::UnixTime;
use purrdf_lex::json::{Object, Value};

use crate::base64url;
use crate::disclose::Shape;
use crate::error::SdJwtError;
use crate::jws::{SigningKey, sign};
use crate::parse::SdJwt;
use crate::verify::Policy;

/// A credential that a holder checked and keeps.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    issued: SdJwt,
    claims: Value,
    /// What each disclosure reveals, in the order of the disclosures.
    pointers: Vec<String>,
    shape: Shape,
    header: Object,
}

/// Shows no claim.
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("issued", &self.issued)
            .finish_non_exhaustive()
    }
}

/// What a verifier asks a holder to sign.
#[derive(Clone, Copy)]
pub struct Challenge<'a> {
    /// The identifier of the verifier.
    pub audience: &'a str,
    /// The nonce that the verifier gave.
    pub nonce: &'a str,
    /// The time now.
    pub now: UnixTime,
}

/// Shows no nonce.
impl fmt::Debug for Challenge<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Challenge")
            .field("audience", &self.audience)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

/// A credential with the disclosures that a holder chose, ready for a verifier.
#[derive(Clone, PartialEq, Eq)]
pub struct Presentation {
    text: String,
    has_key: bool,
}

/// Shows no claim.
impl fmt::Debug for Presentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presentation").finish_non_exhaustive()
    }
}

impl SdJwt {
    /// Check a credential that came from its issuer, as its holder.
    ///
    /// A claim `aud` is not checked here, since it names verifiers.
    ///
    /// # Errors
    /// [`SdJwtError`] for the first check that fails, and [`SdJwtError::KeyBinding`] for a
    /// presentation, which does not come from an issuer.
    pub fn accept(self, policy: &Policy<'_>) -> Result<Credential, SdJwtError> {
        if self.key_binding().is_some() {
            return Err(SdJwtError::KeyBinding);
        }
        let (header, processed) = self.check(policy)?;
        Ok(Credential {
            issued: self,
            claims: Value::Object(processed.claims),
            pointers: processed.pointers,
            shape: processed.shape,
            header,
        })
    }
}

impl Credential {
    /// All claims, with those that can stay hidden. The value is an object.
    #[must_use]
    pub const fn claims(&self) -> &Value {
        &self.claims
    }

    /// The header that the issuer signed, which can name its certificate.
    #[must_use]
    pub const fn protected_header(&self) -> &Object {
        &self.header
    }

    pub(crate) const fn shape(&self) -> &Shape {
        &self.shape
    }

    /// The JSON Pointer in [`claims`](Self::claims) to each claim or array element that the
    /// holder can keep hidden.
    pub fn hideable(&self) -> impl Iterator<Item = &str> {
        self.pointers.iter().map(String::as_str)
    }

    /// Disclose the claims at these JSON Pointers, and no more than that needs.
    ///
    /// A claim inside another hidden one brings the outer one with it. What is hidden inside
    /// a chosen claim stays hidden unless it is chosen too. A claim that the issuer left
    /// visible is always there, also if no pointer names it.
    ///
    /// # Errors
    /// [`SdJwtError::NoSuchClaim`] for a pointer that leads to no claim.
    pub fn present(&self, pointers: &[&str]) -> Result<Presentation, SdJwtError> {
        let absent = |pointer: &&str| self.claims.pointer(pointer).is_none();
        if let Some(index) = pointers.iter().position(absent) {
            return Err(SdJwtError::NoSuchClaim(index));
        }
        let is_needed = |place: &str| {
            pointers.iter().any(|pointer| {
                let rest = pointer.strip_prefix(place);
                rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        };
        let mut text = format!("{}~", self.issued.signed());
        for (disclosure, place) in self.issued.disclosures().zip(&self.pointers) {
            if is_needed(place) {
                text.push_str(disclosure);
                text.push('~');
            }
        }
        let is_shown = !self.shape.hideable.contains("/cnf") || is_needed("/cnf");
        Ok(Presentation {
            text,
            has_key: is_shown && self.claims.get("cnf").is_some(),
        })
    }
}

impl Presentation {
    /// The presentation without a key binding. Whoever gets it can present it again.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The presentation with the proof that `key` belongs to the holder, for one verifier.
    ///
    /// Whether `key` is the one that the credential names is not checked. The verifier
    /// refuses another one.
    ///
    /// # Errors
    /// [`SdJwtError::Claim`] if the visible or the chosen claims name no key,
    /// [`SdJwtError::Algorithm`] if the key has the algorithm `none`, and
    /// [`SdJwtError::NotSigned`] if there is no signature.
    pub fn bind(
        &self,
        challenge: &Challenge<'_>,
        key: &impl SigningKey,
    ) -> Result<String, SdJwtError> {
        if !self.has_key {
            return Err(SdJwtError::Claim { name: "cnf" });
        }
        let header = Object::new().with("typ", "kb+jwt");
        let claims = Object::new()
            .with("iat", challenge.now.seconds())
            .with("aud", challenge.audience)
            .with("nonce", challenge.nonce)
            .with("sd_hash", base64url::digest(&self.text));
        let proof = sign(header, &Value::Object(claims), key)?;
        Ok(format!("{}{proof}", self.text))
    }
}
