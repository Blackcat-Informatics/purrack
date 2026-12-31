// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of RFC 9901, sections 7.1 and 7.3.

use core::fmt;

use purrack_exchange::UnixTime;
use purrdf_lex::json::{Object, Value};

use crate::base64url;
use crate::disclose::{Processed, Shape, process};
use crate::error::SdJwtError;
use crate::jws::Jws;
use crate::parse::SdJwt;

/// Whether the key of the issuer signed this part. The caller finds the key, decides that it
/// belongs to that issuer, and checks the signature.
pub type IssuerCheck<'a> = &'a dyn Fn(&Jws<'_>) -> bool;

/// What a holder or a verifier accepts from an issuer.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// The algorithms of a signature that are secure for this use, such as `ES256`. The
    /// algorithm `none` is refused even if it is here.
    pub algorithms: &'a [&'a str],
    /// The types that the issuer may state in `typ`, such as `dc+sd-jwt`.
    pub types: &'a [&'a str],
    /// The claims that must be visible at the top level. List each one that decides
    /// whether the credential is valid, such as `iss` and `exp`: an issuer can hide it, and
    /// a holder then need not disclose it.
    pub required: &'a [&'a str],
    /// The time now.
    pub now: UnixTime,
    /// How many seconds the clocks of two parties can differ.
    pub leeway: u64,
    /// The check of the signature of the issuer.
    pub issuer: IssuerCheck<'a>,
}

impl fmt::Debug for Policy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("algorithms", &self.algorithms)
            .field("types", &self.types)
            .field("required", &self.required)
            .field("now", &self.now)
            .field("leeway", &self.leeway)
            .finish_non_exhaustive()
    }
}

/// Whether a verifier needs the proof that the presenter holds the key of the credential.
///
/// The verifier decides this before it sees a presentation. Otherwise an attacker removes
/// the proof and presents the rest.
#[derive(Clone, Copy)]
pub enum KeyBinding<'a> {
    /// It does not. A proof that is there is not checked, and [`Verified::is_bound`] says
    /// no.
    NotRequired,
    /// It does.
    Required {
        /// The nonce that this verifier gave for this presentation.
        nonce: &'a str,
        /// The greatest age of the proof, in seconds.
        max_age: u64,
        /// Whether the key that the claim `cnf` names signed this part. The second
        /// parameter is the value of that claim.
        holder: &'a dyn Fn(&Jws<'_>, &Value) -> bool,
    },
}

/// Shows no nonce.
impl fmt::Debug for KeyBinding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotRequired => "NotRequired",
            Self::Required { .. } => "Required { .. }",
        })
    }
}

/// The claims of a presentation that holds.
#[derive(Clone, PartialEq, Eq)]
pub struct Verified {
    header: Object,
    claims: Object,
    shape: Shape,
    bound: bool,
}

/// Shows no claim.
impl fmt::Debug for Verified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verified")
            .field("is_bound", &self.bound)
            .finish_non_exhaustive()
    }
}

impl Verified {
    /// The claims that are visible or disclosed. A claim that the holder kept hidden leaves
    /// no trace here.
    #[must_use]
    pub const fn claims(&self) -> &Object {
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

    /// Whether the presenter proved that it holds the key of the credential.
    #[must_use]
    pub const fn is_bound(&self) -> bool {
        self.bound
    }
}

impl SdJwt {
    /// Check a presentation, as the verifier `audience`.
    ///
    /// # Errors
    /// [`SdJwtError`] for the first check that fails.
    pub fn verify(
        &self,
        policy: &Policy<'_>,
        audience: &str,
        binding: KeyBinding<'_>,
    ) -> Result<Verified, SdJwtError> {
        let (header, processed) = self.check(policy)?;
        let Processed { claims, shape, .. } = processed;
        // A credential for certain verifiers names them.
        if let Some(named) = claims.get("aud") {
            check_audience(named, audience)?;
        }
        let bound = match binding {
            KeyBinding::NotRequired => false,
            KeyBinding::Required {
                nonce,
                max_age,
                holder,
            } => {
                let proof = self.key_binding().ok_or(SdJwtError::NoKeyBinding)?;
                let proof = Jws::read(proof, policy.algorithms)?;
                if proof.header("typ") != Some("kb+jwt") {
                    return Err(SdJwtError::Type);
                }
                let key = claims.get("cnf").filter(|key| key.as_object().is_some());
                let key = key.ok_or(SdJwtError::Claim { name: "cnf" })?;
                if !holder(&proof, key) {
                    return Err(SdJwtError::HolderSignature);
                }
                let stated = proof.claims();
                same(stated, "nonce", nonce)?;
                same(stated, "aud", audience)?;
                same(stated, "sd_hash", &base64url::digest(self.credential()))?;
                check_times(stated, policy)?;
                let made = seconds(stated, "iat")?.ok_or(SdJwtError::Claim { name: "iat" })?;
                let now = policy.now.seconds();
                if made > now.saturating_add(policy.leeway) {
                    return Err(SdJwtError::NotYetValid);
                }
                if now.saturating_sub(made) > max_age.saturating_add(policy.leeway) {
                    return Err(SdJwtError::Expired);
                }
                true
            }
        };
        Ok(Verified {
            header,
            claims,
            shape,
            bound,
        })
    }

    /// The checks that a holder and a verifier share. Gives the header and the claims.
    pub(crate) fn check(&self, policy: &Policy<'_>) -> Result<(Object, Processed), SdJwtError> {
        let signed = Jws::read(self.signed(), policy.algorithms)?;
        let kind = signed.header("typ").ok_or(SdJwtError::Type)?;
        if !policy.types.contains(&kind) {
            return Err(SdJwtError::Type);
        }
        if !(policy.issuer)(&signed) {
            return Err(SdJwtError::IssuerSignature);
        }
        let (header, claims) = signed.into_parts();
        let processed = process(claims, self.disclosures())?;
        let mut required = policy.required.iter();
        if let Some(absent) = required.position(|name| !processed.claims.contains_key(name)) {
            return Err(SdJwtError::Required(absent));
        }
        check_times(&processed.claims, policy)?;
        Ok((header, processed))
    }
}

/// Check `exp` and `nbf`, each if it is there.
fn check_times(claims: &Object, policy: &Policy<'_>) -> Result<(), SdJwtError> {
    let now = policy.now.seconds();
    if seconds(claims, "exp")?.is_some_and(|end| now >= end.saturating_add(policy.leeway)) {
        return Err(SdJwtError::Expired);
    }
    if seconds(claims, "nbf")?.is_some_and(|start| now.saturating_add(policy.leeway) < start) {
        return Err(SdJwtError::NotYetValid);
    }
    Ok(())
}

fn check_audience(value: &Value, audience: &str) -> Result<(), SdJwtError> {
    let is_named = match value {
        Value::String(name) => name == audience,
        Value::Array(names) => names.iter().any(|name| name.as_str() == Some(audience)),
        _ => return Err(SdJwtError::Claim { name: "aud" }),
    };
    is_named
        .then_some(())
        .ok_or(SdJwtError::Mismatch { name: "aud" })
}

/// A time in whole seconds. A fraction is refused, and so is a time before the epoch.
fn seconds(claims: &Object, name: &'static str) -> Result<Option<u64>, SdJwtError> {
    let value = claims.get(name);
    value
        .map(|value| value.as_u64().ok_or(SdJwtError::Claim { name }))
        .transpose()
}

fn same(claims: &Object, name: &'static str, expected: &str) -> Result<(), SdJwtError> {
    match claims.get(name).and_then(Value::as_str) {
        None => Err(SdJwtError::Claim { name }),
        Some(found) if found == expected => Ok(()),
        Some(_) => Err(SdJwtError::Mismatch { name }),
    }
}
