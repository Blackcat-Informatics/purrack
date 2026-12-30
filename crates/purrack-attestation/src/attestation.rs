// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_sdjwt::{Credential, Issuance, TypeError, Verified, types_of};
use purrdf_lex::json::{Object, Value};

use crate::pid::{self, Pid};

/// What an attestation is in law. The role of its issuer decides this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Person identification data, from a provider that a Member State notified.
    Pid,
    /// A qualified attestation, from a qualified trust service provider.
    Qualified,
    /// An attestation by or for the public body that keeps the authentic source.
    PublicSector,
    /// Any other attestation of an issuer that is registered in the Union.
    NonQualified,
}

impl Kind {
    /// The value of the claim `category`, which the other kinds do not have.
    const fn category(self) -> Option<&'static str> {
        match self {
            Self::Qualified => Some("urn:etsi:esi:eaa:eu:qualified"),
            Self::PublicSector => Some("urn:etsi:esi:eaa:eu:pub"),
            Self::Pid | Self::NonQualified => None,
        }
    }
}

/// Why a credential is not the attestation that it is taken for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttestationError {
    /// The credential states no usable type.
    Type(TypeError),
    /// The type, `category` or `attestation_legal_category` is of another kind.
    Kind,
    /// A claim or a header parameter that the issuer must include is absent.
    Missing(&'static str),
    /// A claim that no attestation of this kind has.
    NotAllowed(&'static str),
    /// A claim or a header parameter has another form than its specification gives it.
    Form(&'static str),
    /// The holder cannot keep this claim hidden by itself.
    NotHideable(&'static str),
}

impl fmt::Display for AttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Type(error) => error.fmt(f),
            Self::Kind => f.write_str("the credential is of another kind"),
            Self::Missing(name) => write!(f, "the mandatory `{name}` is absent"),
            Self::NotAllowed(name) => write!(f, "the claim `{name}` is not allowed"),
            Self::Form(name) => write!(f, "`{name}` does not have its form"),
            Self::NotHideable(name) => write!(f, "the holder cannot hide the claim `{name}`"),
        }
    }
}

impl core::error::Error for AttestationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Type(error) => Some(error),
            _ => None,
        }
    }
}

/// A verified credential, and what it is in law.
///
/// It comes from [`Verified`] alone, so each claim in it has the signature of the issuer. A
/// value that a holder or a verifier computes has no way in.
#[derive(Debug)]
pub struct Attestation {
    kind: Kind,
    seen: Verified,
}

impl Attestation {
    /// Take `seen` as an attestation of `kind`.
    ///
    /// The caller learns the kind from the trusted list that names the key of the issuer,
    /// and never from the credential.
    ///
    /// # Errors
    /// [`AttestationError`] for a type or a category of another kind, for a technical claim or
    /// a header parameter that is absent or wrong, and for a visible claim of person
    /// identification data that breaks its form. An issuer cannot let the holder hide a
    /// technical claim. The absence of any other claim is no error, because the holder can
    /// hide it.
    pub fn new(kind: Kind, seen: Verified) -> Result<Self, AttestationError> {
        check(kind, seen.protected_header(), seen.claims())?;
        Ok(Self { kind, seen })
    }

    /// What the attestation is in law.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The credential, with the claims that the holder shows.
    #[must_use]
    pub const fn credential(&self) -> &Verified {
        &self.seen
    }

    /// The person identification data, if it is that.
    #[must_use]
    pub fn pid(&self) -> Option<Pid<'_>> {
        (self.kind == Kind::Pid).then(|| Pid::new(self.seen.claims()))
    }
}

/// Check an attestation of `kind` before its issuer signs it.
///
/// # Errors
/// As for [`Attestation::new`], and also for a mandatory claim that is absent, and for person
/// identification data that the holder cannot hide claim by claim.
pub fn check_issuance(kind: Kind, issuance: &Issuance<'_>) -> Result<(), AttestationError> {
    let is_hideable = |pointer: &str| issuance.hideable.contains(&pointer);
    check_complete(kind, &issuance.header, &issuance.claims, &is_hideable)
}

/// Check a credential that a wallet accepted from its issuer, as an attestation of `kind`.
///
/// # Errors
/// As for [`check_issuance`].
pub fn check_credential(kind: Kind, credential: &Credential) -> Result<(), AttestationError> {
    let no_type = AttestationError::Type(TypeError::NoType);
    let claims = credential.claims().as_object().ok_or(no_type)?;
    let is_hideable = |pointer: &str| credential.hideable().any(|known| known == pointer);
    check_complete(kind, credential.protected_header(), claims, &is_hideable)
}

/// Check what only the published text of the law and of the ETSI specification asks for.
///
/// The Commission advises against these rules, and its conformance tests do not apply them.
/// Its advice has no legal effect. So no other check here asks for them, and an issuer that
/// keeps to the published text calls this too.
///
/// # Errors
/// [`AttestationError::Missing`] for `vct#integrity`, and for `x5u` or `x5t#S256` in the
/// header of person identification data.
pub fn check_published_text(
    kind: Kind,
    header: &Object,
    claims: &Object,
) -> Result<(), AttestationError> {
    require(claims, "vct#integrity")?;
    if kind == Kind::Pid {
        for name in CERTIFICATE {
            require(header, name)?;
        }
    }
    Ok(())
}

/// The header parameters that name the certificate of the issuer.
const CERTIFICATE: [&str; 2] = ["x5u", "x5t#S256"];

/// Check what is known when nothing is hidden.
fn check_complete(
    kind: Kind,
    header: &Object,
    claims: &Object,
    is_hideable: &dyn Fn(&str) -> bool,
) -> Result<(), AttestationError> {
    check(kind, header, claims)?;
    if kind.category().is_some() {
        require(claims, "category")?;
        if !claims.contains_key("shortLived") {
            require(claims, "status")?;
        }
    }
    if kind == Kind::Pid {
        // `date_of_issuance` and `date_of_expiry` say this for a person.
        for name in ["adm_nbf", "adm_exp"] {
            if claims.contains_key(name) {
                return Err(AttestationError::NotAllowed(name));
            }
        }
    }
    if claims.contains_key("adm_nbf") != claims.contains_key("adm_exp") {
        let is_start = claims.contains_key("adm_nbf");
        let absent = if is_start { "adm_exp" } else { "adm_nbf" };
        return Err(AttestationError::Missing(absent));
    }
    if kind == Kind::Pid {
        pid::check_complete(claims, is_hideable)?;
    }
    Ok(())
}

/// Check what an issuer and a verifier can both see.
fn check(kind: Kind, header: &Object, claims: &Object) -> Result<(), AttestationError> {
    check_kind(kind, claims)?;
    let check = |name: &'static str, holds: fn(&Value) -> bool| match claims.get(name) {
        Some(value) if !holds(value) => Err(AttestationError::Form(name)),
        _ => Ok(()),
    };
    for name in ["nbf", "exp"] {
        require(claims, name)?;
    }
    check("vct#integrity", |value| value.as_str().is_some())?;
    for name in ["nbf", "exp", "adm_nbf", "adm_exp"] {
        check(name, |value| value.as_u64().is_some())?;
    }
    for name in ["oneTime", "shortLived"] {
        check(name, |value| matches!(value, Value::Null))?;
    }
    check("cnf", |value| {
        let key = value.get("jwk").and_then(Value::as_object);
        key.is_some_and(|key| !key.contains_key("d"))
    })?;
    check("status", |value| value.as_object().is_some())?;
    if claims.contains_key("aud") {
        return Err(AttestationError::NotAllowed("aud"));
    }
    if claims.contains_key("shortLived") && claims.contains_key("status") {
        return Err(AttestationError::NotAllowed("status"));
    }
    for name in CERTIFICATE {
        if let Some(value) = header.get(name) {
            let text = value.as_str().filter(|text| !text.is_empty());
            text.ok_or(AttestationError::Form(name))?;
        } else if kind.category().is_some() {
            return Err(AttestationError::Missing(name));
        }
    }
    if kind == Kind::Pid {
        pid::check_forms(claims)?;
    }
    Ok(())
}

pub(crate) fn require(claims: &Object, name: &'static str) -> Result<(), AttestationError> {
    let is_there = claims.contains_key(name);
    is_there
        .then_some(())
        .ok_or(AttestationError::Missing(name))
}

/// Check that the types and the stated categories fit `kind`.
fn check_kind(kind: Kind, claims: &Object) -> Result<(), AttestationError> {
    let types = types_of(claims).map_err(AttestationError::Type)?;
    let is_pid = |name: &str| {
        name.strip_prefix(pid::NAMESPACE)
            .is_some_and(|rest| !rest.is_empty())
    };
    let types_fit = match kind {
        Kind::Pid => types.first().is_some_and(|name| is_pid(name)),
        _ => !types.iter().any(|name| is_pid(name)),
    };
    let category_fits = claims
        .get("category")
        .is_none_or(|category| category.as_str().is_some() && category.as_str() == kind.category());
    // The PID Rulebook gives this claim the value `PID`, and nothing gives it another.
    let label_fits = claims
        .get("attestation_legal_category")
        .is_none_or(|label| (label.as_str() == Some("PID")) == (kind == Kind::Pid));
    if types_fit && category_fits && label_fits {
        Ok(())
    } else {
        Err(AttestationError::Kind)
    }
}
