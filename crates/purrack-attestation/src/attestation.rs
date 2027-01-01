// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_sdjwt::{Credential, Issuance, NEVER_HIDEABLE, TypeError, Verified, types_of};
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
    /// The value of the claim `category` for a kind that has one. A domestic PID can define
    /// `category` for itself.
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
    /// A claim has a scheme whose rules this crate does not check, so it says nothing about
    /// whether the value is valid. This is the scheme `PSD` in `iss_reg_id`.
    Unsupported(&'static str),
    /// The holder cannot keep this claim hidden by itself.
    NotHideable(&'static str),
    /// The holder can hide this claim, or a part of it, and must not be able to.
    Hideable(&'static str),
    /// A claim that the common type of person identification data does not have. A domestic
    /// type can define it.
    Domestic,
}

impl fmt::Display for AttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Type(error) => error.fmt(f),
            Self::Kind => f.write_str("the credential is of another kind"),
            Self::Missing(name) => write!(f, "the mandatory `{name}` is absent"),
            Self::NotAllowed(name) => write!(f, "the claim `{name}` is not allowed"),
            Self::Form(name) => write!(f, "`{name}` does not have its form"),
            Self::Unsupported(name) => write!(f, "the scheme of `{name}` is not supported"),
            Self::NotHideable(name) => write!(f, "the holder cannot hide the claim `{name}`"),
            Self::Hideable(name) => write!(f, "the holder can hide the claim `{name}`"),
            Self::Domestic => f.write_str("a claim needs a domestic type"),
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
    /// identification data that breaks its form. The holder cannot hide `status`, `shortLived`
    /// or `oneTime`, so a qualified or public-sector attestation without `status` and
    /// `shortLived` is refused. The absence of a claim that the holder can hide is no error.
    /// [`AttestationError::Unsupported`] for an `iss_reg_id` of the scheme `PSD` in a qualified
    /// or public-sector attestation, which can still be valid.
    pub fn new(kind: Kind, seen: Verified) -> Result<Self, AttestationError> {
        let header = seen.protected_header();
        check(kind, typ(header), header, seen.claims())?;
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
/// As for [`Attestation::new`], and also for a mandatory claim that is absent, for a claim
/// whose hiding breaks a rule, and for person identification data of the common type with a
/// claim that needs a domestic type. [`AttestationError::Missing`] of `status.status_list` for person
/// identification data and for a qualified or public-sector attestation that has no
/// `status_list` and whose `exp` is more than 24 hours after its `nbf`, by ARF 3.0.0, Annex 2,
/// `VCR_01b`. [`Attestation::new`] does not check this, since the rule binds the issuer.
pub fn check_issuance(kind: Kind, issuance: &Issuance<'_>) -> Result<(), AttestationError> {
    let typ = Some(issuance.kind);
    let Issuance {
        header,
        claims,
        hideable,
        ..
    } = issuance;
    check_complete(kind, typ, header, claims, hideable)
}

/// Check a credential that a wallet accepted from its issuer, as an attestation of `kind`.
///
/// # Errors
/// As for [`check_issuance`].
pub fn check_credential(kind: Kind, credential: &Credential) -> Result<(), AttestationError> {
    let no_type = AttestationError::Type(TypeError::NoType);
    let claims = credential.claims().as_object().ok_or(no_type)?;
    let hideable: Vec<_> = credential.hideable().collect();
    let header = credential.protected_header();
    check_complete(kind, typ(header), header, claims, &hideable)
}

/// Check what only the published text of the law and of the ETSI specification asks for.
///
/// The errata of the Commission, or the PID Rulebook, advise otherwise. Those advices have no
/// legal effect, and the conformance tests apply the errata. So no other check here asks for
/// these rules, and an issuer that keeps to the published text calls this too.
///
/// # Errors
/// [`AttestationError`] if
/// - `vct#integrity` is absent, or `x5u` or `x5t#S256` in the header of person identification
///   data,
/// - one of `adm_nbf` and `adm_exp` is absent and the other is not, or one is no time,
/// - person identification data of the common type has a claim that only the Rulebook defines.
pub fn check_published_text(
    kind: Kind,
    header: &Object,
    claims: &Object,
) -> Result<(), AttestationError> {
    require(claims, "vct#integrity")?;
    for (name, other) in [("adm_nbf", "adm_exp"), ("adm_exp", "adm_nbf")] {
        if claims.contains_key(name) {
            require(claims, other)?;
        }
        check_form(claims, name, is_time)?;
    }
    if kind == Kind::Pid {
        for name in CERTIFICATE {
            require(header, name)?;
        }
        pid::check_published_text(claims)?;
    }
    Ok(())
}

/// The longest validity, in seconds, of an attestation that no list can revoke.
const SHORT_LIVED: u64 = 24 * 60 * 60;

/// The header parameters that name the certificate of the issuer.
const CERTIFICATE: [&str; 2] = ["x5u", "x5t#S256"];

/// The claims that name the issuer, which its qualified certificate names too.
const ISSUER: [&str; 3] = ["issuing_authority", "issuing_country", "iss_reg_id"];

/// Check what is known when nothing is hidden.
fn check_complete(
    kind: Kind,
    typ: Option<&str>,
    header: &Object,
    claims: &Object,
    hideable: &[&str],
) -> Result<(), AttestationError> {
    check(kind, typ, header, claims)?;
    // The choice of use and of status is the issuer's, so the holder cannot hide it either.
    for name in NEVER_HIDEABLE.into_iter().chain(["oneTime", "shortLived"]) {
        let is_in = |pointer: &str| {
            let rest = pointer.strip_prefix('/')?.strip_prefix(name)?;
            Some(rest.is_empty() || rest.starts_with('/'))
        };
        if hideable.iter().any(|pointer| is_in(pointer) == Some(true)) {
            return Err(AttestationError::Hideable(name));
        }
    }
    if kind.category().is_some() {
        require(claims, "category")?;
        if !claims.contains_key("also_known_as") {
            require(claims, "sub")?;
        }
    }
    if let Some(other) = claims.get("subAttrs") {
        if other.get("sub_id").is_none() && other.get("sub_aka").is_none() {
            return Err(AttestationError::Missing("subAttrs.sub_id"));
        }
        if other.get("attrs").is_none() {
            return Err(AttestationError::Missing("subAttrs.attrs"));
        }
    }
    // A rulebook says this for a non-qualified attestation.
    if kind != Kind::NonQualified && !has_status_list(claims) {
        let time = |name| claims.get(name).and_then(Value::as_u64).unwrap_or_default();
        if time("exp").saturating_sub(time("nbf")) > SHORT_LIVED {
            return Err(AttestationError::Missing("status.status_list"));
        }
    }
    if kind == Kind::Pid {
        // `date_of_issuance` and `date_of_expiry` say this for a person.
        for name in ["adm_nbf", "adm_exp"] {
            refuse(claims, name)?;
        }
        pid::check_complete(claims, hideable)?;
    }
    Ok(())
}

fn has_status_list(claims: &Object) -> bool {
    claims
        .get("status")
        .is_some_and(|status| status.get("status_list").is_some())
}

/// Check what an issuer and a verifier can both see.
fn check(
    kind: Kind,
    typ: Option<&str>,
    header: &Object,
    claims: &Object,
) -> Result<(), AttestationError> {
    if typ != Some("dc+sd-jwt") {
        return Err(AttestationError::Form("typ"));
    }
    check_kind(kind, claims)?;
    for name in ["nbf", "exp"] {
        require(claims, name)?;
    }
    for name in ["nbf", "exp", "iat"] {
        check_form(claims, name, is_time)?;
    }
    for name in ["vct#integrity", "sub", "jti"] {
        check_form(claims, name, is_text)?;
    }
    for name in ["oneTime", "shortLived"] {
        check_form(claims, name, |value| matches!(value, Value::Null))?;
    }
    check_form(claims, "cnf", |value| {
        value.get("jwk").is_some_and(is_public_key)
    })?;
    check_form(claims, "status", |value| {
        let Some(status) = value.as_object().filter(|status| !status.is_empty()) else {
            return false;
        };
        // Other mechanisms are not checked here, see the Limits of the README.
        status.get("status_list").is_none_or(|list| {
            list.get("idx").is_some_and(|idx| idx.as_u64().is_some())
                && list
                    .get("uri")
                    .and_then(Value::as_str)
                    .is_some_and(|uri| !uri.is_empty())
        })
    })?;
    refuse(claims, "aud")?;
    if claims.contains_key("shortLived") {
        refuse(claims, "status")?;
    } else if kind.category().is_some() {
        // No issuer may let the holder hide it, so its absence is a fault for a verifier too.
        require(claims, "status")?;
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
        pid::check_forms(claims)
    } else {
        check_parties(kind, header, claims)
    }
}

/// Check the claims about the issuer and the subjects, which are others for PID.
fn check_parties(kind: Kind, header: &Object, claims: &Object) -> Result<(), AttestationError> {
    for name in ["issuing_authority", "iss_reg_id", "also_known_as"] {
        check_form(claims, name, is_text)?;
    }
    check_form(claims, "issuing_country", |value| {
        value.as_str().is_some_and(pid::is_country)
    })?;
    if claims.contains_key("sub") {
        refuse(claims, "also_known_as")?;
    }
    if kind.category().is_some() {
        check_form(claims, "iss_reg_id", |value| {
            value.as_str().is_some_and(is_registration)
        })?;
        // Its extended structure, of ETSI TS 119 495, is not checked here.
        let number = claims.get("iss_reg_id").and_then(Value::as_str);
        if number.is_some_and(|number| number.starts_with("PSD")) {
            return Err(AttestationError::Unsupported("iss_reg_id"));
        }
        // All attributes are about the one subject.
        refuse(claims, "subAttrs")?;
        if header.contains_key("x5c") {
            for name in ISSUER {
                refuse(claims, name)?;
            }
        }
    }
    check_form(claims, "subAttrs", |value| {
        let has_form = |name, holds: fn(&Value) -> bool| value.get(name).is_none_or(holds);
        value.as_object().is_some()
            && has_form("sub_id", is_text)
            && has_form("sub_aka", is_text)
            && has_form("attrs", |value| value.as_array().is_some())
            && !(value.get("sub_id").is_some() && value.get("sub_aka").is_some())
    })
}

fn typ(header: &Object) -> Option<&str> {
    header.get("typ")?.as_str()
}

fn is_text(value: &Value) -> bool {
    value.as_str().is_some()
}

/// Whether `text` has the general structure of ETSI EN 319 412-1, clause 5.1.4: a scheme, a
/// country, for a trade register also a subdivision, and after a hyphen the number. The scheme
/// `PSD` needs more than that, so the caller refuses it.
fn is_registration(text: &str) -> bool {
    let Some((prefix, number)) = text.split_once('-') else {
        return false;
    };
    let Some((scheme, place)) = prefix.split_at_checked(3) else {
        return false;
    };
    let (country, part) = match place.split_once('+') {
        Some((country, part)) => (country, Some(part)),
        None => (place, None),
    };
    let is_local =
        scheme.ends_with(':') && scheme.bytes().filter(|byte| *byte == b':').count() == 1;
    let is_scheme = matches!(scheme, "VAT" | "NTR" | "PSD" | "LEI") || is_local;
    let has_place = part.is_none_or(|part| {
        scheme == "NTR"
            && (1..=3).contains(&part.len())
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
    });
    // A global identifier belongs to no country.
    let has_country = pid::is_country(country) && (scheme != "LEI" || country == "XG");
    is_scheme && has_place && has_country && !number.is_empty()
}

fn is_time(value: &Value) -> bool {
    value.as_u64().is_some()
}

/// Whether `key` is a JWK that shows no secret: neither a private key nor a symmetric one.
fn is_public_key(key: &Value) -> bool {
    let kind = key.get("kty").and_then(Value::as_str);
    let has_secret = ["d", "k", "priv", "p", "q"]
        .iter()
        .any(|name| key.get(name).is_some());
    kind.is_some_and(|kind| kind != "oct") && !has_secret
}

pub(crate) fn require(claims: &Object, name: &'static str) -> Result<(), AttestationError> {
    let is_there = claims.contains_key(name);
    is_there
        .then_some(())
        .ok_or(AttestationError::Missing(name))
}

fn refuse(claims: &Object, name: &'static str) -> Result<(), AttestationError> {
    let is_absent = !claims.contains_key(name);
    is_absent
        .then_some(())
        .ok_or(AttestationError::NotAllowed(name))
}

/// Check that the claim `name` holds if it is there.
fn check_form(
    claims: &Object,
    name: &'static str,
    holds: impl Fn(&Value) -> bool,
) -> Result<(), AttestationError> {
    match claims.get(name) {
        Some(value) if !holds(value) => Err(AttestationError::Form(name)),
        _ => Ok(()),
    }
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
    // The law excludes this claim from PID, so a domestic type can give it another meaning.
    let category = claims.get("category").filter(|_| kind != Kind::Pid);
    let category_fits = category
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
