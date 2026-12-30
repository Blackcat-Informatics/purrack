// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_sdjwt::{TypeError, Verified, types_of};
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
    /// Any other attestation.
    NonQualified,
}

/// Why a credential is not the attestation that it is taken for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttestationError {
    /// The credential states no usable type.
    Type(TypeError),
    /// The type or the claim `attestation_legal_category` is of another kind.
    Kind,
    /// A claim that the issuer must include is absent.
    Missing(&'static str),
    /// A claim has another form than the rulebook gives it.
    Form(&'static str),
}

impl fmt::Display for AttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Type(error) => error.fmt(f),
            Self::Kind => f.write_str("the credential is of another kind"),
            Self::Missing(name) => write!(f, "the mandatory claim `{name}` is absent"),
            Self::Form(name) => write!(f, "the claim `{name}` does not have its form"),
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
    /// [`AttestationError::Type`] without a usable type. [`AttestationError::Kind`] for
    /// person identification data under another type, for the reverse, and for a contrary
    /// `attestation_legal_category`. [`AttestationError::Form`] for a visible claim of person
    /// identification data that breaks its form. An absent claim is no error, because the
    /// holder can hide it.
    pub fn new(kind: Kind, seen: Verified) -> Result<Self, AttestationError> {
        check_kind(kind, seen.claims())?;
        if kind == Kind::Pid {
            pid::check_forms(seen.claims())?;
        }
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

/// Check that the types and the stated category fit `kind`.
pub(crate) fn check_kind(kind: Kind, claims: &Object) -> Result<(), AttestationError> {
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
        .get("attestation_legal_category")
        .is_none_or(|category| {
            let is_pid = category.as_str() == Some("PID");
            matches!(category, Value::String(_)) && is_pid == (kind == Kind::Pid)
        });
    if types_fit && category_fits {
        Ok(())
    } else {
        Err(AttestationError::Kind)
    }
}
