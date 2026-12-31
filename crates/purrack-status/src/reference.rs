// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The claim `status` of a credential, by RFC 10100, section 6.2.

use core::fmt;

use purrdf_iri::parse_uri;
use purrdf_lex::json::{Object, Value};

use crate::error::StatusError;

/// Where the status of one credential is: the address of a list and an index in it, with the
/// issuer of the credential.
///
/// The two together identify the credential, so keep them no longer than the check needs.
#[derive(Clone, PartialEq, Eq)]
pub struct Reference {
    issuer: String,
    uri: String,
    index: u64,
}

/// Shows neither the address nor the index.
impl fmt::Debug for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reference").finish_non_exhaustive()
    }
}

impl Reference {
    /// Read the claim `status` from the checked claims of a credential.
    ///
    /// `issuer` is the caller's name for the issuer whose signature on the credential holds.
    /// It is not a claim that nobody checked. Only a list that was read for this name, in
    /// [`Trust::credential_issuer`](crate::Trust::credential_issuer), gives a status.
    ///
    /// The result is `None` if there is no such claim. The caller decides whether a
    /// credential of this type may lack it. If not, `None` is a refusal.
    ///
    /// # Errors
    /// [`StatusError::OtherMechanism`] if the claim names only other mechanisms, and
    /// [`StatusError::Reference`] if it has the wrong form.
    pub fn of(claims: &Object, issuer: &str) -> Result<Option<Self>, StatusError> {
        let Some(status) = claims.get("status") else {
            return Ok(None);
        };
        let status = status.as_object().filter(|status| !status.is_empty());
        let status = status.ok_or(StatusError::Reference)?;
        let list = status.get("status_list");
        let list = list.ok_or(StatusError::OtherMechanism)?;
        let index = list.get("idx").and_then(Value::as_u64);
        let uri = list.get("uri").and_then(Value::as_str);
        let uri = uri.filter(|uri| parse_uri(uri).is_ok_and(|uri| uri.has_scheme()));
        match (uri, index) {
            (Some(uri), Some(index)) => Ok(Some(Self {
                issuer: issuer.to_owned(),
                uri: uri.to_owned(),
                index,
            })),
            _ => Err(StatusError::Reference),
        }
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The address of the list. The issuer of the credential chose it, so treat it as input
    /// when you fetch it.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The index of the credential in the list.
    #[must_use]
    pub const fn index(&self) -> u64 {
        self.index
    }
}
