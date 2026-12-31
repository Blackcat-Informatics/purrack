// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Whether an authorization server may speak for an account.

use core::fmt;

use purrack_identity::Identity;
use purrdf_lex::json::Value;

use crate::json::{JsonError, read_object, strings};
use crate::value::Origin;

/// Why an issuer is not the one of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindingError {
    /// The DID document names no usable personal data server.
    NoHost,
    /// The server of the account does not use HTTPS.
    InsecureHost,
    /// The bytes are not a metadata document.
    Document(JsonError),
    /// The metadata is not about the server that the DID document names.
    OtherResource,
    /// The metadata does not name exactly one authorization server, the issuer.
    OtherIssuer,
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHost => f.write_str("the account names no host"),
            Self::InsecureHost => f.write_str("the host of the account does not use HTTPS"),
            Self::Document(error) => error.fmt(f),
            Self::OtherResource => f.write_str("the metadata is about another server"),
            Self::OtherIssuer => f.write_str("the host of the account names another issuer"),
        }
    }
}

impl core::error::Error for BindingError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Document(error) => Some(error),
            _ => None,
        }
    }
}

/// Check that `issuer` is the authorization server of the account that `identity`
/// describes.
///
/// A DID document names the personal data server, and that server names its
/// authorization server. So `resource_metadata` is what the host of `identity` answered
/// at `/.well-known/oauth-protected-resource`. The caller reads the DID document and the
/// metadata anew, confirms that the DID of `identity` is the subject of the session, and
/// fetches from [`Identity::host`] alone.
///
/// # Errors
/// [`BindingError`].
pub fn check_issuer_binding(
    identity: &Identity,
    resource_metadata: &[u8],
    issuer: &Origin,
) -> Result<(), BindingError> {
    let host = identity.host().ok_or(BindingError::NoHost)?.to_string();
    if !host.starts_with("https://") {
        return Err(BindingError::InsecureHost);
    }
    let document = read_object(resource_metadata).map_err(BindingError::Document)?;
    if document.get("resource").and_then(Value::as_str) != Some(host.as_str()) {
        return Err(BindingError::OtherResource);
    }
    match strings(&document, "authorization_servers").as_deref() {
        Some([named]) if *named == issuer.as_str() => Ok(()),
        _ => Err(BindingError::OtherIssuer),
    }
}
