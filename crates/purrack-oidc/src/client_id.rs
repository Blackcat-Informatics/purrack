// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The Client ID Document of Solid-OIDC, section 5.1: the application's registration,
//! as the JSON-LD document that a provider dereferences at the client identifier.

use core::fmt;

use purrdf_lex::json::{Object, Value, write_compact};

use crate::transport::is_https_url;

/// The JSON-LD context that the specification defines for a Client ID Document.
pub const CONTEXT: &str = "https://www.w3.org/ns/solid/oidc-context.jsonld";

/// What the host says about its application. The host owns these values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIdentity<'a> {
    /// The name that a person sees when the provider asks for consent.
    pub name: &'a str,
    /// The addresses to which the provider returns the browser. Each is HTTPS and
    /// has no fragment, and at least one is needed.
    pub redirect_uris: &'a [&'a str],
    /// The address of the application, if it has one. It is HTTPS.
    pub client_uri: Option<&'a str>,
    /// The address of the logo, if it has one. It is HTTPS.
    pub logo_uri: Option<&'a str>,
    /// The scopes that the application may ask for. `openid` and `webid` are needed,
    /// and a login that asks for a refresh token needs `offline_access`.
    pub scopes: &'a [&'a str],
}

/// A Client ID Document is not made. Its values are refused, and no document is
/// written for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocumentError {
    /// An address is not an absolute HTTPS URL without a fragment. The value names
    /// which one, such as `redirect URI`.
    Address {
        /// The part that is refused.
        part: &'static str,
    },
    /// The client identifier is not the address at which the document is served.
    /// A provider would refuse the document, since the identifier must dereference
    /// to it.
    NotServedAt,
    /// The name of the application is empty.
    Name,
    /// The application gives no redirect address, so no login could return to it.
    NoRedirect,
    /// The scopes lack `openid` or `webid`, or one of them is not a scope of
    /// OAuth 2.0.
    Scope,
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address { part } => write!(f, "the {part} is not an HTTPS address"),
            Self::NotServedAt => {
                f.write_str("the client identifier is not the address of the document")
            }
            Self::Name => f.write_str("the application has no name"),
            Self::NoRedirect => f.write_str("the application has no redirect address"),
            Self::Scope => f.write_str("the scopes are not those of a Solid login"),
        }
    }
}

impl core::error::Error for DocumentError {}

/// The Client ID Document of an application, as compact JSON-LD.
///
/// `client_id` is the identifier that the application logs in with, and
/// `served_at` is the address at which the host serves the document. The two must
/// be the same text, since a provider dereferences the identifier. The host serves
/// the bytes as `application/ld+json`.
///
/// The document names the grant for a code, and the grant for a refresh token if the
/// scopes have `offline_access`. It names `none` for the authentication of the client,
/// since a public client has no secret.
///
/// # Errors
/// [`DocumentError`] for an address that is not HTTPS, for a document served at
/// another address than its identifier, and for a missing
/// name, redirect or scope.
pub fn client_id_document(
    client_id: &str,
    served_at: &str,
    identity: &ClientIdentity<'_>,
) -> Result<String, DocumentError> {
    let address = |part| DocumentError::Address { part };
    if !is_https_url(client_id) || client_id.contains('#') {
        return Err(address("client identifier"));
    }
    if client_id != served_at {
        return Err(DocumentError::NotServedAt);
    }
    if identity.name.is_empty() {
        return Err(DocumentError::Name);
    }
    if identity.redirect_uris.is_empty() {
        return Err(DocumentError::NoRedirect);
    }
    if !identity
        .redirect_uris
        .iter()
        .all(|uri| is_secure_address(uri))
    {
        return Err(address("redirect URI"));
    }
    if identity
        .client_uri
        .is_some_and(|uri| !is_secure_address(uri))
    {
        return Err(address("client URI"));
    }
    if identity.logo_uri.is_some_and(|uri| !is_secure_address(uri)) {
        return Err(address("logo URI"));
    }
    let scopes = identity.scopes;
    if !["openid", "webid"]
        .iter()
        .all(|needed| scopes.contains(needed))
        || !scopes.iter().all(|scope| is_scope(scope))
    {
        return Err(DocumentError::Scope);
    }

    let mut grants = vec!["authorization_code"];
    if scopes.contains(&"offline_access") {
        grants.push("refresh_token");
    }
    let mut members = Object::new()
        .with("@context", Value::array([CONTEXT]))
        .with("client_id", client_id)
        .with("client_name", identity.name)
        .with(
            "redirect_uris",
            Value::array(identity.redirect_uris.iter().copied()),
        );
    if let Some(uri) = identity.client_uri {
        members.push("client_uri", uri);
    }
    if let Some(uri) = identity.logo_uri {
        members.push("logo_uri", uri);
    }
    members.push("scope", scopes.join(" "));
    members.push("grant_types", Value::array(grants));
    members.push("response_types", Value::array(["code"]));
    members.push("token_endpoint_auth_method", "none");
    Ok(write_compact(&Value::Object(members)))
}

fn is_secure_address(uri: &str) -> bool {
    is_https_url(uri) && !uri.contains('#')
}

/// Whether `text` is a `scope-token` of RFC 6749, section 3.3.
fn is_scope(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\'))
}
