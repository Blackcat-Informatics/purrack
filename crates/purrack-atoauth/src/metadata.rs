// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The metadata documents of the resource server (RFC 9728) and of the authorization
//! server (RFC 8414), with the values that the AT Protocol OAuth profile fixes.

use core::fmt;

use purrdf_lex::json::{Object, Value, write_compact};

use crate::json::{JsonError, read_object};
use crate::value::{Origin, Path, Scopes};

/// The paths of the endpoints of an authorization server. The host serves them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoints<'a> {
    /// Where the browser asks for authorization.
    pub authorization: &'a Path,
    /// Where a client exchanges a code or a refresh token.
    pub token: &'a Path,
    /// Where a client pushes its authorization request (RFC 9126).
    pub pushed_authorization_request: &'a Path,
    /// Where a client revokes a token (RFC 7009).
    pub revocation: &'a Path,
}

/// What differs from one authorization server of the profile to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorizationServer<'a> {
    /// The issuer, whose origin also carries every endpoint.
    pub issuer: &'a Origin,
    /// The endpoints below the issuer.
    pub endpoints: Endpoints<'a>,
    /// The scopes that the server grants.
    pub scopes: &'a Scopes,
}

/// The document that a resource server gives at
/// `/.well-known/oauth-protected-resource`. It names one authorization server.
///
/// The host serves it with the status 200 as `application/json`.
#[must_use]
pub fn protected_resource_document(resource: &Origin, issuer: &Origin, scopes: &Scopes) -> String {
    let members = Object::new()
        .with("resource", resource.as_str())
        .with("authorization_servers", Value::array([issuer.as_str()]))
        .with("scopes_supported", Value::array(scopes.iter()))
        .with("bearer_methods_supported", Value::array(["header"]));
    write_compact(&Value::Object(members))
}

/// The document that an authorization server gives at
/// `/.well-known/oauth-authorization-server`.
///
/// It states the profile: the code grant and the refresh grant, the response type
/// `code`, PKCE with `S256` alone, `DPoP` and client assertions with `ES256`, pushed
/// requests only, and client identifiers that are metadata documents. A host that serves
/// it takes on each of these duties.
///
/// The host serves it with the status 200 as `application/json`.
#[must_use]
pub fn authorization_server_document(server: &AuthorizationServer<'_>) -> String {
    let at = |path: &Path| format!("{}{}", server.issuer, path.as_str());
    let endpoints = server.endpoints;
    let members = Object::new()
        .with("issuer", server.issuer.as_str())
        .with("authorization_endpoint", at(endpoints.authorization))
        .with("token_endpoint", at(endpoints.token))
        .with(
            "pushed_authorization_request_endpoint",
            at(endpoints.pushed_authorization_request),
        )
        .with("revocation_endpoint", at(endpoints.revocation))
        .with(
            "revocation_endpoint_auth_methods_supported",
            Value::array(["none", "private_key_jwt"]),
        )
        .with(
            "revocation_endpoint_auth_signing_alg_values_supported",
            Value::array(["ES256"]),
        )
        .with("scopes_supported", Value::array(server.scopes.iter()))
        .with("response_types_supported", Value::array(["code"]))
        .with(
            "grant_types_supported",
            Value::array(["authorization_code", "refresh_token"]),
        )
        .with("code_challenge_methods_supported", Value::array(["S256"]))
        .with(
            "token_endpoint_auth_methods_supported",
            Value::array(["none", "private_key_jwt"]),
        )
        .with(
            "token_endpoint_auth_signing_alg_values_supported",
            Value::array(["ES256"]),
        )
        .with("dpop_signing_alg_values_supported", Value::array(["ES256"]))
        .with("authorization_response_iss_parameter_supported", true)
        .with("require_pushed_authorization_requests", true)
        .with("client_id_metadata_document_supported", true);
    write_compact(&Value::Object(members))
}

/// Why a document is not the metadata of the issuer that was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerError {
    /// The bytes are not a metadata document.
    Document(JsonError),
    /// The document has no text `issuer`, or another one than the one asked for.
    OtherIssuer,
}

impl fmt::Display for IssuerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document(error) => error.fmt(f),
            Self::OtherIssuer => f.write_str("the document is not about the issuer asked for"),
        }
    }
}

impl core::error::Error for IssuerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Document(error) => Some(error),
            Self::OtherIssuer => None,
        }
    }
}

/// Check that the authorization-server metadata, which was fetched for `asked`, names
/// exactly that issuer, byte for byte (RFC 8414, section 3.3).
///
/// This checks the issuer alone, not the rest of the profile.
///
/// # Errors
/// [`IssuerError`].
pub fn check_issuer(metadata: &[u8], asked: &Origin) -> Result<(), IssuerError> {
    let document = read_object(metadata).map_err(IssuerError::Document)?;
    let named = document.get("issuer").and_then(Value::as_str);
    (named == Some(asked.as_str()))
        .then_some(())
        .ok_or(IssuerError::OtherIssuer)
}
