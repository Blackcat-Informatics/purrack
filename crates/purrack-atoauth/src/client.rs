// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The metadata document of a client, whose address is its identifier. The host fetches
//! it, and this module checks it.

use core::fmt;

use purrack_identity::{Endpoint, Network};
use purrdf_lex::json::{Object, Value};

use crate::json::{JsonError, read_object, strings};
use crate::url::https_server;
use crate::value::Scopes;

/// A client identifier: the HTTPS address of its metadata document.
///
/// A host reads it before it fetches anything, so a request leaves only for an address
/// of this form. The host still has to refuse a name that resolves to a private address,
/// to follow no redirect and to bound the answer in size and time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientId {
    text: String,
    server: Endpoint,
    network: Network,
}

impl ClientId {
    /// Read an identifier.
    ///
    /// # Errors
    /// [`ClientError::ClientId`] unless `text` is a URI of HTTPS with a host that
    /// `network` admits, without a port, user information or a fragment. An IP address
    /// is refused, and so is the `http://localhost` form for development.
    pub fn parse(text: &str, network: Network) -> Result<Self, ClientError> {
        let server = https_server(text, network).ok_or(ClientError::ClientId)?;
        // The profile allows no port, not even the default one written out.
        let authority = text.strip_prefix("https://").unwrap_or_default();
        let authority = authority.split(['/', '?']).next().unwrap_or_default();
        if authority.contains(':') {
            return Err(ClientError::ClientId);
        }
        Ok(Self {
            text: text.to_owned(),
            server,
            network,
        })
    }

    /// The address to fetch.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// Where a client runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationType {
    /// A web application, also the default.
    Web,
    /// An installed application.
    Native,
}

/// How a client proves itself at the token endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientAuthentication {
    /// A public client, which has no key.
    None,
    /// A confidential client that signs `private_key_jwt` assertions with `ES256`, with
    /// its keys in the document. The keys themselves are not checked.
    KeySet(Value),
    /// The same, with its keys at this HTTPS address, which the host fetches.
    KeySetAt(String),
}

/// Why a client identifier, its metadata or a redirect is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientError {
    /// The text is not a client identifier.
    ClientId,
    /// The bytes are not a metadata document.
    Document(JsonError),
    /// The `client_id` of the document is not the address that it was fetched from.
    OtherClientId,
    /// A member is absent, has another type or has a value that the profile refuses.
    Member(&'static str),
    /// A redirect URI of the document is not admitted for this client.
    RedirectUri,
    /// The redirect URI of a request is not one of the document.
    UnregisteredRedirect,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientId => f.write_str("the client identifier is not admitted"),
            Self::Document(error) => error.fmt(f),
            Self::OtherClientId => {
                f.write_str("the client identifier is not the address of the document")
            }
            Self::Member(name) => write!(f, "the member {name} is absent or refused"),
            Self::RedirectUri => f.write_str("a redirect URI of the client is not admitted"),
            Self::UnregisteredRedirect => f.write_str("the redirect URI is not registered"),
        }
    }
}

impl core::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Document(error) => Some(error),
            _ => None,
        }
    }
}

/// The checked metadata of a client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientMetadata {
    client_id: ClientId,
    application_type: ApplicationType,
    redirect_uris: Vec<String>,
    scopes: Scopes,
    refresh: bool,
    authentication: ClientAuthentication,
    name: Option<String>,
    client_uri: Option<String>,
}

impl ClientMetadata {
    /// Check the document that was fetched from `fetched_from`.
    ///
    /// Each redirect URI is HTTPS with a host that the network of the identifier admits,
    /// and has no fragment. A native client's redirect also has the origin of its
    /// identifier. Loopback addresses and private-use schemes are refused.
    ///
    /// # Errors
    /// [`ClientError`], which names the member at fault.
    pub fn parse(document: &[u8], fetched_from: &ClientId) -> Result<Self, ClientError> {
        let object = read_object(document).map_err(ClientError::Document)?;
        let network = fetched_from.network;
        let text = |name: &'static str| {
            object
                .get(name)
                .map(|value| value.as_str().ok_or(ClientError::Member(name)))
                .transpose()
        };
        let listed = |name: &'static str, needed: &str| {
            strings(&object, name)
                .filter(|values| values.contains(&needed))
                .ok_or(ClientError::Member(name))
        };
        if text("client_id")? != Some(fetched_from.as_str()) {
            return Err(ClientError::OtherClientId);
        }
        let application_type = match text("application_type")? {
            None | Some("web") => ApplicationType::Web,
            Some("native") => ApplicationType::Native,
            Some(_) => return Err(ClientError::Member("application_type")),
        };
        let grants = listed("grant_types", "authorization_code")?;
        listed("response_types", "code")?;
        let bound = object.get("dpop_bound_access_tokens");
        if bound.and_then(Value::as_bool) != Some(true) {
            return Err(ClientError::Member("dpop_bound_access_tokens"));
        }
        let scopes = text("scope")?
            .and_then(|scope| Scopes::new(scope.split(' ')).ok())
            .ok_or(ClientError::Member("scope"))?;

        let redirect_uris = strings(&object, "redirect_uris")
            .filter(|uris| !uris.is_empty())
            .ok_or(ClientError::Member("redirect_uris"))?;
        let admitted = |uri: &&str| {
            https_server(uri, network).is_some_and(|server| {
                application_type == ApplicationType::Web || server == fetched_from.server
            })
        };
        if !redirect_uris.iter().all(admitted) {
            return Err(ClientError::RedirectUri);
        }

        for name in ["client_uri", "logo_uri", "tos_uri", "policy_uri"] {
            let valid = text(name)?.is_none_or(|uri| {
                https_server(uri, network).is_some_and(|server| {
                    name != "client_uri" || server.host() == fetched_from.server.host()
                })
            });
            if !valid {
                return Err(ClientError::Member(name));
            }
        }

        Ok(Self {
            client_id: fetched_from.clone(),
            application_type,
            redirect_uris: redirect_uris.into_iter().map(str::to_owned).collect(),
            scopes,
            refresh: grants.contains(&"refresh_token"),
            authentication: authentication(&object, network)?,
            name: text("client_name")?.map(str::to_owned),
            client_uri: text("client_uri")?.map(str::to_owned),
        })
    }

    /// Check that the redirect URI of a request is one of the document, byte for byte.
    /// There is no prefix match, no wildcard and no normalization.
    ///
    /// # Errors
    /// [`ClientError::UnregisteredRedirect`].
    pub fn check_redirect(&self, redirect_uri: &str) -> Result<(), ClientError> {
        self.redirect_uris
            .iter()
            .any(|registered| registered == redirect_uri)
            .then_some(())
            .ok_or(ClientError::UnregisteredRedirect)
    }

    /// The identifier of the client.
    #[must_use]
    pub const fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    /// Where the client runs.
    #[must_use]
    pub const fn application_type(&self) -> ApplicationType {
        self.application_type
    }

    /// The scopes that the client may ask for.
    #[must_use]
    pub const fn scopes(&self) -> &Scopes {
        &self.scopes
    }

    /// Whether the client uses the refresh grant.
    #[must_use]
    pub const fn uses_refresh_tokens(&self) -> bool {
        self.refresh
    }

    /// How the client proves itself.
    #[must_use]
    pub const fn authentication(&self) -> &ClientAuthentication {
        &self.authentication
    }

    /// The name that the client gives itself. Nothing vouches for it.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The address of the application, on the host of the identifier.
    #[must_use]
    pub fn client_uri(&self) -> Option<&str> {
        self.client_uri.as_deref()
    }
}

/// The authentication that the document names. The member is required, since its default
/// in RFC 7591 is a client secret, which the profile does not have.
fn authentication(object: &Object, network: Network) -> Result<ClientAuthentication, ClientError> {
    let algorithm = object.get("token_endpoint_auth_signing_alg");
    let es256 = algorithm.map(|value| value.as_str() == Some("ES256"));
    let method = object.get("token_endpoint_auth_method");
    match method.and_then(Value::as_str) {
        Some("none") if es256 != Some(false) => Ok(ClientAuthentication::None),
        Some("private_key_jwt") if es256 == Some(true) => {
            match (object.get("jwks"), object.get("jwks_uri")) {
                (Some(set), None) => set
                    .as_object()
                    .and_then(|members| members.get("keys")?.as_array())
                    .filter(|keys| !keys.is_empty())
                    .map(|_keys| ClientAuthentication::KeySet(set.clone()))
                    .ok_or(ClientError::Member("jwks")),
                (None, Some(address)) => address
                    .as_str()
                    .filter(|address| https_server(address, network).is_some())
                    .map(|address| ClientAuthentication::KeySetAt(address.to_owned()))
                    .ok_or(ClientError::Member("jwks_uri")),
                _ => Err(ClientError::Member("jwks")),
            }
        }
        Some("none" | "private_key_jwt") => {
            Err(ClientError::Member("token_endpoint_auth_signing_alg"))
        }
        _ => Err(ClientError::Member("token_endpoint_auth_method")),
    }
}
