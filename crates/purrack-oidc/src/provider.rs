// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrdf_lex::json::{self, Value};

use crate::transport::is_https_url;

/// What the client needs from the metadata of a login provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    grants: Vec<String>,
    names_itself: bool,
}

/// The metadata of a provider does not serve a Solid client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderError {
    /// The document is not a JSON object with each member once.
    Form,
    /// A member is absent or not of the type that it needs.
    Member {
        /// The name of the member.
        name: &'static str,
    },
    /// The document speaks for another issuer than the one asked.
    Issuer,
    /// The provider does not offer what the client needs.
    Unsupported {
        /// The member that lists what the provider offers.
        name: &'static str,
        /// The value that the client needs.
        needs: &'static str,
    },
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form => f.write_str("the provider metadata is not a valid JSON object"),
            Self::Member { name } => write!(f, "the provider metadata has no valid `{name}`"),
            Self::Issuer => f.write_str("the provider metadata names another issuer"),
            Self::Unsupported { name, needs } => {
                write!(f, "the provider does not list `{needs}` in `{name}`")
            }
        }
    }
}

impl core::error::Error for ProviderError {}

impl Provider {
    /// Where the metadata of `issuer` is, by section 4 of the [discovery
    /// specification](https://openid.net/specs/openid-connect-discovery-1_0.html).
    /// `None` if `issuer` is not an HTTPS URL, or has a query or a fragment.
    #[must_use]
    pub fn metadata_url(issuer: &str) -> Option<String> {
        if !is_https_url(issuer) || issuer.contains(['?', '#']) {
            return None;
        }
        let base = issuer.strip_suffix('/').unwrap_or(issuer);
        Some(format!("{base}/.well-known/openid-configuration"))
    }

    /// Read the metadata that `issuer` serves.
    ///
    /// # Errors
    /// [`ProviderError`] if the document names another issuer, does not list the
    /// scope `webid`, which marks a Solid provider, or lists its algorithms for
    /// proofs or code challenges without the ones that this crate uses.
    pub fn read(text: &str, issuer: &str) -> Result<Self, ProviderError> {
        let document = json::read(text).map_err(|_error| ProviderError::Form)?;
        let object = document.as_object().ok_or(ProviderError::Form)?;
        if object.first_duplicate().is_some() {
            return Err(ProviderError::Form);
        }
        let member = |name| {
            let value = document.get(name).and_then(Value::as_str);
            value.ok_or(ProviderError::Member { name })
        };
        if member("issuer")? != issuer {
            return Err(ProviderError::Issuer);
        }
        let endpoint = |name| {
            let url = member(name)?;
            if is_https_url(url) && !url.contains('#') {
                Ok(url.to_owned())
            } else {
                Err(ProviderError::Member { name })
            }
        };
        let needs = |name, needs, required| match list(&document, name)? {
            Some(values) if values.iter().any(|value| value == needs) => Ok(()),
            None if !required => Ok(()),
            _ => Err(ProviderError::Unsupported { name, needs }),
        };
        needs("scopes_supported", "webid", true)?;
        needs("dpop_signing_alg_values_supported", "ES256", false)?;
        needs("code_challenge_methods_supported", "S256", false)?;
        let names_itself = document.get("authorization_response_iss_parameter_supported");
        Ok(Self {
            issuer: issuer.to_owned(),
            authorization_endpoint: endpoint("authorization_endpoint")?,
            token_endpoint: endpoint("token_endpoint")?,
            grants: list(&document, "grant_types_supported")?
                .unwrap_or_else(|| vec!["authorization_code".to_owned()]),
            names_itself: names_itself.and_then(Value::as_bool) == Some(true),
        })
    }

    /// The issuer, in the spelling of its tokens.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Where a token request goes.
    #[must_use]
    pub fn token_endpoint(&self) -> &str {
        &self.token_endpoint
    }

    /// Whether the provider lists the grant `client_credentials`, which agents
    /// use. Solid-OIDC does not define it.
    #[must_use]
    pub fn serves_agents(&self) -> bool {
        self.grants
            .iter()
            .any(|grant| grant == "client_credentials")
    }

    pub(crate) fn authorization_endpoint(&self) -> &str {
        &self.authorization_endpoint
    }

    /// Whether each authorization response names the issuer, by RFC 9207.
    pub(crate) const fn names_itself(&self) -> bool {
        self.names_itself
    }
}

/// The texts of an array member, or `None` if the member is absent.
fn list(document: &Value, name: &'static str) -> Result<Option<Vec<String>>, ProviderError> {
    let Some(value) = document.get(name) else {
        return Ok(None);
    };
    let texts = value.as_array().and_then(|values| {
        let texts = values.iter().map(|value| value.as_str().map(str::to_owned));
        texts.collect::<Option<Vec<_>>>()
    });
    texts.map(Some).ok_or(ProviderError::Member { name })
}
