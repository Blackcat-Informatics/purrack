// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_exchange::{Entropy, Unavailable};
use purrdf_lex::json::{self, Value};
use purrdf_lex::percent::{self, UNRESERVED};
use thin_rust_sha2::Sha256;

use crate::base64url;
use crate::provider::Provider;
use crate::transport::is_https_url;

/// How this client names itself to a provider.
#[derive(Clone, Copy)]
pub struct Application<'a> {
    /// The URL of its Client ID Document, or the identifier from a registration.
    pub id: &'a str,
    /// The secret from a registration, if it has one.
    pub secret: Option<&'a str>,
}

/// Shows the identifier and whether there is a secret.
impl fmt::Debug for Application<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Application")
            .field("id", &self.id)
            .field("has_secret", &self.secret.is_some())
            .finish()
    }
}

/// A step of the login did not succeed. No secret is repeated.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlowError {
    /// The redirect URL is not one of HTTPS, or has a fragment.
    RedirectUrl,
    /// The host has no random source.
    Host(Unavailable),
    /// The answer of the provider does not have the form that it needs.
    Answer {
        /// The part that is absent, repeated or not valid.
        part: &'static str,
    },
    /// The answer belongs to another login, or comes from another provider.
    NotOurs {
        /// The part that differs.
        part: &'static str,
    },
    /// The provider refused with this error code of OAuth 2.0.
    Refused {
        /// The code, such as `access_denied`.
        code: String,
    },
    /// The provider wants its new `DPoP-Nonce` in the proof. Send the request once
    /// more with a new proof that carries it.
    NonceNeeded,
    /// The provider does not list the grant for agents.
    NoAgents,
    /// The provider answered from another address than the one asked. Its metadata
    /// or its token would then come from a server that the login did not reach.
    Redirected,
}

impl fmt::Display for FlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RedirectUrl => f.write_str("the redirect URL is not valid"),
            Self::Host(_) => f.write_str("the host cannot supply what a login needs"),
            Self::Answer { part } => write!(f, "the provider's answer has no valid `{part}`"),
            Self::NotOurs { part } => {
                write!(
                    f,
                    "the `{part}` of the answer does not belong to this login"
                )
            }
            Self::Refused { code } => write!(f, "the provider refused: {code}"),
            Self::NonceNeeded => f.write_str("the provider needs its nonce in the proof"),
            Self::NoAgents => f.write_str("the provider does not list `client_credentials`"),
            Self::Redirected => f.write_str("the provider answered from another address"),
        }
    }
}

impl core::error::Error for FlowError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            _ => None,
        }
    }
}

/// A login that waits for the browser to come back.
pub struct Login {
    url: String,
    redirect: String,
    issuer: String,
    must_name_issuer: bool,
    state: String,
    nonce: String,
    verifier: String,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl Login {
    /// Start the authorization code flow with a code challenge of RFC 7636. With
    /// `offline`, the login also asks for a refresh token.
    ///
    /// # Errors
    /// [`FlowError::RedirectUrl`] and [`FlowError::Host`].
    pub fn start(
        provider: &Provider,
        application: Application<'_>,
        redirect: &str,
        offline: bool,
        host: &impl Entropy,
    ) -> Result<Self, FlowError> {
        if !is_https_url(redirect) || redirect.contains('#') {
            return Err(FlowError::RedirectUrl);
        }
        let verifier = random(host)?;
        let state = random(host)?;
        let nonce = random(host)?;
        let challenge = base64url::encode(&Sha256::digest(verifier.as_bytes()));
        let challenge = challenge.unwrap_or_default();
        let mut parameters = vec![
            ("response_type", "code"),
            ("client_id", application.id),
            ("redirect_uri", redirect),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        // OpenID Connect Core, section 11, wants the consent for offline access.
        parameters.extend(if offline {
            &[
                ("scope", "openid webid offline_access"),
                ("prompt", "consent"),
            ][..]
        } else {
            &[("scope", "openid webid")][..]
        });
        let endpoint = provider.authorization_endpoint();
        let mark = if endpoint.contains('?') { '&' } else { '?' };
        Ok(Self {
            url: format!("{endpoint}{mark}{}", form(&parameters)),
            redirect: redirect.to_owned(),
            issuer: provider.issuer().to_owned(),
            must_name_issuer: provider.names_itself(),
            state,
            nonce,
            verifier,
        })
    }

    /// Where the host sends the browser.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The nonce that the ID token must carry.
    #[must_use]
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Read the URL at which the browser came back.
    ///
    /// The state is compared before anything else counts, so an answer to another
    /// login has no effect.
    ///
    /// # Errors
    /// [`FlowError::NotOurs`] for the state or the issuer of another login,
    /// [`FlowError::Refused`] if the provider or the person refused, and
    /// [`FlowError::Answer`] for an absent or repeated parameter.
    pub fn finish(&self, came_back: &str) -> Result<Grant, FlowError> {
        let url = came_back.split('#').next().unwrap_or_default();
        let query = url.split_once('?').map_or("", |(_, query)| query);
        if parameter(query, "state")?.as_deref() != Some(&self.state) {
            return Err(FlowError::NotOurs { part: "state" });
        }
        match parameter(query, "iss")? {
            Some(issuer) if issuer != self.issuer => {
                return Err(FlowError::NotOurs { part: "iss" });
            }
            None if self.must_name_issuer => return Err(FlowError::Answer { part: "iss" }),
            _ => {}
        }
        if let Some(code) = parameter(query, "error")? {
            // Only a token request has a proof that can carry a nonce.
            return Err(match refusal(&code) {
                FlowError::NonceNeeded => FlowError::Refused { code },
                error => error,
            });
        }
        let code = parameter(query, "code")?.filter(|code| !code.is_empty());
        Ok(Grant(
            Kind::Code {
                code: code.ok_or(FlowError::Answer { part: "code" })?,
                redirect: self.redirect.clone(),
                verifier: self.verifier.clone(),
            },
            self.issuer.clone(),
        ))
    }
}

/// What a client gives the token endpoint for a token.
///
/// A grant is for one issuer, and [`Grant::request`] refuses any other provider.
pub struct Grant(Kind, String);

enum Kind {
    Code {
        code: String,
        redirect: String,
        verifier: String,
    },
    Refresh(String),
    Agent,
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Kind::Code { .. } => "Grant(code)",
            Kind::Refresh(_) => "Grant(refresh)",
            Kind::Agent => "Grant(agent)",
        })
    }
}

impl Grant {
    /// Use a refresh token of `provider`. The proof needs the key of the login that gave it.
    #[must_use]
    pub fn refresh(provider: &Provider, token: &str) -> Self {
        Self(
            Kind::Refresh(token.to_owned()),
            provider.issuer().to_owned(),
        )
    }

    /// Use the secret of the application alone, for an agent or a service without
    /// a person. This is the grant `client_credentials` of OAuth 2.0. Solid-OIDC
    /// does not define it, and some Solid servers offer it.
    ///
    /// # Errors
    /// [`FlowError::NoAgents`] if the provider does not list the grant.
    pub fn agent(provider: &Provider) -> Result<Self, FlowError> {
        if provider.serves_agents() {
            Ok(Self(Kind::Agent, provider.issuer().to_owned()))
        } else {
            Err(FlowError::NoAgents)
        }
    }

    /// The token request for `provider`, to send as a POST with a proof for its URL.
    ///
    /// # Errors
    /// [`FlowError::NotOurs`] if `provider` is not the issuer of this grant.
    pub fn request(
        &self,
        provider: &Provider,
        application: Application<'_>,
    ) -> Result<TokenRequest, FlowError> {
        if provider.issuer() != self.1 {
            return Err(FlowError::NotOurs { part: "issuer" });
        }
        let mut parameters = match &self.0 {
            Kind::Code {
                code,
                redirect,
                verifier,
            } => vec![
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect),
                ("code_verifier", verifier),
            ],
            Kind::Refresh(token) => {
                vec![("grant_type", "refresh_token"), ("refresh_token", token)]
            }
            Kind::Agent => vec![("grant_type", "client_credentials"), ("scope", "webid")],
        };
        let authorization = application.secret.map(|secret| {
            // RFC 6749, section 2.3.1, encodes both parts before they are joined.
            let [id, secret] =
                [application.id, secret].map(|part| percent::encode(part, UNRESERVED));
            let pair = base64url::standard(format!("{id}:{secret}").as_bytes());
            format!("Basic {}", pair.unwrap_or_default())
        });
        if authorization.is_none() {
            parameters.push(("client_id", application.id));
        }
        Ok(TokenRequest {
            url: provider.token_endpoint().to_owned(),
            authorization,
            body: form(&parameters),
        })
    }
}

/// A POST to the token endpoint. Its media type is [`TokenRequest::MEDIA_TYPE`].
pub struct TokenRequest {
    /// The URL.
    pub url: String,
    /// The value of the field `Authorization`, for an application with a secret.
    pub authorization: Option<String>,
    /// The body.
    pub body: String,
}

impl TokenRequest {
    /// The media type of the body.
    pub const MEDIA_TYPE: &'static str = "application/x-www-form-urlencoded";
}

/// Shows the URL alone.
impl fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRequest")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// What the token endpoint gave.
#[derive(Clone, PartialEq, Eq)]
pub struct Tokens {
    /// The token for resource requests. It means nothing to the client.
    pub access: String,
    /// The ID token, for [`read_id_token`](crate::read_id_token).
    pub id: Option<String>,
    /// The token for [`Grant::refresh`]. A new one replaces the old one.
    pub refresh: Option<String>,
    /// How many seconds the access token lasts, if the provider says it.
    pub lasts: Option<u64>,
}

/// Shows which tokens there are, and none of them.
impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("has_id", &self.id.is_some())
            .field("has_refresh", &self.refresh.is_some())
            .field("lasts", &self.lasts)
            .finish_non_exhaustive()
    }
}

impl Tokens {
    /// Read the answer of the token endpoint. `success` tells whether its status
    /// is one of success.
    ///
    /// # Errors
    /// [`FlowError::NonceNeeded`] and [`FlowError::Refused`] for a refusal, and
    /// [`FlowError::Answer`] for an answer without a token that is bound to the
    /// key of the proof.
    pub fn read(success: bool, body: &str) -> Result<Self, FlowError> {
        let invalid = |part| FlowError::Answer { part };
        let document = json::read(body).map_err(|_error| invalid("body"))?;
        let object = document.as_object().ok_or(invalid("body"))?;
        if object.first_duplicate().is_some() {
            return Err(invalid("body"));
        }
        let text = |part| match document.get(part) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => match value.as_str() {
                Some(text) if !text.is_empty() => Ok(Some(text.to_owned())),
                _ => Err(invalid(part)),
            },
        };
        if !success {
            let code = text("error")?.ok_or(invalid("error"))?;
            return Err(refusal(&code));
        }
        // A bearer token would work for whoever steals it.
        if !text("token_type")?.is_some_and(|kind| kind.eq_ignore_ascii_case("DPoP")) {
            return Err(invalid("token_type"));
        }
        Ok(Self {
            access: text("access_token")?.ok_or(invalid("access_token"))?,
            id: text("id_token")?,
            refresh: text("refresh_token")?,
            lasts: document.get("expires_in").and_then(Value::as_u64),
        })
    }
}

/// 32 random bytes as text, which is the length that RFC 7636 advises.
fn random(host: &impl Entropy) -> Result<String, FlowError> {
    let mut bytes = [0; 32];
    host.fill(&mut bytes).map_err(FlowError::Host)?;
    Ok(base64url::encode(&bytes).unwrap_or_default())
}

fn refusal(code: &str) -> FlowError {
    // The characters that RFC 6749 permits, so that a log line stays one line.
    let valid = |byte: u8| matches!(byte, b' '..=b'~') && !matches!(byte, b'"' | b'\\');
    if code == "use_dpop_nonce" {
        FlowError::NonceNeeded
    } else if !code.is_empty() && code.bytes().all(valid) {
        FlowError::Refused {
            code: code.to_owned(),
        }
    } else {
        FlowError::Answer { part: "error" }
    }
}

fn form(parameters: &[(&str, &str)]) -> String {
    let pairs = parameters.iter().map(|(name, value)| {
        let value = percent::encode(value, UNRESERVED);
        format!("{name}={value}")
    });
    pairs.collect::<Vec<_>>().join("&")
}

/// The one value of a query parameter. A repeated one is refused.
fn parameter(query: &str, part: &'static str) -> Result<Option<String>, FlowError> {
    let invalid = FlowError::Answer { part };
    let mut values = query.split('&').filter_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (name == part).then_some(value)
    });
    let value = values.next();
    if values.next().is_some() {
        return Err(invalid);
    }
    match value.map(percent::decode_form) {
        None => Ok(None),
        Some(Ok(value)) => Ok(Some(value.into_owned())),
        Some(Err(_)) => Err(invalid),
    }
}
