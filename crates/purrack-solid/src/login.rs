// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The requests of a login, and a session that authenticates each request with its result.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use purrack_exchange::{Clock, Entropy, header};
use purrack_oidc::{
    Application, Expected, FlowError, Grant, IdToken, ProofError, ProofKey, Provider,
    ProviderError, Target, TokenError, TokenRequest, Tokens, proof, read_id_token,
};
use purrdf_iri::Iri;
use purrdf_sparql_eval::{HttpExchange, HttpExchangeRequest, HttpFailure, HttpMethod, HttpOutcome};

use crate::client::{Client, canonical, http_url, success, without_userinfo};
use crate::error::ReadError;

const NONCE: &str = "dpop-nonce";

/// A login did not succeed.
#[derive(Debug)]
#[non_exhaustive]
pub enum LoginError {
    /// A document could not be read, or a request got no answer.
    Read(ReadError),
    /// The provider does not serve a Solid client.
    Provider(ProviderError),
    /// A step of the flow failed, or the provider refused.
    Flow(FlowError),
    /// No proof was made.
    Proof(ProofError),
    /// The ID token is refused.
    Token(TokenError),
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read(_) => "a request of the login failed",
            Self::Provider(_) => "the login provider cannot be used",
            Self::Flow(_) => "the login provider gave no token",
            Self::Proof(_) => "the login has no proof",
            Self::Token(_) => "the ID token is refused",
        })
    }
}

impl core::error::Error for LoginError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Read(error) => error,
            Self::Provider(error) => error,
            Self::Flow(error) => error,
            Self::Proof(error) => error,
            Self::Token(error) => error,
        })
    }
}

/// The one check of the transport rule in this crate: a request with a secret or a token goes
/// only to an address that [`purrack_oidc::is_https_url`] accepts.
fn require_https(url: &Iri) -> Result<(), ReadError> {
    if purrack_oidc::is_https_url(url.as_str()) {
        return Ok(());
    }
    Err(ReadError::NotHttps {
        url: url.as_str().to_owned(),
    })
}

impl<E: HttpExchange> Client<E> {
    /// Read the metadata of the login provider `issuer`, one of
    /// [`Profile::oidc_issuers`](crate::Profile::oidc_issuers).
    ///
    /// # Errors
    /// [`LoginError::Read`], [`LoginError::Provider`], and [`FlowError::Redirected`] if the
    /// metadata comes from another address, since it decides where a code and a secret go.
    pub fn provider(&self, issuer: &str) -> Result<Provider, LoginError> {
        if !purrack_oidc::is_https_url(issuer) {
            return Err(LoginError::Read(ReadError::NotHttps {
                url: without_userinfo(issuer),
            }));
        }
        let not_url = || ReadError::Url {
            url: without_userinfo(issuer),
        };
        let url = Provider::metadata_url(issuer).ok_or_else(not_url);
        let url = url
            .and_then(|url| http_url(&url))
            .map_err(LoginError::Read)?;
        require_https(&url).map_err(LoginError::Read)?;
        let headers = [("accept", "application/json")];
        let response = self.exchange_with(HttpMethod::Get, &url, &headers, &[]);
        let response = response.and_then(success).map_err(LoginError::Read)?;
        if response.url() != url.as_str() {
            return Err(LoginError::Flow(FlowError::Redirected));
        }
        let text = core::str::from_utf8(response.body());
        let text = text.map_err(|_error| LoginError::Provider(ProviderError::Form))?;
        Provider::read(text, issuer).map_err(LoginError::Provider)
    }

    /// Ask the provider for tokens that are bound to `key`. If the provider needs
    /// its nonce in the proof, the request is sent once more with it.
    ///
    /// The host must not follow a redirect of this request. It could send the code or the
    /// secret again to another address, before this method refuses the answer.
    ///
    /// # Errors
    /// [`LoginError::Read`], [`LoginError::Proof`] and [`LoginError::Flow`].
    pub fn tokens(
        &self,
        provider: &Provider,
        application: Application<'_>,
        grant: &Grant,
        key: &impl ProofKey,
        host: &(impl Clock + Entropy),
    ) -> Result<Tokens, LoginError> {
        let request = grant
            .request(provider, application)
            .map_err(LoginError::Flow)?;
        let url = http_url(&request.url).map_err(LoginError::Read)?;
        require_https(&url).map_err(LoginError::Read)?;
        let mut nonce: Option<String> = None;
        loop {
            let target = Target {
                method: "POST",
                url: url.as_str(),
                access_token: None,
                nonce: nonce.as_deref(),
            };
            let proof = proof(key, host, target).map_err(LoginError::Proof)?;
            let mut headers = vec![
                ("accept", "application/json"),
                ("content-type", TokenRequest::MEDIA_TYPE),
                ("dpop", proof.as_str()),
            ];
            headers.extend(
                request
                    .authorization
                    .as_deref()
                    .map(|value| ("authorization", value)),
            );
            let body = request.body.as_bytes();
            let response = self.exchange_with(HttpMethod::Post, &url, &headers, body);
            let response = response.map_err(LoginError::Read)?;
            // The token must come from the address that was asked, not from a redirect.
            if response.url() != url.as_str() {
                return Err(LoginError::Flow(FlowError::Redirected));
            }
            let text = core::str::from_utf8(response.body());
            let text =
                text.map_err(|_error| LoginError::Flow(FlowError::Answer { part: "body" }))?;
            match Tokens::read(response.status().is_success(), text) {
                Err(FlowError::NonceNeeded) if nonce.is_none() => {
                    let given = response
                        .header(NONCE)
                        .filter(|n| is_nonce(n))
                        .map(str::to_owned);
                    let absent = LoginError::Flow(FlowError::Answer { part: "DPoP-Nonce" });
                    nonce = Some(given.ok_or(absent)?);
                }
                result => return result.map_err(LoginError::Flow),
            }
        }
    }

    /// Check the ID token of `tokens`, and that the profile of its WebID lists the
    /// issuer. `tokens` must come from [`Client::tokens`], since the signature is
    /// not checked.
    ///
    /// # Errors
    /// [`LoginError::Token`], and [`LoginError::Read`] for the profile. An answer
    /// without an ID token is [`LoginError::Flow`].
    pub fn identify(
        &self,
        tokens: &Tokens,
        expected: &Expected<'_>,
    ) -> Result<IdToken, LoginError> {
        let absent = LoginError::Flow(FlowError::Answer { part: "id_token" });
        let text = tokens.id.as_deref().ok_or(absent)?;
        let token = read_id_token(text, expected).map_err(LoginError::Token)?;
        let profile = self.profile(token.webid()).map_err(LoginError::Read)?;
        token
            .confirm(&profile.oidc_issuers)
            .map_err(LoginError::Token)
    }
}

/// An exchange that authenticates requests with an access token and a proof for each.
/// Give it to [`Client::new`], and each operation of that client is authenticated.
///
/// Only a request to an origin that the caller named with [`Session::allow`] carries the
/// token. The others go out without it, so a link to another server does not tell that
/// server who asks. A host that follows redirects by itself must drop the fields
/// `Authorization` and `DPoP` when the origin changes.
pub struct Session<E, K, H> {
    exchange: E,
    key: K,
    host: H,
    access: String,
    origins: Vec<String>,
    nonces: Mutex<BTreeMap<String, String>>,
}

impl<E, K, H> fmt::Debug for Session<E, K, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("origins", &self.origins)
            .finish_non_exhaustive()
    }
}

impl<E, K, H> Session<E, K, H> {
    /// A session with the access token of `tokens`, which is bound to `key`. It
    /// authenticates no request until [`Session::allow`] names an origin.
    pub fn new(exchange: E, tokens: &Tokens, key: K, host: H) -> Self {
        Self {
            exchange,
            key,
            host,
            access: tokens.access.clone(),
            origins: Vec::new(),
            nonces: Mutex::default(),
        }
    }

    /// Authenticate the requests to the origin of `url`, such as the storage of the
    /// agent. The origin is one of HTTPS, so the access token never goes in clear.
    ///
    /// # Errors
    /// [`ReadError::Url`] if `url` is not one of HTTP at all, and [`ReadError::NotHttps`] if
    /// it is not one of HTTPS.
    pub fn allow(mut self, url: &str) -> Result<Self, ReadError> {
        let url = http_url(url)?;
        require_https(&url)?;
        self.origins.extend(origin(url.as_str()));
        Ok(self)
    }
}

impl<E: HttpExchange, K: ProofKey, H: Clock + Entropy> Session<E, K, H> {
    fn authenticated(
        &self,
        origin: &str,
        request: HttpExchangeRequest<'_>,
    ) -> Result<HttpOutcome, HttpFailure> {
        let nonces = || self.nonces.lock().unwrap_or_else(PoisonError::into_inner);
        let mut again = false;
        loop {
            let nonce = nonces().get(origin).cloned();
            let target = Target {
                method: request.method.as_str(),
                url: request.target,
                access_token: Some(&self.access),
                nonce: nonce.as_deref(),
            };
            let proof = proof(&self.key, &self.host, target);
            let proof = proof.map_err(|error| HttpFailure::Fault(error.to_string()))?;
            let mut headers = request.profile_headers.to_vec();
            headers.push(("authorization".to_owned(), format!("DPoP {}", self.access)));
            headers.push(("dpop".to_owned(), proof));
            let outcome = self.exchange.exchange(HttpExchangeRequest {
                profile_headers: &headers,
                ..request
            })?;
            let HttpOutcome::Response(response) = &outcome else {
                return Ok(outcome);
            };
            // A nonce belongs to the server that answered.
            let answered = response.final_url.as_deref().unwrap_or(request.target);
            let ours = canonical(answered)
                .and_then(|url| self::origin(&url))
                .as_deref()
                == Some(origin);
            let given = response
                .header(NONCE)
                .filter(|_| ours)
                .filter(|n| is_nonce(n));
            if let Some(given) = given {
                nonces().insert(origin.to_owned(), given.to_owned());
            }
            let wants_nonce = response.status.code() == 401 && given.is_some() && {
                let lines = response.headers.iter();
                lines
                    .filter(|(name, _)| name.eq_ignore_ascii_case("www-authenticate"))
                    .filter_map(|(_, line)| header::www_authenticate(line).ok())
                    .flatten()
                    .any(|challenge| {
                        challenge.scheme() == "dpop"
                            && challenge.parameter("error") == Some("use_dpop_nonce")
                    })
            };
            if again || !wants_nonce {
                return Ok(outcome);
            }
            again = true;
        }
    }
}

impl<E: HttpExchange, K: ProofKey, H: Clock + Entropy> HttpExchange for Session<E, K, H> {
    fn exchange(&self, request: HttpExchangeRequest<'_>) -> Result<HttpOutcome, HttpFailure> {
        let origin = canonical(request.target).and_then(|url| origin(&url));
        match origin.filter(|origin| self.origins.contains(origin)) {
            Some(origin) => self.authenticated(&origin, request),
            None => self.exchange.exchange(request),
        }
    }
}

/// The scheme and the authority of a URL in the spelling of the client.
fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    Some(format!("{scheme}://{authority}"))
}

/// A nonce that a proof can carry: visible, and with neither quotation mark nor backslash.
/// Other text is not kept, since it would refuse every later proof.
fn is_nonce(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}
