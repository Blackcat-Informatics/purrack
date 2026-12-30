// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_exchange::{Clock, Entropy, Unavailable};
use purrdf_lex::json::{Object, Value, write_compact};
use thin_rust_sha2::Sha256;

use crate::base64url;
use crate::key::{ProofKey, SignError};

/// The request that a proof is for.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    /// The method, in the case in which it is sent.
    pub method: &'a str,
    /// The URL, in the exact spelling in which it is sent, since servers compare
    /// it as text. The proof leaves out its query and fragment. It needs a path, so
    /// the root is `https://pod.test/`, and it can have no userinfo.
    pub url: &'a str,
    /// The access token that the request presents. A token request has none.
    pub access_token: Option<&'a str>,
    /// The last `DPoP-Nonce` that this server sent.
    pub nonce: Option<&'a str>,
}

/// Shows the method alone, since a URL can hold a secret in its query.
impl fmt::Debug for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// No proof was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProofError {
    /// A part of the target cannot be sent in a request. The value is not
    /// repeated, since it can be a secret.
    Target {
        /// The part.
        part: &'static str,
    },
    /// The host has no clock or no random source.
    Host(Unavailable),
    /// The holder of the key did not sign.
    Sign(SignError),
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Target { part } => write!(f, "the {part} of the request is not valid"),
            Self::Host(_) => f.write_str("the host cannot supply what a proof needs"),
            Self::Sign(_) => f.write_str("the proof is not signed"),
        }
    }
}

impl core::error::Error for ProofError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Target { .. } => None,
            Self::Host(error) => Some(error),
            Self::Sign(error) => Some(error),
        }
    }
}

/// Make the value of the field `DPoP` for one request, by RFC 9449, section 4.2,
/// signed with `ES256`.
///
/// Make a new proof for each request and for each new attempt. A server refuses
/// a repeated proof, and one whose time is too far from its own.
///
/// # Errors
/// [`ProofError`] if the target is not valid, if the host gives no time or random
/// bytes, or if the key does not sign.
pub fn proof(
    key: &impl ProofKey,
    host: &(impl Clock + Entropy),
    target: Target<'_>,
) -> Result<String, ProofError> {
    let invalid = |part| ProofError::Target { part };
    if target.method.is_empty() || !target.method.bytes().all(is_token) {
        return Err(invalid("method"));
    }
    if !is_http_url(target.url) || !has_path(target.url) {
        return Err(invalid("URL"));
    }
    if !target.access_token.is_none_or(visible) {
        return Err(invalid("access token"));
    }
    // RFC 9449, section 8.1, leaves out the quotation mark and the backslash.
    let is_nonce = |nonce: &str| visible(nonce) && !nonce.contains(['"', '\\']);
    if !target.nonce.is_none_or(is_nonce) {
        return Err(invalid("nonce"));
    }

    let text = |bytes: &[u8], part| base64url::encode(bytes).ok_or(invalid(part));
    let mut random = [0; 12];
    host.fill(&mut random).map_err(ProofError::Host)?;
    let issued = host.now().map_err(ProofError::Host)?.seconds();
    let url = target.url.split(['?', '#']).next().unwrap_or_default();
    let mut claims = Object::new()
        .with("jti", text(&random, "identifier")?)
        .with("htm", target.method)
        .with("htu", url)
        .with("iat", issued);
    if let Some(token) = target.access_token {
        let digest = Sha256::digest(token.as_bytes());
        claims.push("ath", text(&digest, "access token")?);
    }
    if let Some(nonce) = target.nonce {
        claims.push("nonce", nonce);
    }
    let header = Object::new()
        .with("typ", "dpop+jwt")
        .with("alg", "ES256")
        .with("jwk", key.public_key().jwk());

    let part = |object, name| text(write_compact(&Value::Object(object)).as_bytes(), name);
    let mut proof = format!("{}.{}", part(header, "key")?, part(claims, "URL")?);
    let signature = key.sign(proof.as_bytes()).map_err(ProofError::Sign)?;
    proof.push('.');
    proof.push_str(&text(&signature, "signature")?);
    Ok(proof)
}

/// Whether `byte` can be in a token of RFC 9110, such as a method.
const fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'..=b'`' | b'|' | b'~')
}

fn visible(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether `url` is an absolute URL of HTTPS that names a host. A login sends its
/// secret and its code to the provider, so each of its URLs must be secure.
pub(crate) fn is_https_url(url: &str) -> bool {
    url.starts_with("https://") && is_http_url(url)
}

/// Whether `url` is an absolute URL of HTTP or HTTPS that names a host and has no
/// userinfo, which RFC 9110 forbids in a request.
pub(crate) fn is_http_url(url: &str) -> bool {
    visible(url)
        && after_scheme(url).is_some_and(|rest| {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            !authority.is_empty() && !authority.starts_with(':') && !authority.contains('@')
        })
}

/// Whether `url` has the path that a request sends, which starts with a slash.
fn has_path(url: &str) -> bool {
    after_scheme(url)
        .and_then(|rest| rest.find(['/', '?', '#']).and_then(|at| rest.get(at..)))
        .is_some_and(|rest| rest.starts_with('/'))
}

fn after_scheme(url: &str) -> Option<&str> {
    url.strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
}
