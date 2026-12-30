// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_exchange::UnixTime;
use purrdf_lex::json::{self, Value};

use crate::base64url;
use crate::key::PublicKey;

/// What the client knows before it reads a token.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    /// The issuer whose token endpoint gave the token, in its exact spelling.
    pub issuer: &'a str,
    /// The identifier of this client.
    pub client_id: &'a str,
    /// The key of the proof in the token request.
    pub key: &'a PublicKey,
    /// The `nonce` of the authorization request, if it had one.
    pub nonce: Option<&'a str>,
    /// The time now.
    pub now: UnixTime,
}

/// An ID token whose issuer the profile of its WebID has not confirmed yet.
///
/// It gives only the WebID, which leads to that profile.
#[derive(Clone, Debug)]
pub struct UnconfirmedToken(IdToken);

/// The checked claims of an ID token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdToken {
    webid: String,
    issuer: String,
    expires: u64,
}

impl IdToken {
    /// The WebID of the agent.
    #[must_use]
    pub fn webid(&self) -> &str {
        &self.webid
    }

    /// The issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// When the token ends, in seconds since the Unix epoch.
    #[must_use]
    pub const fn expires(&self) -> u64 {
        self.expires
    }
}

impl UnconfirmedToken {
    /// The WebID that the token claims.
    #[must_use]
    pub fn webid(&self) -> &str {
        &self.0.webid
    }

    /// Accept the token if `issuers` holds its issuer, in the same spelling.
    /// `issuers` are the values of `solid:oidcIssuer` in the document of the WebID.
    ///
    /// # Errors
    /// [`TokenError::Issuer`] if the profile does not list the issuer.
    pub fn confirm(self, issuers: &[String]) -> Result<IdToken, TokenError> {
        if issuers.contains(&self.0.issuer) {
            Ok(self.0)
        } else {
            Err(TokenError::Issuer)
        }
    }
}

/// An ID token is refused. No text of the token is repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenError {
    /// The text is not a signed JSON Web Token.
    Form,
    /// A claim is absent, repeated, or not of the type that it needs.
    Claim {
        /// The name of the claim.
        name: &'static str,
    },
    /// A claim has another value than the one that this client expects.
    Mismatch {
        /// The name of the claim.
        name: &'static str,
    },
    /// The time of the token is over.
    Expired,
    /// The profile of the WebID does not list the issuer.
    Issuer,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form => f.write_str("the ID token is not a signed JSON Web Token"),
            Self::Claim { name } => write!(f, "the ID token has no valid claim `{name}`"),
            Self::Mismatch { name } => {
                write!(
                    f,
                    "the claim `{name}` of the ID token is not the expected one"
                )
            }
            Self::Expired => f.write_str("the ID token has expired"),
            Self::Issuer => f.write_str("the WebID profile does not list the issuer of the token"),
        }
    }
}

impl core::error::Error for TokenError {}

/// Read an ID token that came directly from the token endpoint of its issuer over
/// TLS, and check its claims by Solid-OIDC, section 8.1.
///
/// **The signature is not checked.** [Section 3.1.3.7 of the core
/// specification](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) permits
/// that for a token that arrives in this way alone. Refuse a token from any other
/// source. The issuer is not confirmed until [`UnconfirmedToken::confirm`].
///
/// # Errors
/// [`TokenError`] for a text that is not a token, for an absent, repeated or
/// different claim, and for a token whose time is over.
pub fn read_id_token(text: &str, expected: &Expected<'_>) -> Result<UnconfirmedToken, TokenError> {
    let parts: Vec<_> = text.split('.').collect();
    let &[header, claims, signature] = parts.as_slice() else {
        return Err(TokenError::Form);
    };
    let header = object(header)?;
    let algorithm = header.get("alg").and_then(Value::as_str);
    let signed = base64url::decode(signature).is_some_and(|bytes| !bytes.is_empty());
    if !signed || algorithm.is_none_or(|name| name.eq_ignore_ascii_case("none")) {
        return Err(TokenError::Form);
    }
    let claims = object(claims)?;

    let issuer = string(&claims, "iss")?;
    same("iss", issuer, expected.issuer)?;
    same("azp", string(&claims, "azp")?, expected.client_id)?;
    let audience = claims.get("aud").and_then(Value::as_array);
    let audience = audience.ok_or(TokenError::Claim { name: "aud" })?;
    let names = |name: &str| audience.iter().any(|value| value.as_str() == Some(name));
    if !names("solid") || !names(expected.client_id) {
        return Err(TokenError::Mismatch { name: "aud" });
    }
    if let Some(nonce) = expected.nonce {
        same("nonce", string(&claims, "nonce")?, nonce)?;
    }
    let confirmation = claims.get("cnf").filter(|value| is_plain_object(value));
    let confirmation = confirmation.ok_or(TokenError::Claim { name: "cnf" })?;
    let bound = base64url::decode(string(confirmation, "jkt")?);
    if bound.as_deref() != Some(&expected.key.thumbprint()[..]) {
        return Err(TokenError::Mismatch { name: "jkt" });
    }
    seconds(&claims, "iat")?;
    let expires = seconds(&claims, "exp")?;
    if expected.now.seconds() >= expires {
        return Err(TokenError::Expired);
    }
    Ok(UnconfirmedToken(IdToken {
        webid: string(&claims, "webid")?.to_owned(),
        issuer: issuer.to_owned(),
        expires,
    }))
}

/// Read one part of a token, which is an object.
fn object(part: &str) -> Result<Value, TokenError> {
    let read = || {
        let text = String::from_utf8(base64url::decode(part)?).ok()?;
        json::read(&text).ok().filter(is_plain_object)
    };
    read().ok_or(TokenError::Form)
}

/// Whether `value` is an object that repeats no member, since readers differ on
/// which one counts.
fn is_plain_object(value: &Value) -> bool {
    let object = value.as_object();
    object.is_some_and(|object| object.first_duplicate().is_none())
}

fn string<'a>(claims: &'a Value, name: &'static str) -> Result<&'a str, TokenError> {
    let value = claims.get(name).and_then(Value::as_str);
    value.ok_or(TokenError::Claim { name })
}

fn seconds(claims: &Value, name: &'static str) -> Result<u64, TokenError> {
    let value = claims.get(name).and_then(Value::as_u64);
    value.ok_or(TokenError::Claim { name })
}

fn same(name: &'static str, found: &str, expected: &str) -> Result<(), TokenError> {
    if found == expected {
        Ok(())
    } else {
        Err(TokenError::Mismatch { name })
    }
}
