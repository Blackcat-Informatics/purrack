// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The signed request of a wallet relying party, by `OpenID4VP` 1.0, section 5 and annex A, and
//! the access certificate whose key signed it.

use core::fmt;

use purrack_exchange::UnixTime;
use purrack_sdjwt::{Jws, SdJwtError};
use purrdf_lex::json::{Object, Value};
use thin_rust_base64::{decode_url_to_slice, decoded_url_len};
use thin_rust_sha2::Sha256;

use crate::certificate::{
    IssuerCertificate, IssuerCertificateError, decode_certificate, decode_digest,
};

/// The most bytes that [`PresentationRequest::read`] takes.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;

const TYPE: &str = "oauth-authz-req+jwt";

/// The audience of a request to a wallet whose own address the relying party does not know.
const ANY_WALLET: &str = "https://self-issued.me/v2";

/// How a request came to the wallet. Each way has its own check against a replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestChannel<'a> {
    /// By value or by reference, as a link or a code.
    Link {
        /// The `client_id` beside the request object.
        client_id: &'a str,
        /// The `wallet_nonce` that the wallet sent to the address of the request, if it sent one.
        wallet_nonce: Option<&'a str>,
        /// The issuer identifier of the wallet, if the relying party discovers it. Without it the
        /// audience is `https://self-issued.me/v2`.
        wallet: Option<&'a str>,
    },
    /// Over the W3C Digital Credentials API.
    Browser {
        /// The origin of the caller, as the platform gives it.
        origin: &'a str,
    },
}

/// Why a request is not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// The text is longer than [`MAX_REQUEST_BYTES`].
    TooLarge,
    /// The compact form, the algorithm or a critical header parameter is refused.
    Form(SdJwtError),
    /// This header parameter is absent, or has a value that is refused.
    Header(&'static str),
    /// The access certificate is unreadable, or the header names another one too.
    Access(IssuerCertificateError),
    /// The key of the access certificate is not one for ES256.
    AccessKey,
    /// The key usage of the access certificate does not permit a signature on a request.
    KeyUsage,
    /// The access certificate is not valid at this time.
    AccessPeriod,
    /// The key of the access certificate did not sign the request.
    Signature,
    /// This parameter is absent, or has a value that is refused.
    Field(&'static str),
    /// The request is for another wallet, origin or exchange, as this parameter says.
    Replayed(&'static str),
    /// The time in `iat` or in `nbf` has not come.
    NotYetValid,
    /// The time in `exp` has come.
    Expired,
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the request is too large"),
            Self::Form(error) => error.fmt(f),
            Self::Header(name) => write!(f, "the header parameter `{name}` is refused"),
            Self::Access(error) => error.fmt(f),
            Self::AccessKey => f.write_str("the key of the access certificate is not for ES256"),
            Self::KeyUsage => f.write_str("the access certificate does not permit a signature"),
            Self::AccessPeriod => f.write_str("the access certificate is not valid now"),
            Self::Signature => f.write_str("the access certificate did not sign the request"),
            Self::Field(name) => write!(f, "the parameter `{name}` is absent or refused"),
            Self::Replayed(name) => write!(f, "the parameter `{name}` is for another exchange"),
            Self::NotYetValid => f.write_str("the request is not valid yet"),
            Self::Expired => f.write_str("the request has expired"),
        }
    }
}

impl core::error::Error for RequestError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Form(error) => Some(error),
            Self::Access(error) => Some(error),
            _ => None,
        }
    }
}

/// A request whose signature, audience and times were checked.
///
/// It proves that the holder of the key of [`PresentationRequest::access_certificate`] made this
/// request, and not that anyone trusts that certificate. The wallet finds its authority with
/// [`TrustedList::issuer_of`](crate::TrustedList::issuer_of).
///
/// # Limits
///
/// Only the client identifier prefix `x509_hash` is accepted, and only a request in the compact
/// form with a `dcql_query`. The caller decrypts an encrypted request first. The caller checks the parameters that it acts on, in
/// [`PresentationRequest::parameters`]. Among them are `response_type` and `response_uri`, and
/// `transaction_data`, which a wallet that does not know it must refuse. The wallet keeps no
/// `nonce` here, so the same request is accepted again until it or its access certificate
/// expires.
#[derive(Clone, Debug)]
pub struct PresentationRequest {
    parameters: Object,
    access: Vec<u8>,
}

impl PresentationRequest {
    /// Read the signed request object in `compact`, which came by `channel`. `now` is the present
    /// time.
    ///
    /// The request is accepted only if all of this holds:
    ///
    /// - The algorithm is ES256, `typ` is `oauth-authz-req+jwt`, and there is no `crit`.
    /// - The first entry of `x5c` is a certificate that is valid at `now` and whose key signed the
    ///   request. Its key usage, if it states one, permits a signature.
    /// - `client_id` is `x509_hash:` and the SHA-256 digest of that certificate in base64url.
    /// - `nonce` is a text of the characters of section 5.2, and `credentials` of `dcql_query` is a
    ///   list that is not empty. There is no `scope`, `request` or `request_uri`.
    /// - `iat`, `nbf` and `exp` are optional whole seconds. Neither `iat` nor `nbf` is after `now`,
    ///   and `exp` is.
    /// - For [`RequestChannel::Link`], `client_id` is the one beside the request, `aud` is the
    ///   audience of this wallet, and `wallet_nonce` is the one that the wallet sent. It is
    ///   absent if the wallet sent none, since the request is for another exchange otherwise.
    ///   `response_mode` is a text that is not a mode of the Digital Credentials API. It can be
    ///   absent, and the mode is `fragment` then, by section 5.6.
    /// - For [`RequestChannel::Browser`], `expected_origins` has the origin, and `response_mode` is
    ///   `dc_api` or `dc_api.jwt`. An `aud` can be absent, and is
    ///   `https://self-issued.me/v2` otherwise.
    ///
    /// `iss` is ignored, by section 5.
    ///
    /// # Errors
    /// The [`RequestError`] of the first check that fails.
    pub fn read(
        compact: &str,
        channel: RequestChannel<'_>,
        now: UnixTime,
    ) -> Result<Self, RequestError> {
        if compact.len() > MAX_REQUEST_BYTES {
            return Err(RequestError::TooLarge);
        }
        let jws = Jws::read(compact, &["ES256"]).map_err(RequestError::Form)?;
        if jws.protected_header().get("typ").and_then(Value::as_str) != Some(TYPE) {
            return Err(RequestError::Header("typ"));
        }
        let access = check_signature(&jws, now)?;
        let parameters = jws.claims();
        check_client(parameters, &access)?;
        check_times(parameters, now)?;
        check_channel(parameters, channel)?;
        // Section 5.2 permits these characters.
        let is_url_safe =
            |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        let nonce = text(parameters, "nonce").filter(|nonce| !nonce.is_empty());
        if !nonce.is_some_and(|nonce| nonce.bytes().all(is_url_safe)) {
            return Err(RequestError::Field("nonce"));
        }
        for name in ["scope", "request", "request_uri"] {
            if parameters.contains_key(name) {
                return Err(RequestError::Field(name));
            }
        }
        if queries(parameters).is_empty() {
            return Err(RequestError::Field("dcql_query"));
        }
        Ok(Self {
            parameters: parameters.clone(),
            access,
        })
    }

    /// The DER access certificate whose key signed the request.
    #[must_use]
    pub fn access_certificate(&self) -> &[u8] {
        &self.access
    }

    /// The credential queries, for
    /// [`RegistrationCertificate::excess`](crate::RegistrationCertificate::excess). No name stands
    /// twice in the request. The form of each query is not checked here, and neither is a repeated
    /// `id` nor `credential_sets`.
    #[must_use]
    pub fn credentials(&self) -> &[Value] {
        queries(&self.parameters)
    }

    /// The signed parameters. The wallet uses these, and none that came beside the request.
    #[must_use]
    pub const fn parameters(&self) -> &Object {
        &self.parameters
    }

    /// The compact registration certificate that `verifier_info` carries, or `None` if the request
    /// carries none.
    ///
    /// The element that carries it has the format `registration_cert` and no `credential_ids`. Its
    /// `data` is the base64url encoding of the compact form, which this crate reads and no other
    /// form. The caller reads it with
    /// [`RegistrationCertificate::read`](crate::RegistrationCertificate::read), and passes the
    /// certificate of a provider that the caller has selected itself. Nothing here checks its
    /// signature, and the request does not name the provider to trust.
    ///
    /// Elements of any other text format are ignored. Two registration certificates are refused,
    /// since the request then names no one of them.
    ///
    /// # Errors
    /// [`RequestError::Field`] of `verifier_info` if it is not a non-empty list of objects, if an
    /// element has no text `format`, if the element with a registration certificate has
    /// `credential_ids` or two such elements exist, or if `data` is not base64url of UTF-8 text.
    pub fn registration_certificate(&self) -> Result<Option<String>, RequestError> {
        let refused = RequestError::Field("verifier_info");
        let mut found = None;
        for element in self.verifier_info()? {
            if format_of(element) != REGISTRATION_FORMAT {
                continue;
            }
            if found.is_some() || element.contains_key("credential_ids") {
                return Err(refused);
            }
            let data = element.get("data").and_then(Value::as_str).ok_or(refused)?;
            let compact = decode_url(data)
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .ok_or(refused)?;
            found = Some(compact);
        }
        Ok(found)
    }

    /// The registrar-provided data that `verifier_info` carries, or `None` if the request carries
    /// none. The data is the object of the element whose `format` is `registrar_dataset`.
    ///
    /// The element has no `credential_ids`, and its `data` is a non-empty object with these
    /// members, by ETSI TS 119 472-2 clause 6.3.2.2 and annex B.2 of ETSI TS 119 475:
    ///
    /// - `identifier`: a non-empty list of objects, each with a non-empty text `type` and a
    ///   non-empty text `identifier`, by annex B.2.5 of ETSI TS 119 475.
    /// - `registryURI`, `intendedUseIdentifier` and `policyURI`: non-empty texts.
    /// - `srvDescription` and `purpose`: non-empty lists of localized texts, each with a `lang` of
    ///   two ASCII letters and a non-empty `content` text.
    /// - `credential`, if present: a non-empty list of objects, each with a non-empty text
    ///   `format` and a `meta` object.
    ///
    /// Not checked: the `type` of an identifier as a URI, the `registryURI` and `policyURI` as
    /// URIs, the `lang` against ISO 639, and the `claim` of a credential. The data is returned as
    /// the request carries it. Nothing here checks it against the registrar's API, which the caller
    /// uses to verify it.
    ///
    /// # Errors
    /// [`RequestError::Field`] of `verifier_info` if `verifier_info` is not a non-empty list of
    /// objects, if an element has no text `format`, if the registrar element has `credential_ids`,
    /// if two such elements exist, or if its `data` is not a non-empty object. Otherwise it is the
    /// name of the member of `data` that is missing or refused.
    pub fn registrar_dataset(&self) -> Result<Option<&Object>, RequestError> {
        let refused = RequestError::Field("verifier_info");
        let mut found = None;
        for element in self.verifier_info()? {
            if format_of(element) != REGISTRAR_FORMAT {
                continue;
            }
            if found.is_some() || element.contains_key("credential_ids") {
                return Err(refused);
            }
            let data = element
                .get("data")
                .and_then(Value::as_object)
                .filter(|data| !data.is_empty())
                .ok_or(refused)?;
            check_registrar(data)?;
            found = Some(data);
        }
        Ok(found)
    }

    /// The objects of `verifier_info`, each with a text `format`. It is empty if the request has
    /// none. The list must not be empty, and it must be a list.
    fn verifier_info(&self) -> Result<Vec<&Object>, RequestError> {
        let refused = RequestError::Field("verifier_info");
        let Some(info) = self.parameters.get("verifier_info") else {
            return Ok(Vec::new());
        };
        let list = info
            .as_array()
            .filter(|list| !list.is_empty())
            .ok_or(refused)?;
        list.iter()
            .map(|element| {
                let element = element.as_object().ok_or(refused)?;
                element
                    .get("format")
                    .and_then(Value::as_str)
                    .ok_or(refused)?;
                Ok(element)
            })
            .collect()
    }
}

/// The `format` of the element of `verifier_info` that carries a registration certificate.
const REGISTRATION_FORMAT: &str = "registration_cert";

/// The `format` of the element of `verifier_info` that carries the registrar-provided data.
const REGISTRAR_FORMAT: &str = "registrar_dataset";

/// The text `format` of an element that [`PresentationRequest::verifier_info`] has checked.
fn format_of(element: &Object) -> &str {
    element
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Check the members of the registrar-provided data that are required, by
/// [`PresentationRequest::registrar_dataset`].
fn check_registrar(data: &Object) -> Result<(), RequestError> {
    let refused = RequestError::Field("identifier");
    let identifiers = data
        .get("identifier")
        .and_then(Value::as_array)
        .filter(|list| !list.is_empty())
        .ok_or(refused)?;
    for one in identifiers {
        let one = one.as_object().ok_or(refused)?;
        for name in ["type", "identifier"] {
            one.get(name)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .ok_or(refused)?;
        }
    }
    for name in ["registryURI", "intendedUseIdentifier", "policyURI"] {
        data.get(name)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .ok_or(RequestError::Field(name))?;
    }
    for name in ["srvDescription", "purpose"] {
        check_localized(data, name)?;
    }
    if let Some(credential) = data.get("credential") {
        let refused = RequestError::Field("credential");
        let list = credential
            .as_array()
            .filter(|list| !list.is_empty())
            .ok_or(refused)?;
        for one in list {
            let one = one.as_object().ok_or(refused)?;
            one.get("format")
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .ok_or(refused)?;
            one.get("meta").and_then(Value::as_object).ok_or(refused)?;
        }
    }
    Ok(())
}

/// Check that the member `name` is a non-empty list of localized texts.
fn check_localized(data: &Object, name: &'static str) -> Result<(), RequestError> {
    let refused = RequestError::Field(name);
    let list = data
        .get(name)
        .and_then(Value::as_array)
        .filter(|list| !list.is_empty())
        .ok_or(refused)?;
    for one in list {
        let one = one.as_object().ok_or(refused)?;
        one.get("lang")
            .and_then(Value::as_str)
            .filter(|lang| lang.len() == 2 && lang.bytes().all(|byte| byte.is_ascii_alphabetic()))
            .ok_or(refused)?;
        one.get("content")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .ok_or(refused)?;
    }
    Ok(())
}

/// The bytes of the base64url text, or `None` if it is not one.
fn decode_url(text: &str) -> Option<Vec<u8>> {
    let mut bytes = vec![0; decoded_url_len(text.as_bytes()).ok()?];
    decode_url_to_slice(text.as_bytes(), &mut bytes).ok()?;
    Some(bytes)
}

fn text<'a>(parameters: &'a Object, name: &str) -> Option<&'a str> {
    parameters.get(name).and_then(Value::as_str)
}

fn queries(parameters: &Object) -> &[Value] {
    let query = parameters.get("dcql_query");
    let credentials = query.and_then(|query| query.get("credentials"));
    credentials
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Check that the first certificate of `x5c` signed the request, and give its DER bytes.
fn check_signature(jws: &Jws<'_>, now: UnixTime) -> Result<Vec<u8>, RequestError> {
    let header = jws.protected_header();
    let chain = header.get("x5c").and_then(Value::as_array);
    let first = chain.and_then(|chain| chain.first());
    let der = first.and_then(Value::as_str).and_then(decode_certificate);
    let der = der.ok_or(RequestError::Header("x5c"))?;
    let access = IssuerCertificate::read(header, &der).map_err(RequestError::Access)?;
    let key = access.key().ok_or(RequestError::AccessKey)?;
    if !key.has_signed(jws) {
        return Err(RequestError::Signature);
    }
    let usage = access.certificate().key_usage();
    if usage.is_some_and(|usage| !usage.digital_signature() && !usage.non_repudiation()) {
        return Err(RequestError::KeyUsage);
    }
    if !access.is_valid_at(now) {
        return Err(RequestError::AccessPeriod);
    }
    Ok(der)
}

/// Check that the client identifier is the digest of the access certificate, by section 5.9.3.
fn check_client(parameters: &Object, access: &[u8]) -> Result<(), RequestError> {
    let digest = text(parameters, "client_id").and_then(|id| id.strip_prefix("x509_hash:"));
    (digest.and_then(decode_digest) == Some(Sha256::digest(access)))
        .then_some(())
        .ok_or(RequestError::Field("client_id"))
}

fn check_times(parameters: &Object, now: UnixTime) -> Result<(), RequestError> {
    let time = |name| match parameters.get(name) {
        Some(time) => time.as_u64().map(Some).ok_or(RequestError::Field(name)),
        None => Ok(None),
    };
    for name in ["iat", "nbf"] {
        if time(name)?.is_some_and(|start| start > now.seconds()) {
            return Err(RequestError::NotYetValid);
        }
    }
    if time("exp")?.is_some_and(|end| end <= now.seconds()) {
        return Err(RequestError::Expired);
    }
    Ok(())
}

fn check_channel(parameters: &Object, channel: RequestChannel<'_>) -> Result<(), RequestError> {
    let require = |name, holds: bool| holds.then_some(()).ok_or(RequestError::Replayed(name));
    let lists = |name, wanted: &str| {
        let listed = parameters.get(name).and_then(Value::as_array);
        listed.is_some_and(|all| all.iter().any(|one| one.as_str() == Some(wanted)))
    };
    // RFC 7519, section 4.1.3, permits one text or a list.
    let is_for = |wallet: &str| text(parameters, "aud") == Some(wallet) || lists("aud", wallet);
    let is_browser_mode = matches!(
        text(parameters, "response_mode"),
        Some("dc_api" | "dc_api.jwt")
    );
    match channel {
        RequestChannel::Link {
            client_id,
            wallet_nonce,
            wallet,
        } => {
            require(
                "client_id",
                text(parameters, "client_id") == Some(client_id),
            )?;
            require("aud", is_for(wallet.unwrap_or(ANY_WALLET)))?;
            require(
                "wallet_nonce",
                match wallet_nonce {
                    Some(sent) => text(parameters, "wallet_nonce") == Some(sent),
                    None => !parameters.contains_key("wallet_nonce"),
                },
            )?;
            // Section 5.6 gives `fragment` as the mode of a request that states none.
            let mode = parameters.get("response_mode");
            if mode.is_some_and(|mode| mode.as_str().is_none()) {
                return Err(RequestError::Field("response_mode"));
            }
            require("response_mode", !is_browser_mode)
        }
        RequestChannel::Browser { origin } => {
            require("expected_origins", lists("expected_origins", origin))?;
            require("aud", !parameters.contains_key("aud") || is_for(ANY_WALLET))?;
            require("response_mode", is_browser_mode)
        }
    }
}
