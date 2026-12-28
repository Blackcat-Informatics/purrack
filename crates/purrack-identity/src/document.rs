// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What a DID document says about an account.

use core::fmt;

use purrack_atproto::{Did, Handle};
use purrdf_lex::json::{self, Object, Value};

use crate::key::{Curve, KemKey, PublicKey, SigningKey};
use crate::network::{Endpoint, Network};

/// The longest document that [`Identity::from_document`] reads.
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;

const MAX_DEPTH: usize = 32;

/// An account as its DID document describes it.
///
/// The handle is a claim until [`Identity::confirm`] checks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    did: Did,
    handle: Option<Handle>,
    signing_key: Option<SigningKey>,
    kem_key: Option<KemKey>,
    host: Option<Endpoint>,
}

/// Why a text is not the DID document of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocumentError {
    /// The text is longer than [`MAX_DOCUMENT_BYTES`].
    TooLong,
    /// The text is not one JSON object with unique names.
    Json,
    /// The document has no `id`, or one that is not the DID asked for.
    OtherDid,
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "the document is longer than {MAX_DOCUMENT_BYTES} bytes"),
            Self::Json => f.write_str("the document is not one JSON object with unique names"),
            Self::OtherDid => f.write_str("the document does not describe the DID asked for"),
        }
    }
}

impl core::error::Error for DocumentError {}

/// Why a host may not write for an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteRefusal {
    /// The document names no usable host.
    NoHost,
    /// The account is at this other host.
    OtherHost(Endpoint),
    /// The document names no usable signing key.
    NoSigningKey,
    /// The account signs with this other key.
    OtherSigningKey(SigningKey),
}

impl fmt::Display for WriteRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHost => f.write_str("the account names no host"),
            Self::OtherHost(host) => write!(f, "the account is at {host}"),
            Self::NoSigningKey => f.write_str("the account names no signing key"),
            Self::OtherSigningKey(key) => write!(f, "the account signs with {}", key.0),
        }
    }
}

impl core::error::Error for WriteRefusal {}

impl Identity {
    /// Read the document that was found for `did`.
    ///
    /// An entry that breaks the rules of the protocol is ignored, so an account
    /// may lack a handle, a key or a host. The first valid entry of a kind
    /// holds. For the host, the first entry of its kind holds, valid or not.
    ///
    /// # Errors
    /// [`DocumentError`] if the text is not a JSON object about `did`.
    pub fn from_document(did: &Did, text: &str, network: Network) -> Result<Self, DocumentError> {
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentError::TooLong);
        }
        let limits = json::Limits {
            unique_members: true,
            ..json::Limits::with_depth(MAX_DEPTH)
        };
        let value = json::read_with(text, limits).ok();
        let document = value
            .as_ref()
            .and_then(Value::as_object)
            .ok_or(DocumentError::Json)?;
        if member(document, "id") != Some(did.as_str()) {
            return Err(DocumentError::OtherDid);
        }

        let host = entries(document, "service", did, "#atproto_pds")
            .find(|entry| member(entry, "type") == Some("AtprotoPersonalDataServer"))
            .and_then(|entry| Endpoint::parse(member(entry, "serviceEndpoint")?, network).ok());
        Ok(Self::new(
            did.clone(),
            array(document, "alsoKnownAs").filter_map(Value::as_str),
            keys(document, did, "#atproto").next().map(SigningKey),
            keys(document, did, "#atproto_kem").find_map(|key| KemKey::new(key).ok()),
            host,
        ))
    }

    /// An account that claims the first valid handle in `names`.
    pub(crate) fn new<'a>(
        did: Did,
        mut names: impl Iterator<Item = &'a str>,
        signing_key: Option<SigningKey>,
        kem_key: Option<KemKey>,
        host: Option<Endpoint>,
    ) -> Self {
        let handle = names.find_map(|name| Handle::new(name.strip_prefix("at://")?).ok());
        Self {
            did,
            handle: handle.map(|handle| handle.normalized()),
            signing_key,
            kem_key,
            host,
        }
    }

    /// The lasting name of the account.
    #[must_use]
    pub const fn did(&self) -> &Did {
        &self.did
    }

    /// The handle that the document claims, in lowercase. It can belong to
    /// another account.
    #[must_use]
    pub const fn claimed_handle(&self) -> Option<&Handle> {
        self.handle.as_ref()
    }

    /// The key that signs commits.
    #[must_use]
    pub const fn signing_key(&self) -> Option<&SigningKey> {
        self.signing_key.as_ref()
    }

    /// The key for shared secrets in Spaces.
    #[must_use]
    pub const fn kem_key(&self) -> Option<&KemKey> {
        self.kem_key.as_ref()
    }

    /// The personal data server that holds the account.
    #[must_use]
    pub const fn host(&self) -> Option<&Endpoint> {
        self.host.as_ref()
    }

    /// Check that `host`, which signs with `key`, may write for this account.
    ///
    /// This compares the document alone. It does not tell whether the document
    /// is current or whether the account is active.
    ///
    /// # Errors
    /// [`WriteRefusal`] if the account moved, changed its key or lacks either.
    pub fn check_writer(&self, host: &Endpoint, key: &SigningKey) -> Result<(), WriteRefusal> {
        match &self.host {
            None => return Err(WriteRefusal::NoHost),
            Some(current) if current != host => {
                return Err(WriteRefusal::OtherHost(current.clone()));
            }
            Some(_) => {}
        }
        match &self.signing_key {
            None => Err(WriteRefusal::NoSigningKey),
            Some(current) if current != key => Err(WriteRefusal::OtherSigningKey(*current)),
            Some(_) => Ok(()),
        }
    }
}

/// The string in the member `name`.
fn member<'a>(object: &'a Object, name: &str) -> Option<&'a str> {
    object.get(name)?.as_str()
}

/// The items of the array in the member `name`, or none.
fn array<'a>(object: &'a Object, name: &str) -> impl Iterator<Item = &'a Value> + use<'a> {
    object
        .get(name)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The objects in the array `name` whose `id` is `fragment`, alone or after the
/// DID of the document.
fn entries<'a>(
    document: &'a Object,
    name: &str,
    did: &'a Did,
    fragment: &'static str,
) -> impl Iterator<Item = &'a Object> + use<'a> {
    array(document, name)
        .filter_map(Value::as_object)
        .filter(move |entry| {
            member(entry, "id")
                .is_some_and(|id| id.strip_prefix(did.as_str()).unwrap_or(id) == fragment)
        })
}

/// The valid keys under `fragment` that the account itself controls.
fn keys<'a>(
    document: &'a Object,
    did: &'a Did,
    fragment: &'static str,
) -> impl Iterator<Item = PublicKey> + use<'a> {
    entries(document, "verificationMethod", did, fragment).filter_map(|entry| {
        if member(entry, "controller") != Some(did.as_str()) {
            return None;
        }
        let text = member(entry, "publicKeyMultibase")?;
        match member(entry, "type")? {
            "Multikey" => PublicKey::from_multikey(text),
            "EcdsaSecp256r1VerificationKey2019" => PublicKey::from_legacy(Curve::P256, text),
            "EcdsaSecp256k1VerificationKey2019" => PublicKey::from_legacy(Curve::K256, text),
            _ => return None,
        }
        .ok()
    })
}
