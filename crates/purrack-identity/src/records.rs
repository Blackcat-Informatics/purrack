// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records that a server gives about its own accounts.

use purrack_atproto::{Did, Handle};
use purrdf_lex::json::{Object, Value, write_compact};

use crate::document::Identity;
use crate::key::{KemKey, PublicKey, SigningKey};
use crate::network::{Endpoint, Network};

/// The TXT record that names `did`. It belongs at the
/// [name](crate::Lookup::dns_name) of the handle.
#[must_use]
pub fn txt_record(did: &Did) -> String {
    format!("did={did}")
}

/// The body of `/.well-known/atproto-did`, of the type `text/plain`, for a request whose
/// field `Host` is `host`.
///
/// `account` gives the account that this server lets use a handle. `None` stands for a 404:
/// `host` is no handle, the network does not admit it, or there is no such account.
#[must_use]
pub fn serve_handle(
    host: &str,
    network: Network,
    account: impl FnOnce(&Handle) -> Option<Did>,
) -> Option<String> {
    account_of(hostname(host), network, account).map(|did| did.to_string())
}

/// The account that the server lets use the handle `name`, if `network` admits it.
pub(crate) fn account_of(
    name: &str,
    network: Network,
    account: impl FnOnce(&Handle) -> Option<Did>,
) -> Option<Did> {
    let handle = Handle::new(name).ok()?.normalized();
    network.admits(&handle).then(|| account(&handle))?
}

/// The body of `/.well-known/did.json`, of the type `application/did+ld+json`, for a request
/// whose field `Host` is `host`.
///
/// `account` gives what this server says about a `did:web`. `None` stands for a 404, also if
/// `account` answers for another DID.
#[must_use]
pub fn serve_document(
    host: &str,
    network: Network,
    account: impl FnOnce(&Did) -> Option<Identity>,
) -> Option<String> {
    let name = hostname(host).to_ascii_lowercase();
    let did = match host.split_once(':') {
        // Only this name keeps its port in a DID.
        Some((_, port)) if name == "localhost" => format!("did:web:localhost%3A{port}"),
        _ => format!("did:web:{name}"),
    };
    let did = Did::new(did).ok()?;
    crate::Method::of(&did, network).ok()?;
    let identity = account(&did)?;
    (*identity.did() == did).then(|| identity.to_document())
}

/// The name in a field `Host`, without its port.
fn hostname(host: &str) -> &str {
    host.split_once(':').map_or(host, |(name, _)| name)
}

impl Identity {
    /// What the document of a `did:web` is to say about its account.
    #[must_use]
    pub fn describe(
        did: Did,
        handle: &Handle,
        signing_key: SigningKey,
        kem_key: Option<KemKey>,
        host: Endpoint,
    ) -> Self {
        let name = format!("at://{handle}");
        let names = core::iter::once(name.as_str());
        Self::new(did, names, Some(signing_key), kem_key, Some(host))
    }

    /// The DID document that says this and no more. [`from_document`](Self::from_document)
    /// reads it back.
    ///
    /// A document that someone else wrote can hold more. This does not keep it.
    #[must_use]
    pub fn to_document(&self) -> String {
        let did = self.did().as_str();
        let method = |name: &str, key: &PublicKey| {
            Object::new()
                .with("id", format!("{did}#{name}"))
                .with("type", "Multikey")
                .with("controller", did)
                .with("publicKeyMultibase", key.to_string())
        };
        let signing = self.signing_key().map(|key| method("atproto", &key.0));
        let kem = self
            .kem_key()
            .map(|key| method("atproto_kem", key.public_key()));
        let service = self.host().map(|host| {
            Object::new()
                .with("id", "#atproto_pds")
                .with("type", "AtprotoPersonalDataServer")
                .with("serviceEndpoint", host.to_string())
        });
        let names = self.claimed_handle().map(|handle| format!("at://{handle}"));
        let document = Object::new()
            .with(
                "@context",
                Value::array([
                    "https://www.w3.org/ns/did/v1",
                    "https://w3id.org/security/multikey/v1",
                ]),
            )
            .with("id", did)
            .with("alsoKnownAs", Value::array(names))
            .with(
                "verificationMethod",
                Value::array(signing.into_iter().chain(kem)),
            )
            .with("service", Value::array(service));
        write_compact(&Value::Object(document))
    }
}
