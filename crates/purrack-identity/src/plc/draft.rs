// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! New operations of a `did:plc`.

use core::fmt;

use purrack_atproto::{Cid, Data, DataError, Handle, Object};

use super::{Operation, RotationKey, signature};
use crate::key::{KemKey, SigningKey};
use crate::network::Endpoint;

/// The most rotation keys of a new operation.
const MAX_NEW_ROTATION_KEYS: usize = 5;

/// An operation that is not signed yet.
///
/// It starts from the state of an earlier operation, so a change to one part
/// keeps the others, also services and keys that this crate does not know. The
/// crate sees no private key: the caller signs [`message`](Self::message).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    previous: Option<Cid>,
    rotation_keys: Vec<RotationKey>,
    names: Vec<Data>,
    methods: Vec<(String, Data)>,
    services: Vec<(String, Data)>,
    /// The URL that replaces the host among `services`.
    host: Option<String>,
}

/// The rotation keys are not one to five different keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationKeysError;

impl fmt::Display for RotationKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an operation needs one to five different rotation keys")
    }
}

impl core::error::Error for RotationKeysError {}

impl Draft {
    /// The first operation of a new DID, with the strongest key first.
    ///
    /// # Errors
    /// [`RotationKeysError`] unless there are one to five different keys.
    pub fn first(rotation_keys: &[RotationKey]) -> Result<Self, RotationKeysError> {
        let mut draft = Self {
            previous: None,
            rotation_keys: Vec::new(),
            names: Vec::new(),
            methods: Vec::new(),
            services: Vec::new(),
            host: None,
        };
        draft.set_rotation_keys(rotation_keys)?;
        Ok(draft)
    }

    /// An operation that follows `operation` and keeps its state.
    ///
    /// To recover an account, follow the last operation that shall hold. The
    /// operations after it fall if a key above the signer of the first of them
    /// signs, within 72 hours. `None` if `operation` ended the DID.
    #[must_use]
    pub fn after(operation: &Operation) -> Option<Self> {
        let state = operation.state.as_ref()?;
        let mut draft = Self {
            previous: Some(operation.cid),
            rotation_keys: state.rotation_keys.clone(),
            names: Vec::new(),
            methods: Vec::new(),
            services: Vec::new(),
            host: None,
        };
        let signed = &operation.signed;
        if signed.text("type") == Some("create") {
            // The old form has a field for each part that it can set.
            draft
                .names
                .push(Data::String(format!("at://{}", signed.text("handle")?)));
            draft.set_key("atproto", signed.text("signingKey")?.to_owned());
            draft.host = Some(signed.text("service")?.to_owned());
        } else {
            if let Some(Data::Array(names)) = signed.get("alsoKnownAs") {
                draft.names.clone_from(names);
            }
            let entries = |name| match signed.get(name) {
                Some(Data::Object(object)) => object.entries().to_vec(),
                _ => Vec::new(),
            };
            draft.methods = entries("verificationMethods");
            draft.services = entries("services");
        }
        Some(draft)
    }

    /// Claim `handle` in place of every handle claimed before. Other names
    /// stay.
    ///
    /// The handle must name the DID in turn, or nobody confirms the claim.
    pub fn set_handle(&mut self, handle: &Handle) {
        self.names.retain(|name| match name {
            Data::String(name) => name
                .strip_prefix("at://")
                .is_none_or(|name| Handle::new(name).is_err()),
            _ => true,
        });
        let claim = format!("at://{}", handle.normalized());
        self.names.insert(0, Data::String(claim));
    }

    /// Set the key that signs commits.
    pub fn set_signing_key(&mut self, key: &SigningKey) {
        self.set_key("atproto", key.0.to_did_key());
    }

    /// Set the key for shared secrets in Spaces.
    pub fn set_kem_key(&mut self, key: &KemKey) {
        self.set_key("atproto_kem", key.public_key().to_did_key());
    }

    /// Set the personal data server that holds the account.
    pub fn set_host(&mut self, host: &Endpoint) {
        self.host = Some(host.to_string());
    }

    /// Set the keys that control the DID, the strongest first.
    ///
    /// # Errors
    /// [`RotationKeysError`] unless there are one to five different keys. The
    /// draft then keeps the keys that it had.
    pub fn set_rotation_keys(&mut self, keys: &[RotationKey]) -> Result<(), RotationKeysError> {
        let repeated = keys
            .iter()
            .enumerate()
            .any(|(index, key)| keys[..index].contains(key));
        if repeated || !(1..=MAX_NEW_ROTATION_KEYS).contains(&keys.len()) {
            return Err(RotationKeysError);
        }
        self.rotation_keys = keys.to_vec();
        Ok(())
    }

    /// The bytes to sign with ECDSA and SHA-256, by a rotation key that the
    /// previous operation lists. For a first operation, by one of its own.
    ///
    /// # Errors
    /// [`DataError`] if a part taken from the previous operation is no valid
    /// data in its new place.
    pub fn message(&self) -> Result<Vec<u8>, DataError> {
        Ok(Object::new(self.fields()?)?.to_drisl())
    }

    /// The operation with its `signature`: the 32 bytes of `r`, then the 32
    /// bytes of `s` in the lower half of its range.
    ///
    /// The signature is not checked here.
    /// [`History::append`](super::History::append) does so.
    ///
    /// # Errors
    /// As for [`message`](Self::message).
    pub fn sign(&self, signature: &[u8; 64]) -> Result<Object, DataError> {
        let mut fields = self.fields()?;
        fields.push(("sig".to_owned(), Data::String(signature::write(signature))));
        Object::new(fields)
    }

    fn fields(&self) -> Result<Vec<(String, Data)>, DataError> {
        let keys = self.rotation_keys.iter();
        let keys = keys.map(|key| Data::String(key.0.to_did_key())).collect();
        let mut services = self.services.clone();
        if let Some(url) = &self.host {
            let service = [("type", "AtprotoPersonalDataServer"), ("endpoint", url)]
                .map(|(name, text)| (name.to_owned(), Data::String(text.to_owned())));
            services.retain(|(name, _)| name != "atproto_pds");
            let service = Object::new(service.into())?;
            services.push(("atproto_pds".to_owned(), Data::Object(service)));
        }
        let previous = self.previous.as_ref();
        let fields = [
            ("type", Data::String("plc_operation".to_owned())),
            ("rotationKeys", Data::Array(keys)),
            ("alsoKnownAs", Data::Array(self.names.clone())),
            (
                "verificationMethods",
                Data::Object(Object::new(self.methods.clone())?),
            ),
            ("services", Data::Object(Object::new(services)?)),
            (
                "prev",
                previous.map_or(Data::Null, |cid| Data::String(cid.to_string())),
            ),
        ];
        Ok(fields.map(|(name, value)| (name.to_owned(), value)).into())
    }

    fn set_key(&mut self, name: &str, key: String) {
        self.methods.retain(|(known, _)| known != name);
        self.methods.push((name.to_owned(), Data::String(key)));
    }
}
