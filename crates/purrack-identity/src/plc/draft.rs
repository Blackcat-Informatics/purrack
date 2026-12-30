// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! New operations of a `did:plc`.

use core::fmt;

use purrack_atproto::{Cid, Data, DataError, Handle, Object};

use super::{Operation, RotationKey, old_name, old_service, signature};
use crate::key::{KemKey, PublicKey, SigningKey};
use crate::network::Endpoint;
use crate::secret::{Purpose, SecretKey, SignError};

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

/// Why a draft gives no operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DraftError {
    /// There are not one to five different rotation keys. The directory holds
    /// older operations with more, so a draft can inherit them.
    RotationKeys,
    /// A part of the previous operation is no valid data in its new place.
    Data(DataError),
    /// A new value for this field has the wrong form.
    Field(&'static str),
    /// The host did not sign.
    Sign(SignError),
}

impl fmt::Display for DraftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RotationKeys => {
                f.write_str("an operation needs one to five different rotation keys")
            }
            Self::Data(_) => f.write_str("a part of the previous operation is not valid"),
            Self::Field(name) => write!(f, "the new value of `{name}` is not valid"),
            Self::Sign(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for DraftError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::RotationKeys | Self::Field(_) => None,
            Self::Data(error) => Some(error),
            Self::Sign(error) => Some(error),
        }
    }
}

impl From<DataError> for DraftError {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

impl Draft {
    /// The first operation of a new DID, with the strongest key first.
    #[must_use]
    pub fn first(rotation_keys: &[RotationKey]) -> Self {
        Self {
            previous: None,
            rotation_keys: rotation_keys.to_vec(),
            names: Vec::new(),
            methods: Vec::new(),
            services: Vec::new(),
            host: None,
        }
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
                .push(Data::String(old_name(signed.text("handle")?)));
            draft.set_key("atproto", signed.text("signingKey")?.to_owned());
            draft.host = Some(old_service(signed.text("service")?));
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
    pub fn set_rotation_keys(&mut self, keys: &[RotationKey]) {
        self.rotation_keys = keys.to_vec();
    }

    /// Replace each of the fields `rotationKeys`, `alsoKnownAs`, `verificationMethods` and
    /// `services` that `fields` has, as the XRPC method `signPlcOperation` does. Other fields
    /// of `fields` are ignored.
    ///
    /// # Errors
    /// [`DraftError::Field`] for a value of the wrong form. The draft can then have changed in
    /// part.
    pub fn replace(&mut self, fields: &Object) -> Result<(), DraftError> {
        if let Some(keys) = fields.get("rotationKeys") {
            let wrong = DraftError::Field("rotationKeys");
            let keys = texts(keys).ok_or_else(|| wrong.clone())?;
            let keys = keys.into_iter().map(PublicKey::from_did_key);
            let keys = keys
                .map(|key| key.map(RotationKey))
                .collect::<Result<_, _>>();
            self.rotation_keys = keys.map_err(|_not_a_key| wrong)?;
        }
        if let Some(names) = fields.get("alsoKnownAs") {
            let names = texts(names).ok_or(DraftError::Field("alsoKnownAs"))?;
            self.names = names
                .into_iter()
                .map(|name| Data::String(name.to_owned()))
                .collect();
        }
        if let Some(methods) = fields.get("verificationMethods") {
            let methods = match methods {
                Data::Object(methods) => Some(methods.entries()),
                _ => None,
            };
            self.methods = methods
                .filter(|methods| {
                    methods
                        .iter()
                        .all(|(_, key)| matches!(key, Data::String(_)))
                })
                .ok_or(DraftError::Field("verificationMethods"))?
                .to_vec();
        }
        if let Some(services) = fields.get("services") {
            let is_service = |service: &Data| match service {
                Data::Object(service) => {
                    service.text("type").is_some() && service.text("endpoint").is_some()
                }
                _ => false,
            };
            let services = match services {
                Data::Object(services) => Some(services.entries()),
                _ => None,
            };
            self.services = services
                .filter(|services| services.iter().all(|(_, service)| is_service(service)))
                .ok_or(DraftError::Field("services"))?
                .to_vec();
            self.host = None;
        }
        Ok(())
    }

    /// The operation, signed by a rotation key that the host holds.
    ///
    /// # Errors
    /// As for [`message`](Self::message), and [`DraftError::Sign`] if the host does not sign.
    pub fn sign_with(&self, key: &impl SecretKey) -> Result<Object, DraftError> {
        let signature = key.sign(Purpose::PlcOperation, &self.message()?);
        self.sign(&signature.map_err(DraftError::Sign)?)
    }

    /// The bytes to sign with ECDSA and SHA-256, by a rotation key that the
    /// previous operation lists. For a first operation, by one of its own.
    ///
    /// # Errors
    /// [`DraftError`] unless there are one to five different rotation keys, and
    /// for an inherited part that is no valid data.
    pub fn message(&self) -> Result<Vec<u8>, DraftError> {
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
    pub fn sign(&self, signature: &[u8; 64]) -> Result<Object, DraftError> {
        let mut fields = self.fields()?;
        fields.push(("sig".to_owned(), Data::String(signature::write(signature))));
        Ok(Object::new(fields)?)
    }

    fn fields(&self) -> Result<Vec<(String, Data)>, DraftError> {
        let keys = &self.rotation_keys;
        let repeated = (1..keys.len()).any(|index| keys[..index].contains(&keys[index]));
        if repeated || !(1..=MAX_NEW_ROTATION_KEYS).contains(&keys.len()) {
            return Err(DraftError::RotationKeys);
        }
        let keys = keys
            .iter()
            .map(|key| Data::String(key.0.to_did_key()))
            .collect();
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

/// The texts in an array of texts.
fn texts(data: &Data) -> Option<Vec<&str>> {
    let Data::Array(items) = data else {
        return None;
    };
    let text = items.iter().map(|item| match item {
        Data::String(text) => Some(text.as_str()),
        _ => None,
    });
    text.collect()
}
