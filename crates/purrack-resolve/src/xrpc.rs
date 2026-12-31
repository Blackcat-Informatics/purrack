// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The answers of a server to the methods of `com.atproto.identity`.

use core::fmt;

use purrack_atproto::{AtIdentifier, Data, Did, Handle, Object as Fields};
use purrack_exchange::{Clock, Fetch, TxtLookup};
use purrack_identity::{
    Answer, Draft, DraftError, Endpoint, History, KemKey, Method, RotationKey, SecretKey,
    SigningKey, VerifySignature,
};
use purrdf_lex::json::{self, Object, Value};

use crate::error::{PublishError, ResolveError};
use crate::resolver::Resolver;

/// An error in the form of XRPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XrpcError {
    /// The status of the response.
    pub status: u16,
    /// The name of the error, from the Lexicon of the method or from XRPC itself.
    pub name: &'static str,
    /// What went wrong, for a person.
    pub message: &'static str,
}

impl XrpcError {
    const fn invalid(message: &'static str) -> Self {
        Self::of(400, "InvalidRequest", message)
    }

    const fn upstream(message: &'static str) -> Self {
        Self::of(502, "UpstreamFailure", message)
    }

    const fn of(status: u16, name: &'static str, message: &'static str) -> Self {
        Self {
            status,
            name,
            message,
        }
    }

    /// The body of the response.
    #[must_use]
    pub fn to_json(&self) -> String {
        let body = Object::new()
            .with("error", self.name)
            .with("message", self.message);
        json::write_compact(&Value::Object(body))
    }
}

impl fmt::Display for XrpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.message)
    }
}

impl core::error::Error for XrpcError {}

impl From<ResolveError> for XrpcError {
    fn from(error: ResolveError) -> Self {
        match error {
            ResolveError::Method(_) => Self::invalid("the method does not serve such a DID"),
            ResolveError::NotFound => Self::of(400, "DidNotFound", "there is no such DID"),
            ResolveError::Gone => Self::of(400, "DidDeactivated", "the DID ended"),
            ResolveError::Clock(_) => {
                Self::of(500, "InternalServerError", "the server has no clock")
            }
            _ => Self::upstream("the server of the DID gave no valid answer"),
        }
    }
}

impl From<PublishError> for XrpcError {
    fn from(error: PublishError) -> Self {
        match error {
            PublishError::Refused(_) => Self::invalid("the directory refused the operation"),
            PublishError::Unknown(_) => {
                Self::upstream("it is not known whether the directory took the operation")
            }
            PublishError::NotSent(_) => {
                Self::upstream("the operation was not sent to the directory")
            }
        }
    }
}

impl From<DraftError> for XrpcError {
    fn from(error: DraftError) -> Self {
        match error {
            DraftError::Sign(_) => CANNOT_SIGN,
            _ => Self::invalid("the values give no valid operation"),
        }
    }
}

/// What this server holds for one of its accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAccount {
    /// The account.
    pub did: Did,
    /// Its handle at this server.
    pub handle: Handle,
    /// The key with which this server signs its commits.
    pub signing_key: SigningKey,
    /// Its key for Spaces, if this server holds one.
    pub kem_key: Option<KemKey>,
    /// The public address of this server.
    pub host: Endpoint,
    /// The rotation key of this server.
    pub rotation_key: RotationKey,
    /// The stronger rotation key with which the owner recovers the account.
    pub recovery_key: Option<RotationKey>,
}

impl LocalAccount {
    /// The output of `getRecommendedDidCredentials`.
    #[must_use]
    pub fn recommended_credentials(&self) -> Value {
        let mut output = Object::new();
        if self.did.method() == "plc" {
            let keys = self.recovery_key.iter().chain([&self.rotation_key]);
            output.push(
                "rotationKeys",
                Value::array(keys.map(|key| key.0.to_did_key())),
            );
        }
        let mut methods = Object::new().with("atproto", self.signing_key.0.to_did_key());
        if let Some(key) = &self.kem_key {
            methods.push("atproto_kem", key.public_key().to_did_key());
        }
        let service = Object::new()
            .with("type", "AtprotoPersonalDataServer")
            .with("endpoint", self.host.to_string());
        let name = format!("at://{}", self.handle.normalized());
        Value::Object(
            output
                .with("alsoKnownAs", Value::array([name]))
                .with("verificationMethods", methods)
                .with("services", Object::new().with("atproto_pds", service)),
        )
    }

    /// Sign with the rotation key of this server, and with no other key of the host.
    fn sign(&self, draft: &Draft, key: &impl SecretKey) -> Result<Fields, XrpcError> {
        if key.public_key() != self.rotation_key.0 {
            return Err(CANNOT_SIGN);
        }
        Ok(draft.sign_with(key)?)
    }

    /// Refuse a state in which this server could no longer serve the account.
    fn check(&self, next: &History) -> Result<(), XrpcError> {
        let operation = next.current();
        let state = operation.and_then(|operation| operation.state.as_ref());
        // As it was sent: an unusable key is not the same as none.
        let kem =
            operation.and_then(
                |operation| match operation.signed.get("verificationMethods") {
                    Some(Data::Object(methods)) => methods.get("atproto_kem"),
                    _ => None,
                },
            );
        let own_kem = self.kem_key.as_ref();
        let own_kem = own_kem.map(|key| Data::String(key.public_key().to_did_key()));
        let state = state.ok_or(XrpcError::invalid("the operation ends the DID"))?;
        let identity = &state.identity;
        for (holds, message) in [
            (
                state.rotation_keys.contains(&self.rotation_key),
                "the rotation keys lack the key of this server",
            ),
            (
                identity.host() == Some(&self.host),
                "the operation names another server",
            ),
            (
                identity.signing_key() == Some(&self.signing_key),
                "the operation names another signing key",
            ),
            (
                kem == own_kem.as_ref(),
                "the operation names another key for Spaces",
            ),
            (
                identity.claimed_handle() == Some(&self.handle.normalized()),
                "the operation claims another handle",
            ),
        ] {
            if !holds {
                return Err(XrpcError::invalid(message));
            }
        }
        Ok(())
    }
}

/// The methods. Each takes the parameters or the input of its Lexicon, and gives the output.
///
/// This crate knows no session. For a method about a [`LocalAccount`] the caller has already
/// checked that the request comes from that account.
impl<F: Fetch, T: TxtLookup, C: Clock> Resolver<F, T, C> {
    /// Answer `resolveHandle`. The document of the DID is not asked.
    ///
    /// # Errors
    /// [`XrpcError`], with the name `HandleNotFound` if the handle names no one account.
    pub fn resolve_handle(&self, handle: &str) -> Result<Value, XrpcError> {
        let handle = Handle::new(handle).map_err(|_error| INVALID_HANDLE)?;
        let discovery = self.discover(&handle).ok_or(NO_HANDLE)?;
        let did = did_of(discovery.answer())?;
        Ok(Value::Object(Object::new().with("did", did.as_str())))
    }

    /// Answer `resolveDid`. The handle in the document is not checked.
    ///
    /// # Errors
    /// [`XrpcError`], with the name `DidNotFound` or `DidDeactivated` if the server of the
    /// DID says so with the status 404 or 410. The PLC directory answers 404 also for a DID
    /// that ended.
    pub fn resolve_did(&self, did: &str) -> Result<Value, XrpcError> {
        let did = Did::new(did).map_err(|_error| XrpcError::invalid("this is no DID"))?;
        let budget = self.budget()?;
        let (_, document) = self.document(&did, budget)?;
        Ok(Value::Object(Object::new().with("didDoc", document)))
    }

    /// Answer `resolveIdentity`, and `refreshIdentity` too, since this crate caches nothing.
    ///
    /// The handle in the output is `handle.invalid` unless it and the DID name each other.
    ///
    /// # Errors
    /// As for [`resolve_handle`](Self::resolve_handle) and [`resolve_did`](Self::resolve_did).
    pub fn resolve_identity(&self, identifier: &str) -> Result<Value, XrpcError> {
        let identifier = identifier.parse::<AtIdentifier>();
        // One deadline covers the handle, the document and the confirmation of this answer.
        let budget = self.budget()?;
        let (did, discovery) = match identifier {
            Ok(AtIdentifier::Did(did)) => (did, None),
            Ok(AtIdentifier::Handle(handle)) => {
                let discovery = self
                    .discover_within(&handle, Some(budget))
                    .ok_or(NO_HANDLE)?;
                (did_of(discovery.answer())?.clone(), Some(discovery))
            }
            Err(_) => return Err(XrpcError::invalid("this is no DID and no handle")),
        };
        let (identity, document) = self.document(&did, budget)?;
        // The document can claim another handle than the one that was asked for.
        let confirmation = match discovery {
            Some(discovery) if identity.claimed_handle() == Some(&discovery.handle) => {
                identity.confirm(&discovery, self.network())
            }
            _ => self.confirm_within(&identity, Some(budget)),
        };
        Ok(Value::Object(
            Object::new()
                .with("did", did.as_str())
                .with("handle", confirmation.api_handle())
                .with("didDoc", document),
        ))
    }

    /// Answer `signPlcOperation`: change the present state of `account` by `input`, and sign
    /// it with the rotation key of this server. Nothing is sent to the directory.
    ///
    /// The caller has checked the field `token` of `input`. The operation can give the account
    /// to another server, so a session alone is not enough. `now` is the time in milliseconds
    /// since the Unix epoch.
    ///
    /// # Errors
    /// [`XrpcError`] if the DID is no `did:plc` or ended, if the input gives no valid
    /// operation, or if the key of this server may not sign it.
    pub fn sign_plc_operation(
        &self,
        account: &LocalAccount,
        input: &Fields,
        key: &impl SecretKey,
        now: i64,
        verify: VerifySignature<'_>,
    ) -> Result<Value, XrpcError> {
        let budget = self.budget()?;
        let history = self.history_within(&account.did, verify, budget)?;
        let mut draft = draft(&history)?;
        draft.replace(input)?;
        let operation = account.sign(&draft, key)?;
        let text = operation.to_json();
        self.append(history, operation, now, verify)?;
        let operation = json::read(&text);
        let operation = operation.map_err(|_error| XrpcError::invalid("no valid operation"))?;
        Ok(Value::Object(Object::new().with("operation", operation)))
    }

    /// Answer `submitPlcOperation`: check that `operation` keeps `account` at this server, and
    /// send it to the directory. The method has no output, and this gives the new history.
    ///
    /// # Errors
    /// [`XrpcError`] for an operation that is not valid, that takes the account, its keys or
    /// its handle away from this server, or that the directory refuses.
    pub fn submit_plc_operation(
        &self,
        account: &LocalAccount,
        operation: Fields,
        now: i64,
        verify: VerifySignature<'_>,
    ) -> Result<History, XrpcError> {
        let budget = self.budget()?;
        let history = self.history_within(&account.did, verify, budget)?;
        let next = self.append(history, operation, now, verify)?;
        account.check(&next)?;
        self.publish_within(&next, budget)?;
        Ok(next)
    }

    /// Answer `updateHandle`: check that `handle` names `account`, and claim it in the
    /// document. The method has no output.
    ///
    /// For a `did:plc` this sends an operation to the directory. For a `did:web` it only
    /// checks, and the caller then serves the new document. A handle that this server gives
    /// out must resolve first: the caller serves its record before the call. The caller keeps
    /// the new handle in `account` after success.
    ///
    /// # Errors
    /// [`XrpcError`] if the handle does not name the account now, or as for
    /// [`submit_plc_operation`](Self::submit_plc_operation).
    pub fn update_handle(
        &self,
        account: &LocalAccount,
        handle: &str,
        key: &impl SecretKey,
        now: i64,
        verify: VerifySignature<'_>,
    ) -> Result<(), XrpcError> {
        let handle = Handle::new(handle).map_err(|_error| INVALID_HANDLE)?;
        let budget = self.budget()?;
        let discovery = self
            .discover_within(&handle, Some(budget))
            .ok_or(XrpcError::invalid("the network does not admit the handle"))?;
        if *did_of(discovery.answer())? != account.did {
            return Err(XrpcError::invalid("the handle names another account"));
        }
        let method = Method::of(&account.did, self.network()).map_err(ResolveError::Method)?;
        if method != Method::Plc {
            return Ok(());
        }
        let history = self.history_within(&account.did, verify, budget)?;
        let mut draft = draft(&history)?;
        draft.set_handle(&handle);
        let next = self.append(history, account.sign(&draft, key)?, now, verify)?;
        let renamed = LocalAccount {
            handle,
            ..account.clone()
        };
        renamed.check(&next)?;
        Ok(self.publish_within(&next, budget)?)
    }

    /// `history` with `operation`, if the operation holds.
    fn append(
        &self,
        mut history: History,
        operation: Fields,
        now: i64,
        verify: VerifySignature<'_>,
    ) -> Result<History, XrpcError> {
        // The clock of the directory can be ahead of this one.
        let last = history.operations().last();
        let now = last.map_or(now, |last| now.max(last.accepted_at));
        history
            .append(operation, now, self.network(), verify)
            .map_err(|_problem| XrpcError::invalid("the operation is not valid"))?;
        Ok(history)
    }
}

const CANNOT_SIGN: XrpcError = XrpcError::of(500, "InternalServerError", "the server cannot sign");
const INVALID_HANDLE: XrpcError = XrpcError::invalid("this is no handle");
const NO_HANDLE: XrpcError =
    XrpcError::of(400, "HandleNotFound", "the handle names no one account");

fn did_of(answer: &Answer) -> Result<&Did, XrpcError> {
    match answer {
        Answer::Did(did) => Ok(did),
        Answer::Absent | Answer::Ambiguous => Err(NO_HANDLE),
        Answer::Unavailable => Err(XrpcError::upstream("no server answered for the handle")),
    }
}

/// A draft from the state of `history` now.
fn draft(history: &History) -> Result<Draft, XrpcError> {
    let draft = history.current().and_then(Draft::after);
    draft.ok_or(XrpcError::of(400, "DidDeactivated", "the DID ended"))
}
