// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The standing of an account at a host, and the right to write for it.

use core::fmt;

use purrack_atproto::{Data, Did, Object};

use crate::document::Identity;
use crate::key::SigningKey;
use crate::network::Endpoint;

/// Why an account is not active, or what limits it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The user paused the account, or it waits for the end of a move.
    Deactivated,
    /// The user or the host deleted the account.
    Deleted,
    /// A host paused the account.
    Suspended,
    /// A host took the account down.
    Takendown,
    /// A host may lack a part of the repository.
    Desynchronized,
    /// A host has paused new content of the account.
    Throttled,
    /// A reason that this version does not know.
    Other(String),
}

impl Reason {
    fn read(text: &str) -> Self {
        match text {
            "deactivated" => Self::Deactivated,
            "deleted" => Self::Deleted,
            "suspended" => Self::Suspended,
            "takendown" => Self::Takendown,
            "desynchronized" => Self::Desynchronized,
            "throttled" => Self::Throttled,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Deactivated => "deactivated",
            Self::Deleted => "deleted",
            Self::Suspended => "suspended",
            Self::Takendown => "takendown",
            Self::Desynchronized => "desynchronized",
            Self::Throttled => "throttled",
            Self::Other(other) => other,
        })
    }
}

/// The status of an account at one host. No signature covers it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountStatus {
    /// Whether the host serves the account. This decides, and the reason only
    /// explains.
    pub active: bool,
    /// The reason that the host gives.
    pub reason: Option<Reason>,
}

impl AccountStatus {
    /// An account without restriction.
    pub const ACTIVE: Self = Self {
        active: true,
        reason: None,
    };

    /// Read the response of `com.atproto.sync.getRepoStatus` or an `#account`
    /// event about `did`.
    ///
    /// `None` if the object is about another account or breaks the schema.
    #[must_use]
    pub fn read(did: &Did, object: &Object) -> Option<Self> {
        if object.text("did") != Some(did.as_str()) {
            return None;
        }
        let Some(Data::Bool(active)) = object.get("active") else {
            return None;
        };
        let reason = match object.get("status") {
            None => None,
            Some(Data::String(text)) => Some(Reason::read(text)),
            Some(_) => return None,
        };
        Some(Self {
            active: *active,
            reason,
        })
    }
}

/// What a host knows of an account that it may hold.
///
/// Times are milliseconds since the Unix epoch, from the clock of the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    identity: Identity,
    /// When the document was read. `None` after a sign that it changed.
    read_at: Option<i64>,
    /// The status of the account at this host.
    pub status: AccountStatus,
}

/// Why a host may not write for an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteRefusal {
    /// The document must be read again first.
    Stale,
    /// The document names no usable host.
    NoHost,
    /// The account is at this other host.
    OtherHost(Endpoint),
    /// The document names no usable signing key.
    NoSigningKey,
    /// The account signs with this other key.
    OtherSigningKey(SigningKey),
    /// The account is not active at this host.
    Inactive(Option<Reason>),
}

impl fmt::Display for WriteRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stale => f.write_str("the DID document must be read again"),
            Self::NoHost => f.write_str("the account names no host"),
            Self::OtherHost(host) => write!(f, "the account is at {host}"),
            Self::NoSigningKey => f.write_str("the account names no signing key"),
            Self::OtherSigningKey(key) => write!(f, "the account signs with {}", key.0),
            Self::Inactive(None) => f.write_str("the account is not active"),
            Self::Inactive(Some(reason)) => write!(f, "the account is not active: {reason}"),
        }
    }
}

impl core::error::Error for WriteRefusal {}

impl Account {
    /// An account whose document was read at `now`.
    #[must_use]
    pub const fn new(identity: Identity, status: AccountStatus, now: i64) -> Self {
        Self {
            identity,
            read_at: Some(now),
            status,
        }
    }

    /// What the last document says. It can be stale.
    #[must_use]
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Take the document that was read at `now`. Return whether it is about
    /// this account; one about another account changes nothing.
    ///
    /// A lookup that fails is no reason to call this. The last document then
    /// holds until its age ends the right to write.
    #[must_use]
    pub fn refresh(&mut self, identity: Identity, now: i64) -> bool {
        let same = identity.did() == self.identity.did();
        if same {
            self.identity = identity;
            self.read_at = Some(now);
        }
        same
    }

    /// Note a sign that the document changed, such as an `#identity` event. The
    /// account is stale until the next [`refresh`](Self::refresh).
    pub const fn expire(&mut self) {
        self.read_at = None;
    }

    /// Check that `host`, which signs with `key`, may write at `now`.
    ///
    /// The document must be at most `max_age` milliseconds old. One from the
    /// future is stale too, because the clock went back.
    ///
    /// # Errors
    /// [`WriteRefusal`] if the document is stale, if the account moved, changed
    /// its key or lacks either, or if it is not active.
    pub fn check_writer(
        &self,
        host: &Endpoint,
        key: &SigningKey,
        now: i64,
        max_age: u64,
    ) -> Result<(), WriteRefusal> {
        let age = self
            .read_at
            .and_then(|read_at| u64::try_from(now.checked_sub(read_at)?).ok());
        if age.is_none_or(|age| age > max_age) {
            return Err(WriteRefusal::Stale);
        }
        let current = self.identity.host().ok_or(WriteRefusal::NoHost)?;
        if current != host {
            return Err(WriteRefusal::OtherHost(current.clone()));
        }
        let current = self
            .identity
            .signing_key()
            .ok_or(WriteRefusal::NoSigningKey)?;
        if current != key {
            return Err(WriteRefusal::OtherSigningKey(*current));
        }
        if !self.status.active {
            return Err(WriteRefusal::Inactive(self.status.reason.clone()));
        }
        Ok(())
    }
}
