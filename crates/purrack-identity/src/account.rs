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
    /// When the lookup of the document started.
    read_at: i64,
    /// The last sign that the document changed.
    changed_at: Option<i64>,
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
    /// An account from the document of a lookup that started at `started`.
    #[must_use]
    pub const fn new(identity: Identity, status: AccountStatus, started: i64) -> Self {
        Self {
            identity,
            read_at: started,
            changed_at: None,
            status,
        }
    }

    /// What the last document says. It can be stale.
    #[must_use]
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Take the document of a lookup that started at `started`. Return whether
    /// it replaced the last one.
    ///
    /// It does not if it is about another account, or if the lookup started no
    /// later than the last one or than a sign of a change. Such an answer can
    /// come late and describe an earlier state. If the clock of the caller went
    /// back, build a new account from a new lookup.
    ///
    /// A lookup without an answer is no reason to call this: the last document
    /// holds until its age ends the right to write. An answer that the DID
    /// ended or does not exist is a sign of a change.
    #[must_use]
    pub fn refresh(&mut self, identity: Identity, started: i64) -> bool {
        let newer = started > self.read_at && self.changed_at.is_none_or(|at| started > at);
        let taken = newer && identity.did() == self.identity.did();
        if taken {
            self.identity = identity;
            self.read_at = started;
        }
        taken
    }

    /// Note a sign at `now` that the document changed, such as an `#identity`
    /// event. The account is stale until [`refresh`](Self::refresh) takes the
    /// document of a later lookup.
    pub fn expire(&mut self, now: i64) {
        self.changed_at = self.changed_at.max(Some(now));
    }

    /// Note that a lookup, which began at `started` and after the account took its
    /// document, found that the DID has no document now. The account is stale until
    /// [`refresh`](Self::refresh) takes the document of a later lookup.
    ///
    /// Unlike [`expire`](Self::expire), this holds even if the clock of the caller went back
    /// since the last document. Do not call it for an answer that can be older than that
    /// document.
    pub fn refute(&mut self, started: i64) {
        self.expire(started.max(self.read_at));
    }

    /// Check that `host`, which signs with `key`, may write at `now`.
    ///
    /// The document must be at most `max_age` milliseconds old, counted from the
    /// start of its lookup. One from the future is stale too, because the clock
    /// went back.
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
        let changed = self.changed_at.is_some_and(|at| at >= self.read_at);
        let age = now
            .checked_sub(self.read_at)
            .and_then(|age| u64::try_from(age).ok());
        if changed || age.is_none_or(|age| age > max_age) {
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
