// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Why a lookup gave no account.

use core::fmt;

use purrack_atproto::Did;
use purrack_exchange::{FetchError, Unavailable};
use purrack_identity::{DocumentError, MethodError, PlcError};

/// Why a DID gave no document.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolveError {
    /// The DID cannot be resolved, whatever a server answers. No request was sent.
    Method(MethodError),
    /// The server has no document for the DID.
    NotFound,
    /// The server says that the DID ended.
    Gone,
    /// The server sent the request to another address, or the host followed it there.
    Redirected,
    /// The server answered with this other status.
    Status(u16),
    /// The host gave no complete response within the time or the size that the request
    /// allows.
    Fetch(FetchError),
    /// The host told no time, so no request can be bounded.
    Clock(Unavailable),
    /// The answer is not the document of the DID.
    Document(DocumentError),
    /// The operation log of the DID does not hold.
    Log(PlcError),
}

impl ResolveError {
    /// Whether the server said that the DID has no document now.
    ///
    /// That is a sign that the account changed. After any other error, an earlier document
    /// is stale and not refuted.
    #[must_use]
    pub const fn is_absence(&self) -> bool {
        matches!(self, Self::NotFound | Self::Gone)
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Method(error) => error.fmt(f),
            Self::NotFound => f.write_str("the server has no document for the DID"),
            Self::Gone => f.write_str("the server says that the DID ended"),
            Self::Redirected => f.write_str("the document is at another address"),
            Self::Status(status) => write!(f, "the server answered with status {status}"),
            Self::Fetch(error) => write!(f, "the host gave no response: {error}"),
            Self::Clock(error) => write!(f, "the host gave no time: {error}"),
            Self::Document(error) => error.fmt(f),
            Self::Log(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for ResolveError {}

/// Why the directory did not confirm an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishError {
    /// The directory refused the operation with this status. Nothing changed.
    Refused(u16),
    /// The request was given to the host, which may have sent it, and the directory may have
    /// taken the operation. Read the [history](crate::Resolver::history) before another try.
    Unknown(ResolveError),
    /// The request was never sent, because the time of the call had run out or the host told
    /// no time. The directory has not changed.
    NotSent(ResolveError),
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(status) => {
                write!(
                    f,
                    "the directory refused the operation with status {status}"
                )
            }
            Self::Unknown(error) => write!(f, "the operation is not confirmed: {error}"),
            Self::NotSent(error) => write!(f, "the operation was not sent: {error}"),
        }
    }
}

impl core::error::Error for PublishError {}

/// Why a handle gave no account.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandleError {
    /// The network does not admit the handle. No request was sent.
    Reserved,
    /// The handle names no account.
    Absent,
    /// The handle names several accounts.
    Ambiguous,
    /// Nothing is known now. An earlier answer is stale and not refuted.
    Unresolved,
    /// The handle names this DID, which gave no document.
    Did(Did, ResolveError),
    /// The handle names this DID, whose document does not claim the handle.
    Unclaimed(Did),
}

impl fmt::Display for HandleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved => f.write_str("the network does not admit the handle"),
            Self::Absent => f.write_str("the handle names no account"),
            Self::Ambiguous => f.write_str("the handle names several accounts"),
            Self::Unresolved => f.write_str("no server gave an answer for the handle"),
            Self::Did(did, error) => write!(f, "{did}: {error}"),
            Self::Unclaimed(did) => write!(f, "{did} does not claim the handle"),
        }
    }
}

impl core::error::Error for HandleError {}
