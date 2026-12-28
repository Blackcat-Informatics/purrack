// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! From a handle to a DID, and back.

use purrack_atproto::{Did, Handle};

use crate::document::Identity;
use crate::network::Network;

/// What stands in an API response for an account without a confirmed handle.
pub const INVALID_HANDLE: &str = "handle.invalid";

/// The DNS name whose TXT records name the DID of `handle`.
///
/// `None` if the name is longer than DNS permits. HTTPS serves such a handle.
#[must_use]
pub fn dns_name(handle: &Handle) -> Option<String> {
    let name = format!("_atproto.{}", handle.normalized());
    (name.len() <= 253).then_some(name)
}

/// The URL whose body is the DID of `handle`.
#[must_use]
pub fn well_known_url(handle: &Handle) -> String {
    format!("https://{}/.well-known/atproto-did", handle.normalized())
}

/// What one way of discovery says about a handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The handle names this DID.
    Did(Did),
    /// The handle names no DID.
    Absent,
    /// The handle names several DIDs.
    Ambiguous,
    /// There was no answer, so nothing is known.
    Unavailable,
}

impl Answer {
    /// Read the TXT records of [`dns_name`], each as its joined strings.
    ///
    /// A record without the prefix `did=` or without a DID after it is ignored.
    pub fn from_txt<'a>(records: impl IntoIterator<Item = &'a str>) -> Self {
        let dids = records
            .into_iter()
            .filter_map(|record| Did::new(record.strip_prefix("did=")?).ok());
        dids.fold(Self::Absent, |answer, did| match answer {
            Self::Absent => Self::Did(did),
            Self::Did(known) if known == did => Self::Did(known),
            _ => Self::Ambiguous,
        })
    }

    /// Read the final HTTP response for [`well_known_url`].
    ///
    /// White space around the DID is ignored. A server that is too busy or that
    /// fails gives no answer.
    #[must_use]
    pub fn from_well_known(status: u16, body: &[u8]) -> Self {
        match status {
            200..=299 => core::str::from_utf8(body.trim_ascii())
                .ok()
                .and_then(|text| Did::new(text).ok())
                .map_or(Self::Absent, Self::Did),
            408 | 429 | 500..=599 => Self::Unavailable,
            _ => Self::Absent,
        }
    }
}

/// What both ways of discovery say about one handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovery {
    /// The handle that was looked up.
    pub handle: Handle,
    /// The answer of the TXT records.
    pub dns: Answer,
    /// The answer over HTTPS.
    pub https: Answer,
}

impl Discovery {
    /// The answer that holds.
    ///
    /// DNS wins, also over a different DID from HTTPS. HTTPS decides if DNS
    /// names no DID or gives no answer. A handle is absent only if both say so.
    #[must_use]
    pub fn answer(&self) -> &Answer {
        match (&self.dns, &self.https) {
            (Answer::Did(_) | Answer::Ambiguous, _)
            | (Answer::Unavailable, Answer::Absent | Answer::Unavailable) => &self.dns,
            (Answer::Absent | Answer::Unavailable, _) => &self.https,
        }
    }

    /// Whether DNS and HTTPS name different DIDs.
    #[must_use]
    pub fn is_contradictory(&self) -> bool {
        matches!((&self.dns, &self.https), (Answer::Did(dns), Answer::Did(https)) if dns != https)
    }
}

/// Whether the handle of an account and its DID name each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Confirmation {
    /// They do.
    Confirmed(Handle),
    /// The document claims no handle.
    Unclaimed,
    /// The network does not admit the handle, whatever it resolves to.
    Reserved,
    /// The handle names this other account.
    Reassigned(Did),
    /// The handle names no account.
    Absent,
    /// The handle names several accounts.
    Ambiguous,
    /// Nothing is known now. An earlier confirmation is stale and not refuted.
    Unresolved,
}

impl Confirmation {
    /// The handle to give in an API response: the confirmed one, or
    /// [`INVALID_HANDLE`].
    #[must_use]
    pub fn api_handle(&self) -> &str {
        match self {
            Self::Confirmed(handle) => handle.as_str(),
            _ => INVALID_HANDLE,
        }
    }
}

impl Identity {
    /// Compare the handle that this document claims with its `discovery`.
    ///
    /// A discovery of another handle leaves the claim
    /// [unresolved](Confirmation::Unresolved).
    #[must_use]
    pub fn confirm(&self, discovery: &Discovery, network: Network) -> Confirmation {
        let Some(handle) = self.claimed_handle() else {
            return Confirmation::Unclaimed;
        };
        if !network.admits(handle) {
            return Confirmation::Reserved;
        }
        if discovery.handle.normalized() != *handle {
            return Confirmation::Unresolved;
        }
        match discovery.answer() {
            Answer::Did(did) if did == self.did() => Confirmation::Confirmed(handle.clone()),
            Answer::Did(did) => Confirmation::Reassigned(did.clone()),
            Answer::Absent => Confirmation::Absent,
            Answer::Ambiguous => Confirmation::Ambiguous,
            Answer::Unavailable => Confirmation::Unresolved,
        }
    }
}
