// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The signed list of RFC 10100, section 5.1, and the checks of section 8.3.

use core::fmt;

use purrack_exchange::UnixTime;
use purrack_sdjwt::{IssuerCheck, Jws, SdJwtError};
use purrdf_lex::json::{Object, Value};
use thin_rust_sha2::Sha256;

use crate::error::StatusError;
use crate::list::{Status, StatusList};
use crate::reference::Reference;

/// Which signed lists a caller accepts.
#[derive(Clone, Copy)]
pub struct Trust<'a> {
    /// The algorithms of a signature that are secure for this use, such as `ES256`. The
    /// algorithm `none` is refused even if it is here.
    pub algorithms: &'a [&'a str],
    /// The caller's name for the issuer of the credentials that the list is read for, the same
    /// as in [`Reference::of`]. The list gives no status for a credential of another issuer.
    pub credential_issuer: &'a str,
    /// The check of the signature. It also decides that the key may state the status of the
    /// credentials of `credential_issuer`. The right signature of an unrelated issuer proves
    /// nothing.
    pub issuer: IssuerCheck<'a>,
    /// The greatest length of the decompressed list, in bytes. A list of one bit for each of
    /// a million credentials has 125,000.
    pub max_list_bytes: u64,
}

impl fmt::Debug for Trust<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trust")
            .field("algorithms", &self.algorithms)
            .field("credential_issuer", &self.credential_issuer)
            .field("max_list_bytes", &self.max_list_bytes)
            .finish_non_exhaustive()
    }
}

/// What a caller keeps of a list that it accepted, so that no other list takes its place.
///
/// Keep the head of the latest list for each address and issuer of credentials, where a
/// restored backup does not reset it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Head {
    /// When the issuer signed the list, its claim `iat`.
    pub issued_at: u64,
    /// The SHA-256 digest of the number of bits of a status, as one byte, and the bytes of the
    /// decompressed list. The signature is no part of it, so the same list signed again has
    /// the same head.
    pub digest: [u8; 32],
}

/// How recent a list must be at the moment of its use.
#[derive(Clone, Copy, Debug)]
pub struct Freshness {
    /// The time now, from a clock that the presenter cannot set.
    pub now: UnixTime,
    /// How many seconds the clocks of two parties can differ.
    pub leeway: u64,
    /// The greatest age of the list since its issuer signed it, in seconds. `leeway` is added
    /// to it. It applies even if the token says that it is valid for longer.
    pub max_age: u64,
    /// The [`head`](StatusListToken::head) of the latest list that the caller has accepted for
    /// this address and this issuer of credentials. An older list is refused, and so is another
    /// list with the same `iat`, since either can lack a revocation. `None` means that the
    /// caller has seen no such list.
    pub newest: Option<Head>,
}

/// A list whose signature holds, for the credentials of one issuer.
///
/// It stays the same while time passes, so [`status`](Self::status) checks the time again
/// at each use.
#[derive(Clone, PartialEq, Eq)]
pub struct StatusListToken {
    credential_issuer: String,
    subject: String,
    issued: u64,
    starts: Option<u64>,
    expires: Option<u64>,
    ttl: Option<u64>,
    list: StatusList,
    digest: [u8; 32],
}

/// Shows no address and no status.
impl fmt::Debug for StatusListToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatusListToken")
            .field("issued", &self.issued)
            .field("expires", &self.expires)
            .field("ttl", &self.ttl)
            .field("list", &self.list)
            .finish_non_exhaustive()
    }
}

impl StatusListToken {
    /// Read the signed list in `text`. The signature is checked before the list is
    /// decompressed.
    ///
    /// This does not check the time. [`status`](Self::status) does.
    ///
    /// # Errors
    /// [`StatusError`] for the first check that fails.
    pub fn read(text: &str, trust: &Trust<'_>) -> Result<Self, StatusError> {
        let token = Jws::read(text, trust.algorithms).map_err(|error| match error {
            SdJwtError::Algorithm => StatusError::Algorithm,
            SdJwtError::Critical => StatusError::Critical,
            _ => StatusError::Form,
        })?;
        let kind = token.protected_header().get("typ").and_then(Value::as_str);
        if kind != Some("statuslist+jwt") {
            return Err(StatusError::Type);
        }
        if !(trust.issuer)(&token) {
            return Err(StatusError::Signature);
        }
        let claims = token.claims();
        // RFC 7519, section 4.1.3: a reader that the claim does not name refuses the token.
        if claims.contains_key("aud") {
            return Err(StatusError::Audience);
        }
        let subject = claims.get("sub").and_then(Value::as_str);
        let subject = subject
            .ok_or(StatusError::Claim { name: "sub" })?
            .to_owned();
        let issued = seconds(claims, "iat")?.ok_or(StatusError::Claim { name: "iat" })?;
        let starts = seconds(claims, "nbf")?;
        let expires = seconds(claims, "exp")?;
        let ttl = seconds(claims, "ttl")?;
        if ttl == Some(0) {
            return Err(StatusError::Claim { name: "ttl" });
        }
        let name = "status_list";
        let list = claims.get(name).ok_or(StatusError::Claim { name })?;
        let bits = list.get("bits").and_then(Value::as_u64);
        let bits = bits.ok_or(StatusError::Claim { name })?;
        let bits = u8::try_from(bits).map_err(|_too_many| StatusError::Bits)?;
        let packed = list.get("lst").and_then(Value::as_str);
        let packed = packed.ok_or(StatusError::Claim { name })?;
        let list = StatusList::read(bits, packed, trust.max_list_bytes)?;
        let mut content = Sha256::new();
        content.update(&[list.bits()]);
        content.update(list.bytes());
        Ok(Self {
            digest: content.finalize(),
            credential_issuer: trust.credential_issuer.to_owned(),
            subject,
            issued,
            starts,
            expires,
            ttl,
            list,
        })
    }

    /// The status of the credential with this `reference`, if the list is fresh enough.
    ///
    /// Check the credential itself before this, with its signature and its times.
    ///
    /// # Errors
    /// [`StatusError`] for the first check that fails. None of them says that the credential
    /// is valid.
    pub fn status(
        &self,
        reference: &Reference,
        freshness: &Freshness,
    ) -> Result<Status, StatusError> {
        if self.credential_issuer != reference.issuer() {
            return Err(StatusError::Issuer);
        }
        if self.subject != reference.uri() {
            return Err(StatusError::Subject);
        }
        let leeway = freshness.leeway;
        let now = freshness.now.seconds();
        if self.starts.unwrap_or(0).max(self.issued) > now.saturating_add(leeway) {
            return Err(StatusError::NotYetValid);
        }
        if self
            .expires
            .is_some_and(|end| now >= end.saturating_add(leeway))
        {
            return Err(StatusError::Expired);
        }
        if let Some(newest) = freshness.newest {
            if self.issued < newest.issued_at {
                return Err(StatusError::Superseded);
            }
            if self.issued == newest.issued_at && self.digest != newest.digest {
                return Err(StatusError::Inconsistent);
            }
        }
        if now.saturating_sub(self.issued) > freshness.max_age.saturating_add(leeway) {
            return Err(StatusError::Stale);
        }
        self.list.status(reference.index())
    }

    /// What to keep of this list, and to pass as [`Freshness::newest`].
    ///
    /// Keep it whenever [`status`](Self::status) returns a status, whatever the status, and
    /// also when it returns [`StatusError::NoSuchIndex`], which it does only after the checks
    /// of the time and the head pass.
    #[must_use]
    pub const fn head(&self) -> Head {
        Head {
            issued_at: self.issued,
            digest: self.digest,
        }
    }

    /// When the issuer signed the list, in seconds since the Unix epoch.
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued
    }

    /// Whether to ask for a newer list, for a caller that got this one at `fetched`.
    ///
    /// It is due after the claim `ttl` or at `exp`, whichever comes first. With neither, the
    /// answer is always yes. A list
    /// that is due can still be fresh enough for [`status`](Self::status). The issuer
    /// chooses `ttl` and can make it very short, so also limit how often you ask.
    #[must_use]
    pub const fn is_due(&self, fetched: UnixTime, now: UnixTime) -> bool {
        let now = now.seconds();
        match (self.ttl, self.expires) {
            (_, Some(end)) if now >= end => true,
            (Some(ttl), _) => now > fetched.seconds().saturating_add(ttl),
            (None, end) => end.is_none(),
        }
    }
}

/// A claim in whole seconds. A fraction and a negative number are refused.
fn seconds(claims: &Object, name: &'static str) -> Result<Option<u64>, StatusError> {
    let value = claims.get(name);
    value
        .map(|value| value.as_u64().ok_or(StatusError::Claim { name }))
        .transpose()
}
