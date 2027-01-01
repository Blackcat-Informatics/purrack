// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

/// Why there is no statement about the status of a credential.
///
/// None of these says that the credential is valid. RFC 10100, section 8.3, advises a
/// verifier to reject the credential in each case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusError {
    /// The claim `status` of the credential does not have the form of RFC 10100, section 6.2.
    Reference,
    /// The credential has a claim `status`, and no `status_list` in it.
    OtherMechanism,
    /// The text is not a signed JSON Web Token, or a part of it is not a JSON object with
    /// unique names.
    Form,
    /// The algorithm of the signature is not one that the caller accepts.
    Algorithm,
    /// The header has a parameter that must be understood, and this crate knows none.
    Critical,
    /// The type of the token is not `statuslist+jwt`.
    Type,
    /// The signature does not hold, or the key may not sign this list.
    Signature,
    /// A claim of the token is absent or has the wrong form.
    Claim {
        /// The name of the claim.
        name: &'static str,
    },
    /// The token is for a certain audience, and this crate cannot tell whether the caller is
    /// part of it.
    Audience,
    /// The number of bits of a status is not 1, 2, 4 or 8.
    Bits,
    /// The list is not base64url text of one whole zlib stream.
    List,
    /// The list is longer than the caller accepts.
    TooLong,
    /// The list was read for the credentials of another issuer.
    Issuer,
    /// The token is the list of another address than the one that the credential names.
    Subject,
    /// The time of the token is over.
    Expired,
    /// The token was issued in the future, or is not valid yet.
    NotYetValid,
    /// The token is older than the caller accepts.
    Stale,
    /// The caller has seen a newer list for this address.
    Superseded,
    /// The caller has seen another list of the same second for this address, so the two
    /// cannot be put in order.
    Inconsistent,
    /// The list has no status for the index of the credential. Draft 20 of the RFC says that
    /// a verifier must reject the credential in this case.
    NoSuchIndex,
}

impl fmt::Display for StatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reference => "the credential does not name its status in a valid form",
            Self::OtherMechanism => "the credential does not name a status list",
            Self::Form => "the text is not a signed token",
            Self::Algorithm => "the algorithm of the signature is not accepted",
            Self::Critical => "a header parameter must be understood and is not",
            Self::Type => "the token is not a status list",
            Self::Signature => "the signature of the status list does not hold",
            Self::Claim { name } => return write!(f, "there is no valid claim `{name}`"),
            Self::Audience => "the status list is for a certain audience",
            Self::Bits => "a status does not have 1, 2, 4 or 8 bits",
            Self::List => "the status list is damaged",
            Self::TooLong => "the status list is too long",
            Self::Issuer => "the status list is for the credentials of another issuer",
            Self::Subject => "the status list has another address",
            Self::Expired => "the time of the status list is over",
            Self::NotYetValid => "the time of the status list has not come",
            Self::Stale => "the status list is too old",
            Self::Superseded => "there is a newer status list",
            Self::Inconsistent => "another status list has the same time",
            Self::NoSuchIndex => "the status list does not reach the index",
        })
    }
}

impl core::error::Error for StatusError {}
