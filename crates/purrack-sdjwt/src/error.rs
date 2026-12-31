// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

/// Why a credential or a presentation is refused. No text of either is repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SdJwtError {
    /// The text is longer than [`MAX_TEXT_BYTES`](crate::MAX_TEXT_BYTES) or has more
    /// disclosures than [`MAX_DISCLOSURES`](crate::MAX_DISCLOSURES), or the claims nest too
    /// deeply.
    Limit,
    /// The text is not an SD-JWT, or one of its parts is not JSON with unique names.
    Form,
    /// The algorithm of a signature is not one that the policy accepts.
    Algorithm,
    /// A signed part has another type than the one that is needed.
    Type,
    /// The issuer uses a header parameter that must be understood, and this crate knows none.
    Critical,
    /// The signature of the issuer does not hold.
    IssuerSignature,
    /// The issuer uses another hash than SHA-256.
    Hash,
    /// A name that is reserved for digests has another use.
    Reserved,
    /// A digest occurs more than once.
    RepeatedDigest,
    /// A disclosure has the wrong form for its place, or names a claim that exists already.
    Disclosure,
    /// A disclosure has no digest in the credential, or it is there twice.
    UnknownDisclosure,
    /// A claim is absent or has a value of the wrong type.
    Claim {
        /// The name of the claim.
        name: &'static str,
    },
    /// A claim that the policy requires is absent. This is its place in the list.
    Required(usize),
    /// A claim has another value than the one that is expected.
    Mismatch {
        /// The name of the claim.
        name: &'static str,
    },
    /// The time of the credential or of the key binding is over.
    Expired,
    /// The credential or the key binding is not valid yet.
    NotYetValid,
    /// The verifier needs a key binding and the presentation has none.
    NoKeyBinding,
    /// An issuer gives a credential without a key binding, and this one has one.
    KeyBinding,
    /// The signature of the holder does not hold.
    HolderSignature,
    /// The credential has no such claim. This is the place of its pointer in the list.
    NoSuchClaim(usize),
    /// An issuer cannot hide this claim, since it decides whether the credential is valid.
    /// This is the place of its pointer in the list.
    MustStayVisible(usize),
    /// The host has no random bytes.
    NoEntropy,
    /// The key did not sign.
    NotSigned,
}

impl fmt::Display for SdJwtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Limit => "the text is too long or too deep",
            Self::Form => "the text is not an SD-JWT",
            Self::Algorithm => "the algorithm of a signature is not accepted",
            Self::Type => "a signed part has the wrong type",
            Self::Critical => "a header parameter must be understood and is not",
            Self::IssuerSignature => "the signature of the issuer does not hold",
            Self::Hash => "the hash is not SHA-256",
            Self::Reserved => "a reserved claim name has another use",
            Self::RepeatedDigest => "a digest occurs more than once",
            Self::Disclosure => "a disclosure does not fit its place",
            Self::UnknownDisclosure => "a disclosure has no digest of its own",
            Self::Claim { name } => return write!(f, "there is no valid claim `{name}`"),
            Self::Required(index) => return write!(f, "the required claim {index} is absent"),
            Self::Mismatch { name } => {
                return write!(f, "the claim `{name}` is not the expected one");
            }
            Self::Expired => "the time is over",
            Self::NotYetValid => "the time has not come",
            Self::NoKeyBinding => "the key binding is missing",
            Self::KeyBinding => "an issued credential has no key binding",
            Self::HolderSignature => "the signature of the holder does not hold",
            Self::NoSuchClaim(index) => {
                return write!(f, "the credential has no claim for the pointer {index}");
            }
            Self::MustStayVisible(index) => {
                return write!(f, "the claim of the pointer {index} must stay visible");
            }
            Self::NoEntropy => "the host has no random bytes",
            Self::NotSigned => "the key did not sign",
        })
    }
}

impl core::error::Error for SdJwtError {}
