// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod base64url;
mod disclose;
mod error;
mod es256;
mod holder;
mod issue;
mod jws;
mod metadata;
mod parse;
mod verify;

pub use error::SdJwtError;
pub use es256::{Es256PublicKey, Es256SigningKey, InvalidKey, es256_holder};
pub use holder::{Challenge, Credential, Presentation};
pub use issue::{Issuance, NEVER_HIDEABLE};
pub use jws::{Jws, SignError, SigningKey};
pub use metadata::{
    ClaimMetadata, Hiding, MAX_METADATA_BYTES, MAX_TYPES, PathStep, TypeError, TypeMetadata,
    types_of,
};
pub use parse::{MAX_DISCLOSURES, MAX_TEXT_BYTES, SdJwt};
pub use verify::{IssuerCheck, KeyBinding, Policy, Verified};
