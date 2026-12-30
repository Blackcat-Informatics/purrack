// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod base64url;
mod disclose;
mod error;
mod holder;
mod issue;
mod jws;
mod parse;
mod verify;

pub use error::SdJwtError;
pub use holder::{Challenge, Credential, Presentation};
pub use issue::Issuance;
pub use jws::{Jws, SignError, SigningKey};
pub use parse::{MAX_DISCLOSURES, MAX_TEXT_BYTES, SdJwt};
pub use verify::{IssuerCheck, KeyBinding, Policy, Verified};
