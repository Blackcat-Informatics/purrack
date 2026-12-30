// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod base64url;
mod key;
mod proof;
mod token;

pub use key::{ProofKey, PublicKey, SignError};
pub use proof::{ProofError, Target, proof};
pub use token::{Expected, IdToken, TokenError, UnconfirmedToken, read_id_token};
