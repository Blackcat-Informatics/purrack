// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod base64url;
mod challenge;
mod client_id;
mod flow;
mod key;
mod proof;
mod provider;
mod token;
mod transport;

pub use challenge::authorization_server;
pub use client_id::{CONTEXT, ClientIdentity, DocumentError, client_id_document};
pub use flow::{Application, FlowError, Grant, Login, TokenRequest, Tokens};
pub use key::{InvalidScalar, P256ProofKey, ProofKey, PublicKey, SignError};
pub use proof::{ProofError, Target, proof};
pub use provider::{Provider, ProviderError};
pub use token::{Expected, IdToken, TokenError, TokenRules, UnconfirmedToken, read_id_token};
pub use transport::is_https_url;
