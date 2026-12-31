// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod account;
mod base58;
mod discovery;
mod document;
mod ecdsa;
mod handle;
mod key;
mod network;
mod plc;
mod records;
mod secret;

pub use account::{Account, AccountStatus, Reason, WriteRefusal};
pub use discovery::{DiscoveryRequest, DiscoveryResponse, HttpMethod, serve_discovery, serve_txt};
pub use document::{DocumentError, Identity, MAX_DOCUMENT_BYTES};
pub use ecdsa::{InvalidScalar, MemoryKey, verify_signature};
pub use handle::{Answer, Confirmation, Discovery, INVALID_HANDLE, Lookup};
pub use key::{Curve, KemKey, KeyError, PublicKey, SigningKey, VerifySignature};
pub use network::{Endpoint, EndpointError, Method, MethodError, Network};
pub use plc::{
    Draft, DraftError, History, MAX_LOG_BYTES, Operation, PlcError, PlcProblem, PlcState,
    RotationKey,
};
pub use records::{serve_document, serve_handle, txt_record};
pub use secret::{Purpose, SecretKey, SignError};
