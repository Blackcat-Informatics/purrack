// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod base58;
mod document;
mod handle;
mod key;
mod network;
mod plc;

pub use document::{DocumentError, Identity, MAX_DOCUMENT_BYTES, WriteRefusal};
pub use handle::{Answer, Confirmation, Discovery, INVALID_HANDLE, dns_name, well_known_url};
pub use key::{Curve, KemKey, KeyError, PublicKey, SigningKey};
pub use network::{Endpoint, EndpointError, Method, MethodError, Network};
pub use plc::{
    History, MAX_LOG_BYTES, Operation, PlcError, PlcProblem, PlcState, RotationKey, VerifySignature,
};
