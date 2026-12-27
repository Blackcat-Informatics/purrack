// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod cid;
mod data;
mod drisl;
mod error;
mod json;
pub mod lexicon;
mod radix;
mod syntax;
mod tid;

pub use cid::{Cid, Codec};
pub use data::{BlobRef, Data, Limits, Object};
pub use error::DataError;
pub use syntax::{AtIdentifier, AtUri, Did, Handle, Nsid, RecordKey, StrongRef, SyntaxError};
pub use tid::{Tid, TidAllocator, TidError};
