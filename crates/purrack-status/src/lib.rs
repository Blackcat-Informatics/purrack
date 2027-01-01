// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod error;
mod list;
mod reference;
mod token;

pub use error::StatusError;
pub use list::{Status, StatusList};
pub use reference::Reference;
pub use token::{Freshness, Head, StatusListToken, Trust};
