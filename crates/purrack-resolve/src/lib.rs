// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod error;
mod resolver;

pub use error::{HandleError, ResolveError};
pub use resolver::{MAX_REDIRECTS, Resolver};
