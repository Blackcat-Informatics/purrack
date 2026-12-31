// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

pub mod fetch;
pub mod header;
mod host;

pub use fetch::{Fetch, FetchError, Fetched, Fetching, Verb};
pub use host::{Clock, Entropy, TxtLookup, Unavailable, UnixTime};
