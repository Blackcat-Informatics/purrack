// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod error;
mod event;
mod resolver;
mod xrpc;

pub use error::{HandleError, PublishError, ResolveError};
pub use event::EventOutcome;
pub use resolver::{MAX_REDIRECTS, Resolver};
pub use xrpc::{LocalAccount, XrpcError};
