// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod access;
mod acl;
mod client;
mod container;
mod error;
mod login;
mod notify;
mod profile;
mod resource;
mod type_index;
mod vocab;
mod write;

pub use access::{AccessMode, WacAllow, wac_allow};
pub use acl::{AccessControl, AccessDocument, AccessTarget, AccessWriteError};
pub use client::{
    Client, DEFAULT_MAX_BODY, MAX_DOCUMENT_BODY, MAX_SMALL_BODY, MAX_WALK_REQUESTS,
    canonical as canonical_url,
};
pub use container::{Container, Member};
pub use error::ReadError;
pub use login::{LoginError, Session};
pub use profile::Profile;
pub use resource::Resource;
pub use type_index::{Location, Registration, TypeIndex};
pub use write::Written;
