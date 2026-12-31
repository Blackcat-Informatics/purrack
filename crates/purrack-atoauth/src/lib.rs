// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod binding;
mod client;
mod json;
mod metadata;
mod pkce;
mod url;
mod value;

pub use binding::{BindingError, check_issuer_binding};
pub use client::{ApplicationType, ClientAuthentication, ClientError, ClientId, ClientMetadata};
pub use json::{JsonError, MAX_METADATA_BYTES};
pub use metadata::{
    AuthorizationServer, Endpoints, IssuerError, authorization_server_document, check_issuer,
    protected_resource_document,
};
pub use pkce::{CodeChallenge, CodeVerifier, PkceError};
pub use value::{Origin, Path, Scopes, ValueError};
