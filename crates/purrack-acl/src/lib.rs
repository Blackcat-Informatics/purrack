// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Solid access control documents.
//!
//! [`wac`] covers Web Access Control and [`acp`] covers Access Control Policy.
//! Both read and write a [`Graph`], and both evaluate a request locally. A local
//! result explains what a document says. The server alone decides access.
//! The crate performs no exchange: a caller supplies each document.

pub mod acp;
mod graph;
pub mod wac;

pub use graph::{Error, Graph};
pub use purrdf_rdf::RdfTerm;

/// The type that an ACP server states for an access control resource.
pub const ACP_RESOURCE_TYPE: &str = "http://www.w3.org/ns/solid/acp#AccessControlResource";

/// Which of the two access control languages a server uses for a resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// Web Access Control.
    Wac,
    /// Access Control Policy.
    Acp,
}

impl Dialect {
    /// Reads the dialect from the `Link` targets with `rel="type"` in the response
    /// for the access control document itself, not for the resource it controls.
    ///
    /// The result is [`Dialect::Acp`] if one target is [`ACP_RESOURCE_TYPE`], and
    /// [`Dialect::Wac`] otherwise, because WAC states no type.
    #[must_use]
    pub fn detect<'a>(type_links: impl IntoIterator<Item = &'a str>) -> Self {
        if type_links.into_iter().any(|link| link == ACP_RESOURCE_TYPE) {
            Self::Acp
        } else {
            Self::Wac
        }
    }
}
