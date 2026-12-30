// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use purrack_acl::acp::AcrDocument;
use purrack_acl::wac::AclDocument;

/// The access control document of a resource, in the language its server states.
#[derive(Clone, Debug)]
pub struct AccessControl {
    url: String,
    document: AccessDocument,
}

/// The document, parsed by the access control language that its server uses.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum AccessDocument {
    /// Web Access Control, which states no type for the document.
    Wac(AclDocument),
    /// Access Control Policy, which states the type `acp:AccessControlResource`.
    Acp(AcrDocument),
}

impl AccessControl {
    /// The URL that answered with the document. Its relative references resolve
    /// against this URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The document.
    #[must_use]
    pub const fn document(&self) -> &AccessDocument {
        &self.document
    }

    pub(crate) const fn new(url: String, document: AccessDocument) -> Self {
        Self { url, document }
    }
}
