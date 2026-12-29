// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use purrdf_iri::vocab::rdfs;
use purrdf_rdf::{RdfDataset, TermRef};

use crate::vocab;

/// What one document says about a WebID.
///
/// Each list holds the IRIs that the document names, in no order that has a
/// meaning. An object that is no IRI is left out. The document only claims these
/// things: [`Client::storage_of`](crate::Client::storage_of) shows whether a
/// server confirms a storage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Profile {
    /// `pim:storage`: the storages of the agent.
    pub storages: Vec<String>,
    /// `solid:oidcIssuer`: who may authenticate the agent. Trust these only from
    /// the document of the WebID itself.
    pub oidc_issuers: Vec<String>,
    /// `pim:preferencesFile`: the private preferences document.
    pub preferences_files: Vec<String>,
    /// `ldp:inbox`: where the agent takes notifications.
    pub inboxes: Vec<String>,
    /// `rdfs:seeAlso`: related documents, such as an extended profile.
    pub see_also: Vec<String>,
    /// `foaf:isPrimaryTopicOf`: documents about the agent.
    pub primary_topic_of: Vec<String>,
    /// `solid:publicTypeIndex`.
    pub public_type_indexes: Vec<String>,
    /// `solid:privateTypeIndex`, which the preferences document tends to name.
    pub private_type_indexes: Vec<String>,
}

impl Profile {
    /// Read what the default graph of `dataset` says about `webid`.
    #[must_use]
    pub fn read(dataset: &RdfDataset, webid: &str) -> Self {
        let webid = identity(webid);
        let mut profile = Self::default();
        for quad in dataset.quad_refs().filter(|quad| quad.g.is_none()) {
            let (TermRef::Iri(subject), TermRef::Iri(predicate), TermRef::Iri(object)) =
                (quad.s, quad.p, quad.o)
            else {
                continue;
            };
            if identity(subject) != webid {
                continue;
            }
            let list = match predicate {
                vocab::STORAGE => &mut profile.storages,
                vocab::OIDC_ISSUER => &mut profile.oidc_issuers,
                vocab::PREFERENCES_FILE => &mut profile.preferences_files,
                vocab::INBOX => &mut profile.inboxes,
                rdfs::SEE_ALSO => &mut profile.see_also,
                vocab::IS_PRIMARY_TOPIC_OF => &mut profile.primary_topic_of,
                vocab::PUBLIC_TYPE_INDEX => &mut profile.public_type_indexes,
                vocab::PRIVATE_TYPE_INDEX => &mut profile.private_type_indexes,
                _ => continue,
            };
            list.push(object.to_owned());
        }
        profile
    }
}

/// The spelling in which a WebID or subject is compared: the document is in the
/// spelling of the client, and the fragment is kept as written.
pub(crate) fn identity(text: &str) -> String {
    let (document, fragment) = match text.split_once('#') {
        Some((document, fragment)) => (document, Some(fragment)),
        None => (text, None),
    };
    let document = crate::client::canonical(document).unwrap_or_else(|| document.to_owned());
    match fragment {
        Some(fragment) => format!("{document}#{fragment}"),
        None => document,
    }
}
