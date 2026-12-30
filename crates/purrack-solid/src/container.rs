// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::collections::BTreeMap;

use purrdf_rdf::{RdfDataset, TermRef};
use purrdf_xsd::temporal::{DateTime, parse_datetime};

use crate::vocab;

/// A listing of a container.
#[derive(Clone, Debug)]
pub struct Container {
    /// The URL of the container.
    pub url: String,
    /// The resources directly in the container, in the order of their URLs.
    pub members: Vec<Member>,
    /// Resources that the listing names as contained and whose URLs do not lie
    /// directly below that of the container. Solid permits none.
    /// They are in the spelling of the client, as the members are.
    pub misplaced: Vec<String>,
}

/// A resource in a container.
#[derive(Clone, Debug)]
pub struct Member {
    /// The URL of the resource.
    pub url: String,
    /// `stat:size`: the bytes of the resource, if the listing gives a valid number.
    pub size: Option<u64>,
    /// `dcterms:modified`: the last change, if the listing gives a valid time.
    pub modified: Option<DateTime>,
}

impl Member {
    /// Whether the resource is itself a container, which the slash at the end
    /// of its URL decides.
    #[must_use]
    pub fn is_container(&self) -> bool {
        self.url.ends_with('/')
    }
}

impl Container {
    /// Read the listing of the container `url` from the default graph of `dataset`.
    ///
    /// The subject and the members are compared in the spelling of the client,
    /// so a server may write its URLs in another spelling. The subject of the
    /// listing is the URL with or without its query, since a relative reference
    /// `<>` resolves to the URL with it. The result names the URL without the query.
    #[must_use]
    pub fn read(dataset: &RdfDataset, url: &str) -> Self {
        let bare = url.split_once('?').map_or(url, |(bare, _)| bare);
        let (key, bare_key) = (spelled(url), spelled(bare));
        let is_container = |subject: &str| {
            let subject = spelled(subject);
            subject == key || subject == bare_key
        };
        let quads = || dataset.quad_refs().filter(|quad| quad.g.is_none());
        let mut members: BTreeMap<String, (Option<u64>, Option<DateTime>)> = BTreeMap::new();
        let mut misplaced = Vec::new();
        for quad in quads() {
            if let (TermRef::Iri(subject), TermRef::Iri(predicate), TermRef::Iri(member)) =
                (quad.s, quad.p, quad.o)
                && is_container(subject)
                && predicate == vocab::CONTAINS
            {
                let member = spelled(member);
                if is_directly_below(&member, &bare_key) {
                    members.insert(member, (None, None));
                } else {
                    misplaced.push(member);
                }
            }
        }
        for quad in quads() {
            if let (TermRef::Iri(subject), TermRef::Iri(predicate)) = (quad.s, quad.p)
                && let TermRef::Literal { lexical, .. } = quad.o
                && let Some((size, modified)) = members.get_mut(&spelled(subject))
            {
                match predicate {
                    vocab::SIZE if size.is_none() => *size = lexical.parse().ok(),
                    vocab::MODIFIED if modified.is_none() => {
                        *modified = parse_datetime(lexical).ok();
                    }
                    _ => {}
                }
            }
        }
        let members = members.into_iter().map(|(url, (size, modified))| Member {
            url,
            size,
            modified,
        });
        Self {
            url: bare_key,
            members: members.collect(),
            misplaced,
        }
    }
}

/// The spelling in which the client compares a URL. A fragment is part of the
/// name of a resource in RDF, so it is kept.
fn spelled(text: &str) -> String {
    crate::profile::identity(text)
}

fn is_directly_below(member: &str, container: &str) -> bool {
    member.strip_prefix(container).is_some_and(|rest| {
        let name = rest.strip_suffix('/').unwrap_or(rest);
        // An HTTP client reads the escaped dots of a path as dots.
        let dots = name.to_ascii_lowercase().replace("%2e", ".");
        !name.is_empty() && !matches!(dots.as_str(), "." | "..") && !name.contains(['/', '?', '#'])
    })
}
