// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use purrdf_rdf::RdfQuad;

use crate::graph::is_isomorphic;

/// What an observation says that the resource is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// A resource whose representation is a graph.
    Rdf,
    /// A resource whose representation is bytes.
    NonRdf,
    /// A container, with its listing.
    Container,
    /// A resource that could not be read.
    Unreadable,
    /// A resource that is gone.
    Absent,
}

/// The place of an auxiliary resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Auxiliary {
    /// The resource that it belongs to.
    pub subject: String,
    /// The link relation that names it there, such as `acl`.
    pub relation: String,
}

/// The representation that an observation holds.
#[derive(Clone, Debug)]
pub enum Content {
    /// None, for a resource that is unreadable or gone.
    None,
    /// The statements of a graph. Each stands in the default graph.
    Graph(Vec<RdfQuad>),
    /// Bytes.
    Bytes(Vec<u8>),
}

/// One retrieval of one resource.
#[derive(Clone, Debug)]
pub struct Observation {
    /// The URL of the resource.
    pub resource: String,
    /// What the resource is.
    pub kind: Kind,
    /// The time of the retrieval, in microseconds since the Unix epoch.
    pub retrieved_at: u64,
    /// The status of the refusal, if the kind is [`Kind::Unreadable`] and the server answered.
    pub status: Option<u64>,
    /// The field `Content-Type` as it was sent.
    pub media_type: Option<Vec<u8>>,
    /// The field `ETag` as it was sent.
    pub entity_tag: Option<Vec<u8>>,
    /// The field `Last-Modified`, in seconds since the Unix epoch.
    pub last_modified: Option<i64>,
    /// The container that lists the resource.
    pub parent: Option<String>,
    /// The place of the resource, if it is an auxiliary one.
    pub auxiliary: Option<Auxiliary>,
    /// The members that the container lists, in the order of their URLs.
    pub contains: Vec<String>,
    /// The representation.
    pub content: Content,
}

impl Observation {
    pub(crate) const fn new(resource: String, kind: Kind, retrieved_at: u64) -> Self {
        Self {
            resource,
            kind,
            retrieved_at,
            status: None,
            media_type: None,
            entity_tag: None,
            last_modified: None,
            parent: None,
            auxiliary: None,
            contains: Vec::new(),
            content: Content::None,
        }
    }

    /// Whether the resource is there, readable or not.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.kind != Kind::Absent
    }

    /// Whether both say the same about the resource, whatever the time of the retrieval is.
    pub(crate) fn says_the_same(&self, other: &Self) -> bool {
        self.resource == other.resource
            && self.kind == other.kind
            && self.status == other.status
            && self.media_type == other.media_type
            && self.entity_tag == other.entity_tag
            && self.last_modified == other.last_modified
            && self.parent == other.parent
            && self.auxiliary == other.auxiliary
            && self.contains == other.contains
            && match (&self.content, &other.content) {
                (Content::None, Content::None) => true,
                (Content::Bytes(one), Content::Bytes(two)) => one == two,
                (Content::Graph(one), Content::Graph(two)) => is_isomorphic(one, two),
                _ => false,
            }
    }
}
