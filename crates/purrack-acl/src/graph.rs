// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The statements of one document, and the checks shared by both dialects.

use std::collections::HashMap;
use std::fmt;

use purrdf_rdf::ir::{CanonicalizationControl, SearchPolicy};
use purrdf_rdf::native_codecs::{parse_dataset, serialize_dataset};
use purrdf_rdf::{
    CanonError, RdfDiagnostic, RdfQuad, RdfTerm, SerializeGraph, canonical_flat_nquads,
    flat_dataset_from_quads, flat_rdf_quads,
};

const TURTLE: &str = "text/turtle";
pub(crate) const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

/// Why a document is not read, compared or written.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Error {
    /// The bytes are not a Turtle document.
    Parse(Box<RdfDiagnostic>),
    /// The statements do not form a graph that Turtle can write.
    Write(Box<RdfDiagnostic>),
    /// A statement has a triple term, which the crate does not write.
    TripleTerm,
    /// The comparison of two graphs was refused. It says nothing about whether
    /// they are equal.
    Comparison(Box<CanonError>),
    /// A record is named by a literal or a triple term.
    Name(RdfTerm),
    /// The document already describes the record.
    NameInUse(RdfTerm),
    /// The authorization lacks an object, a mode or a subject, so it grants nothing.
    Incomplete(RdfTerm),
    /// No authorization gives an agent `acl:Control` over the root container.
    NoControl {
        /// The root container.
        root: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(cause) => write!(f, "the document is not Turtle: {cause}"),
            Self::Write(cause) => write!(f, "the graph cannot be written: {cause}"),
            Self::TripleTerm => f.write_str("a graph with a triple term is not written"),
            Self::Comparison(cause) => write!(f, "the graphs were not compared: {cause}"),
            Self::Name(name) => write!(f, "{name:?} cannot name a record"),
            Self::NameInUse(name) => write!(f, "the document already describes {name:?}"),
            Self::Incomplete(name) => write!(
                f,
                "the authorization {name:?} needs an object, a mode and a subject"
            ),
            Self::NoControl { root } => {
                write!(f, "no authorization gives an agent acl:Control over {root}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Parse(cause) | Self::Write(cause) => Some(cause.as_ref()),
            Self::Comparison(cause) => Some(cause.as_ref()),
            _ => None,
        }
    }
}

/// The statements of one document.
///
/// Every statement is kept, including those that neither dialect defines, so a
/// document that is read and written again keeps its meaning.
#[derive(Clone, Debug, Default)]
pub struct Graph {
    quads: Vec<RdfQuad>,
}

impl Graph {
    /// Reads a Turtle document. `base` is the URL it was read from.
    ///
    /// # Errors
    ///
    /// [`Error::Parse`] if the bytes are not Turtle.
    pub fn from_turtle(bytes: &[u8], base: &str) -> Result<Self, Error> {
        let dataset = parse_dataset(bytes, TURTLE, Some(base))
            .map_err(|cause| Error::Parse(Box::new(cause)))?;
        Ok(Self {
            quads: flat_rdf_quads(&dataset).collect(),
        })
    }

    /// Writes the statements as Turtle with absolute IRIs. Callers of the crate write through
    /// a document type, so the check of a WAC root document cannot be skipped by accident.
    ///
    /// # Errors
    ///
    /// [`Error::TripleTerm`] if a statement has a triple term, and [`Error::Write`] if a term
    /// is not valid in RDF.
    pub(crate) fn to_turtle(&self) -> Result<Vec<u8>, Error> {
        let is_triple = |term: &RdfTerm| matches!(term, RdfTerm::Triple(_));
        let mut quads = self.quads.iter();
        if quads.any(|quad| is_triple(&quad.subject) || is_triple(&quad.object)) {
            return Err(Error::TripleTerm);
        }
        flat_dataset_from_quads(&self.quads)
            .and_then(|dataset| serialize_dataset(&*dataset, TURTLE, SerializeGraph::DefaultGraph))
            .map_err(|cause| Error::Write(Box::new(cause)))
    }

    /// Whether two graphs are isomorphic: equal apart from the labels of blank nodes.
    ///
    /// `search_limit` bounds the search for each graph. Only a graph whose blank
    /// nodes cannot be told apart by their statements needs a search, and no limit
    /// refuses any other graph.
    ///
    /// # Errors
    ///
    /// [`Error::Comparison`] if the search reached the limit or was refused, which
    /// is not a statement that the graphs differ. [`Error::Write`] if a graph is
    /// not valid RDF.
    pub fn is_isomorphic(&self, other: &Self, search_limit: u64) -> Result<bool, Error> {
        Ok(self.canonical(search_limit)? == other.canonical(search_limit)?)
    }

    fn canonical(&self, search_limit: u64) -> Result<String, Error> {
        let dataset =
            flat_dataset_from_quads(&self.quads).map_err(|cause| Error::Write(Box::new(cause)))?;
        let mut control = CanonicalizationControl::new(SearchPolicy::Finite(search_limit), None);
        canonical_flat_nquads(&dataset, &mut control)
            .map(|document| document.nquads().to_owned())
            .map_err(|cause| Error::Comparison(Box::new(cause)))
    }

    /// Adds the statements of a new record.
    pub(crate) fn describe<'a>(
        &mut self,
        name: &RdfTerm,
        class: &str,
        properties: impl IntoIterator<Item = (&'a str, RdfTerm)>,
    ) -> Result<(), Error> {
        if !matches!(name, RdfTerm::Iri(_) | RdfTerm::BlankNode(_)) {
            return Err(Error::Name(name.clone()));
        }
        if self.quads.iter().any(|quad| quad.subject == *name) {
            return Err(Error::NameInUse(name.clone()));
        }
        self.quads
            .push(RdfQuad::new(name.clone(), RDF_TYPE, RdfTerm::iri(class)));
        for (predicate, object) in properties {
            self.quads
                .push(RdfQuad::new(name.clone(), predicate, object));
        }
        Ok(())
    }

    pub(crate) fn contains(&self, subject: &str, predicate: &str, object: &str) -> bool {
        self.quads.iter().any(|quad| {
            quad.predicate == predicate
                && is_iri(&quad.subject, subject)
                && is_iri(&quad.object, object)
        })
    }

    pub(crate) fn index(&self) -> Index<'_> {
        let mut index = Index {
            order: Vec::new(),
            records: HashMap::new(),
        };
        for quad in &self.quads {
            let record = index.records.entry(&quad.subject).or_default();
            if record.is_empty() {
                index.order.push(&quad.subject);
            }
            record.push((&quad.predicate, &quad.object));
        }
        index
    }
}

/// The statements by subject, in the order of the graph.
#[derive(Debug)]
pub(crate) struct Index<'a> {
    pub(crate) order: Vec<&'a RdfTerm>,
    records: HashMap<&'a RdfTerm, Vec<(&'a str, &'a RdfTerm)>>,
}

impl<'a> Index<'a> {
    pub(crate) fn record(&self, name: &RdfTerm) -> &[(&'a str, &'a RdfTerm)] {
        self.records.get(name).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn has(&self, name: &RdfTerm, predicate: &str, object: &str) -> bool {
        self.record(name)
            .iter()
            .any(|(p, o)| *p == predicate && is_iri(o, object))
    }

    pub(crate) fn terms(&self, name: &RdfTerm, predicate: &str) -> Vec<RdfTerm> {
        self.record(name)
            .iter()
            .filter(|(p, _)| *p == predicate)
            .map(|(_, o)| (*o).clone())
            .collect()
    }

    pub(crate) fn iris(&self, name: &RdfTerm, predicate: &str) -> Vec<String> {
        self.record(name)
            .iter()
            .filter(|(p, _)| *p == predicate)
            .filter_map(|(_, o)| match o {
                RdfTerm::Iri(iri) => Some(iri.clone()),
                _ => None,
            })
            .collect()
    }
}

pub(crate) fn is_iri(term: &RdfTerm, iri: &str) -> bool {
    matches!(term, RdfTerm::Iri(value) if value == iri)
}
