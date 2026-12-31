// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::borrow::Cow;
use std::collections::HashMap;

use purrdf_gts::v2::{
    ContainerBlob, FoldError, Line, LiteralDirection, RdfFold, ReadLimits, Term, TermId,
    TypedValue, append_container_export,
};
use purrdf_rdf::{RdfQuad, RdfTerm, RdfTextDirection};

use crate::error::ArchiveError;
use crate::observation::{Content, Kind, Observation};

pub(crate) const VOCABULARY: &str = "https://w3id.org/gts/pf/container#";
pub(crate) const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
/// The predicate of a listing, which only a server writes.
const LDP_CONTAINS: &str = "http://www.w3.org/ns/ldp#contains";

/// What the archive says about an export as a whole.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExportFacts<'a> {
    pub(crate) export: &'a str,
    pub(crate) agent: &'a str,
    pub(crate) root: &'a str,
    pub(crate) exported_at: u64,
    pub(crate) complete: bool,
}

pub(crate) const fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Rdf => "RdfResource",
        Kind::NonRdf => "NonRdfResource",
        Kind::Container => "ContainerResource",
        Kind::Unreadable => "Unreadable",
        Kind::Absent => "Absent",
    }
}

/// Append an export that holds `observations`.
pub(crate) fn append(
    archive: &mut Vec<u8>,
    facts: ExportFacts<'_>,
    observations: &[&Observation],
) -> Result<(), ArchiveError> {
    let mut fold = Fold::default();
    let export = fold.iri(facts.export)?;
    let mut blobs = Vec::new();
    for (index, observation) in observations.iter().enumerate() {
        let node = fold.observation(index, observation, export)?;
        if let Content::Bytes(bytes) = &observation.content {
            blobs.push(ContainerBlob::inline(node, bytes, None));
        }
    }
    let class = fold.word("Export")?;
    fold.state(export, RDF_TYPE, class)?;
    let root = fold.iri(facts.root)?;
    fold.say(export, "root", root)?;
    let agent = fold.iri(facts.agent)?;
    fold.say(export, "retrievedBy", agent)?;
    let time = fold.value(time(facts.exported_at))?;
    fold.say(export, "exportedAt", time)?;
    let complete = fold.value(TypedValue::Boolean(facts.complete))?;
    fold.say(export, "complete", complete)?;
    append_container_export(archive, fold.0, export, &blobs, ReadLimits::default())
        .map(|_| ())
        .map_err(|error| ArchiveError::Write(Box::new(error)))
}

/// A time in microseconds as a value of the archive.
fn time(micros: u64) -> TypedValue<'static> {
    TypedValue::Time {
        seconds: i64::try_from(micros / 1_000_000).unwrap_or(i64::MAX),
        nanoseconds: u32::try_from(micros % 1_000_000 * 1_000).unwrap_or_default(),
    }
}

#[derive(Default)]
struct Fold(RdfFold);

impl Fold {
    fn iri(&mut self, iri: &str) -> Result<TermId, FoldError> {
        self.0.intern_term(Term::Iri(Cow::Borrowed(iri)))
    }

    /// A term of the vocabulary of the profile.
    fn word(&mut self, name: &str) -> Result<TermId, FoldError> {
        self.iri(&format!("{VOCABULARY}{name}"))
    }

    fn blank(&mut self, label: &str) -> Result<TermId, FoldError> {
        self.0.intern_term(Term::Blank {
            segment: 0,
            label: Cow::Borrowed(label.as_bytes()),
        })
    }

    fn value(&mut self, value: TypedValue<'_>) -> Result<TermId, FoldError> {
        self.0.intern_literal_value(value)
    }

    fn state(&mut self, subject: TermId, predicate: &str, object: TermId) -> Result<(), FoldError> {
        let predicate = self.iri(predicate)?;
        self.0
            .add_line(Line::Quad([subject, predicate, object], None))
    }

    fn say(&mut self, subject: TermId, property: &str, object: TermId) -> Result<(), FoldError> {
        self.state(subject, &format!("{VOCABULARY}{property}"), object)
    }

    fn observation(
        &mut self,
        index: usize,
        observation: &Observation,
        export: TermId,
    ) -> Result<TermId, FoldError> {
        let node = self.blank(&format!("o{index}"))?;
        let class = self.word("Observation")?;
        self.state(node, RDF_TYPE, class)?;
        self.say(node, "export", export)?;
        let resource = self.iri(&observation.resource)?;
        self.say(node, "resource", resource)?;
        let kind = self.word(kind_name(observation.kind))?;
        self.say(node, "kind", kind)?;
        let retrieved = self.value(time(observation.retrieved_at))?;
        self.say(node, "retrievedAt", retrieved)?;
        if let Some(status) = observation.status {
            let status = self.value(TypedValue::Unsigned(status))?;
            self.say(node, "status", status)?;
        }
        for (property, octets) in [
            ("mediaType", &observation.media_type),
            ("entityTag", &observation.entity_tag),
        ] {
            if let Some(octets) = octets {
                let octets = self.value(TypedValue::Octets(octets))?;
                self.say(node, property, octets)?;
            }
        }
        if let Some(seconds) = observation.last_modified {
            let modified = self.value(TypedValue::Time {
                seconds,
                nanoseconds: 0,
            })?;
            self.say(node, "lastModified", modified)?;
        }
        if let Some(parent) = &observation.parent {
            let parent = self.iri(parent)?;
            self.say(node, "parent", parent)?;
        }
        if let Some(auxiliary) = &observation.auxiliary {
            let subject = self.iri(&auxiliary.subject)?;
            self.say(node, "auxiliaryFor", subject)?;
            let relation = self.value(TypedValue::Octets(auxiliary.relation.as_bytes()))?;
            self.say(node, "relationType", relation)?;
        }
        for member in &observation.contains {
            let member = self.iri(member)?;
            self.say(node, "contains", member)?;
        }
        if observation.kind == Kind::Container {
            let managed = self.iri(LDP_CONTAINS)?;
            self.say(node, "managedPredicate", managed)?;
        }
        if let Content::Graph(quads) = &observation.content {
            let graph = self.blank(&format!("g{index}"))?;
            self.say(node, "graph", graph)?;
            self.graph(index, graph, quads)?;
        }
        Ok(node)
    }

    /// The statements of a resource in the graph `graph`. Its blank nodes get labels that no
    /// other graph has.
    fn graph(&mut self, index: usize, graph: TermId, quads: &[RdfQuad]) -> Result<(), FoldError> {
        if quads.is_empty() {
            return self.0.add_line(Line::EmptyGraph(graph));
        }
        let mut labels = HashMap::new();
        for quad in quads {
            let subject = self.term(index, &quad.subject, &mut labels)?;
            let predicate = self.iri(&quad.predicate)?;
            let object = self.term(index, &quad.object, &mut labels)?;
            let line = Line::Quad([subject, predicate, object], Some(graph));
            self.0.add_line(line)?;
        }
        Ok(())
    }

    fn term<'a>(
        &mut self,
        index: usize,
        term: &'a RdfTerm,
        labels: &mut HashMap<&'a str, usize>,
    ) -> Result<TermId, FoldError> {
        match term {
            RdfTerm::Iri(iri) => self.iri(iri),
            RdfTerm::BlankNode(label) => {
                let next = labels.len();
                let number = *labels.entry(label).or_insert(next);
                self.blank(&format!("g{index}.{number}"))
            }
            RdfTerm::Literal(literal) => {
                let lexical = Cow::Borrowed(literal.lexical_form.as_str());
                if let Some(language) = &literal.language {
                    let direction = literal.direction.map(|direction| match direction {
                        RdfTextDirection::Ltr => LiteralDirection::LeftToRight,
                        RdfTextDirection::Rtl => LiteralDirection::RightToLeft,
                    });
                    return self.0.intern_term(Term::Language {
                        lexical,
                        language: Cow::Borrowed(language),
                        direction,
                    });
                }
                let datatype = self.iri(literal.datatype.as_deref().unwrap_or(XSD_STRING))?;
                self.0.intern_term(Term::Typed { lexical, datatype })
            }
            RdfTerm::Triple(triple) => {
                let subject = self.term(index, &triple.subject, labels)?;
                let predicate = self.iri(&triple.predicate)?;
                let object = self.term(index, &triple.object, labels)?;
                self.0
                    .intern_term(Term::Triple([subject, predicate, object]))
            }
        }
    }
}
