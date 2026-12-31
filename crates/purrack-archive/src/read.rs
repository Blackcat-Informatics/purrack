// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::collections::{BTreeMap, HashMap};

use purrdf_gts::v2::{
    FileEnd, Header, Item, Line, LiteralDirection, LiteralValue, Profile, RdfFold, RdfGraph,
    ReadGraph, ReadLimits, Referent, ResolvedLeaf, Term, TermId, Visibility, read_with_limits,
};
use purrdf_rdf::{RdfLiteral, RdfQuad, RdfTerm, RdfTextDirection};

use crate::error::ArchiveError;
use crate::fold::{RDF_TYPE, VOCABULARY, kind_name};
use crate::observation::{Auxiliary, Content, Kind, Observation};

/// The latest state of a container archive.
///
/// The archive also holds the earlier states of each resource, which this does not give.
#[derive(Clone, Debug)]
pub struct Archive {
    root: String,
    exports: Vec<String>,
    current: BTreeMap<String, Observation>,
}

impl Archive {
    /// Read an archive of one root container, and check it by the container profile.
    ///
    /// # Errors
    /// [`ArchiveError::Read`] if the bytes are not a GTS file, [`ArchiveError::NotArchive`] if
    /// the file does not declare the profile, [`ArchiveError::Incomplete`] if a
    /// part of it is damaged, left out or not committed, [`ArchiveError::Profile`] if a check of
    /// the profile fails, and [`ArchiveError::Unsupported`] if it holds content that no export
    /// of this crate writes.
    pub fn read(bytes: &[u8]) -> Result<Self, ArchiveError> {
        let opener = Item::first(bytes).ok().flatten();
        let header = opener.and_then(|item| Header::decode(item).ok());
        let profile = header.and_then(Header::profile);
        if profile.is_none_or(|profile| profile.get() != Profile::Container as u64) {
            return Err(ArchiveError::NotArchive);
        }
        let file = read_with_limits(bytes, ReadLimits::default())
            .map_err(|error| ArchiveError::Read(Box::new(error)))?;
        let ReadGraph::Second(file) = file else {
            return Err(ArchiveError::NotArchive);
        };
        if let Some(violation) = file.profile_violations.first() {
            return Err(ArchiveError::Profile(*violation));
        }
        let mut segments = file.segment_durability.iter();
        if !matches!(
            file.end,
            FileEnd::AtValidCommit | FileEnd::AtAuthenticatedCommit
        ) || file.left_out != 0
            || !file.skipped_segments.is_empty()
            || !file.references.missing.is_empty()
            || !matches!(file.visibility, Visibility::Complete { .. })
            || segments.any(|segment| segment.uncommitted_tail.is_some())
        {
            return Err(ArchiveError::Incomplete);
        }
        Records::new(&file).archive()
    }

    /// The URL of the root container.
    #[must_use]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// The names of the exports, the first one first.
    #[must_use]
    pub fn exports(&self) -> &[String] {
        &self.exports
    }

    /// The latest observation of each resource, in the order of their URLs. One of
    /// [`Kind::Absent`] stands for a resource that is gone.
    pub fn observations(&self) -> impl Iterator<Item = &Observation> {
        self.current.values()
    }

    /// The latest observation of a resource, if the archive has one.
    #[must_use]
    pub fn observation(&self, resource: &str) -> Option<&Observation> {
        self.current.get(resource)
    }
}

/// The statements of an archive by their subject and by their graph.
struct Records<'a> {
    fold: &'a RdfFold,
    subjects: HashMap<TermId, Vec<(&'a str, TermId)>>,
    order: Vec<TermId>,
    graphs: HashMap<TermId, Vec<[TermId; 3]>>,
    values: HashMap<TermId, &'a LiteralValue>,
    blobs: HashMap<TermId, &'a [u8]>,
}

impl<'a> Records<'a> {
    fn new(file: &'a RdfGraph<'_>) -> Self {
        let fold = &file.rdf;
        let mut subjects: HashMap<TermId, Vec<(&str, TermId)>> = HashMap::new();
        let mut order = Vec::new();
        let mut graphs: HashMap<TermId, Vec<[TermId; 3]>> = HashMap::new();
        for line in fold.lines() {
            match line {
                Line::Quad([subject, predicate, object], None) => {
                    if let Some(Term::Iri(predicate)) = fold.term(predicate) {
                        let record = subjects.entry(subject).or_insert_with(|| {
                            order.push(subject);
                            Vec::new()
                        });
                        record.push((predicate, object));
                    }
                }
                Line::Quad(terms, Some(graph)) => graphs.entry(graph).or_default().push(terms),
                _ => {}
            }
        }
        let bytes: HashMap<_, _> = file
            .blobs
            .iter()
            .map(|b| (b.name.digest, &*b.bytes))
            .collect();
        let bindings = file.references.bindings.iter();
        let blobs = bindings.filter_map(|binding| match (&binding.term, &binding.referent) {
            (ResolvedLeaf::Named(term), Referent::Blob(digest)) => {
                bytes.get(digest).map(|bytes| (*term, *bytes))
            }
            _ => None,
        });
        Self {
            fold,
            subjects,
            order,
            graphs,
            values: fold
                .values()
                .iter()
                .map(|(id, value)| (*id, value))
                .collect(),
            blobs: blobs.collect(),
        }
    }

    fn objects(&self, subject: TermId, property: &str) -> impl Iterator<Item = TermId> {
        let record = self.subjects.get(&subject).map_or(&[][..], Vec::as_slice);
        record
            .iter()
            .filter(move |(predicate, _)| {
                predicate.strip_prefix(VOCABULARY) == Some(property) || *predicate == property
            })
            .map(|(_, object)| *object)
    }

    fn iri(&self, term: TermId) -> Option<&'a str> {
        match self.fold.term(term) {
            Some(Term::Iri(iri)) => Some(iri),
            _ => None,
        }
    }

    fn one_iri(&self, subject: TermId, property: &str) -> Option<&'a str> {
        self.objects(subject, property).find_map(|id| self.iri(id))
    }

    fn one_value(&self, subject: TermId, property: &str) -> Option<&'a LiteralValue> {
        let mut objects = self.objects(subject, property);
        objects.find_map(|id| self.values.get(&id).copied())
    }

    fn octets(&self, subject: TermId, property: &str) -> Option<Vec<u8>> {
        match self.one_value(subject, property) {
            Some(LiteralValue::Octets(bytes)) => Some(bytes.clone()),
            _ => None,
        }
    }

    fn time(&self, subject: TermId, property: &str) -> Option<(i64, u32)> {
        match self.one_value(subject, property) {
            Some(LiteralValue::Time(seconds, nanoseconds)) => Some((*seconds, *nanoseconds)),
            _ => None,
        }
    }

    /// The terms of a class, in the order of the file.
    fn of_class(&self, class: &'static str) -> impl Iterator<Item = TermId> {
        self.order.iter().copied().filter(move |subject| {
            self.objects(*subject, RDF_TYPE)
                .any(|id| self.iri(id).and_then(|iri| iri.strip_prefix(VOCABULARY)) == Some(class))
        })
    }

    /// The archive. The checks of the profile passed, so there is an export, the exports are one
    /// chain, and each observation has its mandatory properties.
    fn archive(&self) -> Result<Archive, ArchiveError> {
        let mut next: HashMap<Option<&str>, TermId> = HashMap::new();
        for export in self.of_class("Export") {
            next.insert(self.one_iri(export, "previousExport"), export);
        }
        let mut places = HashMap::new();
        let mut exports = Vec::new();
        let mut root = None;
        let mut previous = None;
        while let Some(export) = next.remove(&previous) {
            places.insert(export, exports.len());
            previous = self.iri(export);
            exports.push(previous.ok_or(ArchiveError::NotArchive)?.to_owned());
            root = self.one_iri(export, "root");
        }
        let mut current: BTreeMap<String, (usize, Observation)> = BTreeMap::new();
        for node in self.of_class("Observation") {
            let export = self.objects(node, "export").next();
            let place = export.and_then(|export| places.get(&export).copied());
            let place = place.ok_or(ArchiveError::NotArchive)?;
            let observation = self.observation(node).ok_or(ArchiveError::Unsupported)?;
            match current.get(&observation.resource) {
                Some((newer, _)) if *newer > place => {}
                _ => {
                    current.insert(observation.resource.clone(), (place, observation));
                }
            }
        }
        let current = current.into_iter();
        Ok(Archive {
            root: root.ok_or(ArchiveError::NotArchive)?.to_owned(),
            exports,
            current: current.map(|(url, (_, found))| (url, found)).collect(),
        })
    }

    /// An observation, or `None` if its content is not one that an [`Observation`] holds.
    fn observation(&self, node: TermId) -> Option<Observation> {
        let name = self.one_iri(node, "kind")?.strip_prefix(VOCABULARY)?;
        let kinds = [
            Kind::Rdf,
            Kind::NonRdf,
            Kind::Container,
            Kind::Unreadable,
            Kind::Absent,
        ];
        let kind = kinds.into_iter().find(|kind| kind_name(*kind) == name)?;
        let (seconds, nanoseconds) = self.time(node, "retrievedAt")?;
        let seconds = u64::try_from(seconds).unwrap_or_default();
        let retrieved_at = seconds
            .saturating_mul(1_000_000)
            .saturating_add(u64::from(nanoseconds / 1_000));
        let resource = self.one_iri(node, "resource")?.to_owned();
        let mut contains: Vec<String> = self
            .objects(node, "contains")
            .filter_map(|id| self.iri(id).map(str::to_owned))
            .collect();
        contains.sort_unstable();
        let auxiliary = self.one_iri(node, "auxiliaryFor").map(|subject| {
            let relation = self.octets(node, "relationType").unwrap_or_default();
            Auxiliary {
                subject: subject.to_owned(),
                relation: String::from_utf8_lossy(&relation).into_owned(),
            }
        });
        let content = match (self.objects(node, "graph").next(), self.blobs.get(&node)) {
            (Some(graph), _) => Content::Graph(self.graph(graph)?),
            (None, Some(bytes)) => Content::Bytes((*bytes).to_owned()),
            // The bytes of an external blob are not in the file.
            (None, None) if kind == Kind::NonRdf => return None,
            (None, None) => Content::None,
        };
        Some(Observation {
            status: match self.one_value(node, "status") {
                Some(LiteralValue::Unsigned(status)) => Some(*status),
                _ => None,
            },
            media_type: self.octets(node, "mediaType"),
            entity_tag: self.octets(node, "entityTag"),
            last_modified: self.time(node, "lastModified").map(|(seconds, _)| seconds),
            parent: self.one_iri(node, "parent").map(str::to_owned),
            auxiliary,
            contains,
            content,
            ..Observation::new(resource, kind, retrieved_at)
        })
    }

    fn graph(&self, graph: TermId) -> Option<Vec<RdfQuad>> {
        let lines = self.graphs.get(&graph).map_or(&[][..], Vec::as_slice);
        let quads = lines.iter().map(|[subject, predicate, object]| {
            let predicate = self.iri(*predicate)?;
            Some(RdfQuad::new(
                self.term(*subject)?,
                predicate,
                self.term(*object)?,
            ))
        });
        quads.collect()
    }

    /// A term of the graph of a resource, or `None` for a triple term, which no export of this
    /// crate writes.
    fn term(&self, id: TermId) -> Option<RdfTerm> {
        Some(match self.fold.term(id)? {
            Term::Iri(iri) => RdfTerm::iri(&**iri),
            Term::Blank { .. } => RdfTerm::blank_node(format!("b{}", id.index())),
            Term::Typed { lexical, datatype } => RdfTerm::literal(RdfLiteral {
                lexical_form: lexical.as_ref().to_owned(),
                datatype: Some(self.iri(*datatype)?.to_owned()),
                language: None,
                direction: None,
            }),
            Term::Language {
                lexical,
                language,
                direction,
            } => RdfTerm::literal(RdfLiteral {
                lexical_form: lexical.as_ref().to_owned(),
                datatype: None,
                language: Some(language.as_ref().to_owned()),
                direction: direction.map(|direction| match direction {
                    LiteralDirection::LeftToRight => RdfTextDirection::Ltr,
                    LiteralDirection::RightToLeft => RdfTextDirection::Rtl,
                }),
            }),
            _ => return None,
        })
    }
}
