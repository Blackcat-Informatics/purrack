// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records of a repository as RDF, in the terms of the caller.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use purrack_atproto::{Cid, Data, Object};
use purrdf_gts::v2::{FoldError, Line, RdfFold, Term, TermId, TypedValue};
use purrdf_iri::percent;

use crate::commit::Commit;
use crate::repository::{Repository, RepositoryError};
use crate::view::RecordView;

const STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// The IRIs that a projection uses. This crate defines none of its own.
///
/// Every IRI is absolute. The predicates differ from each other, and so do the three
/// kinds, because a reader could not tell two equal ones apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vocabulary<'a> {
    /// The start of the IRI of every node. It ends in a slash and has no fragment.
    pub base: &'a str,
    /// From a commit to the DID of its account, as text.
    pub account: &'a str,
    /// From a commit to its revision, as text.
    pub revision: &'a str,
    /// From a commit to the root of its tree.
    pub tree_root: &'a str,
    /// From a commit to each record in the dataset.
    pub record: &'a str,
    /// From a record to its AT URI, as text.
    pub uri: &'a str,
    /// From a record to its path, as text.
    pub path: &'a str,
    /// From a record to its content version.
    pub content: &'a str,
    /// From an object or an array to each of its fields or items.
    pub member: &'a str,
    /// From a field to its name, as text.
    pub name: &'a str,
    /// From an item to its place in the array, from zero.
    pub index: &'a str,
    /// From a field or an item to its text, integer, boolean or bytes.
    pub value: &'a str,
    /// From a field or an item to the content that its CID link names.
    pub link: &'a str,
    /// From a content version, a field or an item to one of the three kinds.
    pub kind: &'a str,
    /// The kind of an object.
    pub object: &'a str,
    /// The kind of an array.
    pub array: &'a str,
    /// The kind of an explicit null.
    pub null: &'a str,
}

/// Why a repository has no projection.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProjectionError {
    /// The records cannot be read.
    Repository(RepositoryError),
    /// The entry of this name in the [`Vocabulary`] is no absolute IRI, repeats
    /// another entry, or is a base that the names of the nodes cannot follow.
    Vocabulary(&'static str),
    /// The dataset refused a term or a line.
    Dataset(FoldError),
    /// The labels give no decision, so no record can be shown or hidden.
    Labels(LabelError),
}

impl fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Repository(_) => f.write_str("the records cannot be read"),
            Self::Vocabulary(name) => write!(f, "the vocabulary has no usable IRI for \"{name}\""),
            Self::Dataset(_) => f.write_str("the dataset refused a term or a line"),
            Self::Labels(_) => f.write_str("the labels give no decision"),
        }
    }
}

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tie => f.write_str("two current labels of one subject and value tie"),
        }
    }
}

impl core::error::Error for LabelError {}

impl core::error::Error for ProjectionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Repository(error) => Some(error),
            Self::Vocabulary(_) => None,
            Self::Dataset(error) => Some(error),
            Self::Labels(error) => Some(error),
        }
    }
}

impl From<RepositoryError> for ProjectionError {
    fn from(error: RepositoryError) -> Self {
        Self::Repository(error)
    }
}

impl From<FoldError> for ProjectionError {
    fn from(error: FoldError) -> Self {
        Self::Dataset(error)
    }
}

impl Vocabulary<'_> {
    fn check(&self) -> Result<(), ProjectionError> {
        let absolute = |iri| purrdf_iri::parse(iri).is_ok_and(|iri| iri.has_scheme());
        // The sample refuses a base that would make the DID of a record its host.
        let sample = format!("{}did:web:cat.test/", self.base);
        if !self.base.ends_with('/') || self.base.contains('#') || !absolute(&sample) {
            return Err(ProjectionError::Vocabulary("base"));
        }
        let predicates = [
            ("account", self.account),
            ("revision", self.revision),
            ("tree_root", self.tree_root),
            ("record", self.record),
            ("uri", self.uri),
            ("path", self.path),
            ("content", self.content),
            ("member", self.member),
            ("name", self.name),
            ("index", self.index),
            ("value", self.value),
            ("link", self.link),
            ("kind", self.kind),
        ];
        let kinds = [
            ("object", self.object),
            ("array", self.array),
            ("null", self.null),
        ];
        for entries in [&predicates[..], &kinds] {
            for (at, (name, iri)) in entries.iter().enumerate() {
                let repeats = entries.iter().take(at).any(|(_, other)| other == iri);
                if repeats || !absolute(iri) {
                    return Err(ProjectionError::Vocabulary(name));
                }
            }
        }
        Ok(())
    }
}

impl Repository {
    /// The records of this repository as an RDF dataset, in the terms of `vocabulary`.
    ///
    /// This is [`project_selected`](Self::project_selected) with every record, so the
    /// caller decides who may read the whole.
    ///
    /// # Errors
    /// As [`project_selected`](Self::project_selected).
    pub fn project(&self, vocabulary: &Vocabulary<'_>) -> Result<RdfFold, ProjectionError> {
        self.project_selected(vocabulary, |_| true)
    }

    /// The records that the labels leave visible at `observed`, as an RDF dataset.
    ///
    /// The labels decide with [`hidden_by_labels`]. A record whose path a current label
    /// hides is left out, and every other record is in the dataset, as it is for
    /// [`project`](Self::project). The caller keeps every token, so the history stays.
    ///
    /// A current label of any value hides its record, so the caller passes only the
    /// labels that are to hide. A label names a path and no content version, so it hides
    /// each version at that path. A subject that is no path of a record hides nothing.
    ///
    /// # Errors
    /// [`ProjectionError::Labels`] if two current tokens tie, and otherwise as
    /// [`project_selected`](Self::project_selected).
    pub fn project_visible(
        &self,
        vocabulary: &Vocabulary<'_>,
        labels: &[LabelToken<'_>],
        observed: i64,
    ) -> Result<RdfFold, ProjectionError> {
        let hidden = hidden_by_labels(labels, observed).map_err(ProjectionError::Labels)?;
        self.project_selected(vocabulary, |view| !hidden.contains(view.path.as_str()))
    }

    /// The records that `audience` accepts as an RDF dataset, in the terms of `vocabulary`.
    ///
    /// The projection is structural: every field of an accepted record is in it, unknown
    /// ones too, and no field has a meaning. The record can be built again from its lines.
    ///
    /// - The base and a CID name a commit, a tree root or a content version. The base,
    ///   the DID and the path name a record, with each `%` of the DID as `%25`. A record
    ///   stays the same node when its content changes, and equal contents are one node.
    /// - The fields and items of a content version have numbers in document order, from
    ///   one, as the fragment of its IRI. A number has no meaning of its own.
    /// - An item has its index, so order and repeats stay. The fields of an object are a
    ///   set, because their names alone set their order.
    /// - A null has a kind, and an absent field has no node. Bytes are `xsd:hexBinary`.
    /// - An AT URI is text, because it is no IRI.
    ///
    /// The lines stand in the default graph, and there are no blank nodes.
    ///
    /// The dataset adds no name of a refused record, but an accepted record can link to one
    /// or name it in its text. It does not declare that any record is left out. It is not a
    /// private view: it holds the root of the whole tree, which depends on the path and
    /// content identifier of every record. A reader that holds the dataset can rebuild that
    /// root for the records it has and compare it with the root. So the reader can tell that
    /// a record is missing, and can confirm a guess of a missing record's content.
    ///
    /// The dataset is derived data: the blocks stay the authority, and it proves neither
    /// the signature nor that it is complete. The records and the commit are those of
    /// [`records`](Self::records), with the limits that it states.
    ///
    /// # Errors
    /// [`ProjectionError`] if the vocabulary is not usable, if any record cannot be read,
    /// also one that `audience` would refuse, or if the dataset cannot grow.
    pub fn project_selected(
        &self,
        vocabulary: &Vocabulary<'_>,
        audience: impl Fn(&RecordView) -> bool,
    ) -> Result<RdfFold, ProjectionError> {
        vocabulary.check()?;
        let views = self.records()?.into_iter().filter(audience);
        project_views(&self.commit, vocabulary, views)
    }
}

/// The dataset of `commit` and of these records of it.
pub(crate) fn project_views(
    commit: &Commit,
    vocabulary: &Vocabulary<'_>,
    views: impl Iterator<Item = RecordView>,
) -> Result<RdfFold, ProjectionError> {
    vocabulary.check()?;
    let mut out = Projection {
        fold: RdfFold::default(),
        vocabulary,
        contents: BTreeSet::new(),
    };
    let content = commit.content();
    let node = out.cid(commit.cid())?;
    out.text(node, vocabulary.account, content.did.as_str())?;
    out.text(node, vocabulary.revision, &content.rev.to_string())?;
    let root = out.cid(&content.data)?;
    out.line(node, vocabulary.tree_root, root)?;
    for view in views {
        out.record(node, content.did.as_str(), &view)?;
    }
    Ok(out.fold)
}

struct Projection<'a> {
    fold: RdfFold,
    /// The content versions whose lines are in the dataset.
    contents: BTreeSet<Cid>,
    vocabulary: &'a Vocabulary<'a>,
}

impl Projection<'_> {
    fn iri(&mut self, iri: &str) -> Result<TermId, FoldError> {
        self.fold.intern_term(Term::Iri(iri.into()))
    }

    fn cid(&mut self, cid: &Cid) -> Result<TermId, FoldError> {
        self.iri(&format!("{}{cid}", self.vocabulary.base))
    }

    fn line(&mut self, from: TermId, predicate: &str, to: TermId) -> Result<(), FoldError> {
        let predicate = self.iri(predicate)?;
        self.fold.add_line(Line::Quad([from, predicate, to], None))
    }

    fn text(&mut self, from: TermId, predicate: &str, text: &str) -> Result<(), FoldError> {
        let datatype = self.iri(STRING)?;
        let text = self.fold.intern_term(Term::Typed {
            lexical: text.into(),
            datatype,
        })?;
        self.line(from, predicate, text)
    }

    fn typed(
        &mut self,
        from: TermId,
        predicate: &str,
        value: TypedValue<'_>,
    ) -> Result<(), FoldError> {
        let value = self.fold.intern_literal_value(value)?;
        self.line(from, predicate, value)
    }

    fn record(&mut self, commit: TermId, did: &str, view: &RecordView) -> Result<(), FoldError> {
        let terms = self.vocabulary;
        let did = percent::encode(did, percent::PATH);
        let node = self.iri(&format!("{}{did}/{}", terms.base, view.path))?;
        self.line(commit, terms.record, node)?;
        self.text(node, terms.uri, &view.uri.to_string())?;
        self.text(node, terms.path, &view.path)?;
        let content = self.cid(&view.record)?;
        self.line(node, terms.content, content)?;
        if self.contents.insert(view.record) {
            self.object(content, &view.record, &mut 0, &view.value)?;
        }
        Ok(())
    }

    fn kind(&mut self, node: TermId, kind: &str) -> Result<(), FoldError> {
        let kind = self.iri(kind)?;
        self.line(node, self.vocabulary.kind, kind)
    }

    /// Add the next member of `parent` in `content` and give its node.
    ///
    /// A number keeps the name short. A path would repeat a long field name in the name
    /// of every value below it.
    fn member(
        &mut self,
        parent: TermId,
        content: &Cid,
        count: &mut usize,
    ) -> Result<TermId, FoldError> {
        *count += 1;
        let node = self.iri(&format!("{}{content}#{count}", self.vocabulary.base))?;
        self.line(parent, self.vocabulary.member, node)?;
        Ok(node)
    }

    fn object(
        &mut self,
        node: TermId,
        content: &Cid,
        count: &mut usize,
        object: &Object,
    ) -> Result<(), FoldError> {
        self.kind(node, self.vocabulary.object)?;
        for (name, value) in object.entries() {
            let field = self.member(node, content, count)?;
            self.text(field, self.vocabulary.name, name)?;
            self.value(field, content, count, value)?;
        }
        Ok(())
    }

    fn value(
        &mut self,
        node: TermId,
        content: &Cid,
        count: &mut usize,
        value: &Data,
    ) -> Result<(), FoldError> {
        let terms = self.vocabulary;
        match value {
            Data::Null => self.kind(node, terms.null),
            Data::Bool(value) => self.typed(node, terms.value, TypedValue::Boolean(*value)),
            Data::Integer(value) => {
                self.typed(node, terms.value, TypedValue::Integer((*value).into()))
            }
            Data::String(text) => self.text(node, terms.value, text),
            Data::Bytes(bytes) => self.typed(node, terms.value, TypedValue::Octets(bytes)),
            Data::Link(cid) => {
                let target = self.cid(cid)?;
                self.line(node, terms.link, target)
            }
            Data::Array(items) => {
                self.kind(node, terms.array)?;
                for (index, item) in (0_i64..).zip(items) {
                    let place = self.member(node, content, count)?;
                    self.typed(place, terms.index, TypedValue::Integer(index.into()))?;
                    self.value(place, content, count, item)?;
                }
                Ok(())
            }
            Data::Object(object) => self.object(node, content, count, object),
        }
    }
}

/// A label as the AT Protocol states it, with the fields that decide whether it hides a record.
///
/// The instants are Unix milliseconds, which the caller reads from the label. `subject` is the
/// path of a record of this repository, which the caller maps from the label's URI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LabelToken<'a> {
    /// The source that creates the label.
    pub source: &'a str,
    /// The path of the record that the label names.
    pub subject: &'a str,
    /// The value that the label gives the record.
    pub value: &'a str,
    /// When the label was created.
    pub created: i64,
    /// Whether the token retracts the labels of its source, subject and value.
    pub negated: bool,
    /// When the label stops being valid, if it has an expiry.
    pub expires: Option<i64>,
}

/// Why the labels give no decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelError {
    /// Two tokens of one source, subject and value have the latest creation time, so neither
    /// is current. The specification does not order them.
    Tie,
}

/// The record paths that the labels hide at `observed`.
///
/// Only the tokens created at or before `observed` are known at that instant, so the others
/// do not count. Within each group of one source, subject and value, the token with the
/// latest creation time among those is current, whatever order the tokens arrive in. A
/// current token hides its subject unless it is negated or its expiry is at or before
/// `observed`. A record is hidden while any source still hides it. The caller keeps every
/// token, so the history stays.
///
/// # Errors
/// [`LabelError::Tie`] if a group has two known tokens with the latest creation time.
pub fn hidden_by_labels<'a>(
    tokens: &[LabelToken<'a>],
    observed: i64,
) -> Result<BTreeSet<&'a str>, LabelError> {
    let mut groups: BTreeMap<(&str, &str, &str), Vec<LabelToken<'a>>> = BTreeMap::new();
    for token in tokens.iter().filter(|token| token.created <= observed) {
        groups
            .entry((token.source, token.subject, token.value))
            .or_default()
            .push(*token);
    }
    let mut hidden = BTreeSet::new();
    for group in groups.values() {
        let newest = group.iter().map(|token| token.created).max();
        let Some(newest) = newest else { continue };
        let mut current = group.iter().filter(|token| token.created == newest);
        let (Some(token), None) = (current.next(), current.next()) else {
            return Err(LabelError::Tie);
        };
        if !token.negated && token.expires.is_none_or(|expires| expires > observed) {
            hidden.insert(token.subject);
        }
    }
    Ok(hidden)
}
