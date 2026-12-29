// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The records of a repository as RDF, in the terms of the caller.

use core::fmt;

use purrack_atproto::{Cid, Data, Object};
use purrdf_gts::v2::{FoldError, Line, RdfFold, Term, TermId, TypedValue};
use purrdf_iri::json_pointer::push_token;
use purrdf_iri::percent;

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
    /// From a commit to each record that it reaches.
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
    /// another entry, or is a base without a slash at its end or with a fragment.
    Vocabulary(&'static str),
    /// The dataset refused a term or a line.
    Dataset(FoldError),
}

impl fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Repository(_) => f.write_str("the records cannot be read"),
            Self::Vocabulary(name) => write!(f, "the vocabulary has no usable IRI for \"{name}\""),
            Self::Dataset(_) => f.write_str("the dataset refused a term or a line"),
        }
    }
}

impl core::error::Error for ProjectionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Repository(error) => Some(error),
            Self::Vocabulary(_) => None,
            Self::Dataset(error) => Some(error),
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
        if !absolute(self.base) || !self.base.ends_with('/') || self.base.contains('#') {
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
    /// The projection is structural: every field of every record is in it, unknown ones
    /// too, and no field has a meaning. A record can be built again from its lines.
    ///
    /// - The base and a CID name a commit, a tree root or a content version. The base,
    ///   the DID and the path name a record. A record thus stays the same node when its
    ///   content changes, and equal contents are one node.
    /// - The IRI of a content version and a JSON Pointer as its fragment name a field or
    ///   an item. An item has its index, so order and repeats stay. The fields of an
    ///   object are a set, because their names alone set their order.
    /// - A null has a kind, and an absent field has no node. Bytes are `xsd:hexBinary`.
    /// - An AT URI is text, because it is no IRI.
    ///
    /// The lines stand in the default graph, and there are no blank nodes. The dataset
    /// depends on the commit and the vocabulary alone. It is derived data: the blocks
    /// stay the authority, and it proves neither the signature nor that it is complete.
    /// It holds every record, so the caller decides who may read it. As with
    /// [`records`](Self::records), the signature is not checked.
    ///
    /// # Errors
    /// [`ProjectionError`] if the vocabulary is not usable, if a record cannot be read,
    /// or if the dataset cannot grow.
    pub fn project(&self, vocabulary: &Vocabulary<'_>) -> Result<RdfFold, ProjectionError> {
        self.project_selected(vocabulary, |_| true)
    }

    /// The records of this repository that `audience` selects, as RDF.
    ///
    /// The commit reaches only the selected records, so the dataset states its scope: a
    /// record outside the audience is absent from it, and the commit does not name it.
    /// Scope is judged by [`records`](Self::records) and the audience sees no other
    /// record. A record whose block is missing fails the call, and is never left out.
    ///
    /// # Errors
    /// As [`project`](Self::project).
    pub fn project_selected(
        &self,
        vocabulary: &Vocabulary<'_>,
        audience: impl Fn(&RecordView) -> bool,
    ) -> Result<RdfFold, ProjectionError> {
        vocabulary.check()?;
        let mut out = Projection {
            fold: RdfFold::default(),
            vocabulary,
        };
        let content = self.commit.content();
        let commit = out.cid(self.commit.cid())?;
        out.text(commit, vocabulary.account, content.did.as_str())?;
        out.text(commit, vocabulary.revision, &content.rev.to_string())?;
        let root = out.cid(&content.data)?;
        out.line(commit, vocabulary.tree_root, root)?;
        for view in self.records()?.into_iter().filter(|view| audience(view)) {
            out.record(commit, content.did.as_str(), &view)?;
        }
        Ok(out.fold)
    }
}

struct Projection<'a> {
    fold: RdfFold,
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
        let node = self.iri(&format!("{}{did}/{}", terms.base, view.path))?;
        self.line(commit, terms.record, node)?;
        self.text(node, terms.uri, &view.uri.to_string())?;
        self.text(node, terms.path, &view.path)?;
        let content = self.cid(&view.record)?;
        self.line(node, terms.content, content)?;
        self.object(content, &view.record, "", &view.value)
    }

    fn kind(&mut self, node: TermId, kind: &str) -> Result<(), FoldError> {
        let kind = self.iri(kind)?;
        self.line(node, self.vocabulary.kind, kind)
    }

    /// Add the member of `parent` at `pointer` and give its node.
    fn member(
        &mut self,
        parent: TermId,
        content: &Cid,
        pointer: &str,
    ) -> Result<TermId, FoldError> {
        let base = self.vocabulary.base;
        let fragment = percent::encode(pointer, percent::FRAGMENT);
        let node = self.iri(&format!("{base}{content}#{fragment}"))?;
        self.line(parent, self.vocabulary.member, node)?;
        Ok(node)
    }

    fn object(
        &mut self,
        node: TermId,
        content: &Cid,
        pointer: &str,
        object: &Object,
    ) -> Result<(), FoldError> {
        self.kind(node, self.vocabulary.object)?;
        for (name, value) in object.entries() {
            let mut pointer = pointer.to_owned();
            push_token(&mut pointer, name);
            let field = self.member(node, content, &pointer)?;
            self.text(field, self.vocabulary.name, name)?;
            self.value(field, content, &pointer, value)?;
        }
        Ok(())
    }

    fn value(
        &mut self,
        node: TermId,
        content: &Cid,
        pointer: &str,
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
                    let pointer = format!("{pointer}/{index}");
                    let place = self.member(node, content, &pointer)?;
                    self.typed(place, terms.index, TypedValue::Integer(index.into()))?;
                    self.value(place, content, &pointer, item)?;
                }
                Ok(())
            }
            Data::Object(object) => self.object(node, content, pointer, object),
        }
    }
}
