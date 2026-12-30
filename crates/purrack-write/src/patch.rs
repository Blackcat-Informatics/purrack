// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The N3 Patch that a write sends, and the checks that a patch passes before it is sent.

use core::fmt;
use std::collections::BTreeSet;

/// A term of a patch or a graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    /// An absolute or relative IRI, without its angle brackets.
    Iri(String),
    /// A literal in its N3 form, with its quotes and escapes.
    Literal(String),
    /// A blank node, without its `_:` prefix.
    Blank(String),
    /// A variable, without its `?` prefix.
    Variable(String),
    /// A triple term. RDF 1.2 allows it, and no representation of this crate can write it.
    Triple(Box<Triple>),
}

/// A triple of terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Triple {
    /// The subject.
    pub subject: Term,
    /// The predicate.
    pub predicate: Term,
    /// The object.
    pub object: Term,
}

/// The section of a patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    /// `solid:inserts`.
    Inserts,
    /// `solid:deletes`.
    Deletes,
}

impl fmt::Display for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inserts => "inserts",
            Self::Deletes => "deletes",
        })
    }
}

/// Why a patch cannot be sent. Each reason is checked before any request is built.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PatchError {
    /// A blank node in a section, which the server answers with 422.
    BlankNode {
        /// The section that holds it.
        section: Section,
        /// The label of the blank node.
        label: String,
    },
    /// A variable in a section that no condition names, which the server answers with 422.
    UnboundVariable {
        /// The name of the variable.
        name: String,
    },
    /// A prefix is bound to two namespaces, is not a name, or has a namespace that N3 cannot write.
    Prefix {
        /// The prefix name as given.
        name: String,
    },
    /// An IRI that N3 cannot write between angle brackets.
    Iri {
        /// The IRI as given.
        iri: String,
    },
    /// A triple term, which N3 Patch cannot represent without losing it.
    TripleTerm,
    /// The patch subject is a literal or a variable, which N3 Patch cannot name. The kind is
    /// `"a literal"` or `"a variable"`.
    Subject {
        /// The kind of the term that was given as the subject.
        kind: &'static str,
    },
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlankNode { section, label } => {
                write!(f, "the {section} section holds the blank node _:{label}")
            }
            Self::UnboundVariable { name } => {
                write!(
                    f,
                    "the variable ?{name} is in a section but in no condition"
                )
            }
            Self::Prefix { name } => write!(f, "the prefix {name:?} cannot be written in N3"),
            Self::Iri { iri } => write!(f, "the IRI {iri:?} cannot be written in N3"),
            Self::TripleTerm => f.write_str("a triple term cannot be written as N3 Patch"),
            Self::Subject { kind } => {
                write!(f, "the patch subject is {kind}, which N3 Patch cannot name")
            }
        }
    }
}

impl core::error::Error for PatchError {}

/// An N3 Patch with one insert-delete section, as Solid §5.3.1 describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch {
    /// The patch resource. The default is `<>`, which names the URL of the request.
    pub subject: Term,
    /// The prefixes that the N3 writes, by name and namespace. `solid` is always written.
    pub prefixes: Vec<(String, String)>,
    /// The conditions: the triples that must hold before the patch applies.
    pub conditions: Vec<Triple>,
    /// The triples to insert.
    pub inserts: Vec<Triple>,
    /// The triples to delete.
    pub deletes: Vec<Triple>,
}

impl Default for Patch {
    fn default() -> Self {
        Self {
            subject: Term::Iri(String::new()),
            prefixes: Vec::new(),
            conditions: Vec::new(),
            inserts: Vec::new(),
            deletes: Vec::new(),
        }
    }
}

const SOLID: &str = "http://www.w3.org/ns/solid/terms#";

impl Patch {
    /// Check the patch before it is sent.
    ///
    /// Each check covers the whole patch before the next one starts: triple terms, the kind
    /// of the subject, IRIs, prefixes, blank nodes in the inserts and deletes, and variables
    /// in the inserts and deletes. A triple term is thus reported before any other fault.
    ///
    /// # Errors
    /// The first [`PatchError`] in that order.
    pub fn check(&self) -> Result<(), PatchError> {
        let all = || {
            self.conditions
                .iter()
                .chain(&self.inserts)
                .chain(&self.deletes)
                .flat_map(terms)
                .chain([&self.subject])
        };
        refuse_triple_terms(all())?;
        check_subject(&self.subject)?;
        refuse_unwritable_iris(all())?;
        self.bound_prefixes()?;
        let changes = [
            (Section::Inserts, &self.inserts),
            (Section::Deletes, &self.deletes),
        ];
        for (section, triples) in changes {
            if let Some(label) = triples.iter().flat_map(blanks).next() {
                return Err(PatchError::BlankNode {
                    section,
                    label: label.to_owned(),
                });
            }
        }
        let named: BTreeSet<&str> = self.conditions.iter().flat_map(variables).collect();
        for (_, triples) in changes {
            let mut used = triples.iter().flat_map(variables);
            if let Some(name) = used.find(|name| !named.contains(name)) {
                return Err(PatchError::UnboundVariable {
                    name: name.to_owned(),
                });
            }
        }
        Ok(())
    }

    /// The prefixes that the N3 declares, `solid` first. Each name has one namespace.
    fn bound_prefixes(&self) -> Result<Vec<(&str, &str)>, PatchError> {
        let mut bound: Vec<(&str, &str)> = vec![("solid", SOLID)];
        for (name, namespace) in &self.prefixes {
            match bound.iter().find(|(known, _)| known == name) {
                Some((_, known)) if known == namespace => {}
                None if prefix_name_is_valid(name) && iri_is_writable(namespace) => {
                    bound.push((name, namespace));
                }
                _ => return Err(PatchError::Prefix { name: name.clone() }),
            }
        }
        Ok(bound)
    }

    /// Write the patch in N3, if [`check`](Self::check) passes.
    ///
    /// The output has the `@prefix` lines, one blank line, and then the patch resource with
    /// its type and one line for each non-empty section. The sections are aligned on their
    /// keywords. The text ends with the final period and no line feed. A namespace of
    /// [`prefixes`](Self::prefixes) is written as a prefixed name when its local part is a
    /// plain name, and any other IRI as `<iri>`.
    ///
    /// # Errors
    /// As [`check`](Self::check).
    pub fn to_n3(&self) -> Result<String, PatchError> {
        self.check()?;
        let prefixes = self.bound_prefixes()?;
        let prefix_lines: Vec<String> = prefixes
            .iter()
            .map(|(name, namespace)| format!("@prefix {name}: <{namespace}>."))
            .collect();
        let head = format!(
            "{} a solid:InsertDeletePatch",
            n3_term(&self.subject, &prefixes)?
        );
        let sections = [
            ("where", &self.conditions),
            ("inserts", &self.inserts),
            ("deletes", &self.deletes),
        ];
        let present: Vec<_> = sections
            .iter()
            .filter(|(_, triples)| !triples.is_empty())
            .collect();
        let width = present
            .iter()
            .map(|(name, _)| "solid:".len() + name.len())
            .max()
            .unwrap_or_default();
        let mut section_lines: Vec<String> = Vec::with_capacity(present.len());
        for (name, triples) in &present {
            let body = triples
                .iter()
                .map(|triple| n3_triple(triple, &prefixes))
                .collect::<Result<Vec<String>, PatchError>>()?;
            let label = format!("solid:{name}");
            section_lines.push(format!("  {label:<width$} {{ {} }}", body.join(" ")));
        }
        // The prefix lines, one blank line, the subject, then each section after `;`.
        let mut out = prefix_lines.join("\n");
        out.push_str("\n\n");
        out.push_str(&head);
        for line in &section_lines {
            out.push_str(";\n");
            out.push_str(line);
        }
        out.push('.');
        Ok(out)
    }
}

/// Check a graph before it is written in a representation that cannot hold a triple term.
///
/// A graph with a triple term in any of its triples is refused. The loss of a refused N3
/// Patch is recorded by [`crate::loss::refusal_ledger`]; this function records none.
///
/// # Errors
/// [`PatchError::TripleTerm`] if any triple has a triple term, and otherwise
/// [`PatchError::Iri`] for an IRI that N3 cannot write.
pub fn check_graph(triples: &[Triple]) -> Result<(), PatchError> {
    refuse_triple_terms(triples.iter().flat_map(terms))?;
    refuse_unwritable_iris(triples.iter().flat_map(terms))
}

fn refuse_triple_terms<'a>(mut terms: impl Iterator<Item = &'a Term>) -> Result<(), PatchError> {
    if terms.any(|term| matches!(term, Term::Triple(_))) {
        return Err(PatchError::TripleTerm);
    }
    Ok(())
}

fn refuse_unwritable_iris<'a>(terms: impl Iterator<Item = &'a Term>) -> Result<(), PatchError> {
    for term in terms {
        if let Term::Iri(iri) = term
            && !iri_is_writable(iri)
        {
            return Err(PatchError::Iri { iri: iri.clone() });
        }
    }
    Ok(())
}

/// The patch subject names the patch resource: an IRI or a blank node. A literal or a variable
/// cannot be named, and a triple term is the loss of a refused patch.
fn check_subject(subject: &Term) -> Result<(), PatchError> {
    match subject {
        Term::Iri(_) | Term::Blank(_) => Ok(()),
        Term::Triple(_) => Err(PatchError::TripleTerm),
        Term::Literal(_) => Err(PatchError::Subject { kind: "a literal" }),
        Term::Variable(_) => Err(PatchError::Subject { kind: "a variable" }),
    }
}

/// Whether N3 writes the IRI between angle brackets: no space, no control character, and none
/// of the characters that N3 forbids in an IRI.
fn iri_is_writable(iri: &str) -> bool {
    iri.chars().all(|c| {
        !c.is_control()
            && !matches!(
                c,
                ' ' | '<' | '>' | '"' | '{' | '}' | '|' | '^' | '`' | '\\'
            )
    })
}

fn blanks(triple: &Triple) -> impl Iterator<Item = &str> {
    terms(triple).filter_map(|term| match term {
        Term::Blank(label) => Some(label.as_str()),
        _ => None,
    })
}

fn variables(triple: &Triple) -> impl Iterator<Item = &str> {
    terms(triple).filter_map(|term| match term {
        Term::Variable(name) => Some(name.as_str()),
        _ => None,
    })
}

fn terms(triple: &Triple) -> impl Iterator<Item = &Term> {
    [&triple.subject, &triple.predicate, &triple.object].into_iter()
}

fn n3_triple(triple: &Triple, prefixes: &[(&str, &str)]) -> Result<String, PatchError> {
    Ok(format!(
        "{} {} {}.",
        n3_term(&triple.subject, prefixes)?,
        n3_term(&triple.predicate, prefixes)?,
        n3_term(&triple.object, prefixes)?
    ))
}

/// The N3 text of one term. A triple term has no N3 Patch form, so it is an error here rather
/// than an empty token.
fn n3_term(term: &Term, prefixes: &[(&str, &str)]) -> Result<String, PatchError> {
    match term {
        Term::Iri(iri) => Ok(prefixed(iri, prefixes).unwrap_or_else(|| format!("<{iri}>"))),
        Term::Literal(literal) => Ok(literal.clone()),
        Term::Blank(label) => Ok(format!("_:{label}")),
        Term::Variable(name) => Ok(format!("?{name}")),
        Term::Triple(_) => Err(PatchError::TripleTerm),
    }
}

/// A prefix name: empty, or an ASCII letter and then letters, digits, `_` or `-`.
fn prefix_name_is_valid(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_none_or(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The prefixed name of `iri`, by the longest namespace that gives a plain local part.
fn prefixed(iri: &str, prefixes: &[(&str, &str)]) -> Option<String> {
    prefixes
        .iter()
        .filter_map(|(name, namespace)| {
            let local = iri.strip_prefix(namespace)?;
            // A local name in N3 cannot begin with `-`.
            let plain = !local.is_empty()
                && !local.starts_with('-')
                && local
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            plain.then(|| (namespace.len(), format!("{name}:{local}")))
        })
        .max_by_key(|(length, _)| *length)
        .map(|(_, name)| name)
}
