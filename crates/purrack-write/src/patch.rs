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
    /// An IRI that N3 cannot write between angle brackets.
    Iri {
        /// The IRI as given.
        iri: String,
    },
    /// A triple term, which N3 Patch cannot represent without losing it.
    TripleTerm,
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
            Self::Iri { iri } => write!(f, "the IRI {iri:?} cannot be written in N3"),
            Self::TripleTerm => f.write_str("a triple term cannot be written as N3 Patch"),
        }
    }
}

impl core::error::Error for PatchError {}

/// An N3 Patch with one insert-delete section, as Solid §5.3.1 describes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Patch {
    /// The conditions: the triples that must hold before the patch applies.
    pub conditions: Vec<Triple>,
    /// The triples to insert.
    pub inserts: Vec<Triple>,
    /// The triples to delete.
    pub deletes: Vec<Triple>,
}

impl Patch {
    /// Check the patch before it is sent.
    ///
    /// The checks run in this order: triple terms, then the IRIs of every triple, then the
    /// blank nodes of the inserts and deletes, then the variables of the inserts and deletes.
    ///
    /// # Errors
    /// The first [`PatchError`] that a triple of the patch raises.
    pub fn check(&self) -> Result<(), PatchError> {
        let all = self
            .conditions
            .iter()
            .chain(&self.inserts)
            .chain(&self.deletes);
        for triple in all.clone() {
            check_terms(triple)?;
        }
        let named: BTreeSet<&str> = self.conditions.iter().flat_map(variables).collect();
        for (section, triples) in [
            (Section::Inserts, &self.inserts),
            (Section::Deletes, &self.deletes),
        ] {
            for triple in triples {
                if let Some(label) = blanks(triple).next() {
                    return Err(PatchError::BlankNode {
                        section,
                        label: label.to_owned(),
                    });
                }
                if let Some(name) = variables(triple).find(|name| !named.contains(name)) {
                    return Err(PatchError::UnboundVariable {
                        name: name.to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Write the patch in N3, if [`check`](Self::check) passes.
    ///
    /// The patch names itself as `<>` with the type `solid:InsertDeletePatch`, and writes
    /// each non-empty section in braces. The form of §5.3.1 in the Solid Protocol is not
    /// checked against its text by this crate.
    ///
    /// # Errors
    /// As [`check`](Self::check).
    pub fn to_n3(&self) -> Result<String, PatchError> {
        self.check()?;
        let mut out = String::from(
            "@prefix solid: <http://www.w3.org/ns/solid/terms#>.\n<> a solid:InsertDeletePatch",
        );
        let sections = [
            ("solid:where", &self.conditions),
            ("solid:inserts", &self.inserts),
            ("solid:deletes", &self.deletes),
        ];
        for (predicate, triples) in sections {
            if triples.is_empty() {
                continue;
            }
            out.push_str(";\n  ");
            out.push_str(predicate);
            out.push_str(" {");
            for triple in triples {
                out.push(' ');
                out.push_str(&n3_triple(triple));
            }
            out.push_str(" }");
        }
        out.push_str(".\n");
        Ok(out)
    }
}

/// Check a graph before it is written in a representation that cannot hold a triple term.
///
/// The representations are Turtle, JSON-LD and N3 Patch. A graph with a triple term in any
/// of its triples is refused for each of them, and the caller is told the loss.
///
/// # Errors
/// [`PatchError::TripleTerm`] if a triple has a triple term, and [`PatchError::Iri`] for an
/// IRI that N3 cannot write.
pub fn check_graph(triples: &[Triple]) -> Result<(), PatchError> {
    for triple in triples {
        check_terms(triple)?;
    }
    Ok(())
}

fn check_terms(triple: &Triple) -> Result<(), PatchError> {
    for term in [&triple.subject, &triple.predicate, &triple.object] {
        match term {
            Term::Triple(_) => return Err(PatchError::TripleTerm),
            Term::Iri(iri) if !iri_is_writable(iri) => {
                return Err(PatchError::Iri { iri: iri.clone() });
            }
            Term::Iri(_) | Term::Literal(_) | Term::Blank(_) | Term::Variable(_) => {}
        }
    }
    Ok(())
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

fn n3_triple(triple: &Triple) -> String {
    format!(
        "{} {} {} .",
        n3_term(&triple.subject),
        n3_term(&triple.predicate),
        n3_term(&triple.object)
    )
}

fn n3_term(term: &Term) -> String {
    match term {
        Term::Iri(iri) => format!("<{iri}>"),
        Term::Literal(literal) => literal.clone(),
        Term::Blank(label) => format!("_:{label}"),
        Term::Variable(name) => format!("?{name}"),
        // Refused by `check` before any term is written.
        Term::Triple(_) => String::new(),
    }
}
