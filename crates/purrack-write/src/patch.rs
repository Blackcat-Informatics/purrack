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
    /// A literal in its N3 form: a number, `true`, `false`, or a quoted string with its
    /// escapes and an optional `@language` or `^^<datatype>`. The datatype is an IRI without
    /// escapes.
    Literal(String),
    /// A blank node, without its `_:` prefix: the name characters of N3, of which the first is
    /// a letter, a digit or `_`. A label with a `.` is refused, although N3 allows one inside
    /// a label.
    Blank(String),
    /// A variable, without its `?` prefix: the name characters of N3, of which the first is
    /// a letter or `_`.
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
    /// The text of a literal, a blank node or a variable is not one N3 term of that kind.
    Text {
        /// The text as given.
        text: String,
    },
    /// A triple of the patch has a term where RDF does not allow its kind: a literal as the
    /// subject, or anything but an IRI or a variable as the predicate. A condition with a
    /// literal subject is refused too, because it matches no RDF graph.
    Position {
        /// `"subject"` or `"predicate"`.
        position: &'static str,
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
            Self::Prefix { name } => {
                write!(f, "the prefix {name:?} is not valid or has two namespaces")
            }
            Self::Text { text } => write!(f, "{text:?} is not one N3 term of its kind"),
            Self::Position { position } => {
                write!(f, "a triple has a term that cannot be its {position}")
            }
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
    /// of the subject, IRIs, the text of other terms, the positions of terms, prefixes, blank
    /// nodes in the inserts and deletes, and variables in the inserts and deletes. A triple
    /// term is thus reported before any other fault.
    ///
    /// # Errors
    /// The first [`PatchError`] in that order.
    pub fn check(&self) -> Result<(), PatchError> {
        let triples = || {
            self.conditions
                .iter()
                .chain(&self.inserts)
                .chain(&self.deletes)
        };
        let all = || triples().flat_map(terms).chain([&self.subject]);
        refuse_triple_terms(all())?;
        check_subject(&self.subject)?;
        refuse_unwritable_iris(all())?;
        for term in all() {
            let (text, writable) = match term {
                Term::Literal(text) => (text, literal_is_writable(text)),
                Term::Blank(text) => (text, label_is_writable(text)),
                Term::Variable(text) => (text, variable_is_writable(text)),
                Term::Iri(_) | Term::Triple(_) => continue,
            };
            if !writable {
                return Err(PatchError::Text { text: text.clone() });
            }
        }
        triples().try_for_each(check_positions)?;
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
    /// [`prefixes`](Self::prefixes) that ends in `/` or `#` is written as a prefixed name when
    /// the local part is a plain name, and any other IRI as `<iri>`.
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

/// The first and last characters of each range of `PN_CHARS_BASE`, in the grammar of N3.
const NAME_RANGES: [(char, char); 14] = [
    ('A', 'Z'),
    ('a', 'z'),
    ('\u{C0}', '\u{D6}'),
    ('\u{D8}', '\u{F6}'),
    ('\u{F8}', '\u{2FF}'),
    ('\u{370}', '\u{37D}'),
    ('\u{37F}', '\u{1FFF}'),
    ('\u{200C}', '\u{200D}'),
    ('\u{2070}', '\u{218F}'),
    ('\u{2C00}', '\u{2FEF}'),
    ('\u{3001}', '\u{D7FF}'),
    ('\u{F900}', '\u{FDCF}'),
    ('\u{FDF0}', '\u{FFFD}'),
    ('\u{10000}', '\u{EFFFF}'),
];

/// Whether a name can begin with `c`: `PN_CHARS_U` in the grammar of N3.
fn starts_name(c: char) -> bool {
    c == '_'
        || NAME_RANGES
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&c))
}

/// Whether a name can hold `c` after its first character: `PN_CHARS` in the grammar of N3.
fn continues_name(c: char) -> bool {
    starts_name(c)
        || matches!(c, '-' | '0'..='9' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}')
}

fn label_is_writable(label: &str) -> bool {
    label.starts_with(|c: char| c.is_ascii_digit() || starts_name(c))
        && label.chars().all(continues_name)
}

fn variable_is_writable(name: &str) -> bool {
    name.starts_with(starts_name) && name.chars().all(continues_name)
}

/// A subject is not a literal, and a predicate is an IRI or a variable.
fn check_positions(triple: &Triple) -> Result<(), PatchError> {
    if matches!(triple.subject, Term::Literal(_)) {
        return Err(PatchError::Position {
            position: "subject",
        });
    }
    if !matches!(triple.predicate, Term::Iri(_) | Term::Variable(_)) {
        return Err(PatchError::Position {
            position: "predicate",
        });
    }
    Ok(())
}

/// Whether `text` is one whole N3 literal, so that nothing in it can end the term early.
fn literal_is_writable(text: &str) -> bool {
    let quoted = ["\"\"\"", "'''", "\"", "'"]
        .into_iter()
        .find_map(|quote| Some((quote, text.strip_prefix(quote)?)));
    match quoted {
        Some((quote, body)) => after_string(body, quote).is_some_and(suffix_is_writable),
        None => text == "true" || text == "false" || number_is_writable(text),
    }
}

/// The text after the closing `quote`, or `None` if the string is not valid.
fn after_string<'a>(body: &'a str, quote: &str) -> Option<&'a str> {
    let mut characters = body.chars();
    loop {
        if let Some(rest) = characters.as_str().strip_prefix(quote) {
            return Some(rest);
        }
        match characters.next()? {
            '\\' => {
                let digits = match characters.next()? {
                    't' | 'b' | 'n' | 'r' | 'f' | '"' | '\'' | '\\' => 0,
                    'u' => 4,
                    'U' => 8,
                    _ => return None,
                };
                let mut code = 0;
                for _ in 0..digits {
                    code = code << 4 | characters.next()?.to_digit(16)?;
                }
                // A surrogate or a number above U+10FFFF is not a character.
                char::from_u32(code)?;
            }
            '\n' | '\r' if quote.len() == 1 => return None,
            _ => {}
        }
    }
}

fn suffix_is_writable(suffix: &str) -> bool {
    if let Some(tag) = suffix.strip_prefix('@') {
        let mut parts = tag.split('-');
        return parts.next().is_some_and(|language| {
            !language.is_empty() && language.chars().all(|c| c.is_ascii_alphabetic())
        }) && parts
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric()));
    }
    suffix.is_empty()
        || suffix
            .strip_prefix("^^<")
            .and_then(|rest| rest.strip_suffix('>'))
            .is_some_and(iri_is_writable)
}

/// Whether `text` is an integer, a decimal or a double of N3.
fn number_is_writable(text: &str) -> bool {
    let unsigned = |text: &str| !text.is_empty() && text.chars().all(|c| c.is_ascii_digit());
    let without_sign = |text: &str| text.strip_prefix(['+', '-']).unwrap_or(text).to_owned();
    let text = without_sign(text);
    let (number, exponent) = match text.split_once(['e', 'E']) {
        Some((number, exponent)) => (number, Some(without_sign(exponent))),
        None => (text.as_str(), None),
    };
    let number_is_valid = match number.split_once('.') {
        // Only a double can end its digits with the point, as in `1.E3`.
        Some((whole, "")) => unsigned(whole) && exponent.is_some(),
        Some((whole, fraction)) => (whole.is_empty() || unsigned(whole)) && unsigned(fraction),
        None => unsigned(number),
    };
    number_is_valid && exponent.is_none_or(|exponent| unsigned(&exponent))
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
///
/// A reader resolves a relative namespace before it adds the local part, which can give
/// another IRI than the two joined as text. A namespace that ends in `/` or `#` gives the
/// same IRI both ways, so only such a namespace is used.
fn prefixed(iri: &str, prefixes: &[(&str, &str)]) -> Option<String> {
    prefixes
        .iter()
        .filter_map(|(name, namespace)| {
            let local = iri.strip_prefix(namespace)?;
            // A local name in N3 cannot begin with `-`.
            let plain = namespace.ends_with(['/', '#'])
                && !local.is_empty()
                && !local.starts_with('-')
                && local
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            plain.then(|| (namespace.len(), format!("{name}:{local}")))
        })
        .max_by_key(|(length, _)| *length)
        .map(|(_, name)| name)
}
