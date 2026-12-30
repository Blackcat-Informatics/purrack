// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The type of a credential and its metadata, by the draft of SD-JWT VC, sections 2.2.2, 5
//! and 6.

use core::fmt;
use std::collections::BTreeMap;

use purrdf_lex::json::{self, Limits, Object, Value};
use purrdf_lex::json_pointer::push_token;
use thin_rust_base64::{Whitespace, decode_to_slice, decoded_len};
use thin_rust_sha2::{Sha256, Sha384, Sha512};

use crate::disclose::{MAX_DEPTH, Shape};
use crate::holder::Credential;
use crate::verify::Verified;

/// The most types in a chain of `extends`.
pub const MAX_TYPES: usize = 16;

/// The longest document of one type, in bytes.
pub const MAX_METADATA_BYTES: usize = 256 * 1024;

/// A bound on the work of one check: the bytes of the paths to all elements that it visits,
/// and the members of the objects that it searches.
const MAX_WORK: usize = 16 * 1024 * 1024;

const INTEGRITY: &str = "vct#integrity";

/// Why a credential has no usable type, or breaks the rules of its type.
///
/// A number that belongs to a document counts from the type of the credential up. One that
/// belongs to a claim is its place in [`TypeMetadata::claims`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TypeError {
    /// `vct` is absent or no text.
    NoType,
    /// `aka_vcts` is no list of other types, or `vct#integrity` is no text.
    Claim(&'static str),
    /// The caller has no document for this type.
    Unavailable(usize),
    /// The document has another content than the one that refers to it says.
    Integrity(usize),
    /// The document is too long or breaks the rules for type metadata.
    Document(usize),
    /// The document describes another type.
    OtherType(usize),
    /// The type extends itself, directly or through others.
    Circular,
    /// The chain has more than [`MAX_TYPES`] types.
    TooManyTypes,
    /// The document takes back a rule of the type that it extends.
    Weakened(usize),
    /// A value on the path of this claim is no object or no array.
    Path(usize),
    /// The issuer left out this mandatory claim.
    Missing(usize),
    /// The holder can hide this claim and must not be able to, or the reverse.
    Hideable(usize),
    /// The check takes too much work.
    Limit,
}

impl fmt::Display for TypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoType => f.write_str("the credential has no type"),
            Self::Claim(name) => write!(f, "the claim `{name}` is not valid"),
            Self::Unavailable(index) => write!(f, "there is no metadata for type {index}"),
            Self::Integrity(index) => write!(f, "the metadata of type {index} was changed"),
            Self::Document(index) => write!(f, "the metadata of type {index} is not valid"),
            Self::OtherType(index) => write!(f, "the metadata of type {index} is of another"),
            Self::Circular => f.write_str("the type extends itself"),
            Self::TooManyTypes => f.write_str("the type extends too many others"),
            Self::Weakened(index) => write!(f, "type {index} takes back an inherited rule"),
            Self::Path(index) => write!(f, "the path of claim {index} does not fit"),
            Self::Missing(index) => write!(f, "the mandatory claim {index} is absent"),
            Self::Hideable(index) => write!(f, "the hiding of claim {index} breaks its rule"),
            Self::Limit => f.write_str("the check takes too much work"),
        }
    }
}

impl core::error::Error for TypeError {}

/// The types that the issuer states: `vct`, and then each of `aka_vcts`.
///
/// They are a statement of the issuer. Whether it may issue such a credential is a separate
/// question.
///
/// # Errors
/// [`TypeError::NoType`] or [`TypeError::Claim`].
pub fn types_of(claims: &Object) -> Result<Vec<&str>, TypeError> {
    let first = claims.get("vct").and_then(Value::as_str);
    let mut types = vec![first.ok_or(TypeError::NoType)?];
    if let Some(others) = claims.get("aka_vcts") {
        let wrong = TypeError::Claim("aka_vcts");
        let others = others.as_array().filter(|others| !others.is_empty());
        for other in others.ok_or(wrong)? {
            let other = other.as_str().filter(|other| Some(*other) != first);
            types.push(other.ok_or(wrong)?);
        }
    }
    Ok(types)
}

/// One step of the path to a claim.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathStep {
    /// The member of an object.
    Name(String),
    /// The element of an array, counted from zero as the issuer wrote it.
    Index(u64),
    /// Every element of an array.
    All,
}

/// Whether a holder can hide a claim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Hiding {
    /// The issuer decides.
    #[default]
    Allowed,
    /// The issuer must make it possible.
    Always,
    /// The issuer must not.
    Never,
}

/// What a type says about a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimMetadata {
    /// Where the claim is.
    pub path: Vec<PathStep>,
    /// Whether the issuer must include it.
    pub mandatory: bool,
    /// Whether a holder can hide it.
    pub hiding: Hiding,
    /// The names of the claim for people, as the document has them. They are not checked.
    pub display: Option<Value>,
}

/// The rules of a type, together with those of every type that it extends.
#[derive(Clone, PartialEq, Eq)]
pub struct TypeMetadata {
    types: Vec<String>,
    /// The document of the first type, to check what another credential says about it.
    document: Vec<u8>,
    display: Option<Value>,
    claims: Vec<ClaimMetadata>,
}

/// Shows the types alone.
impl fmt::Debug for TypeMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypeMetadata")
            .field("types", &self.types)
            .finish_non_exhaustive()
    }
}

impl TypeMetadata {
    /// Read the metadata for the type of `claims` and of every type that it extends.
    ///
    /// `fetch` gives the bytes of the document for a type, from a store that the caller
    /// trusts for it. A request to the address in a type can tell its publisher who uses a
    /// credential, and the credential chooses the address.
    ///
    /// # Errors
    /// [`TypeError`] for the first document that is absent or breaks a rule. A caller whose
    /// policy needs the metadata then refuses the credential.
    pub fn read(
        claims: &Object,
        mut fetch: impl FnMut(&str) -> Option<Vec<u8>>,
    ) -> Result<Self, TypeError> {
        let mut name = types_of(claims)?.swap_remove(0).to_owned();
        let mut expected = text(claims, INTEGRITY).map_err(|()| TypeError::Claim(INTEGRITY))?;
        let mut types: Vec<String> = Vec::new();
        let mut documents = Vec::new();
        let mut first = None;
        loop {
            let index = types.len();
            if types.contains(&name) {
                return Err(TypeError::Circular);
            }
            if index == MAX_TYPES {
                return Err(TypeError::TooManyTypes);
            }
            let bytes = fetch(&name).ok_or(TypeError::Unavailable(index))?;
            if bytes.len() > MAX_METADATA_BYTES {
                return Err(TypeError::Document(index));
            }
            if expected.is_some_and(|expected| !has_integrity(&bytes, &expected)) {
                return Err(TypeError::Integrity(index));
            }
            let wrong = TypeError::Document(index);
            let document = read_document(&bytes).ok_or(wrong)?;
            if document.get("vct").and_then(Value::as_str) != Some(name.as_str()) {
                return Err(TypeError::OtherType(index));
            }
            types.push(name);
            let parent = text(&document, "extends").map_err(|_wrong| wrong)?;
            expected = text(&document, "extends#integrity").map_err(|_wrong| wrong)?;
            documents.push(document);
            first.get_or_insert(bytes);
            match parent {
                Some(parent) => name = parent,
                None => break,
            }
        }

        let mut display = None;
        let mut rules = Rules::default();
        for (index, document) in documents.iter().enumerate().rev() {
            display = document.get("display").cloned().or(display);
            rules.extend(document, index)?;
        }
        Ok(Self {
            types,
            document: first.unwrap_or_default(),
            display,
            claims: rules.claims,
        })
    }

    /// The type of the credential, and then each type that it extends.
    ///
    /// They tell where the rules come from. The credential is of the types in [`types_of`]
    /// alone.
    #[must_use]
    pub fn chain(&self) -> &[String] {
        &self.types
    }

    /// The names of the type for people, as the document has them. They are not checked.
    #[must_use]
    pub const fn display(&self) -> Option<&Value> {
        self.display.as_ref()
    }

    /// What the types say about claims.
    #[must_use]
    pub fn claims(&self) -> &[ClaimMetadata] {
        &self.claims
    }

    /// Check a credential that came from its issuer, as its holder. The holder has every
    /// disclosure, so a mandatory claim that it does not see is absent.
    ///
    /// The credential must have the type that this metadata was read for. The number in
    /// [`TypeError::OtherType`] and [`TypeError::Integrity`] is then 0.
    ///
    /// # Errors
    /// [`TypeError`] for the first claim that breaks a rule. The credential is then refused.
    pub fn check_credential(&self, credential: &Credential) -> Result<(), TypeError> {
        self.check(credential.claims(), credential.shape(), true)
    }

    /// Check the claims that a verifier sees. A mandatory claim that the holder keeps hidden
    /// is no fault, so its absence counts only if nothing is hidden beside it, or if the holder
    /// must not be able to hide it.
    ///
    /// # Errors
    /// As for [`check_credential`](Self::check_credential).
    pub fn check_presentation(&self, seen: &Verified) -> Result<(), TypeError> {
        let claims = Value::Object(seen.claims().clone());
        self.check(&claims, seen.shape(), false)
    }

    fn check(&self, claims: &Value, shape: &Shape, complete: bool) -> Result<(), TypeError> {
        let root = claims.as_object().ok_or(TypeError::NoType)?;
        if types_of(root)?.first().copied() != self.types.first().map(String::as_str) {
            return Err(TypeError::OtherType(0));
        }
        let expected = text(root, INTEGRITY).map_err(|()| TypeError::Claim(INTEGRITY))?;
        if expected.is_some_and(|expected| !has_integrity(&self.document, &expected)) {
            return Err(TypeError::Integrity(0));
        }
        let mut work = MAX_WORK;
        for (index, claim) in self.claims.iter().enumerate() {
            let mut selected = vec![Element::Shown(claims, String::new())];
            let mut absent = false;
            for (place, step) in claim.path.iter().enumerate() {
                let is_last = place + 1 == claim.path.len();
                let mut next = Vec::new();
                for element in selected {
                    let Element::Shown(value, path) = element else {
                        // Nobody but the holder knows what is in it.
                        continue;
                    };
                    let found = match step {
                        PathStep::Name(name) => {
                            let object = value.as_object().ok_or(TypeError::Path(index))?;
                            // The lookup can pass every member.
                            spend(&mut work, object.len())?;
                            let found = object.get(name);
                            // One that nobody may hide is not hidden, so the issuer broke a rule.
                            let is_excused = !complete
                                && shape.closed.contains(&path)
                                && !(is_last && claim.hiding == Hiding::Never);
                            absent |= found.is_none() && !is_excused;
                            found.map(|value| Element::below(value, &path, name))
                        }
                        PathStep::Index(at) => {
                            let items = value.as_array().ok_or(TypeError::Path(index))?;
                            let found = element_at(items, shape.gaps(&path), *at, &path);
                            absent |= found.is_none();
                            found
                        }
                        PathStep::All => {
                            let items = value.as_array().ok_or(TypeError::Path(index))?;
                            let gaps = shape.gaps(&path).len();
                            for (at, value) in items.iter().enumerate() {
                                let element = Element::below(value, &path, &at.to_string());
                                next.push(element.within(&mut work)?);
                            }
                            for _ in 0..gaps {
                                next.push(Element::Hidden.within(&mut work)?);
                            }
                            None
                        }
                    };
                    if let Some(found) = found {
                        next.push(found.within(&mut work)?);
                    }
                }
                selected = next;
            }
            if claim.mandatory && absent {
                return Err(TypeError::Missing(index));
            }
            let is_hideable = |element: &Element<'_>| match element {
                Element::Shown(_, path) => shape.hideable.contains(path),
                Element::Hidden => true,
            };
            let holds = match claim.hiding {
                Hiding::Allowed => true,
                Hiding::Always => selected.iter().all(is_hideable),
                Hiding::Never => !selected.iter().any(is_hideable),
            };
            if !holds {
                return Err(TypeError::Hideable(index));
            }
        }
        Ok(())
    }
}

/// What a path selects.
enum Element<'a> {
    /// A visible value, and its JSON Pointer.
    Shown(&'a Value, String),
    /// An element of an array that the holder did not disclose, or a decoy.
    Hidden,
}

impl<'a> Element<'a> {
    fn below(value: &'a Value, path: &str, name: &str) -> Self {
        let mut below = path.to_owned();
        push_token(&mut below, name);
        Self::Shown(value, below)
    }

    /// Take the cost of this element from `work`.
    fn within(self, work: &mut usize) -> Result<Self, TypeError> {
        let cost = match &self {
            Self::Shown(_, path) => path.len(),
            Self::Hidden => 0,
        };
        spend(work, cost)?;
        Ok(self)
    }
}

/// Take `cost`, and one for the step itself, from `work`.
fn spend(work: &mut usize, cost: usize) -> Result<(), TypeError> {
    let left = work.checked_sub(cost).and_then(|left| left.checked_sub(1));
    *work = left.ok_or(TypeError::Limit)?;
    Ok(())
}

/// The element that stood at `at` when the issuer wrote the array. `gaps` are the places of
/// the hidden ones, in order.
fn element_at<'a>(items: &'a [Value], gaps: &[usize], at: u64, path: &str) -> Option<Element<'a>> {
    let at = usize::try_from(at).ok()?;
    match gaps.binary_search(&at) {
        Ok(_) => Some(Element::Hidden),
        Err(before) => {
            let at = at - before;
            let value = items.get(at)?;
            Some(Element::below(value, path, &at.to_string()))
        }
    }
}

/// The rules of a chain, from its end to the type that is read last.
#[derive(Default)]
struct Rules {
    claims: Vec<ClaimMetadata>,
    places: BTreeMap<Vec<PathStep>, usize>,
}

impl Rules {
    /// Add the claims of `document`, which extends all that came before.
    fn extend(&mut self, document: &Object, index: usize) -> Result<(), TypeError> {
        let wrong = TypeError::Document(index);
        let Some(claims) = document.get("claims") else {
            return Ok(());
        };
        for claim in claims.as_array().ok_or(wrong)? {
            let claim = claim.as_object().ok_or(wrong)?;
            let path = claim.get("path").and_then(read_path).ok_or(wrong)?;
            let mandatory = match claim.get("mandatory") {
                None => None,
                Some(value) => Some(value.as_bool().ok_or(wrong)?),
            };
            let hiding = match claim.get("sd").map(Value::as_str) {
                None => None,
                Some(Some("allowed")) => Some(Hiding::Allowed),
                Some(Some("always")) => Some(Hiding::Always),
                Some(Some("never")) => Some(Hiding::Never),
                Some(_) => return Err(wrong),
            };
            let display = claim.get("display").cloned();
            let known = self.places.get(&path).copied();
            if let Some(known) = known.and_then(|place| self.claims.get_mut(place)) {
                let weaker = known.mandatory && mandatory == Some(false);
                let other = known.hiding != Hiding::Allowed
                    && hiding.is_some_and(|hiding| hiding != known.hiding);
                if weaker || other {
                    return Err(TypeError::Weakened(index));
                }
                known.mandatory = mandatory.unwrap_or(known.mandatory);
                known.hiding = hiding.unwrap_or(known.hiding);
                known.display = display.or_else(|| known.display.take());
                continue;
            }
            self.places.insert(path.clone(), self.claims.len());
            self.claims.push(ClaimMetadata {
                path,
                mandatory: mandatory.unwrap_or_default(),
                hiding: hiding.unwrap_or_default(),
                display,
            });
        }
        Ok(())
    }
}

fn read_path(path: &Value) -> Option<Vec<PathStep>> {
    let steps = path.as_array().filter(|steps| !steps.is_empty())?;
    let step = |step: &Value| match step {
        Value::Null => Some(PathStep::All),
        Value::String(name) => Some(PathStep::Name(name.clone())),
        Value::Number(_) => step.as_u64().map(PathStep::Index),
        _ => None,
    };
    steps.iter().map(step).collect()
}

fn read_document(bytes: &[u8]) -> Option<Object> {
    let limits = Limits {
        unique_members: true,
        ..Limits::with_depth(MAX_DEPTH)
    };
    match json::read_slice(bytes, limits).ok()? {
        Value::Object(ref mut document) => Some(core::mem::take(document)),
        _ => None,
    }
}

/// The text of the member `name`, if there is one.
fn text(object: &Object, name: &str) -> Result<Option<String>, ()> {
    match object.get(name) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(()),
    }
}

/// Whether `bytes` have the digest that `expected` states, as integrity metadata of the
/// specification Subresource Integrity. Of several digests the ones of the longest hash
/// count, and one of them must fit.
fn has_integrity(bytes: &[u8], expected: &str) -> bool {
    let digests = expected.split_ascii_whitespace().filter_map(|part| {
        let (hash, rest) = part.split_once('-')?;
        let length = match hash {
            "sha256" => 32,
            "sha384" => 48,
            "sha512" => 64,
            _ => return None,
        };
        let text = rest.split_once('?').map_or(rest, |(text, _)| text);
        let mut digest = vec![0; decoded_len(text.as_bytes(), Whitespace::Refuse).ok()?];
        decode_to_slice(text.as_bytes(), Whitespace::Refuse, &mut digest).ok()?;
        Some((length, digest))
    });
    let digests: Vec<(usize, Vec<u8>)> = digests.collect();
    let strongest = digests.iter().map(|(length, _)| *length).max();
    let computed = match strongest {
        Some(64) => Sha512::digest(bytes).to_vec(),
        Some(48) => Sha384::digest(bytes).to_vec(),
        Some(_) => Sha256::digest(bytes).to_vec(),
        None => return false,
    };
    // A digest of a shorter hash cannot be equal to this one.
    digests.iter().any(|(_, digest)| *digest == computed)
}
