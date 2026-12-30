// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The requests that write to a pod, and the outcomes that the server answers with.

use core::fmt;

use purrdf_core::loss::LossLedger;

use crate::loss::{refusal_ledger, triple_term_ledger};
use crate::patch::{Patch, PatchError, Triple, check_graph};

/// The method of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `PUT`.
    Put,
    /// `POST`.
    Post,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl Method {
    /// The name of the method on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Put => "PUT",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// A body format that a write can carry. Each format has a loss pair in [`crate::loss`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Turtle, `text/turtle`.
    Turtle,
    /// JSON-LD, `application/ld+json`.
    JsonLd,
    /// N3 Patch, `text/n3`.
    N3Patch,
}

impl Format {
    /// Every format that this crate writes.
    pub const ALL: [Self; 3] = [Self::Turtle, Self::JsonLd, Self::N3Patch];

    /// The media type of the format, which is the `Content-Type` of its body.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Turtle => "text/turtle",
            Self::JsonLd => "application/ld+json",
            Self::N3Patch => "text/n3",
        }
    }
}

/// A graph format that a graph write can carry. N3 Patch is not one: a patch is written through
/// [`patch_request`], which applies the patch rules, so no graph write can select it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphFormat {
    /// Turtle, `text/turtle`.
    Turtle,
    /// JSON-LD, `application/ld+json`.
    JsonLd,
}

impl GraphFormat {
    /// The media type of the format, which is the `Content-Type` of its body.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Turtle => "text/turtle",
            Self::JsonLd => "application/ld+json",
        }
    }
}

impl From<GraphFormat> for Format {
    fn from(format: GraphFormat) -> Self {
        match format {
            GraphFormat::Turtle => Self::Turtle,
            GraphFormat::JsonLd => Self::JsonLd,
        }
    }
}

/// The guard of a `PUT`: a create must find no resource, and an update must find the strong
/// entity tag it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precondition<'a> {
    /// `If-None-Match: *`, for a resource that must not exist.
    CreateOnly,
    /// `If-Match` with this strong entity tag, for a resource that must still be this version.
    Match(&'a str),
}

/// A request that a caller sends with its exchange. Nothing here sends it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteRequest {
    /// The method.
    pub method: Method,
    /// The target, as an absolute URL.
    pub target: String,
    /// The header fields, in the order they are sent.
    pub headers: Vec<(String, String)>,
    /// The body, if there is one.
    pub body: Option<Vec<u8>>,
}

/// Why a request is not built. Each reason is checked before any request exists.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// The media type is not a `type/subtype` pair with valid parameters, or it is a range. A
    /// request with a body states the media type of that body, even if the body has zero
    /// bytes. A request without a body states none.
    MediaType {
        /// The value as given.
        value: String,
    },
    /// The entity tag is not one strong tag: it is weak, not quoted, a list, or has
    /// a character that a tag cannot hold.
    EntityTag {
        /// The value as given.
        value: String,
    },
    /// A container is created at a path that does not end in a slash.
    ContainerPath {
        /// The target as given.
        target: String,
    },
    /// The patch was refused by its own checks.
    Patch(PatchError),
    /// The server's `Accept-Patch` names no format that this crate writes.
    PatchFormat {
        /// The field as given.
        accept: String,
    },
    /// The graph has a triple term, which the format cannot carry. No request is built.
    Graph {
        /// The format that the graph was to be written in.
        format: GraphFormat,
    },
    /// The graph has an IRI that cannot be written. No request is built.
    GraphTerm(PatchError),
    /// The server's `Accept-Put` or `Accept-Post` names no graph format that this crate writes.
    GraphFormat {
        /// The field as given.
        accept: String,
    },
    /// The caller's encoder refused the checked graph. No request is built.
    Encoding {
        /// The encoder's reason.
        message: String,
    },
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MediaType { value } => write!(f, "{value:?} is not a media type"),
            Self::EntityTag { value } => write!(f, "{value:?} is not a strong entity tag"),
            Self::ContainerPath { target } => {
                write!(
                    f,
                    "a container needs a path that ends in a slash: {target:?}"
                )
            }
            Self::Patch(error) => write!(f, "the patch is refused: {error}"),
            Self::PatchFormat { accept } => {
                write!(f, "the server accepts no N3 Patch: {accept:?}")
            }
            Self::Graph { format } => write!(
                f,
                "the graph is refused: {} cannot carry a triple term",
                format.media_type()
            ),
            Self::GraphTerm(error) => write!(f, "the graph is refused: {error}"),
            Self::GraphFormat { accept } => {
                write!(
                    f,
                    "the server accepts no graph format this crate writes: {accept:?}"
                )
            }
            Self::Encoding { message } => write!(f, "the encoder refused the graph: {message}"),
        }
    }
}

impl core::error::Error for RequestError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Patch(error) | Self::GraphTerm(error) => Some(error),
            Self::MediaType { .. }
            | Self::EntityTag { .. }
            | Self::ContainerPath { .. }
            | Self::PatchFormat { .. }
            | Self::Graph { .. }
            | Self::GraphFormat { .. }
            | Self::Encoding { .. } => None,
        }
    }
}

impl From<PatchError> for RequestError {
    fn from(error: PatchError) -> Self {
        Self::Patch(error)
    }
}

impl RequestError {
    /// The loss of a refused request, as a ledger of the pair from the RDF 1.2 dataset to the
    /// Solid target of its format, or `None` when the refusal is not a loss.
    ///
    /// The ledger is checked by [`crate::loss::solid_profile`], which registers its code.
    #[must_use]
    pub fn loss(&self) -> Option<LossLedger> {
        match self {
            Self::Patch(error) => refusal_ledger(Format::N3Patch, error),
            Self::Graph { format } => Some(triple_term_ledger(Format::from(*format))),
            Self::MediaType { .. }
            | Self::EntityTag { .. }
            | Self::ContainerPath { .. }
            | Self::PatchFormat { .. }
            | Self::GraphTerm(_)
            | Self::GraphFormat { .. }
            | Self::Encoding { .. } => None,
        }
    }
}

/// The media type must be a `type/subtype` pair of tokens, with parameters if it has any. A
/// range such as `text/*` is not a media type.
fn check_media_type(value: &str) -> Result<(), RequestError> {
    let (essence, parameters) = value.split_at(value.find(';').unwrap_or(value.len()));
    // The space before a semicolon belongs to the parameters.
    let essence = if parameters.is_empty() {
        essence
    } else {
        essence.trim_end_matches([' ', '\t'])
    };
    let valid = !essence.contains('*')
        && essence
            .split_once('/')
            .is_some_and(|(kind, subtype)| is_token(kind) && is_token(subtype))
        && parameters_are_valid(parameters);
    if valid {
        Ok(())
    } else {
        Err(RequestError::MediaType {
            value: value.to_owned(),
        })
    }
}

/// Whether `text` is a token of RFC 9110.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

/// Whether `rest` follows the parameter grammar of RFC 9110: each `; name=value` has a token or
/// a quoted string as its value, and a semicolon can stand without a parameter.
fn parameters_are_valid(mut rest: &str) -> bool {
    while !rest.is_empty() {
        match after_parameter(rest) {
            Some(after) => rest = after,
            None => return false,
        }
    }
    true
}

/// The text after the first parameter of `rest`, or `None` if it is not valid.
fn after_parameter(rest: &str) -> Option<&str> {
    const SPACE: [char; 2] = [' ', '\t'];
    let rest = rest.trim_start_matches(SPACE).strip_prefix(';')?;
    let parameter = rest.trim_start_matches(SPACE);
    if parameter.is_empty() || parameter.starts_with(';') {
        return Some(parameter);
    }
    let (_, value) = parameter
        .split_once('=')
        .filter(|(name, _)| is_token(name))?;
    if let Some(quoted) = value.strip_prefix('"') {
        return after_quoted(quoted);
    }
    let end = value.find([';', ' ', '\t']).unwrap_or(value.len());
    let (token, after) = value.split_at(end);
    is_token(token).then_some(after)
}

/// The text after a quoted string, or `None` if it does not end or has a control character.
fn after_quoted(quoted: &str) -> Option<&str> {
    let mut characters = quoted.chars();
    loop {
        let mut character = characters.next()?;
        if character == '"' {
            return Some(characters.as_str());
        }
        if character == '\\' {
            character = characters.next()?;
        }
        if character.is_control() && character != '\t' {
            return None;
        }
    }
}

/// A strong entity tag: one quoted opaque tag, as RFC 9110 defines `etagc`. A weak tag, a
/// list of tags and a value with a quote or a control character are refused.
fn check_entity_tag(value: &str) -> Result<(), RequestError> {
    let body = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    let valid = body.is_some_and(|body| {
        body.bytes()
            .all(|byte| byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80)
    });
    if valid {
        Ok(())
    } else {
        Err(RequestError::EntityTag {
            value: value.to_owned(),
        })
    }
}

/// Build a request with a body. The `Content-Type` is always set, including for a zero-byte
/// body, because a representation of no bytes still has a media type.
fn with_body(
    method: Method,
    target: &str,
    headers: Vec<(String, String)>,
    content_type: &str,
    body: Vec<u8>,
) -> Result<WriteRequest, RequestError> {
    check_media_type(content_type)?;
    let mut headers = headers;
    headers.insert(0, ("content-type".to_owned(), content_type.to_owned()));
    Ok(WriteRequest {
        method,
        target: target.to_owned(),
        headers,
        body: Some(body),
    })
}

/// Create an opaque resource only if none is there: `PUT` with `If-None-Match: *`. The body is
/// bytes the caller has already encoded; this operation does not check them as a graph. A graph
/// goes through [`put_graph`].
///
/// # Errors
/// [`RequestError::MediaType`] if `content_type` is not a media type.
pub fn create(
    target: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<WriteRequest, RequestError> {
    let headers = vec![("if-none-match".to_owned(), "*".to_owned())];
    with_body(Method::Put, target, headers, content_type, body)
}

/// Replace a resource whose strong entity tag is `etag`: `PUT` with `If-Match`.
///
/// # Errors
/// [`RequestError::EntityTag`] for a weak or unquoted tag, and [`RequestError::MediaType`]
/// for a bad media type.
pub fn replace(
    target: &str,
    etag: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<WriteRequest, RequestError> {
    check_entity_tag(etag)?;
    let headers = vec![("if-match".to_owned(), etag.to_owned())];
    with_body(Method::Put, target, headers, content_type, body)
}

/// Create or replace a graph with `PUT` in `format`.
///
/// The triples are checked for triple terms first. Only if they pass does `encode` run, with
/// the same `format` and triples, and its bytes become the body. A refused graph therefore
/// reaches neither the encoder nor a request. The body and the check share one representation,
/// so they cannot disagree.
///
/// # Errors
/// [`RequestError::Graph`] if a triple term is in the graph, [`RequestError::GraphTerm`] for
/// an IRI that cannot be written, [`RequestError::Encoding`] if `encode` refuses, and
/// [`RequestError::EntityTag`] for a tag that is not one strong tag.
pub fn put_graph(
    target: &str,
    format: GraphFormat,
    precondition: Precondition<'_>,
    triples: &[Triple],
    encode: impl FnOnce(GraphFormat, &[Triple]) -> Result<Vec<u8>, String>,
) -> Result<WriteRequest, RequestError> {
    check_graph_for(format, triples)?;
    let body = encode(format, triples).map_err(|message| RequestError::Encoding { message })?;
    let headers = match precondition {
        Precondition::CreateOnly => vec![("if-none-match".to_owned(), "*".to_owned())],
        Precondition::Match(etag) => {
            check_entity_tag(etag)?;
            vec![("if-match".to_owned(), etag.to_owned())]
        }
    };
    with_body(Method::Put, target, headers, format.media_type(), body)
}

/// Create a graph in a container with `POST`, so that the server names it. The triples are
/// checked, and `encode` runs only on the triples that pass, as for [`put_graph`].
///
/// # Errors
/// [`RequestError::ContainerPath`] if `container` does not end in a slash,
/// [`RequestError::Graph`] if a triple term is in the graph, [`RequestError::GraphTerm`] for
/// an IRI that cannot be written, and [`RequestError::Encoding`] if `encode` refuses.
pub fn post_graph(
    container: &str,
    format: GraphFormat,
    triples: &[Triple],
    encode: impl FnOnce(GraphFormat, &[Triple]) -> Result<Vec<u8>, String>,
) -> Result<WriteRequest, RequestError> {
    if !container.ends_with('/') {
        return Err(RequestError::ContainerPath {
            target: container.to_owned(),
        });
    }
    check_graph_for(format, triples)?;
    let body = encode(format, triples).map_err(|message| RequestError::Encoding { message })?;
    with_body(
        Method::Post,
        container,
        Vec::new(),
        format.media_type(),
        body,
    )
}

/// A triple term in a graph is refused for the format. Any other refusal concerns an IRI.
fn check_graph_for(format: GraphFormat, triples: &[Triple]) -> Result<(), RequestError> {
    match check_graph(triples) {
        Ok(()) => Ok(()),
        Err(PatchError::TripleTerm) => Err(RequestError::Graph { format }),
        Err(error) => Err(RequestError::GraphTerm(error)),
    }
}

/// Create a container at a path that ends in a slash. The body is empty and holds no
/// containment triple, which the server writes itself.
///
/// # Errors
/// [`RequestError::ContainerPath`] if `target` does not end in a slash.
pub fn create_container(target: &str) -> Result<WriteRequest, RequestError> {
    if !target.ends_with('/') {
        return Err(RequestError::ContainerPath {
            target: target.to_owned(),
        });
    }
    Ok(WriteRequest {
        method: Method::Put,
        target: target.to_owned(),
        headers: vec![("if-none-match".to_owned(), "*".to_owned())],
        body: None,
    })
}

/// Create a resource in a container with `POST`, so that the server names it. The body is
/// sent with its media type.
///
/// # Errors
/// [`RequestError::ContainerPath`] if `container` does not end in a slash, and
/// [`RequestError::MediaType`] if `content_type` is not a media type.
pub fn create_in_container(
    container: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<WriteRequest, RequestError> {
    if !container.ends_with('/') {
        return Err(RequestError::ContainerPath {
            target: container.to_owned(),
        });
    }
    with_body(Method::Post, container, Vec::new(), content_type, body)
}

/// Delete a resource, guarded by its strong entity tag if one is given.
///
/// # Errors
/// [`RequestError::EntityTag`] for a weak or unquoted tag.
pub fn delete(target: &str, etag: Option<&str>) -> Result<WriteRequest, RequestError> {
    let mut headers = Vec::new();
    if let Some(etag) = etag {
        check_entity_tag(etag)?;
        headers.push(("if-match".to_owned(), etag.to_owned()));
    }
    Ok(WriteRequest {
        method: Method::Delete,
        target: target.to_owned(),
        headers,
        body: None,
    })
}

/// Send an N3 Patch to a resource, guarded by its strong entity tag if one is given.
///
/// The format is chosen from the server's `Accept-Patch` field by [`choose_patch_format`], and
/// its media type is the `Content-Type`. The patch is checked, and written in N3, before the
/// request exists.
///
/// # Errors
/// [`RequestError::PatchFormat`] if the field names no N3 Patch, [`RequestError::Patch`] for
/// a refused patch, and [`RequestError::EntityTag`] for a weak or unquoted tag.
pub fn patch_request(
    target: &str,
    etag: Option<&str>,
    patch: &Patch,
    accept_patch: &str,
) -> Result<WriteRequest, RequestError> {
    let content_type = choose_patch_format(accept_patch)?;
    let body = patch.to_n3()?;
    let mut headers = Vec::new();
    if let Some(etag) = etag {
        check_entity_tag(etag)?;
        headers.push(("if-match".to_owned(), etag.to_owned()));
    }
    with_body(
        Method::Patch,
        target,
        headers,
        content_type,
        body.into_bytes(),
    )
}

/// Whether a media-type parameter is a quality of zero, which refuses the type. Any spelling of
/// zero counts (`0`, `0.0`, `0.000`), and a parameter that is not `q` does not.
fn is_zero_quality(parameter: &str) -> bool {
    let Some((name, value)) = parameter.split_once('=') else {
        return false;
    };
    let value = value.trim();
    name.trim().eq_ignore_ascii_case("q")
        && value.starts_with('0')
        && value.chars().all(|c| c == '0' || c == '.')
}

/// Whether a server's `Accept-*` field gives one of `ranges` a quality above zero.
///
/// `ranges` lists the names that cover a media type, the most specific first. The first of
/// them in the field decides, so `text/turtle;q=0, */*` refuses Turtle. If the field repeats
/// that name, a quality of zero in one of the entries refuses it.
fn accepts(field: &str, ranges: &[&str]) -> bool {
    ranges
        .iter()
        .find_map(|range| {
            field
                .split(',')
                .filter_map(|entry| {
                    let mut parts = entry.split(';');
                    let name = parts.next()?.trim();
                    name.eq_ignore_ascii_case(range)
                        .then(|| !parts.any(is_zero_quality))
                })
                .reduce(|all, accepted| all && accepted)
        })
        .unwrap_or(false)
}

/// The patch format to send, chosen from a server's `Accept-Patch` field.
///
/// `Accept-Patch` lists media types and no ranges, so `*/*` is not a match.
/// The crate writes N3 Patch only, so the field must name `text/n3` with a quality above zero:
/// a `q=0` parameter says the server does not accept that type.
///
/// # Errors
/// [`RequestError::PatchFormat`] if the field does not name `text/n3` at a quality above zero.
pub fn choose_patch_format(accept_patch: &str) -> Result<&'static str, RequestError> {
    if accepts(accept_patch, &[Format::N3Patch.media_type()]) {
        Ok(Format::N3Patch.media_type())
    } else {
        Err(RequestError::PatchFormat {
            accept: accept_patch.to_owned(),
        })
    }
}

/// The graph format to send, chosen from a server's `Accept-Put` or `Accept-Post` field.
///
/// The crate writes Turtle and JSON-LD. The first of them, in that order, that the field
/// accepts is chosen. The field lists media ranges, such as `text/*` and `*/*`, and the most
/// specific range that covers a format decides.
///
/// # Errors
/// [`RequestError::GraphFormat`] if the field accepts neither format.
pub fn choose_graph_format(accept: &str) -> Result<GraphFormat, RequestError> {
    [GraphFormat::Turtle, GraphFormat::JsonLd]
        .into_iter()
        .find(|format| {
            let family = match format {
                GraphFormat::Turtle => "text/*",
                GraphFormat::JsonLd => "application/*",
            };
            accepts(accept, &[format.media_type(), family, "*/*"])
        })
        .ok_or_else(|| RequestError::GraphFormat {
            accept: accept.to_owned(),
        })
}

/// What the server answered to a write. The statuses named by the Solid Protocol are typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The write was made: a 200, 201 or 204 answer.
    Written,
    /// 409: the write conflicts with the state of the server, such as a non-empty container.
    Conflict,
    /// 412: a precondition failed, such as an `If-None-Match` on a resource that exists.
    PreconditionFailed,
    /// 422: the server refused the patch as unprocessable.
    Unprocessable,
    /// Any other status.
    Other(u16),
}

impl Outcome {
    /// The outcome of a status code.
    #[must_use]
    pub const fn from_status(status: u16) -> Self {
        match status {
            200 | 201 | 204 => Self::Written,
            409 => Self::Conflict,
            412 => Self::PreconditionFailed,
            422 => Self::Unprocessable,
            other => Self::Other(other),
        }
    }
}
