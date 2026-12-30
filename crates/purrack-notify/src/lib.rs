// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

use core::fmt;

use purrdf_lex::json::{self, Value};

mod channel;

pub use channel::{
    Channel, Description, Features, Service, SubscriptionRequest, read_channel, read_description,
    read_subscription_response,
};

/// The media type of a subscription request and of a notification message.
pub const JSON_LD: &str = "application/ld+json";

/// The JSON-LD context of the protocol, and the value of its `profile` parameter.
pub const CONTEXT: &str = "https://www.w3.org/ns/solid/notifications-context/v1";

/// The kind of a notification message, as its `type` member names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A resource was created.
    Create,
    /// A resource was updated.
    Update,
    /// A resource was deleted.
    Delete,
    /// A resource was added to a container.
    Add,
    /// A resource was removed from a container.
    Remove,
}

/// A decoded notification message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// The identifier of the message.
    pub id: String,
    /// What happened.
    pub kind: Kind,
    /// The resource that the message concerns.
    pub object: String,
    /// The resources that the change is directed at, such as the container of an
    /// [`Kind::Add`].
    pub targets: Vec<String>,
    /// The state of the resource after the change, if the message names one.
    pub state: Option<String>,
    /// When the change was published, as the message writes it.
    pub published: String,
}

/// Why a document of the protocol is not decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The text is not one JSON document.
    NotJson {
        /// The reader's reason.
        message: String,
    },
    /// A required member is absent.
    Missing {
        /// The member name.
        field: &'static str,
    },
    /// A member is present but is not a string.
    NotText {
        /// The member name.
        field: &'static str,
    },
    /// The `type` of a message names no kind this crate decodes, or more than one.
    UnknownKind {
        /// The values as given, separated by commas.
        kind: String,
    },
    /// The document does not use [`CONTEXT`], so its member names have no known meaning.
    UnknownContext,
    /// A subscription response describes another channel type or omits a topic.
    NotRequested {
        /// The member that differs.
        field: &'static str,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson { message } => write!(f, "the document is not JSON: {message}"),
            Self::Missing { field } => write!(f, "the document has no {field:?} member"),
            Self::NotText { field } => write!(f, "the {field:?} member is not a string"),
            Self::UnknownKind { kind } => write!(f, "the message type {kind:?} is not known"),
            Self::UnknownContext => write!(f, "the document does not use the context {CONTEXT}"),
            Self::NotRequested { field } => {
                write!(f, "the {field:?} of the channel is not the one requested")
            }
        }
    }
}

impl core::error::Error for DecodeError {}

/// Decode one notification message from its JSON-LD text.
///
/// `id`, `type`, `object` and `published` are required. `state` and `target` are read when
/// present. A message can state several types. Exactly one of them must be a [`Kind`], and
/// the others are ignored.
///
/// # Errors
/// [`DecodeError`] when the text is not JSON, a required member is absent, a member is not a
/// string, or the types do not name exactly one kind.
pub fn decode(text: &str) -> Result<Event, DecodeError> {
    let message = parse(text)?;
    let types = at_least_one(&message, "type")?;
    let mut kinds = types.iter().filter_map(|name| kind(name));
    let (Some(kind), None) = (kinds.next(), kinds.next()) else {
        return Err(DecodeError::UnknownKind {
            kind: types.join(", "),
        });
    };
    Ok(Event {
        id: required(&message, "id")?.to_owned(),
        kind,
        object: required(&message, "object")?.to_owned(),
        targets: texts(&message, "target")?,
        state: optional(&message, "state")?,
        published: required(&message, "published")?.to_owned(),
    })
}

fn kind(name: &str) -> Option<Kind> {
    match name {
        "Create" => Some(Kind::Create),
        "Update" => Some(Kind::Update),
        "Delete" => Some(Kind::Delete),
        "Add" => Some(Kind::Add),
        "Remove" => Some(Kind::Remove),
        _ => None,
    }
}

fn parse(text: &str) -> Result<Value, DecodeError> {
    json::read(text).map_err(|error| DecodeError::NotJson {
        message: error.to_string(),
    })
}

fn required<'v>(document: &'v Value, field: &'static str) -> Result<&'v str, DecodeError> {
    let value = document.get(field).ok_or(DecodeError::Missing { field })?;
    value.as_str().ok_or(DecodeError::NotText { field })
}

fn optional(document: &Value, field: &'static str) -> Result<Option<String>, DecodeError> {
    match document.get(field) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .map(|text| Some(text.to_owned()))
            .ok_or(DecodeError::NotText { field }),
    }
}

/// The values of a member that holds one value or an array, which JSON-LD treats alike.
fn values<'v>(document: &'v Value, field: &str) -> &'v [Value] {
    match document.get(field) {
        None => &[],
        Some(Value::Array(items)) => items,
        Some(value) => core::slice::from_ref(value),
    }
}

fn texts(document: &Value, field: &'static str) -> Result<Vec<String>, DecodeError> {
    values(document, field)
        .iter()
        .map(|value| value.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or(DecodeError::NotText { field })
}

fn at_least_one(document: &Value, field: &'static str) -> Result<Vec<String>, DecodeError> {
    let found = texts(document, field)?;
    if found.is_empty() {
        return Err(DecodeError::Missing { field });
    }
    Ok(found)
}

/// A refusal of a subscription request. Each has the status code that the server answers with.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// 415: the request is not `application/ld+json`.
    UnsupportedMediaType {
        /// The media type as given, without its parameters.
        media_type: String,
    },
    /// 415: the `profile` parameter does not list [`CONTEXT`].
    UnsupportedProfile {
        /// The value as given, without its quotes.
        profile: String,
    },
    /// 422: the body is not a subscription request that this crate can process.
    UnprocessableBody {
        /// The fault, such as [`DecodeError::UnknownContext`].
        cause: DecodeError,
    },
    /// 422: the channel type is not one the server offers.
    UnsupportedChannel {
        /// The channel type as given.
        channel: String,
    },
}

impl Refusal {
    /// The status code that the server answers with.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::UnsupportedMediaType { .. } | Self::UnsupportedProfile { .. } => 415,
            Self::UnprocessableBody { .. } | Self::UnsupportedChannel { .. } => 422,
        }
    }
}

/// Read a subscription request as a server does: its media type first, then its `profile`,
/// then its body, then its channel type against the types the server offers.
///
/// Every `@context` of the body must be [`CONTEXT`]. The crate cannot tell what another
/// context does to the member names, and the protocol requires a refusal for one that the
/// server does not recognize.
///
/// # Errors
/// [`Refusal::UnsupportedMediaType`] for a media type other than `application/ld+json`,
/// [`Refusal::UnsupportedProfile`] for a `profile` list without [`CONTEXT`],
/// [`Refusal::UnprocessableBody`] for a body that is not JSON, has another context, or lacks
/// a type or a topic, and [`Refusal::UnsupportedChannel`] for a channel type not in `offered`.
/// Other parameters are ignored.
pub fn check_subscription(
    content_type: &str,
    body: &str,
    offered: &[&str],
) -> Result<SubscriptionRequest, Refusal> {
    let mut parts = split_outside_quotes(content_type, ';').into_iter();
    let media_type = parts.next().unwrap_or_default();
    if !media_type.eq_ignore_ascii_case(JSON_LD) {
        return Err(Refusal::UnsupportedMediaType {
            media_type: media_type.to_owned(),
        });
    }
    for part in parts {
        let Some((name, value)) = part.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("profile") {
            continue;
        }
        // JSON-LD gives `profile` as a space-separated list. One known URI satisfies it, and
        // a list with no known URI is refused.
        let value = value.trim().trim_matches('"');
        if !value.split_whitespace().any(|uri| uri == CONTEXT) {
            return Err(Refusal::UnsupportedProfile {
                profile: value.to_owned(),
            });
        }
    }
    let request =
        channel::read_request(body).map_err(|cause| Refusal::UnprocessableBody { cause })?;
    if !offered.contains(&request.channel_type.as_str()) {
        return Err(Refusal::UnsupportedChannel {
            channel: request.channel_type,
        });
    }
    Ok(request)
}

/// Splits `text` at each `separator` that lies outside a quoted string.
fn split_outside_quotes(text: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut quoted = false;
    let mut start = 0;
    for (at, character) in text.char_indices() {
        match character {
            '"' => quoted = !quoted,
            c if c == separator && !quoted => {
                parts.push(text.get(start..at).unwrap_or_default().trim());
                start = at + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(text.get(start..).unwrap_or_default().trim());
    parts
}
