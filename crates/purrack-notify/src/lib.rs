// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

use core::fmt;

use purrdf_lex::json::{self, Value};

/// The media type of a subscription request and of a notification message.
pub const JSON_LD: &str = "application/ld+json";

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
    /// The state of the resource after the change, if the message names one.
    pub state: Option<String>,
    /// When the change was published, if the message names it.
    pub published: Option<String>,
}

/// Why a notification message is not decoded.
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
    /// The `type` names no kind this crate decodes.
    UnknownKind {
        /// The value as given.
        kind: String,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson { message } => write!(f, "the message is not JSON: {message}"),
            Self::Missing { field } => write!(f, "the message has no {field:?} member"),
            Self::NotText { field } => write!(f, "the {field:?} member is not a string"),
            Self::UnknownKind { kind } => write!(f, "the message type {kind:?} is not known"),
        }
    }
}

impl core::error::Error for DecodeError {}

/// Decode one notification message from its JSON-LD text.
///
/// `id`, `type` and `object` are required. `state` and `published` are read when present.
///
/// # Errors
/// [`DecodeError`] when the text is not JSON, a required member is absent or not a string, or
/// the `type` is not a kind this crate decodes.
pub fn decode(text: &str) -> Result<Event, DecodeError> {
    let message = json::read(text).map_err(|error| DecodeError::NotJson {
        message: error.to_string(),
    })?;
    let kind = match required(&message, "type")? {
        "Create" => Kind::Create,
        "Update" => Kind::Update,
        "Delete" => Kind::Delete,
        "Add" => Kind::Add,
        "Remove" => Kind::Remove,
        other => {
            return Err(DecodeError::UnknownKind {
                kind: other.to_owned(),
            });
        }
    };
    Ok(Event {
        id: required(&message, "id")?.to_owned(),
        kind,
        object: required(&message, "object")?.to_owned(),
        state: optional(&message, "state")?,
        published: optional(&message, "published")?,
    })
}

fn required<'v>(message: &'v Value, field: &'static str) -> Result<&'v str, DecodeError> {
    let value = message.get(field).ok_or(DecodeError::Missing { field })?;
    value.as_str().ok_or(DecodeError::NotText { field })
}

fn optional(message: &Value, field: &'static str) -> Result<Option<String>, DecodeError> {
    match message.get(field) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .map(|text| Some(text.to_owned()))
            .ok_or(DecodeError::NotText { field }),
    }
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
            Self::UnsupportedMediaType { .. } => 415,
            Self::UnsupportedChannel { .. } => 422,
        }
    }
}

/// Check a subscription request before it is answered: its media type first, then its channel
/// type against the types the server offers.
///
/// # Errors
/// [`Refusal::UnsupportedMediaType`] for a media type other than `application/ld+json`, with any
/// parameters ignored, and [`Refusal::UnsupportedChannel`] for a channel type not in `offered`.
pub fn check_subscription(
    content_type: &str,
    channel: &str,
    offered: &[&str],
) -> Result<(), Refusal> {
    let media_type = content_type.split(';').next().map_or("", str::trim);
    if !media_type.eq_ignore_ascii_case(JSON_LD) {
        return Err(Refusal::UnsupportedMediaType {
            media_type: media_type.to_owned(),
        });
    }
    if !offered.contains(&channel) {
        return Err(Refusal::UnsupportedChannel {
            channel: channel.to_owned(),
        });
    }
    Ok(())
}
