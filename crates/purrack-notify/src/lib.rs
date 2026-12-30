// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

use core::fmt;

use purrdf_lex::json::{self, Value};

mod channel;
mod receive;

pub use channel::{
    Channel, Description, Features, Service, SubscriptionRequest, read_channel, read_description,
    read_subscription_response,
};

pub use receive::{ConnectError, Connection, Connector, Messages, ReceiveError, Unconnected};

/// The media type of a subscription request and of a notification message.
pub const JSON_LD: &str = "application/ld+json";

/// The JSON-LD context of the protocol, and the value of its `profile` parameter.
pub const CONTEXT: &str = "https://www.w3.org/ns/solid/notifications-context/v1";

/// The context that Community Solid Server 7.3.1 writes in place of [`CONTEXT`]. The members
/// that this crate reads mean the same in both.
pub const COMMUNITY_SERVER_CONTEXT: &str = "https://www.w3.org/ns/solid/notification/v1";

/// The namespace of the protocol's terms.
pub const NAMESPACE: &str = "http://www.w3.org/ns/solid/notifications#";

/// The short form of a name in [`NAMESPACE`], such as a channel type or a feature. A document
/// can write one name as `WebSocketChannel2023`, with the prefix `notify:` or as the full IRI.
/// A name outside the namespace is returned as it is.
#[must_use]
pub fn short_name(name: &str) -> &str {
    name.strip_prefix(NAMESPACE)
        .or_else(|| name.strip_prefix("notify:"))
        .unwrap_or(name)
}

fn is_known_context(context: &Value) -> bool {
    *context == CONTEXT || *context == COMMUNITY_SERVER_CONTEXT
}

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
    /// An object has two members with one name, so its meaning is not certain.
    Repeated {
        /// The member name.
        field: String,
    },
    /// A member is present but is not one string, or not a list of strings if it can hold
    /// several. A list with a `null` in it is refused too, although JSON-LD drops the `null`.
    NotText {
        /// The member name.
        field: &'static str,
    },
    /// The `type` of a message names no kind this crate decodes, or more than one.
    UnknownKind {
        /// The values as given, separated by commas.
        kind: String,
    },
    /// The document uses neither [`CONTEXT`] nor [`COMMUNITY_SERVER_CONTEXT`], so its member names have no known meaning.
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
            Self::Repeated { field } => write!(f, "the document repeats the {field:?} member"),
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
/// present. A message can state several types. They must name exactly one [`Kind`], and other
/// types are ignored. The identifiers and the time are kept as the message writes them, and
/// their form is not checked.
///
/// # Errors
/// [`DecodeError`] when the text is not JSON, a required member is absent, any
/// member is repeated, a member that is read is not a string, or the types do not name exactly one kind.
pub fn decode(text: &str) -> Result<Event, DecodeError> {
    let message = parse(text)?;
    let types = at_least_one(&message, "type")?;
    let mut kinds = types.iter().filter_map(|name| kind(name));
    let first = kinds.clone().next();
    let (Some(kind), true) = (kinds.next(), kinds.all(|other| Some(other) == first)) else {
        return Err(DecodeError::UnknownKind {
            kind: types.join(", "),
        });
    };
    Ok(Event {
        id: identifier(&message)?,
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
    let document = json::read(text).map_err(|error| DecodeError::NotJson {
        message: error.to_string(),
    })?;
    refuse_repeats(&document)?;
    Ok(document)
}

/// The reader keeps repeated names, and a lookup finds only the first.
fn refuse_repeats(value: &Value) -> Result<(), DecodeError> {
    match value.as_object().and_then(json::Object::first_duplicate) {
        Some(field) => Err(DecodeError::Repeated {
            field: field.to_owned(),
        }),
        None => Ok(()),
    }
}

fn required<'v>(document: &'v Value, field: &'static str) -> Result<&'v str, DecodeError> {
    match values(document, field) {
        [] => Err(DecodeError::Missing { field }),
        [value] => value.as_str().ok_or(DecodeError::NotText { field }),
        _ => Err(DecodeError::NotText { field }),
    }
}

fn optional(document: &Value, field: &'static str) -> Result<Option<String>, DecodeError> {
    match required(document, field) {
        Ok(text) => Ok(Some(text.to_owned())),
        Err(DecodeError::Missing { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The `id` member. JSON-LD allows only a string for it, and no array.
fn identifier(document: &Value) -> Result<String, DecodeError> {
    let field = "id";
    match document.get(field) {
        None | Some(Value::Null) => Err(DecodeError::Missing { field }),
        Some(value) => value
            .as_str()
            .map(str::to_owned)
            .ok_or(DecodeError::NotText { field }),
    }
}

/// The values of a member other than `id`. JSON-LD treats one value and an array of that value
/// alike, and treats `null` as an absent member.
fn values<'v>(document: &'v Value, field: &str) -> &'v [Value] {
    match document.get(field) {
        None | Some(Value::Null) => &[],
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
    /// 415: the request is not `application/ld+json`, or the parameters of its `Content-Type`
    /// are not valid.
    UnsupportedMediaType {
        /// The media type as given, or the whole `Content-Type` if its parameters are not
        /// valid.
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
        /// The channel type, in its short form if it is in [`NAMESPACE`].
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
/// Every `@context` of the body must be [`CONTEXT`] or [`COMMUNITY_SERVER_CONTEXT`]. The crate cannot tell what another
/// context does to the member names, and the protocol requires a refusal for one that the
/// server does not recognize.
///
/// # Errors
/// [`Refusal::UnsupportedMediaType`] for a media type other than `application/ld+json` or for
/// parameters that are not valid, such as a quoted string that does not end,
/// [`Refusal::UnsupportedProfile`] for a `profile` list without [`CONTEXT`],
/// [`Refusal::UnprocessableBody`] for a body that is not JSON, has another context, repeats a
/// member, lacks a type or a topic, or has a member that is not a string, and
/// [`Refusal::UnsupportedChannel`] for a channel type not in `offered`.
///
/// A `profile` with a URI must be a quoted string, because a URI has characters that a token
/// cannot hold. Each `profile` must list the context if the parameter is repeated. Other parameters are
/// ignored.
///
/// A member that the result has no field for, such as a feature of one channel type, is not
/// reported. A server that supports such features reads them from the body itself.
pub fn check_subscription(
    content_type: &str,
    body: &str,
    offered: &[&str],
) -> Result<SubscriptionRequest, Refusal> {
    let refuse_media_type = |media_type: &str| Refusal::UnsupportedMediaType {
        media_type: media_type.to_owned(),
    };
    let end = content_type.find(';').unwrap_or(content_type.len());
    let (media_type, rest) = content_type.split_at(end);
    let media_type = media_type.trim_matches([' ', '\t']);
    if !media_type.eq_ignore_ascii_case(JSON_LD) {
        return Err(refuse_media_type(media_type));
    }
    for (name, value) in parameters(rest).ok_or_else(|| refuse_media_type(content_type))? {
        if name.eq_ignore_ascii_case("profile")
            && !value.split_whitespace().any(|uri| uri == CONTEXT)
        {
            return Err(Refusal::UnsupportedProfile { profile: value });
        }
    }
    let request =
        channel::read_request(body).map_err(|cause| Refusal::UnprocessableBody { cause })?;
    if !offered
        .iter()
        .any(|offer| short_name(offer) == request.channel_type)
    {
        return Err(Refusal::UnsupportedChannel {
            channel: request.channel_type,
        });
    }
    Ok(request)
}

/// The parameters that follow a media type, with quoted strings replaced by their content, or
/// `None` if they do not follow the grammar of RFC 9110. A backslash in a quoted string stands
/// for the character after it, which can be a quote.
fn parameters(mut rest: &str) -> Option<Vec<(&str, String)>> {
    const SPACE: [char; 2] = [' ', '\t'];
    let mut found = Vec::new();
    loop {
        rest = rest.trim_start_matches(SPACE);
        if rest.is_empty() {
            return Some(found);
        }
        rest = rest.strip_prefix(';')?.trim_start_matches(SPACE);
        // The grammar allows a semicolon with no parameter after it.
        if rest.is_empty() || rest.starts_with(';') {
            continue;
        }
        let (name, after) = rest.split_once('=').filter(|(name, _)| is_token(name))?;
        let (value, after) = if let Some(quoted) = after.strip_prefix('"') {
            unquote(quoted)?
        } else {
            let end = after.find([';', ' ', '\t']).unwrap_or(after.len());
            let (value, after) = after.split_at(end);
            (is_token(value).then(|| value.to_owned())?, after)
        };
        found.push((name, value));
        rest = after;
    }
}

/// Whether `text` is a token of RFC 9110.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

/// The content of a quoted string and the text after it, or `None` if it does not end or has a
/// control character other than a tab.
fn unquote(quoted: &str) -> Option<(String, &str)> {
    let mut content = String::new();
    let mut characters = quoted.chars();
    loop {
        let character = match characters.next()? {
            '"' => return Some((content, characters.as_str())),
            '\\' => characters.next()?,
            other => other,
        };
        if character.is_control() && character != '\t' {
            return None;
        }
        content.push(character);
    }
}
