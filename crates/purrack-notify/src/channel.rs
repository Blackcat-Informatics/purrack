// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Description resources, subscription services and notification channels.

use purrdf_lex::json::{self, Object, Value};

use crate::{
    CONTEXT, DecodeError, at_least_one, identifier, is_known_context, optional, parse,
    refuse_repeats, required, short_name, texts, values,
};

/// What a description resource says about the notifications for a resource or a storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    /// The identifier that the document gives.
    pub id: String,
    /// The services that create a channel on request.
    pub services: Vec<Service>,
    /// The channels that exist already.
    pub channels: Vec<Channel>,
}

/// A subscription service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    /// The URL that a subscription request is sent to.
    pub id: String,
    /// The type of the channels it creates, in its [short form](short_name).
    pub channel_type: String,
    /// The names of the features that a request can set, in their [short form](short_name).
    pub features: Vec<String>,
}

/// The features that the protocol defines for every channel type. Each value is kept as the
/// document writes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Features {
    /// When the channel starts, an `xsd:dateTime`.
    pub start_at: Option<String>,
    /// When the channel ends, an `xsd:dateTime`.
    pub end_at: Option<String>,
    /// The last known state of the topic.
    pub state: Option<String>,
    /// The least time between two messages, an `xsd:duration`.
    pub rate: Option<String>,
    /// The media types that the receiver accepts, as an `Accept` value.
    pub accept: Option<String>,
}

/// A notification channel.
///
/// Its `Debug` text leaves out `id` and `receive_from`. On Community Solid Server both hold the
/// secret part of the channel's address.
#[derive(Clone, PartialEq, Eq)]
pub struct Channel {
    /// The identifier of the channel.
    pub id: String,
    /// The channel type, in its [short form](short_name).
    pub channel_type: String,
    /// The resources that its messages are about.
    pub topics: Vec<String>,
    /// Where the receiver connects, for a type in which the receiver does so.
    pub receive_from: Option<String>,
    /// Where the sender delivers, for a type in which the sender does so.
    pub send_to: Option<String>,
    /// Who delivers the messages.
    pub sender: Option<String>,
    /// The features in force.
    pub features: Features,
}

impl core::fmt::Debug for Channel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Channel")
            .field("id", &"<redacted>")
            .field("channel_type", &self.channel_type)
            .field("topics", &self.topics)
            .field(
                "receive_from",
                &self.receive_from.as_ref().map(|_| "<redacted>"),
            )
            .field("send_to", &self.send_to)
            .field("sender", &self.sender)
            .field("features", &self.features)
            .finish()
    }
}

/// The channel that a client asks a subscription service for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionRequest {
    /// The channel type, which the service must offer.
    pub channel_type: String,
    /// The resources to receive messages about. The protocol requires at least one.
    pub topics: Vec<String>,
    /// Where the sender delivers, for a type in which the sender does so.
    pub send_to: Option<String>,
    /// The features to set.
    pub features: Features,
}

impl SubscriptionRequest {
    /// The body of the request as [`JSON_LD`](crate::JSON_LD).
    ///
    /// # Errors
    /// [`DecodeError::Missing`] when the request has no topic.
    pub fn to_json(&self) -> Result<String, DecodeError> {
        if self.topics.is_empty() {
            return Err(DecodeError::Missing { field: "topic" });
        }
        let mut body = Object::new()
            .with("@context", Value::array([CONTEXT]))
            .with("type", self.channel_type.as_str())
            .with("topic", Value::array(&self.topics));
        let features = &self.features;
        for (name, value) in [
            ("sendTo", &self.send_to),
            ("startAt", &features.start_at),
            ("endAt", &features.end_at),
            ("state", &features.state),
            ("rate", &features.rate),
            ("accept", &features.accept),
        ] {
            if let Some(value) = value {
                body.push(name, value.as_str());
            }
        }
        Ok(json::write_compact(&Value::Object(body)))
    }
}

/// Read a description resource from its JSON-LD text.
///
/// The document must use [`CONTEXT`] or
/// [`COMMUNITY_SERVER_CONTEXT`](crate::COMMUNITY_SERVER_CONTEXT) and its member names. Another JSON-LD form of the same
/// graph is not read.
///
/// # Errors
/// [`DecodeError`] when the text is not JSON or does not use the context, or when the
/// document, a service or a channel lacks a required member, repeats a member or has one that
/// is not a string.
pub fn read_description(text: &str) -> Result<Description, DecodeError> {
    let document = in_context(text)?;
    Ok(Description {
        id: identifier(&document)?,
        services: values(&document, "subscription")
            .iter()
            .map(service)
            .collect::<Result<_, _>>()?,
        channels: values(&document, "channel")
            .iter()
            .map(channel)
            .collect::<Result<_, _>>()?,
    })
}

/// Read a notification channel from its JSON-LD text.
///
/// # Errors
/// As for [`read_description`].
pub fn read_channel(text: &str) -> Result<Channel, DecodeError> {
    channel(&in_context(text)?)
}

/// Read the channel that a service created for `request`.
///
/// The service can set features to other values than the request did.
///
/// # Errors
/// As for [`read_channel`], and [`DecodeError::NotRequested`] when the channel has another
/// type or lacks a requested topic.
pub fn read_subscription_response(
    text: &str,
    request: &SubscriptionRequest,
) -> Result<Channel, DecodeError> {
    let channel = read_channel(text)?;
    if channel.channel_type != short_name(&request.channel_type) {
        return Err(DecodeError::NotRequested { field: "type" });
    }
    if !request
        .topics
        .iter()
        .all(|topic| channel.topics.contains(topic))
    {
        return Err(DecodeError::NotRequested { field: "topic" });
    }
    Ok(channel)
}

fn in_context(text: &str) -> Result<Value, DecodeError> {
    let document = parse(text)?;
    if values(&document, "@context").iter().any(is_known_context) {
        Ok(document)
    } else {
        Err(DecodeError::UnknownContext)
    }
}

fn service(value: &Value) -> Result<Service, DecodeError> {
    refuse_repeats(value)?;
    Ok(Service {
        id: identifier(value)?,
        channel_type: short_name(required(value, "channelType")?).to_owned(),
        features: texts(value, "feature")?
            .iter()
            .map(|name| short_name(name).to_owned())
            .collect(),
    })
}

fn channel(value: &Value) -> Result<Channel, DecodeError> {
    refuse_repeats(value)?;
    Ok(Channel {
        id: identifier(value)?,
        channel_type: short_name(required(value, "type")?).to_owned(),
        topics: at_least_one(value, "topic")?,
        receive_from: optional(value, "receiveFrom")?,
        send_to: optional(value, "sendTo")?,
        sender: optional(value, "sender")?,
        features: features(value)?,
    })
}

fn features(value: &Value) -> Result<Features, DecodeError> {
    Ok(Features {
        start_at: optional(value, "startAt")?,
        end_at: optional(value, "endAt")?,
        state: optional(value, "state")?,
        rate: optional(value, "rate")?,
        accept: optional(value, "accept")?,
    })
}

/// Read the body of a subscription request, in which every context must be a known one.
pub(crate) fn read_request(text: &str) -> Result<SubscriptionRequest, DecodeError> {
    let body = in_context(text)?;
    if !values(&body, "@context").iter().all(is_known_context) {
        return Err(DecodeError::UnknownContext);
    }
    Ok(SubscriptionRequest {
        channel_type: short_name(required(&body, "type")?).to_owned(),
        topics: at_least_one(&body, "topic")?,
        send_to: optional(&body, "sendTo")?,
        features: features(&body)?,
    })
}
