// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Notifications: the descriptions of a resource, subscriptions to them, and deliveries to an
//! inbox. The protocol reads each document as [`purrack_notify`] does.

use purrack_exchange::{Clock, Fetch, Verb};
use purrack_notify::{
    Channel, DecodeError, Description, Features, JSON_LD, NAMESPACE, Service, SubscriptionRequest,
    read_description, read_subscription_response, short_name,
};
use purrdf_iri::vocab::rdf;
use purrdf_rdf::{RdfDataset, TermRef};

use crate::client::{Budget, Client, MAX_DOCUMENT_BODY, MAX_SMALL_BODY, http_url, success};
use crate::error::ReadError;
use crate::resource::Resource;
use crate::vocab::STORAGE_DESCRIPTION;

impl<F: Fetch, C: Clock> Client<F, C> {
    /// Read the notification descriptions that a resource names, through its `describedby`
    /// links and the link to its storage's description. Each is read as JSON-LD, and gives the
    /// subscription services and the channels that it describes. A description in another
    /// JSON-LD form than that of the protocol, such as the expanded form that Community Solid
    /// Server gives, is read as RDF.
    ///
    /// `describedby` is the general link to a resource's description, so a target that is not
    /// a notification description is passed over: one that is not `application/ld+json`, or
    /// one with a `@context` that the client does not load. A target that is a notification
    /// description and does not parse is an error. The result is empty if no target is one.
    /// Each target is at most [`MAX_DOCUMENT_BODY`] bytes. The body of the resource is not
    /// needed, so its length does not matter. All requests share one deadline, see
    /// [`Client::with_deadline`].
    ///
    /// # Errors
    /// [`ReadError::LinkField`] if a line of `Link` is malformed and no description is found, any
    /// [`ReadError`] of getting a target, including [`ReadError::Status`] for a target that
    /// answers with a failure, and [`ReadError::Notification`] for a notification description
    /// that does not parse, and [`ReadError::Document`] for an expanded one whose RDF does not parse.
    pub fn notification_descriptions(&self, url: &str) -> Result<Vec<Description>, ReadError> {
        let url = http_url(url)?;
        let budget = self.budget()?;
        let resource = success(self.head(&url, budget)?)?;
        let mut targets = resource.related("describedby")?;
        targets.extend(resource.related(STORAGE_DESCRIPTION)?);
        targets.sort();
        targets.dedup();
        let mut found = Vec::new();
        for target in &targets {
            found.extend(self.descriptions_in(target, budget)?);
        }
        if let (true, Some(error)) = (found.is_empty(), resource.link_faults().first()) {
            return Err(ReadError::LinkField {
                url: resource.url().to_owned(),
                error: *error,
            });
        }
        Ok(found)
    }

    /// Read one target, which gives nothing if it is not a notification description.
    fn descriptions_in(&self, target: &str, budget: Budget) -> Result<Vec<Description>, ReadError> {
        let target = http_url(target)?;
        let limits = self.within(budget, &target, MAX_DOCUMENT_BODY)?;
        let response = success(self.exchange_with(
            Verb::Get,
            &target,
            &[("accept", JSON_LD)],
            &[],
            limits,
        )?)?;
        if !is_json_ld(&response) {
            return Ok(Vec::new());
        }
        let text = json_ld_text(&response)?;
        match read_description(text) {
            Ok(description) => Ok(vec![description]),
            // A document that names a remote context is another document and is passed over.
            // A document with an inline context or none is read as RDF, and each fault is reported.
            Err(DecodeError::UnknownContext) => {
                if names_a_remote_context(text) {
                    return Ok(Vec::new());
                }
                let dataset = response.dataset()?;
                descriptions(&dataset).map_err(|error| notification(&response, error))
            }
            Err(error) => Err(notification(&response, error)),
        }
    }

    /// Ask a subscription service for a channel to the topics of `request`. The request is
    /// sent as a POST of `application/ld+json`, and the channel is read from the response.
    ///
    /// A refusal is a [`ReadError::Status`] whose code is the status that the service gives,
    /// such as 415 for a request whose media type it does not read, or 422 for a body or a
    /// channel type that it does not offer.
    ///
    /// The response is at most [`MAX_SMALL_BODY`] bytes. If a success is longer, the call fails
    /// although the service can have made the channel.
    ///
    /// # Errors
    /// [`ReadError::Notification`] if the request has no topic or the response does not read
    /// as the channel that was requested, [`ReadError::NotJsonLd`] for a response of another
    /// media type, and any other [`ReadError`] of the exchange.
    pub fn subscribe(
        &self,
        service: &str,
        request: &SubscriptionRequest,
    ) -> Result<Channel, ReadError> {
        let target = http_url(service)?;
        let body = request.to_json().map_err(|error| ReadError::Notification {
            url: target.as_str().to_owned(),
            error: Box::new(error),
        })?;
        let response = success(self.exchange_with(
            Verb::Post,
            &target,
            &[("accept", JSON_LD), ("content-type", JSON_LD)],
            body.as_bytes(),
            self.one(MAX_SMALL_BODY),
        )?)?;
        let text = json_ld_text(&response)?;
        read_subscription_response(text, request).map_err(|error| notification(&response, error))
    }

    /// Deliver `body` to an inbox with a POST of `media_type`. The inbox must answer with a
    /// success, and that response is returned.
    ///
    /// The response is at most [`MAX_SMALL_BODY`] bytes. If a success is longer, the call fails
    /// although the inbox can have taken the delivery.
    ///
    /// # Errors
    /// Any [`ReadError`] of the exchange, including [`ReadError::Status`] for an answer that
    /// is not a success.
    pub fn post_to_inbox(
        &self,
        inbox: &str,
        media_type: &str,
        body: &[u8],
    ) -> Result<Resource, ReadError> {
        success(self.exchange_with(
            Verb::Post,
            &http_url(inbox)?,
            &[("content-type", media_type)],
            body,
            self.one(MAX_SMALL_BODY),
        )?)
    }
}

/// Whether the media type of a response is `application/ld+json`, whatever its parameters.
fn is_json_ld(response: &Resource) -> bool {
    response
        .media_type()
        .and_then(|media| media.split(';').next())
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case(JSON_LD))
}

/// The body of a response as text, if its media type is `application/ld+json`.
fn json_ld_text(response: &Resource) -> Result<&str, ReadError> {
    if !is_json_ld(response) {
        return Err(ReadError::NotJsonLd {
            url: response.url().to_owned(),
            media_type: response.media_type().map(str::to_owned),
        });
    }
    std::str::from_utf8(response.body()).map_err(|error| {
        // The message of this error gives a position only, not the bytes.
        notification(
            response,
            DecodeError::NotJson {
                message: error.to_string(),
            },
        )
    })
}

fn notification(response: &Resource, error: DecodeError) -> ReadError {
    ReadError::Notification {
        url: response.url().to_owned(),
        error: Box::new(error),
    }
}

/// The terms whose values are IRIs in the context of the protocol. A blank node or a literal
/// in their place is refused.
const IRI_TERMS: [&str; 8] = [
    "subscription",
    "channel",
    "channelType",
    "feature",
    "topic",
    "receiveFrom",
    "sendTo",
    "sender",
];

/// The terms whose values are literals. A blank node in their place is refused.
const LITERAL_TERMS: [&str; 5] = ["startAt", "endAt", "state", "rate", "accept"];

/// Read the notification descriptions in the default graph of `dataset`: each subject with a
/// `notify:subscription` or a `notify:channel`. A blank node in their place has no identifier.
fn descriptions(dataset: &RdfDataset) -> Result<Vec<Description>, DecodeError> {
    let mut subjects: Vec<&str> = Vec::new();
    for quad in dataset.quad_refs().filter(|quad| quad.g.is_none()) {
        let TermRef::Iri(predicate) = quad.p else {
            continue;
        };
        if !matches!(notify_term(predicate), Some("subscription" | "channel")) {
            continue;
        }
        match quad.s {
            TermRef::Iri(subject) if !subjects.contains(&subject) => subjects.push(subject),
            TermRef::Iri(_) => {}
            _ => return Err(DecodeError::Missing { field: "id" }),
        }
    }
    subjects.sort_unstable();
    let description = |subject: &str| {
        let node = Node { dataset, subject };
        node.check_objects("subscription", true, |p| {
            notify_term(p) == Some("subscription")
        })?;
        node.check_objects("channel", true, |p| notify_term(p) == Some("channel"))?;
        Ok(Description {
            id: subject.to_owned(),
            services: node.each("subscription", |service| {
                service.check_terms()?;
                Ok(Service {
                    id: service.subject.to_owned(),
                    channel_type: short_name(service.iri("channelType")?).to_owned(),
                    features: service.names("feature"),
                })
            })?,
            channels: node.each("channel", |channel| {
                channel.check_terms()?;
                Ok(Channel {
                    id: channel.subject.to_owned(),
                    channel_type: channel.channel_type()?,
                    topics: channel.at_least_one("topic")?,
                    receive_from: channel.optional("receiveFrom")?,
                    send_to: channel.optional("sendTo")?,
                    sender: channel.optional("sender")?,
                    features: Features {
                        start_at: channel.optional("startAt")?,
                        end_at: channel.optional("endAt")?,
                        state: channel.optional("state")?,
                        rate: channel.optional("rate")?,
                        accept: channel.optional("accept")?,
                    },
                })
            })?,
        })
    };
    subjects.into_iter().map(description).collect()
}

/// The name of a term in the notifications namespace.
fn notify_term(iri: &str) -> Option<&str> {
    iri.strip_prefix(NAMESPACE)
}

/// A subject of the default graph, and its values for the terms of the protocol.
#[derive(Clone, Copy)]
struct Node<'a> {
    dataset: &'a RdfDataset,
    subject: &'a str,
}

impl<'a> Node<'a> {
    /// Refuse a value of a predicate that is not what the protocol allows in its place. A blank
    /// node in a service or channel place has no identifier. A literal is refused where an IRI
    /// is required, and a blank node anywhere else.
    fn check_objects(
        self,
        field: &'static str,
        iri_only: bool,
        matches: impl Fn(&str) -> bool,
    ) -> Result<(), DecodeError> {
        let quads = self.dataset.quad_refs().filter(|quad| quad.g.is_none());
        for quad in quads {
            let (TermRef::Iri(subject), TermRef::Iri(predicate)) = (quad.s, quad.p) else {
                continue;
            };
            if subject != self.subject || !matches(predicate) {
                continue;
            }
            match quad.o {
                TermRef::Iri(_) => {}
                TermRef::Blank { .. } if matches!(field, "subscription" | "channel") => {
                    return Err(DecodeError::Missing { field: "id" });
                }
                TermRef::Blank { .. } => return Err(DecodeError::NotText { field }),
                _ if iri_only => return Err(DecodeError::NotText { field }),
                _ => {}
            }
        }
        Ok(())
    }

    /// Check every term of the protocol that this node has.
    fn check_terms(self) -> Result<(), DecodeError> {
        for term in IRI_TERMS {
            self.check_objects(term, true, |p| notify_term(p) == Some(term))?;
        }
        for term in LITERAL_TERMS {
            self.check_objects(term, false, |p| notify_term(p) == Some(term))?;
        }
        self.check_objects("type", true, |p| p == rdf::TYPE)
    }

    /// The IRIs and the texts of literals that a predicate gives, in a fixed order.
    fn objects(self, matches: impl Fn(&str) -> bool) -> Vec<&'a str> {
        let quads = self.dataset.quad_refs().filter(|quad| quad.g.is_none());
        let mut found: Vec<_> = quads
            .filter_map(|quad| match (quad.s, quad.p, quad.o) {
                (
                    TermRef::Iri(subject),
                    TermRef::Iri(predicate),
                    TermRef::Iri(value) | TermRef::Literal { lexical: value, .. },
                ) if subject == self.subject && matches(predicate) => Some(value),
                _ => None,
            })
            .collect();
        found.sort_unstable();
        found
    }

    fn values(self, term: &str) -> Vec<&'a str> {
        self.objects(|predicate| notify_term(predicate) == Some(term))
    }

    fn each<T>(
        self,
        term: &str,
        read: impl Fn(Self) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let nodes = self.values(term).into_iter();
        nodes
            .map(|subject| read(Self { subject, ..self }))
            .collect()
    }

    fn names(self, term: &str) -> Vec<String> {
        let values = self.values(term).into_iter();
        values.map(|name| short_name(name).to_owned()).collect()
    }

    fn at_least_one(self, field: &'static str) -> Result<Vec<String>, DecodeError> {
        let found = self.values(field);
        if found.is_empty() {
            return Err(DecodeError::Missing { field });
        }
        Ok(found.into_iter().map(str::to_owned).collect())
    }

    fn optional(self, field: &'static str) -> Result<Option<String>, DecodeError> {
        match self.values(field)[..] {
            [] => Ok(None),
            [value] => Ok(Some(value.to_owned())),
            _ => Err(DecodeError::NotText { field }),
        }
    }

    /// The one IRI that `term` gives. None or several are refused.
    fn iri(self, term: &'static str) -> Result<&'a str, DecodeError> {
        match self.values(term)[..] {
            [value] => Ok(value),
            [] => Err(DecodeError::Missing { field: term }),
            _ => Err(DecodeError::NotText { field: term }),
        }
    }

    /// The one type of a channel. Types outside the namespace of the protocol do not count,
    /// unless no other is there.
    fn channel_type(self) -> Result<String, DecodeError> {
        let field = "type";
        let types = self.objects(|predicate| predicate == rdf::TYPE);
        let known: Vec<_> = types.iter().filter_map(|name| notify_term(name)).collect();
        match (&known[..], &types[..]) {
            ([one], _) | ([], [one]) => Ok((*one).to_owned()),
            ([], []) => Err(DecodeError::Missing { field }),
            _ => Err(DecodeError::NotText { field }),
        }
    }
}

/// Whether any node of the document names a remote context: a string, or an array that holds
/// one, in a member `@context` at any depth, including the items of a root array, or the
/// `@import` of an inline context. Another inline context needs no loading, so it does not
/// count, and neither does the data in an `@value`. The text has been read as JSON.
fn names_a_remote_context(text: &str) -> bool {
    use purrdf_lex::json::Value;
    fn names(value: &Value) -> bool {
        match value {
            Value::Object(object) => {
                let remote = match value.get("@context") {
                    Some(Value::String(_)) => true,
                    Some(Value::Array(items)) => {
                        items.iter().any(|item| matches!(item, Value::String(_)))
                    }
                    _ => matches!(value.get("@import"), Some(Value::String(_))),
                };
                let mut children = object.iter().filter(|(name, _)| *name != "@value");
                remote || children.any(|(_, child)| names(child))
            }
            Value::Array(items) => items.iter().any(names),
            _ => false,
        }
    }
    purrdf_lex::json::read(text).is_ok_and(|document| names(&document))
}
