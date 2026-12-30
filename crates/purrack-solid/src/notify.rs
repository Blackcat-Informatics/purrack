// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Notifications: the descriptions of a resource, subscriptions to them, and deliveries to an
//! inbox. The protocol reads each document as [`purrack_notify`] does.

use purrack_notify::{
    Channel, DecodeError, Description, Features, JSON_LD, NAMESPACE, Service, SubscriptionRequest,
    read_description, read_subscription_response, short_name,
};
use purrdf_iri::vocab::rdf;
use purrdf_rdf::{RdfDataset, TermRef};
use purrdf_sparql_eval::{HttpExchange, HttpMethod};

use crate::client::{Client, http_url, success};
use crate::error::ReadError;
use crate::resource::Resource;
use crate::vocab::STORAGE_DESCRIPTION;

impl<E: HttpExchange> Client<E> {
    /// Read the notification descriptions that a resource names, through its `describedby`
    /// links and the link to its storage's description. Each is read as JSON-LD, and gives the
    /// subscription services and the channels that it describes. A description in another
    /// JSON-LD form than that of the protocol, such as the expanded form that Community Solid
    /// Server gives, is read as RDF.
    ///
    /// `describedby` is the general link to a resource's description, so a target that is not
    /// a notification description is passed over: one that is not `application/ld+json`,
    /// one that names no service and no channel, or one with a context that is not known, which
    /// the client does not fetch. A target that is one and does not parse is an error. The result is empty if no target is a notification description.
    ///
    /// # Errors
    /// [`ReadError::LinkField`] if a line of `Link` is malformed and no description is found, any
    /// [`ReadError`] of getting a target, including [`ReadError::Status`] for a target that
    /// answers with a failure, and [`ReadError::Notification`] for a notification description
    /// that does not parse.
    pub fn notification_descriptions(&self, url: &str) -> Result<Vec<Description>, ReadError> {
        let resource = self.get(url)?;
        let mut targets = resource.related("describedby")?;
        targets.extend(resource.related(STORAGE_DESCRIPTION)?);
        targets.sort();
        targets.dedup();
        let mut found = Vec::new();
        for target in &targets {
            found.extend(self.descriptions_in(target)?);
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
    fn descriptions_in(&self, target: &str) -> Result<Vec<Description>, ReadError> {
        let response = success(self.exchange_with(
            HttpMethod::Get,
            &http_url(target)?,
            &[("accept", JSON_LD)],
            &[],
        )?)?;
        if !is_json_ld(&response) {
            return Ok(Vec::new());
        }
        let text = json_ld_text(&response)?;
        match read_description(text) {
            Ok(description) => Ok(vec![description]),
            // A document in another context is a description only if it uses the terms of the
            // protocol. Such a document is read as RDF, and each fault is reported.
            Err(DecodeError::UnknownContext) => {
                if !text.contains(NAMESPACE) {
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
            HttpMethod::Post,
            &target,
            &[("accept", JSON_LD), ("content-type", JSON_LD)],
            body.as_bytes(),
        )?)?;
        let text = json_ld_text(&response)?;
        read_subscription_response(text, request).map_err(|error| notification(&response, error))
    }

    /// Deliver `body` to an inbox with a POST of `media_type`. The inbox must answer with a
    /// success, and that response is returned.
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
            HttpMethod::Post,
            &http_url(inbox)?,
            &[("content-type", media_type)],
            body,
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

/// Read the notification descriptions in the default graph of `dataset`: each subject with a
/// `notify:subscription` or a `notify:channel`. A blank node in that place has no identifier,
/// and a value that is not an IRI is refused.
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
        node.check_values("subscription")?;
        node.check_values("channel")?;
        Ok(Description {
            id: subject.to_owned(),
            services: node.each("subscription", |service| {
                Ok(Service {
                    id: service.subject.to_owned(),
                    channel_type: short_name(&service.iri("channelType")?).to_owned(),
                    features: service.names("feature"),
                })
            })?,
            channels: node.each("channel", |channel| {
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

    /// Refuse a value of `term` that is not an IRI: a blank node is a service or channel
    /// without an identifier, and a literal is not a resource.
    fn check_values(self, term: &str) -> Result<(), DecodeError> {
        self.check_objects(|predicate| notify_term(predicate) == Some(term))
    }

    fn check_objects(self, matches: impl Fn(&str) -> bool) -> Result<(), DecodeError> {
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
                TermRef::Blank { .. } => return Err(DecodeError::Missing { field: "id" }),
                _ => {
                    return Err(DecodeError::NotText {
                        field: "subscription",
                    });
                }
            }
        }
        Ok(())
    }

    /// The one IRI that `term` gives, which is refused if it is a literal or a blank node.
    fn iri(self, term: &'static str) -> Result<String, DecodeError> {
        self.check_values(term)?;
        self.values(term)
            .first()
            .map(|value| (*value).to_owned())
            .ok_or(DecodeError::Missing { field: term })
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

    /// The one type of a channel. Types outside the namespace of the protocol do not count,
    /// unless no other is there.
    fn channel_type(self) -> Result<String, DecodeError> {
        let field = "type";
        self.check_objects(|predicate| predicate == rdf::TYPE)?;
        let types = self.objects(|predicate| predicate == rdf::TYPE);
        let known: Vec<_> = types.iter().filter_map(|name| notify_term(name)).collect();
        match (&known[..], &types[..]) {
            ([one], _) | ([], [one]) => Ok((*one).to_owned()),
            ([], []) => Err(DecodeError::Missing { field }),
            _ => Err(DecodeError::NotText { field }),
        }
    }
}
