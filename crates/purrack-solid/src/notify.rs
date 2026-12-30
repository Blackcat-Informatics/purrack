// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Notifications: the descriptions of a resource, subscriptions to them, and deliveries to an
//! inbox. The protocol reads each document as [`purrack_notify`] does.

use purrack_notify::{
    Channel, DecodeError, Description, JSON_LD, SubscriptionRequest, read_description,
    read_subscription_response,
};
use purrdf_sparql_eval::{HttpExchange, HttpMethod};

use crate::client::{Client, http_url, success};
use crate::error::ReadError;
use crate::resource::Resource;
use crate::vocab::STORAGE_DESCRIPTION;

impl<E: HttpExchange> Client<E> {
    /// Read the notification descriptions that a resource names, through its `describedby`
    /// links and the link to its storage's description. Each is read as JSON-LD, and gives the
    /// subscription services and the channels that it describes.
    ///
    /// `describedby` is the general link to a resource's description, so a target that is not
    /// a notification description is passed over: one that is not `application/ld+json`, or
    /// one that does not use the notifications context. A target that is one and does not
    /// parse is an error. The result is empty if no target is a notification description.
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
            if let Some(description) = self.description(target)? {
                found.push(description);
            }
        }
        if let (true, Some(error)) = (found.is_empty(), resource.link_faults().first()) {
            return Err(ReadError::LinkField {
                url: resource.url().to_owned(),
                error: *error,
            });
        }
        Ok(found)
    }

    /// Read one target, or `None` if it is not a notification description.
    fn description(&self, target: &str) -> Result<Option<Description>, ReadError> {
        let response = success(self.exchange_with(
            HttpMethod::Get,
            &http_url(target)?,
            &[("accept", JSON_LD)],
            &[],
        )?)?;
        if !is_json_ld(&response) {
            return Ok(None);
        }
        let text = json_ld_text(&response)?;
        match read_description(text) {
            Ok(description) => Ok(Some(description)),
            Err(DecodeError::UnknownContext) => Ok(None),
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
