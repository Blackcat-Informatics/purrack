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
    /// The result is empty if the resource names no description.
    ///
    /// # Errors
    /// Any [`ReadError`] of getting the resource or a description, including
    /// [`ReadError::NotJsonLd`] for a description of another media type, and
    /// [`ReadError::Notification`] for one that does not parse.
    pub fn notification_descriptions(&self, url: &str) -> Result<Vec<Description>, ReadError> {
        let resource = self.get(url)?;
        let mut targets = resource.related("describedby")?;
        targets.extend(resource.related(STORAGE_DESCRIPTION)?);
        targets.sort();
        targets.dedup();
        targets
            .iter()
            .map(|target| self.description(target))
            .collect()
    }

    fn description(&self, target: &str) -> Result<Description, ReadError> {
        let response = success(self.exchange_with(
            HttpMethod::Get,
            &http_url(target)?,
            &[("accept", JSON_LD)],
            &[],
        )?)?;
        let text = json_ld_text(&response)?;
        read_description(text).map_err(|error| notification(&response, error))
    }

    /// Ask a subscription service for a channel to the topics of `request`. The request is
    /// sent as a POST of `application/ld+json`, and the channel is read from the response.
    ///
    /// A refusal is a [`ReadError::Status`] whose code is the status that the service gives:
    /// 415 for a request whose media type it does not read, and 422 for a body or a channel
    /// type that it does not offer.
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

/// The body of a response as text, if its media type is `application/ld+json`.
fn json_ld_text(response: &Resource) -> Result<&str, ReadError> {
    let essence = response
        .media_type()
        .and_then(|media| media.split(';').next())
        .map(str::trim);
    if !essence.is_some_and(|essence| essence.eq_ignore_ascii_case(JSON_LD)) {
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
