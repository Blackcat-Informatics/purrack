// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use purrack_exchange::{Clock, Fetch};
use purrack_write::{Outcome, WriteRequest};

use crate::client::{Client, http_url};
use crate::error::ReadError;
use crate::resource::Resource;

/// The answer of a server to a write.
#[derive(Clone, Debug)]
#[must_use = "a server can refuse a write, and the outcome says so"]
pub struct Written {
    /// What the status says.
    pub outcome: Outcome,
    /// The response, such as its `ETag`, and its `Location` if the server chose the name. Its
    /// body is empty if it was over [`MAX_SMALL_BODY`](crate::MAX_SMALL_BODY).
    pub response: Resource,
}

impl<F: Fetch, C: Clock> Client<F, C> {
    /// Send a write that [`purrack_write`] built, once, and give the outcome that the server
    /// states. Its functions check a patch, a graph and a condition before a request exists, so
    /// a refused one is never sent.
    ///
    /// An answer of any status is an outcome and not an error. That includes a redirect, which
    /// is not followed. The fragment of the target is not sent, so a write to `card#me` is one to
    /// the whole of `card`.
    ///
    /// An error can leave the write in doubt. With [`ReadError::Exchange`] and
    /// [`ReadError::Redirected`], the server can have made the write although its answer did not
    /// come. Read the resource before the write is sent again.
    ///
    /// # Errors
    /// [`ReadError::Url`] if the target is not a URL of HTTP, before anything is sent,
    /// [`ReadError::Exchange`] if no answer came, and [`ReadError::Redirected`] if another URL
    /// answered. If the host names an answering URL that is not one of HTTP, the error is
    /// [`ReadError::Url`] with that URL, and the write is in doubt too.
    pub fn write(&self, request: &WriteRequest) -> Result<Written, ReadError> {
        let target = http_url(&request.target)?;
        let headers = request.headers.iter();
        let headers: Vec<_> = headers
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let body = request.body.as_deref().unwrap_or_default();
        let response =
            self.exchange_with(request.method, &target, &headers, body, self.one_head())?;
        if response.url() != target.as_str() {
            let answered = response.url().split('?').next().unwrap_or_default();
            return Err(ReadError::Redirected {
                url: target.as_str().to_owned(),
                answered: answered.to_owned(),
            });
        }
        Ok(Written {
            outcome: Outcome::from_status(response.status()),
            response,
        })
    }
}
