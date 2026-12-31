// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The HTTP request that a protocol engine gives to its host, with the time and body limits of
//! one request.

use core::fmt;
use core::time::Duration;

use crate::host::Unavailable;

/// The method of a [`Fetching`] request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl Verb {
    /// The name of the method on the request line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// One request that the engine gives to the host.
#[derive(Clone, Copy, Debug)]
pub struct Fetching<'a> {
    /// The method.
    pub verb: Verb,
    /// The absolute address of the server.
    pub url: &'a str,
    /// The headers, by lower-case name, in the order they are sent.
    pub headers: &'a [(&'static str, &'a str)],
    /// The body, which is empty for `GET` and for a request that has no content.
    pub body: &'a [u8],
    /// The most time that this one request may take, from the call to the last byte
    /// of the answer.
    pub timeout: Duration,
    /// The most bytes of the response body that the engine accepts.
    pub max_body: usize,
}

/// A response, as the host read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    /// The status code.
    pub status: u16,
    /// The headers, with the names in lower case.
    pub headers: Vec<(String, String)>,
    /// The address that answered. A host that followed no redirect gives `None` or the exact
    /// text of [`Fetching::url`], and not the spelling of its own URL library. An engine can
    /// take another spelling for the answer of another address.
    pub final_url: Option<String>,
    /// The whole body, which holds at most [`Fetching::max_body`] bytes.
    pub body: Vec<u8>,
}

/// Why the host gave no response.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FetchError {
    /// The host could not make the request, or no answer came.
    Unavailable(Unavailable),
    /// The request took longer than its timeout.
    Timeout,
    /// The body is longer than [`Fetching::max_body`]. The host stopped reading at that size,
    /// so the engine never holds more than the limit.
    TooLarge {
        /// The limit that was exceeded.
        limit: usize,
        /// The status, the headers and the address that answered, with an empty body. An
        /// engine that needs no body of an answer that is not a success can read the status
        /// from it.
        response: Box<Fetched>,
    },
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(error) => error.fmt(f),
            Self::Timeout => f.write_str("the request took longer than its time limit"),
            Self::TooLarge { limit, .. } => {
                write!(f, "the body is longer than the limit of {limit} bytes")
            }
        }
    }
}

impl core::error::Error for FetchError {}

/// The HTTP client of the host.
///
/// A host that implements this trait keeps the rules below. An engine relies on them and does
/// not check them again, so the tests of the host must show that it keeps them.
///
/// - **Body length.** The host stops reading once the body is longer than
///   [`Fetching::max_body`], and returns [`FetchError::TooLarge`] with the status and headers
///   that it read. It never returns a body that is cut short and reports success.
/// - **Time.** The host gives up after [`Fetching::timeout`], counted from the call to the last
///   byte of the body, and returns [`FetchError::Timeout`]. The time to find the server and to
///   connect counts too.
/// - **Redirects.** The host follows no redirect. A `3xx` answer comes back as it is, with its
///   `Location` header, so that the engine checks each address that it visits.
/// - **Once.** The host sends each request once, also after a lost connection. If a write is
///   made and then sent again, the answer to the second request can deny the first: a creation
///   with `If-None-Match: *` would report that the resource existed. The engine can make a new
///   request after a refusal, such as one with a nonce that the server asks for.
pub trait Fetch {
    /// Make the request and read the whole answer, within both bounds.
    ///
    /// The engine calls this only while the time of its call is not spent. A request that the
    /// engine does not make is not an error of this method.
    /// # Errors
    /// [`FetchError`] for an answer that is not complete, or one that is over its limit.
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError>;
}

impl<F: Fetch + ?Sized> Fetch for &F {
    fn fetch(&self, request: Fetching<'_>) -> Result<Fetched, FetchError> {
        (**self).fetch(request)
    }
}
