// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_exchange::header::HeaderError;
use purrack_exchange::{FetchError, Unavailable};
use purrdf_iri::IriError;
use purrdf_rdf::RdfDiagnostic;

use crate::client::without_userinfo;
use crate::resource::Resource;

/// Why a resource could not be read, written, subscribed to, or delivered to.
///
/// The text of an error hides what can be the password in a URL that is refused, in a link
/// target and in a location, and it leaves out the query of a location. It repeats the
/// message of the host, the target of a link and the media type, and the diagnostic of a
/// parser can quote the document.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError {
    /// The text is no absolute URL of HTTP or HTTPS, or it has userinfo, which RFC 9110
    /// does not allow in a request.
    Url {
        /// The text as it was given, with `***` in place of what can be userinfo.
        url: String,
    },
    /// The URL is not one of HTTPS, which a login provider, a token request and an access
    /// token need.
    NotHttps {
        /// The URL.
        url: String,
    },
    /// The host gave no complete response to the request. `failure` says why, such as
    /// [`FetchError::Timeout`], which is also the error of a call whose deadline passed, or
    /// [`FetchError::TooLarge`] for a success over its limit. The
    /// response in the latter has its status and no header field, since one can be private.
    Exchange {
        /// The URL that was asked for.
        url: String,
        /// The reason that the host gives.
        failure: FetchError,
    },
    /// The host tells no time, so a call that has a deadline cannot measure it. No further
    /// request is sent.
    Clock(Unavailable),
    /// The status is not a success. The response keeps its header fields, such as the
    /// `Location` of a redirect and the `WWW-Authenticate` of a refusal. Its body is empty if
    /// it was over the limit of the request.
    Status(Box<Resource>),
    /// Another URL than the target answered a write, so the host followed a redirect, which
    /// [`Fetch`](purrack_exchange::Fetch) does not allow. The answer does not say if the write
    /// was made.
    Redirected {
        /// The target of the write.
        url: String,
        /// The URL that answered.
        answered: String,
    },
    /// A line of the field `Link` is malformed, so the link that a caller needs may be
    /// the one that is missing. The error names the URL that answered.
    LinkField {
        /// The URL that answered.
        url: String,
        /// The first fault in the field.
        error: HeaderError,
    },
    /// RDF is needed, and the response has another media type.
    NotRdf {
        /// The URL that answered.
        url: String,
        /// The field `Content-Type` as it was written, if there is one.
        media_type: Option<String>,
    },
    /// The body does not parse as the media type that the response names. A
    /// JSON-LD document whose context is a remote URL fails this way as well,
    /// because the client loads no remote context.
    Document {
        /// The URL that answered.
        url: String,
        /// The field `Content-Type` as it was written.
        media_type: String,
        /// The fault that the parser found.
        diagnostic: Box<RdfDiagnostic>,
    },
    /// The target of a link does not resolve against the URL of its response.
    Link {
        /// The target as it was written, with `***` in place of what can be userinfo.
        target: String,
        /// The fault in it.
        error: IriError,
    },
    /// The walk to the storage would take more requests than the limit allows.
    WalkLimit {
        /// The URL whose storage was sought.
        url: String,
        /// The limit, in requests.
        limit: usize,
    },
    /// The path of the URL does not end in a slash, so it names no container.
    NotContainer {
        /// The URL that answered.
        url: String,
    },
    /// The resource names more than one access control document with its `acl` link.
    AccessLinks {
        /// The URL that answered.
        url: String,
        /// How many documents it names.
        count: usize,
    },
    /// The access control document does not have the media type `text/turtle`.
    AccessMedia {
        /// The URL of the document.
        url: String,
        /// The field `Content-Type` as it was written, if there is one.
        media_type: Option<String>,
    },
    /// The access control document does not parse in the language its server states.
    /// The text of the error leaves out the parser's diagnostic, which can quote the
    /// document. [`source`](core::error::Error::source) gives it.
    Access {
        /// The URL of the document.
        url: String,
        /// The fault that the parser found.
        error: Box<purrack_acl::Error>,
    },
    /// The walk for the controlling document met a document in Access Control Policy. The
    /// walk reads only Web Access Control, so it stops here and does not skip the document.
    NotWac {
        /// The URL of the document.
        url: String,
    },
    /// A notification description or a response to a subscription does not parse. The text
    /// of the error leaves out the cause, which can quote the document, and
    /// [`source`](core::error::Error::source) gives it.
    Notification {
        /// The URL of the document, or of the service that a request was sent to.
        url: String,
        /// The fault that the reader found.
        error: Box<purrack_notify::DecodeError>,
    },
    /// The response is not `application/ld+json`, which a notification description and a
    /// subscription response must be.
    NotJsonLd {
        /// The URL that answered.
        url: String,
        /// The field `Content-Type` as it was written, if there is one.
        media_type: Option<String>,
    },
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url { url } => write!(f, "{url:?} is no absolute HTTP URL without userinfo"),
            Self::NotHttps { url } => write!(f, "<{url}> is not one of HTTPS"),
            Self::Exchange { url, failure } => {
                write!(f, "the host gave no response for <{url}>: {failure}")
            }
            Self::Clock(_) => f.write_str("the host cannot tell the time for a deadline"),
            Self::Status(response) => {
                write!(
                    f,
                    "<{}> answered HTTP {}",
                    response.url(),
                    response.status()
                )?;
                match response.header("location") {
                    Some(location) => {
                        // A query can hold a token.
                        let shown = without_userinfo(location);
                        let path = shown.split(['?', '#']).next().unwrap_or_default();
                        write!(f, " with the location {path:?}")
                    }
                    None => Ok(()),
                }
            }
            Self::Redirected { url, answered } => {
                // A query can hold a token.
                let answered = answered.split('?').next().unwrap_or_default();
                write!(f, "the write to <{url}> was answered by <{answered}>")
            }
            Self::LinkField { url, error } => {
                write!(f, "<{url}> has a malformed field Link: {error}")
            }
            Self::NotRdf {
                url,
                media_type: Some(media_type),
            } => write!(f, "<{url}> has the media type {media_type:?}, not RDF"),
            Self::NotRdf {
                url,
                media_type: None,
            } => write!(f, "<{url}> has no media type"),
            Self::Document {
                url,
                media_type,
                diagnostic,
            } => write!(f, "<{url}> is no valid {media_type:?}: {diagnostic}"),
            Self::Link { target, error } => {
                write!(f, "the link target {target:?} does not resolve: {error}")
            }
            Self::NotContainer { url } => write!(f, "<{url}> does not end in a slash"),
            Self::AccessLinks { url, count } => {
                write!(f, "<{url}> names {count} access control documents, not one")
            }
            Self::AccessMedia {
                url,
                media_type: Some(media_type),
            } => write!(
                f,
                "the access control document <{url}> has the media type {media_type:?}, not text/turtle"
            ),
            Self::AccessMedia {
                url,
                media_type: None,
            } => write!(f, "the access control document <{url}> has no media type"),
            Self::Access { url, .. } => {
                write!(f, "<{url}> is no valid access control document")
            }
            Self::NotWac { url } => {
                write!(
                    f,
                    "<{url}> is in Access Control Policy, and the walk reads only WAC"
                )
            }
            Self::Notification { url, .. } => {
                write!(f, "<{url}> is no valid notification document")
            }
            Self::NotJsonLd {
                url,
                media_type: Some(media_type),
            } => write!(
                f,
                "<{url}> has the media type {media_type:?}, not application/ld+json"
            ),
            Self::NotJsonLd {
                url,
                media_type: None,
            } => write!(f, "<{url}> has no media type, not application/ld+json"),
            Self::WalkLimit { url, limit } => {
                write!(f, "no storage of <{url}> within {limit} requests")
            }
        }
    }
}

impl core::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Exchange { failure, .. } => Some(failure),
            Self::Clock(error) => Some(error),
            Self::Document { diagnostic, .. } => Some(diagnostic.as_ref()),
            Self::Link { error, .. } => Some(error),
            Self::LinkField { error, .. } => Some(error),
            Self::Access { error, .. } => Some(error.as_ref()),
            Self::Notification { error, .. } => Some(error.as_ref()),
            _ => None,
        }
    }
}
