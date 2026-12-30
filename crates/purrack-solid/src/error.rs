// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use core::fmt;

use purrack_exchange::header::HeaderError;
use purrdf_iri::IriError;
use purrdf_rdf::RdfDiagnostic;
use purrdf_sparql_eval::HttpFailure;

use crate::client::without_userinfo;
use crate::resource::Resource;

/// Why a pod could not be read.
///
/// The text of an error does not repeat userinfo of a URL, header values other than a
/// media type and the path of a location, or the bytes of a body. The diagnostic of a
/// parser is an exception: it can quote the document.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError {
    /// The text is no absolute URL of HTTP or HTTPS, or it has userinfo, which RFC 9110
    /// does not allow in a request.
    Url {
        /// The text as it was given, with `***` in place of what can be userinfo.
        url: String,
    },
    /// The host gave no outcome for the request. `failure` says why.
    Exchange {
        /// The URL that was asked for.
        url: String,
        /// The reason that the host gives.
        failure: HttpFailure,
    },
    /// The host gave an outcome without the status and header fields.
    NoResponse {
        /// The URL that was asked for.
        url: String,
    },
    /// The status is not a success. The response keeps its header fields, such as the
    /// `Location` of a redirect and the `WWW-Authenticate` of a refusal.
    Status(Box<Resource>),
    /// A line of the field `Link` is malformed, so it is not known if the resource is a
    /// storage.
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
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url { url } => write!(f, "{url:?} is no absolute HTTP URL without userinfo"),
            Self::Exchange { url, failure } => {
                write!(f, "the host gave no outcome for <{url}>: {failure:?}")
            }
            Self::NoResponse { url } => {
                write!(f, "the host gave no status and header fields for <{url}>")
            }
            Self::Status(response) => {
                write!(f, "<{}> answered {}", response.url(), response.status())?;
                match response.header("location") {
                    Some(location) => {
                        // A query can hold a token.
                        let path = location.split(['?', '#']).next().unwrap_or_default();
                        write!(f, " with the location {:?}", without_userinfo(path))
                    }
                    None => Ok(()),
                }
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
            Self::WalkLimit { url, limit } => {
                write!(f, "no storage of <{url}> within {limit} requests")
            }
        }
    }
}

impl core::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Document { diagnostic, .. } => Some(diagnostic.as_ref()),
            Self::Link { error, .. } => Some(error),
            Self::LinkField { error, .. } => Some(error),
            _ => None,
        }
    }
}
