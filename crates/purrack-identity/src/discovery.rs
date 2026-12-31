// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The answer to each request that discovers an account of this server.
//!
//! The host owns the sockets. It passes each request here as data and sends what
//! it gets back.

use purrack_atproto::{Did, Handle};

use crate::document::Identity;
use crate::network::Network;
use crate::records::{account_of, serve_document, serve_handle, txt_record};

/// The method of an HTTP request, as far as discovery tells methods apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    /// `GET`.
    Get,
    /// Any other method, also `HEAD`.
    Other,
}

/// An HTTP request that the host received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryRequest<'a> {
    /// The method.
    pub method: HttpMethod,
    /// The path of the target, without a query. It is compared byte for byte.
    pub path: &'a str,
    /// The value of the field `Host`, with or without a port. It is empty for a
    /// request without that field.
    pub host: &'a str,
}

/// The HTTP response that the host is to send.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiscoveryResponse {
    /// 200, 404 or 405.
    pub status: u16,
    /// The field `Content-Type`, for a status of 200.
    pub content_type: Option<&'static str>,
    /// The body. It is empty unless the status is 200.
    pub body: String,
    /// The field `Allow`, for a status of 405.
    pub allow: Option<&'static str>,
}

impl DiscoveryResponse {
    fn found(content_type: &'static str, body: Option<String>) -> Self {
        body.map_or_else(
            || Self::refused(404, None),
            |body| Self {
                status: 200,
                content_type: Some(content_type),
                body,
                allow: None,
            },
        )
    }

    const fn refused(status: u16, allow: Option<&'static str>) -> Self {
        Self {
            status,
            content_type: None,
            body: String::new(),
            allow,
        }
    }
}

/// Answer an HTTP request.
///
/// | Path | Body of a 200 | `Content-Type` |
/// | --- | --- | --- |
/// | `/.well-known/atproto-did` | the DID of the account that the host name is the handle of | `text/plain` |
/// | `/.well-known/did.json` | the document of the `did:web` that the host names | `application/did+ld+json` |
///
/// `account` gives the account that this server lets use a handle, and
/// `identity` gives what this server says about a `did:web`. `None` from either
/// says that the server does not serve it. At most one of them is called, and
/// neither for another path or method. The caller holds that they answer for its
/// own accounts alone, and that `network` is the network that the server is on.
///
/// The function has no error. A refusal is a response:
///
/// - 404 for another path, whatever the method;
/// - 405 with `Allow: GET` for one of the two paths and another method;
/// - 404 for a host that is no handle or no `did:web`, or that `network` does
///   not admit;
/// - 404 for an account that is not served, also if `identity` answers for
///   another DID.
#[must_use]
pub fn serve_discovery(
    request: &DiscoveryRequest<'_>,
    network: Network,
    account: impl FnOnce(&Handle) -> Option<Did>,
    identity: impl FnOnce(&Did) -> Option<Identity>,
) -> DiscoveryResponse {
    let document = match request.path {
        "/.well-known/atproto-did" => false,
        "/.well-known/did.json" => true,
        _ => return DiscoveryResponse::refused(404, None),
    };
    if request.method != HttpMethod::Get {
        return DiscoveryResponse::refused(405, Some("GET"));
    }
    if document {
        let body = serve_document(request.host, network, identity);
        DiscoveryResponse::found("application/did+ld+json", body)
    } else {
        let body = serve_handle(request.host, network, account);
        DiscoveryResponse::found("text/plain", body)
    }
}

/// The TXT record at the DNS name `name`, or `None` if there is none.
///
/// A record is at `_atproto.<handle>`, in any case and with or without a final
/// dot. There is none for another name, for a handle that `network` does not
/// admit, and for one that `account` gives no account for. `account` is as for
/// [`serve_discovery`].
#[must_use]
pub fn serve_txt(
    name: &str,
    network: Network,
    account: impl FnOnce(&Handle) -> Option<Did>,
) -> Option<String> {
    let (label, handle) = name.strip_suffix('.').unwrap_or(name).split_once('.')?;
    if !label.eq_ignore_ascii_case("_atproto") {
        return None;
    }
    account_of(handle, network, account).map(|did| txt_record(&did))
}
