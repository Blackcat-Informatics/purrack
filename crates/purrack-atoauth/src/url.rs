// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The one reading of an HTTPS address. The syntax of the URI is that of `purrdf-iri`,
//! and the rule for the host is that of [`Endpoint`].

use purrack_identity::{Endpoint, Network};

/// The server of `url`, if it is a URI of the scheme `https`, written in lowercase,
/// whose host `network` admits, without user information or a fragment.
pub(crate) fn https_server(url: &str, network: Network) -> Option<Endpoint> {
    let uri = purrdf_iri::parse_uri(url).ok()?;
    if uri.scheme() != Some("https") || uri.fragment().is_some() {
        return None;
    }
    Endpoint::parse(&format!("https://{}", uri.authority()?), network).ok()
}
