// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The one reading of an HTTPS address. The syntax of the URI is that of `purrdf-iri`,
//! and the rule for the host is that of [`Endpoint`].

use purrack_identity::{Endpoint, Network};

/// Whether `url` is the redirect of an installed application on a private-use scheme: the
/// scheme is `host` with its labels in reverse order, and one slash starts the path, as in
/// `com.example.app:/callback` for the host `app.example.com`.
pub(crate) fn is_private_use_redirect(url: &str, host: &str) -> bool {
    let labels: Vec<_> = host.rsplit('.').collect();
    let path = url
        .strip_prefix(&labels.join("."))
        .and_then(|rest| rest.strip_prefix(':'));
    path.is_some_and(|path| path.starts_with('/') && !path.starts_with("//"))
        && purrdf_iri::parse_uri(url).is_ok_and(|uri| uri.fragment().is_none())
}

/// The server of `url`, if it is a URI of the scheme `https`, written in lowercase,
/// whose host `network` admits, without user information or a fragment.
pub(crate) fn https_server(url: &str, network: Network) -> Option<Endpoint> {
    let uri = purrdf_iri::parse_uri(url).ok()?;
    if uri.scheme() != Some("https") || uri.fragment().is_some() {
        return None;
    }
    Endpoint::parse(&format!("https://{}", uri.authority()?), network).ok()
}
