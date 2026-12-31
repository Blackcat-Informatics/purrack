// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The readings of a URL. The syntax is that of `purrdf-iri`. An address that a host
//! fetches or redirects to follows the host rule of [`Endpoint`], and a link that a person
//! follows does not.

use purrack_identity::{Endpoint, Network};

/// Whether a path holds a segment `.` or `..`, also with an encoded dot. A fetcher that
/// normalizes the URL, as browsers do, would ask for another path.
pub(crate) fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|part| {
        let part = part.to_ascii_lowercase().replace("%2e", ".");
        part == "." || part == ".."
    })
}

/// The scheme and the host of a link that a person can follow, both in lower case. A
/// fragment, a port and any host are admitted, since nothing is fetched from it here. `None`
/// for a text that is no web address, or one with user information.
pub(crate) fn web_link(url: &str) -> Option<(&'static str, String)> {
    let uri = purrdf_iri::parse_uri(url).ok()?;
    let scheme = ["https", "http"].into_iter().find(|name| {
        uri.scheme()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case(name))
    })?;
    let authority = uri.authority()?;
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
        _ => authority,
    };
    (!host.is_empty() && !authority.contains('@')).then(|| (scheme, host.to_ascii_lowercase()))
}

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
