// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The rule for a request that carries a secret, a code or an access token.
//!
//! Each such request is sent only to an address that [`is_https_url`] accepts. The crate
//! applies it to the issuer, the endpoints, the redirect URL and the client identifier, and
//! `purrack-solid` applies it to the token request, the metadata and the origins that a
//! session authenticates. Reads of resources are not under this rule, which is why a host
//! can read a plain-HTTP resource and still refuse to send it a token.

use crate::proof::is_http_url;

/// Whether `url` is an absolute URL of HTTPS that names a host and carries no userinfo.
///
/// A login sends its secret and its code to the provider, so each of its URLs must pass.
#[must_use]
pub fn is_https_url(url: &str) -> bool {
    url.starts_with("https://") && is_http_url(url)
}
