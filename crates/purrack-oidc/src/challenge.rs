// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use purrack_exchange::header::{HeaderError, www_authenticate};

/// The authorization server that a `401` response names: the `as_uri` parameter of
/// its `DPoP` challenge, by Solid-OIDC, section 9.1. The caller reads its metadata
/// with [`Provider::metadata_url`](crate::Provider::metadata_url) and logs in there.
///
/// # Errors
/// [`HeaderError`] if the field `WWW-Authenticate` is malformed.
pub fn authorization_server(www_authenticate_field: &str) -> Result<Option<String>, HeaderError> {
    let challenges = www_authenticate(www_authenticate_field)?;
    let mut dpop = challenges
        .iter()
        .filter(|challenge| challenge.scheme() == "dpop");
    Ok(dpop
        .find_map(|challenge| challenge.parameter("as_uri"))
        .map(str::to_owned))
}
