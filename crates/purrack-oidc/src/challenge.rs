// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use purrack_exchange::header::{HeaderError, www_authenticate};

/// The authorization server that one line of the field `WWW-Authenticate` names: the
/// first parameter `as_uri` of its challenges, by Solid-OIDC, section 9.1. The scheme
/// can be `UMA`, `DPoP` or another.
///
/// This server gives access tokens for the resource, and it need not be the login
/// provider of the person or the agent. The resource chooses the value, so **do not log
/// in there**: a code or a secret goes only to an issuer that the profile of the WebID
/// lists.
///
/// # Errors
/// [`HeaderError`] if the line is malformed. A response can have several lines, and the
/// caller reads each.
pub fn authorization_server(line: &str) -> Result<Option<String>, HeaderError> {
    let challenges = www_authenticate(line)?;
    let mut named = challenges
        .iter()
        .filter_map(|challenge| challenge.parameter("as_uri"));
    Ok(named.next().map(str::to_owned))
}
