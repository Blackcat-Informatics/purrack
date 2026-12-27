// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The field `WWW-Authenticate` of RFC 9110.

use super::reader::Reader;
use super::{HeaderError, Parameter, parameter};

/// What follows the scheme of a challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// Parameters, of which there can be none.
    Parameters(Vec<Parameter>),
    /// One text in the form `token68`.
    Token(String),
}

/// One way in which a server accepts authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    scheme: String,
    credentials: Credentials,
}

impl Challenge {
    /// The scheme in lowercase, such as `dpop`.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// What follows the scheme.
    #[must_use]
    pub const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// The value of the parameter with this lowercase name.
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        match &self.credentials {
            Credentials::Parameters(parameters) => parameter(parameters, name),
            Credentials::Token(_) => None,
        }
    }
}

/// Read the field `WWW-Authenticate`.
///
/// # Errors
/// [`HeaderError`] if the value is no list of challenges, or if a challenge
/// repeats a parameter.
pub fn www_authenticate(value: &str) -> Result<Vec<Challenge>, HeaderError> {
    let mut reader = Reader::new(value);
    let mut challenges = Vec::new();
    while reader.next_item(challenges.is_empty())? {
        let scheme = reader.token("a scheme")?.to_ascii_lowercase();
        let credentials = if reader.space() {
            credentials(&mut reader)?
        } else {
            Credentials::Parameters(Vec::new())
        };
        challenges.push(Challenge {
            scheme,
            credentials,
        });
    }
    Ok(challenges)
}

fn credentials(reader: &mut Reader<'_>) -> Result<Credentials, HeaderError> {
    if let Some(token) = token68(reader) {
        return Ok(Credentials::Token(token));
    }
    let mut parameters: Vec<Parameter> = Vec::new();
    loop {
        // The comma after a parameter precedes either another one or the next
        // challenge. Only a parameter has an equals sign after its first token.
        let mut ahead = reader.clone();
        if !ahead.next_item(parameters.is_empty())? {
            break;
        }
        let start = ahead.clone();
        let name = ahead.token("a parameter or a challenge")?;
        ahead.space();
        if !ahead.eat("=") {
            break;
        }
        ahead.space();
        let name = name.to_ascii_lowercase();
        if parameter(&parameters, &name).is_some() {
            return Err(start.error("a parameter that is not repeated"));
        }
        parameters.push((name, ahead.value()?));
        *reader = ahead;
    }
    Ok(Credentials::Parameters(parameters))
}

/// Read a `token68`, which must fill the whole item.
fn token68(reader: &mut Reader<'_>) -> Option<String> {
    let mut ahead = reader.clone();
    let digits = ahead.take_while(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+' | '/')
    });
    let padding = ahead.take_while(|c| c == '=');
    let after = ahead.clone();
    ahead.space();
    if digits.is_empty() || !(ahead.is_done() || ahead.eat(",")) {
        return None;
    }
    *reader = after;
    Some(format!("{digits}{padding}"))
}
