// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The field `Link` of RFC 8288.

use super::reader::Reader;
use super::{HeaderError, Parameter, parameter};

/// A link from the resource of the response to another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    target: String,
    parameters: Vec<Parameter>,
}

impl Link {
    /// The reference to the target as it was written. It can be relative to the
    /// URL of the response, and its syntax is not checked.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The first value of the parameter with this lowercase name. Of repeated
    /// parameters, the first counts.
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        parameter(&self.parameters, name)
    }

    /// The resource that the link starts from, if that is another than the one
    /// of the response. It can be relative to the URL of the response.
    #[must_use]
    pub fn anchor(&self) -> Option<&str> {
        self.parameter("anchor")
    }

    /// Whether this link says that the resource of the response has the
    /// relation `rel` to the target.
    ///
    /// Relations are compared without case. A link with an anchor speaks for
    /// another resource, so this is false for it.
    #[must_use]
    pub fn relates(&self, rel: &str) -> bool {
        self.anchor().is_none()
            && self.parameter("rel").is_some_and(|names| {
                names
                    .split_ascii_whitespace()
                    .any(|name| name.eq_ignore_ascii_case(rel))
            })
    }
}

/// Read the field `Link`.
///
/// # Errors
/// [`HeaderError`] if the value is no list of links, or if a link has no
/// parameter `rel`.
pub fn link(value: &str) -> Result<Vec<Link>, HeaderError> {
    let mut reader = Reader::new(value);
    let mut links = Vec::new();
    while reader.next_item(links.is_empty())? {
        let start = reader.clone();
        reader.expect("<", "a target in angle brackets")?;
        let target = reader.take_while(|c| !matches!(c, '<' | '>' | '"' | ' ') && !c.is_control());
        reader.expect(">", "the closing angle bracket")?;
        let mut parameters = Vec::new();
        while reader.semicolon() {
            if !reader.at_token() {
                continue;
            }
            let name = reader.token("a parameter")?.to_ascii_lowercase();
            reader.space();
            let value = if reader.eat("=") {
                reader.space();
                reader.value()?
            } else {
                String::new()
            };
            parameters.push((name, value));
        }
        if parameter(&parameters, "rel").is_none() {
            return Err(start.error("a link with a relation"));
        }
        links.push(Link {
            target: target.to_owned(),
            parameters,
        });
    }
    Ok(links)
}
