// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::collections::BTreeSet;

use purrack_exchange::header::HeaderError;

/// What an agent may do with a resource, as the field `WAC-Allow` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccessMode {
    /// `acl:Read`.
    Read,
    /// `acl:Write`. It includes [`Append`](Self::Append), which a server need
    /// not name beside it.
    Write,
    /// `acl:Append`.
    Append,
    /// `acl:Control`: read and write the access rules.
    Control,
}

/// The field `WAC-Allow`: the access that a server says it would grant.
///
/// It can inform a user interface. Only a request shows what is permitted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WacAllow {
    /// The modes of the agent that asked, or `None` if the server names none.
    pub user: Option<BTreeSet<AccessMode>>,
    /// The modes of everyone, or `None` if the server names none.
    pub public: Option<BTreeSet<AccessMode>>,
}

/// Read one line of the field `WAC-Allow` by section 6.1 of Web Access Control.
///
/// An unknown permission group or access mode is passed over. The modes of a
/// repeated group are joined.
///
/// # Errors
/// [`HeaderError`] if the line does not follow the grammar. The specification
/// then tells a client to ignore the line.
pub fn wac_allow(line: &str) -> Result<WacAllow, HeaderError> {
    let mut allow = WacAllow::default();
    let mut at = 0;
    // No valid mode holds a comma, so a comma always ends a parameter.
    for item in line.split(',') {
        let fault = |expected| HeaderError { expected, at };
        if !trim(item).is_empty() {
            let (group, modes) = item
                .split_once('=')
                .ok_or(fault("a permission group and its modes"))?;
            let group = trim(group);
            if group.is_empty() || !group.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                return Err(fault("a permission group of letters"));
            }
            let modes = trim(modes)
                .strip_prefix('"')
                .and_then(|modes| modes.strip_suffix('"'))
                .filter(|modes| !modes.contains('"'))
                .ok_or(fault("access modes in quotation marks"))?;
            let known = if group.eq_ignore_ascii_case("user") {
                Some(&mut allow.user)
            } else if group.eq_ignore_ascii_case("public") {
                Some(&mut allow.public)
            } else {
                None
            };
            if let Some(known) = known {
                let modes = modes.split([' ', '\t']).filter_map(mode);
                known.get_or_insert_default().extend(modes);
            }
        }
        at += item.len() + 1;
    }
    Ok(allow)
}

fn mode(name: &str) -> Option<AccessMode> {
    let modes = [
        ("read", AccessMode::Read),
        ("write", AccessMode::Write),
        ("append", AccessMode::Append),
        ("control", AccessMode::Control),
    ];
    let found = modes
        .into_iter()
        .find(|(known, _)| name.eq_ignore_ascii_case(known));
    found.map(|(_, mode)| mode)
}

fn trim(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

impl WacAllow {
    /// Add what another line of the same response says.
    pub(crate) fn join(&mut self, other: Self) {
        for (modes, more) in [
            (&mut self.user, other.user),
            (&mut self.public, other.public),
        ] {
            if let Some(more) = more {
                modes.get_or_insert_default().extend(more);
            }
        }
    }
}
