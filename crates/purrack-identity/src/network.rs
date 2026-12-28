// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Which hosts may be named, and where a DID document is.

use core::fmt;

use purrack_atproto::{Did, Handle};

/// Top-level domains that never resolve in the protocol.
const RESERVED: [&str; 8] = [
    "alt",
    "arpa",
    "example",
    "internal",
    "invalid",
    "local",
    "localhost",
    "onion",
];

/// The network whose names are accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// The public network: HTTPS and registered domains.
    Public,
    /// A network for development. It also admits `localhost`, the domain
    /// `.test` and HTTP.
    Development,
}

impl Network {
    /// Whether `host` is a lowercase hostname that this network resolves.
    fn admits_host(self, host: &str) -> bool {
        if host == "localhost" {
            return self == Self::Development;
        }
        Handle::new(host).is_ok_and(|name| name.normalized() == name && self.admits(&name))
    }

    /// Whether `handle` can resolve on this network. The answer is no for a
    /// reserved top-level domain, so also for `handle.invalid`.
    #[must_use]
    pub fn admits(self, handle: &Handle) -> bool {
        let name = handle.normalized();
        let domain = name.as_str().rsplit('.').next().unwrap_or_default();
        !RESERVED.contains(&domain) && (domain != "test" || self == Self::Development)
    }
}

/// The location of a server: a scheme, a hostname and a port.
///
/// Two spellings of one location are equal: the default port and a final slash
/// are dropped, and the scheme and hostname are lowercase.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Endpoint {
    secure: bool,
    host: String,
    port: u16,
}

/// A text is not the location of a server on the given network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointError;

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the text is not the URL of a server that this network admits")
    }
}

impl core::error::Error for EndpointError {}

impl Endpoint {
    /// Read a URL of a scheme, a hostname and an optional port.
    ///
    /// # Errors
    /// [`EndpointError`] for user information, a path, a query, a fragment or an
    /// IP address, and for a scheme or a host that `network` does not admit.
    pub fn parse(text: &str, network: Network) -> Result<Self, EndpointError> {
        let read = || {
            let (scheme, rest) = text.split_once("://")?;
            let secure = scheme.eq_ignore_ascii_case("https");
            let plain = network == Network::Development && scheme.eq_ignore_ascii_case("http");
            if !secure && !plain {
                return None;
            }
            let rest = rest.strip_suffix('/').unwrap_or(rest);
            let (host, port) = match rest.split_once(':') {
                Some((host, port)) => (host, read_port(port)?),
                None => (rest, default_port(secure)),
            };
            let host = host.to_ascii_lowercase();
            network
                .admits_host(&host)
                .then_some(Self { secure, host, port })
        };
        read().ok_or(EndpointError)
    }

    /// The hostname.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, also if it is the default one of the scheme.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

const fn default_port(secure: bool) -> u16 {
    if secure { 443 } else { 80 }
}

fn read_port(text: &str) -> Option<u16> {
    // The parser of the standard library also accepts a sign.
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    text.parse().ok().filter(|&port| digits && port != 0)
}

/// Writes the URL without a final slash.
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.secure { "https" } else { "http" };
        write!(f, "{scheme}://{}", self.host)?;
        if self.port != default_port(self.secure) {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

/// A supported DID method, with what it says about the place of the document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    /// `did:plc`, whose documents a directory serves.
    Plc,
    /// `did:web`, whose document this server holds.
    Web(Endpoint),
}

/// Why a DID cannot be resolved, whatever a server answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodError {
    /// The protocol does not support the method.
    Unsupported,
    /// The identifier breaks the rules of its method or names a host that the
    /// network does not admit.
    Invalid,
}

impl fmt::Display for MethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "the DID method is not supported",
            Self::Invalid => "the DID breaks the rules of its method",
        })
    }
}

impl core::error::Error for MethodError {}

impl Method {
    /// The method of `did`.
    ///
    /// # Errors
    /// [`MethodError`] for a method other than `plc` and `web`, and for an
    /// identifier that its method does not permit.
    pub fn of(did: &Did, network: Network) -> Result<Self, MethodError> {
        let id = did.identifier();
        match did.method() {
            "plc" => (id.len() == 24 && id.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')))
                .then_some(Self::Plc)
                .ok_or(MethodError::Invalid),
            "web" => web(id, network).map(Self::Web).ok_or(MethodError::Invalid),
            _ => Err(MethodError::Unsupported),
        }
    }

    /// The URL of the document of `did`. The server `directory` holds the
    /// documents of `did:plc`.
    #[must_use]
    pub fn document_url(&self, did: &Did, directory: &Endpoint) -> String {
        match self {
            Self::Plc => format!("{directory}/{did}"),
            Self::Web(host) => format!("{host}/.well-known/did.json"),
        }
    }
}

/// The server of a `did:web`. Only `localhost` has a port, and only `localhost`
/// speaks HTTP.
fn web(id: &str, network: Network) -> Option<Endpoint> {
    let (host, port) = match id.split_once("%3A") {
        Some(("localhost", port)) => ("localhost", Some(read_port(port)?)),
        Some(_) => return None,
        None => (id, None),
    };
    let secure = host != "localhost";
    network.admits_host(host).then(|| Endpoint {
        secure,
        host: host.to_owned(),
        port: port.unwrap_or_else(|| default_port(secure)),
    })
}
