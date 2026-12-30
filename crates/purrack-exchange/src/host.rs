// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What an engine cannot do by itself.

use core::fmt;
use core::time::Duration;

/// A time, in microseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(u64);

impl UnixTime {
    /// The time that lies `micros` microseconds after the epoch.
    #[must_use]
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    /// Microseconds since the epoch, as a timestamp identifier counts them.
    #[must_use]
    pub const fn micros(self) -> u64 {
        self.0
    }

    /// Whole seconds since the epoch, as the claims of a JSON Web Token count
    /// them.
    #[must_use]
    pub const fn seconds(self) -> u64 {
        self.0 / 1_000_000
    }
}

/// The host cannot tell the time, supply random bytes or reach a name server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unavailable {
    /// What is missing.
    pub what: &'static str,
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the host has no {}", self.what)
    }
}

impl core::error::Error for Unavailable {}

/// The clock of the host.
///
/// Readings may repeat and may run back. An engine that needs an order keeps it
/// by itself.
pub trait Clock {
    /// The time now.
    ///
    /// # Errors
    /// [`Unavailable`] if the host cannot tell the time.
    fn now(&self) -> Result<UnixTime, Unavailable>;
}

/// The random source of the host.
pub trait Entropy {
    /// Fill `out` with random bytes that are fit for keys and nonces.
    ///
    /// # Errors
    /// [`Unavailable`] if the host cannot fill all of `out`. The content of
    /// `out` is then unspecified and must not be used.
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable>;
}

/// The lookup of TXT records by the host.
pub trait TxtLookup {
    /// The TXT records at the DNS name `name`, each as its strings joined without a
    /// separator. The list is empty if the name does not exist or has no such record.
    ///
    /// The name is absolute, so the host adds no search domain. The host limits the size of
    /// the answer and the time to `timeout`. It leaves out a record that is not UTF-8, and
    /// keeps the others.
    ///
    /// # Errors
    /// [`Unavailable`] if no name server gave an answer, if the server failed, if the answer
    /// is not complete, and if the host has no DNS. A part of the records could hide that
    /// they contradict each other.
    fn txt(&self, name: &str, timeout: Duration) -> Result<Vec<String>, Unavailable>;
}
