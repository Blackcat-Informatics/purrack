// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! What an engine cannot do by itself.

use core::fmt;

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

/// The host cannot tell the time or supply random bytes.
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
