// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Timestamp identifiers.

use core::fmt;
use core::str::FromStr;

use crate::syntax::SyntaxError;

const DIGITS: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
const LEN: usize = 13;
const CLOCK_BITS: u32 = 10;

/// A timestamp identifier: 53 bits of microseconds since the Unix epoch and 10
/// bits that name the clock.
///
/// Its text has 13 characters, one spelling for each value, and sorts in the
/// order of the values. Anyone can write any value, so the time proves nothing.
///
/// The syntax also admits text whose top bit is set, which the layout never
/// uses. It can be read and written back, and its time exceeds
/// [`Tid::MAX_MICROS`]. [`Tid::new`] makes no such value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid(u64);

impl Tid {
    /// The latest time that fits, in microseconds since the Unix epoch.
    pub const MAX_MICROS: u64 = (1 << 53) - 1;
    /// The largest clock identifier.
    pub const MAX_CLOCK_ID: u16 = (1 << CLOCK_BITS) - 1;

    /// Join a time and a clock identifier.
    ///
    /// # Errors
    /// [`TidError`] if either is out of range.
    pub fn new(micros: u64, clock_id: u16) -> Result<Self, TidError> {
        if clock_id > Self::MAX_CLOCK_ID {
            return Err(TidError::ClockId);
        }
        if micros > Self::MAX_MICROS {
            return Err(TidError::Time);
        }
        Ok(Self((micros << CLOCK_BITS) | u64::from(clock_id)))
    }

    /// Microseconds since the Unix epoch.
    #[must_use]
    pub const fn micros(self) -> u64 {
        self.0 >> CLOCK_BITS
    }

    /// The clock identifier.
    #[must_use]
    pub const fn clock_id(self) -> u16 {
        let [low, high, ..] = self.0.to_le_bytes();
        u16::from_le_bytes([low, high]) & Self::MAX_CLOCK_ID
    }
}

impl fmt::Display for Tid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digit = |at: usize| {
            let [low, ..] = (self.0 >> (5 * at)).to_le_bytes();
            char::from(DIGITS[usize::from(low) % DIGITS.len()])
        };
        f.pad(&(0..LEN).rev().map(digit).collect::<String>())
    }
}

impl FromStr for Tid {
    type Err = SyntaxError;

    fn from_str(text: &str) -> Result<Self, SyntaxError> {
        let read = || {
            if text.len() != LEN {
                return None;
            }
            // The 13 digits carry 65 bits, and the first must be zero.
            let value = text.bytes().try_fold(0_u128, |value, byte| {
                let digit = DIGITS.iter().position(|&known| known == byte)?;
                Some((value << 5) | digit as u128)
            })?;
            u64::try_from(value).ok()
        };
        read().map(Self).ok_or(SyntaxError { expected: "a TID" })
    }
}

/// Why no [`Tid`] can be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TidError {
    /// The clock identifier exceeds [`Tid::MAX_CLOCK_ID`].
    ClockId,
    /// The time exceeds [`Tid::MAX_MICROS`].
    Time,
}

impl fmt::Display for TidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ClockId => "a clock identifier has 10 bits",
            Self::Time => "the time of a TID has 53 bits",
        })
    }
}

impl core::error::Error for TidError {}

/// Gives out identifiers that always increase, whatever the clock does.
///
/// It reads no clock. The caller passes each reading, and picks the clock
/// identifier at random to avoid collisions with other allocators.
#[derive(Clone, Debug)]
pub struct TidAllocator {
    clock_id: u16,
    /// The earliest time that the next identifier may carry.
    next: u64,
}

impl TidAllocator {
    /// Start an allocator. With `last`, every identifier is later than that
    /// one, which keeps the order after a restart. If no time after `last`
    /// fits, each allocation fails.
    ///
    /// # Errors
    /// [`TidError::ClockId`] if `clock_id` exceeds [`Tid::MAX_CLOCK_ID`].
    pub fn new(clock_id: u16, last: Option<Tid>) -> Result<Self, TidError> {
        if clock_id > Tid::MAX_CLOCK_ID {
            return Err(TidError::ClockId);
        }
        Ok(Self {
            clock_id,
            next: last.map_or(0, |last| last.micros() + 1),
        })
    }

    /// Allocate an identifier for the clock reading `now`, in microseconds
    /// since the Unix epoch.
    ///
    /// Where the clock stands still or runs back, the time is one microsecond
    /// after the previous one.
    ///
    /// # Errors
    /// [`TidError::Time`] if the time does not fit. The allocator is unchanged.
    pub fn allocate(&mut self, now: u64) -> Result<Tid, TidError> {
        let tid = Tid::new(now.max(self.next), self.clock_id)?;
        self.next = tid.micros() + 1;
        Ok(tid)
    }
}
