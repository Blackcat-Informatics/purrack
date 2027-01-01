// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Periods of calendar months.

use purrdf_xsd::temporal::{civil_from_days, days_from_civil, days_in_month};

const SECONDS_PER_DAY: i64 = 86_400;

/// The same time of day `months` calendar months after `seconds` since the epoch, or on the last
/// day of that month if it has no such day. `months` is at most twelve.
pub(crate) fn months_after(seconds: i64, months: u8) -> i128 {
    let (year, month, day) = civil_from_days(i128::from(seconds.div_euclid(SECONDS_PER_DAY)));
    let months = month - 1 + months;
    // The latest day of an `i64` of seconds has a year that fits well.
    let year = i64::try_from(year).unwrap_or(i64::MAX / 2) + i64::from(months / 12);
    let month = months % 12 + 1;
    let day = day.min(days_in_month(year, month));
    days_from_civil(year, month, day) * i128::from(SECONDS_PER_DAY)
        + i128::from(seconds.rem_euclid(SECONDS_PER_DAY))
}
