// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/// The last second of the year 9999.
const LAST: i64 = 253_402_300_799;

/// The seconds since the Unix epoch of an HTTP date in the form that RFC 9110 section 5.6.7
/// requires a sender to write, such as `Sun, 06 Nov 1994 08:49:37 GMT`. `None` for any other
/// text, including the two obsolete forms.
pub(crate) fn http_date(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let bytes = text.as_bytes();
    let fixed = [
        (3, b','),
        (4, b' '),
        (7, b' '),
        (11, b' '),
        (16, b' '),
        (19, b':'),
        (22, b':'),
        (25, b' '),
    ];
    if bytes.len() != 29 || fixed.iter().any(|&(at, byte)| bytes.get(at) != Some(&byte)) {
        return None;
    }
    let number = |from: usize, to: usize| {
        let digits = text.get(from..to)?;
        let valid = digits.bytes().all(|byte| byte.is_ascii_digit());
        valid.then(|| digits.parse::<i64>().ok()).flatten()
    };
    let month = MONTHS
        .iter()
        .position(|month| text.get(8..11) == Some(*month))?;
    let month = i64::try_from(month).ok()? + 1;
    let (day, year) = (number(5, 7)?, number(12, 16)?);
    let (hour, minute, second) = (number(17, 19)?, number(20, 22)?, number(23, 25)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let length = match month {
        2 => 28 + i64::from(leap),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    // A leap second has no place in Unix time, so 60 is the second after 59.
    let valid = (1..=length).contains(&day)
        && year >= 1
        && hour < 24
        && minute < 60
        && second <= 60
        && text.ends_with("GMT");
    if !valid {
        return None;
    }
    // The days of the proleptic Gregorian calendar, with a year that starts in March.
    let year = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = 365 * year + year / 4 - year / 100 + year / 400 + day_of_year - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    // The archive writes no time after the year 9999, which its leap second would be.
    (seconds <= LAST).then_some(seconds)
}

#[cfg(test)]
mod tests {
    use super::http_date;

    #[test]
    fn a_date_of_the_required_form_gives_its_time_and_any_other_text_gives_none() {
        // The first is the example of RFC 9110, and `date -d` gives each number.
        for (text, seconds) in [
            ("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_777),
            ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
            ("Tue, 29 Feb 2000 23:59:59 GMT", 951_868_799),
            ("Thu, 31 Dec 2026 12:00:00 GMT", 1_798_718_400),
            ("Fri, 31 Dec 9999 23:59:59 GMT", 253_402_300_799),
        ] {
            assert_eq!(http_date(text), Some(seconds), "{text}");
        }
        for text in [
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 29 Feb 2100 00:00:00 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Nov 1994 08:49:37 CET",
            "Sun, +6 Nov 1994 08:49:37 GMT",
            "Fri, 31 Dec 9999 23:59:60 GMT",
            "",
        ] {
            assert_eq!(http_date(text), None, "{text}");
        }
    }
}
