// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! Timestamp conversions for `authTimeLong`, `authTimeShort` and
//! `authTimeTAI` (ISO/IEC 23003-3 Table 161).

use std::time::{SystemTime, UNIX_EPOCH};

/// Unix timestamp of 2025-01-01 00:00:01 UTC, the `authTimeLong` epoch.
pub(crate) const AUTH_TIME_EPOCH_SEC: u64 = 1_735_689_601;

/// Seconds between 1958-01-01 00:00:00 and 1970-01-01 00:00:00.
const TAI_1958_TO_UNIX_SEC: u64 = 378_691_200;

/// TAI-UTC offset at the time of writing (37 leap seconds since 2017).
const TAI_UTC_LEAP_SECONDS: u64 = 37;

/// Returns the current Unix time as `(seconds, nanoseconds)`.
pub(crate) fn system_time_parts() -> (u64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => (duration.as_secs(), duration.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

/// Encodes the current system time as an ISO/IEC 23001-17 TAI timestamp:
/// nanoseconds since 1958-01-01 TAI, followed by status bits.
pub(crate) fn tai_timestamp_now() -> (u64, u8) {
    let (seconds, nanos) = system_time_parts();
    let tai_seconds = seconds
        .saturating_add(TAI_1958_TO_UNIX_SEC)
        .saturating_add(TAI_UTC_LEAP_SECONDS);
    let timestamp = tai_seconds
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(nanos));
    (timestamp, 0)
}

/// Builds an `authTimeLong` value from a Unix timestamp: seconds since the
/// 2025-01-01 00:00:01 UTC epoch and a millisecond offset.
pub(crate) fn auth_time_long_from_unix(seconds: u64, nanos: u32) -> (u64, u16) {
    let auth_time = seconds.saturating_sub(AUTH_TIME_EPOCH_SEC);
    let offset = (nanos / 1_000_000) as u16;
    (auth_time, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_time_epoch() {
        assert_eq!(auth_time_long_from_unix(AUTH_TIME_EPOCH_SEC, 0), (0, 0));
        assert_eq!(
            auth_time_long_from_unix(AUTH_TIME_EPOCH_SEC + 12, 345_000_000),
            (12, 345)
        );
    }

    #[test]
    fn tai_epoch_conversion() {
        let (seconds, _) = system_time_parts();
        let expected = seconds
            .saturating_add(TAI_1958_TO_UNIX_SEC)
            .saturating_add(TAI_UTC_LEAP_SECONDS)
            .saturating_mul(1_000_000_000);
        let now = tai_timestamp_now().0;
        assert!(now >= expected);
        assert!(now < expected + 2_000_000_000);
    }
}
