// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! RFC 9562 UUID helpers used by `authUUID()` and the C2PA manifest URI.

/// Parses a canonical hyphenated UUID into 16 bytes.
pub(crate) fn parse_uuid(value: &str) -> Option<[u8; 16]> {
    let mut uuid = [0u8; 16];
    let mut nibbles = 0usize;

    for byte in value.trim().bytes() {
        if byte == b'-' {
            continue;
        }

        let digit = (byte as char).to_digit(16)? as u8;
        if nibbles >= 32 {
            return None;
        }

        if nibbles.is_multiple_of(2) {
            uuid[nibbles / 2] = digit << 4;
        } else {
            uuid[nibbles / 2] |= digit;
        }
        nibbles += 1;
    }

    (nibbles == 32).then_some(uuid)
}

/// Formats 16 bytes as a canonical hyphenated UUID.
pub(crate) fn uuid_to_string(uuid: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0],
        uuid[1],
        uuid[2],
        uuid[3],
        uuid[4],
        uuid[5],
        uuid[6],
        uuid[7],
        uuid[8],
        uuid[9],
        uuid[10],
        uuid[11],
        uuid[12],
        uuid[13],
        uuid[14],
        uuid[15],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_roundtrip() {
        let text = "00112233-4455-6677-8899-aabbccddeeff";
        let uuid = parse_uuid(text).unwrap();
        assert_eq!(uuid_to_string(&uuid), text);
    }

    #[test]
    fn uuid_rejects_invalid() {
        assert!(parse_uuid("").is_none());
        assert!(parse_uuid("00112233445566778899aabbccddeef").is_none());
        assert!(parse_uuid("00112233-4455-6677-8899-aabbccddeefg").is_none());
    }
}
