// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! `UsacFrame()` splices.
//!
//! `UsacFrame()` starts with `usacIndependencyFlag`. The authentication
//! extension is configured as the first decoder element, so its per-AU header
//! and payload are inserted directly after that flag. The remaining audio
//! element bits are copied unchanged.

use crate::codec::CodecError;
use crate::codec::usac::bitstream::{BitReader, BitWriter, clear_bit_ranges};

#[derive(Debug, Clone)]
pub(crate) struct FrameAuthExtension {
    pub(crate) payload: Vec<u8>,
    /// Absolute bit offset of the payload in the access unit.
    pub(crate) payload_bit_start: usize,
    pub(crate) payload_bit_len: usize,
    pub(crate) fragment_start: bool,
    pub(crate) fragment_stop: bool,
}

/// Inserts an unfragmented `authExtension()` payload after
/// `usacIndependencyFlag`.
pub(crate) fn insert_auth_extension(au: &[u8], payload: &[u8]) -> Result<Vec<u8>, CodecError> {
    insert_auth_fragment(au, payload, false, true, true)
}

/// Inserts a fragment of `authExtension()` after `usacIndependencyFlag`.
///
/// `fragmented` must match `usacExtElementPayloadFrag` in the stream
/// configuration: when set, the per-AU `usacExtElementStart`/`Stop` bits are
/// present after the payload length.
pub(crate) fn insert_auth_fragment(
    au: &[u8],
    payload: &[u8],
    fragmented: bool,
    start: bool,
    stop: bool,
) -> Result<Vec<u8>, CodecError> {
    if au.is_empty() {
        return Err(CodecError(
            "cannot splice an empty USAC access unit".to_string(),
        ));
    }
    if payload.is_empty() {
        return Err(CodecError(
            "cannot splice an empty auth extension".to_string(),
        ));
    }

    let mut reader = BitReader::new(au);
    let mut writer = BitWriter::new();

    writer
        .copy_from(&mut reader, 1)
        .map_err(|err| CodecError(format!("failed to copy usacIndependencyFlag: {err}")))?;

    writer
        .write_bit(true)
        .map_err(|err| CodecError(format!("failed to write usacExtElementPresent: {err}")))?;
    writer.write_bit(false).map_err(|err| {
        CodecError(format!(
            "failed to write usacExtElementUseDefaultLength: {err}"
        ))
    })?;

    if payload.len() < 255 {
        writer
            .write_bits(payload.len() as u64, 8)
            .map_err(|err| CodecError(format!("failed to write ext payload length: {err}")))?;
    } else {
        let escaped_length = payload.len() - 255 + 2;
        if escaped_length > u16::MAX as usize {
            return Err(CodecError(format!(
                "auth extension payload is too large: {} bytes",
                payload.len()
            )));
        }
        writer
            .write_bits(255, 8)
            .map_err(|err| CodecError(format!("failed to write ext payload length: {err}")))?;
        writer
            .write_bits(escaped_length as u64, 16)
            .map_err(|err| CodecError(format!("failed to write ext payload length: {err}")))?;
    }

    if fragmented {
        writer
            .write_bit(start)
            .map_err(|err| CodecError(format!("failed to write usacExtElementStart: {err}")))?;
        writer
            .write_bit(stop)
            .map_err(|err| CodecError(format!("failed to write usacExtElementStop: {err}")))?;
    }

    writer
        .write_bytes(payload)
        .map_err(|err| CodecError(format!("failed to write auth extension payload: {err}")))?;

    writer
        .copy_from(&mut reader, au.len() * 8 - 1)
        .map_err(|err| CodecError(format!("failed to copy USAC frame payload: {err}")))?;

    Ok(writer.into_bytes())
}

/// Parses an unfragmented authentication extension from an AU.
pub(crate) fn parse_auth_extension(au: &[u8]) -> Result<Option<FrameAuthExtension>, CodecError> {
    parse_auth_fragment(au, false)
}

/// Parses an authentication extension fragment from an AU.
pub(crate) fn parse_auth_fragment(
    au: &[u8],
    fragmented: bool,
) -> Result<Option<FrameAuthExtension>, CodecError> {
    let mut reader = BitReader::new(au);
    if reader.remaining_bits() < 1 {
        return Err(CodecError("empty USAC access unit".to_string()));
    }
    let _independency_flag = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid usacIndependencyFlag: {err}")))?;

    let present = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid usacExtElementPresent: {err}")))?;
    if !present {
        return Ok(None);
    }

    let use_default_length = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid usacExtElementUseDefaultLength: {err}")))?;
    if use_default_length {
        return Err(CodecError(
            "usacExtElementUseDefaultLength is not supported".to_string(),
        ));
    }

    let mut payload_len = reader
        .read_bits(8)
        .map_err(|err| CodecError(format!("invalid usacExtElementPayloadLength: {err}")))?
        as usize;
    if payload_len == 255 {
        let value_add = reader
            .read_bits(16)
            .map_err(|err| CodecError(format!("invalid usacExtElementPayloadLength: {err}")))?
            as usize;
        if value_add < 2 {
            return Err(CodecError(
                "invalid escaped usacExtElementPayloadLength".to_string(),
            ));
        }
        payload_len += value_add - 2;
    }
    if payload_len == 0 {
        return Ok(None);
    }

    let (fragment_start, fragment_stop) = if fragmented {
        (
            reader
                .read_bit()
                .map_err(|err| CodecError(format!("invalid usacExtElementStart: {err}")))?,
            reader
                .read_bit()
                .map_err(|err| CodecError(format!("invalid usacExtElementStop: {err}")))?,
        )
    } else {
        (true, true)
    };

    let payload_bit_start = reader.position();
    let payload = reader
        .read_bytes(payload_len)
        .map_err(|err| CodecError(format!("truncated auth extension payload: {err}")))?;
    Ok(Some(FrameAuthExtension {
        payload,
        payload_bit_start,
        payload_bit_len: payload_len * 8,
        fragment_start,
        fragment_stop,
    }))
}

/// Returns whether the AU starts an IPF: the independency flag is set and the
/// first configured element (AudioPreRoll) is present.
pub(crate) fn audio_preroll_present(au: &[u8]) -> Result<bool, CodecError> {
    let mut reader = BitReader::new(au);
    if reader.remaining_bits() < 2 {
        return Err(CodecError("truncated USAC access unit".to_string()));
    }
    let independency_flag = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid usacIndependencyFlag: {err}")))?;
    let present = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid usacExtElementPresent: {err}")))?;
    Ok(independency_flag && present)
}

/// Copies an AU and zeroes the given absolute bit ranges.
pub(crate) fn zero_bit_ranges(au: &[u8], ranges: &[(usize, usize)]) -> Vec<u8> {
    let mut out = au.to_vec();
    clear_bit_ranges(&mut out, ranges);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_au(bits: usize) -> (Vec<u8>, usize) {
        let mut writer = BitWriter::new();
        writer.write_bit(true).unwrap();
        let mut value = 0x5a_u64;
        for _ in 0..bits {
            writer.write_bit((value & 1) != 0).unwrap();
            value = value.rotate_left(1) ^ 0x1f;
        }
        (writer.into_bytes(), bits + 1)
    }

    fn assert_bits_equal(a: &[u8], a_start: usize, b: &[u8], b_start: usize, count: usize) {
        let mut ra = BitReader::new(a);
        let mut rb = BitReader::new(b);
        ra.set_position(a_start).unwrap();
        rb.set_position(b_start).unwrap();
        for index in 0..count {
            assert_eq!(
                ra.read_bit().unwrap(),
                rb.read_bit().unwrap(),
                "bit {index} differs"
            );
        }
    }

    #[test]
    fn splice_preserves_audio_bits() {
        let (au, audio_bits) = test_au(1000);
        let payload = vec![0xa5, 0x5a, 0x01, 0x02, 0x03];
        let spliced = insert_auth_extension(&au, &payload).unwrap();
        let parsed = parse_auth_extension(&spliced).unwrap().unwrap();

        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.payload_bit_len, payload.len() * 8);
        assert_eq!(parsed.payload_bit_start, 2 + 1 + 8); // flag + present + length

        assert_bits_equal(
            &au,
            1,
            &spliced,
            parsed.payload_bit_start + parsed.payload_bit_len,
            audio_bits - 1,
        );
    }

    #[test]
    fn splice_uses_escaped_length_for_large_payload() {
        let (au, audio_bits) = test_au(200);
        let payload = vec![0x3c; 300];
        let spliced = insert_auth_extension(&au, &payload).unwrap();
        let parsed = parse_auth_extension(&spliced).unwrap().unwrap();

        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.payload_bit_start, 2 + 1 + 8 + 16);
        assert_bits_equal(
            &au,
            1,
            &spliced,
            parsed.payload_bit_start + parsed.payload_bit_len,
            audio_bits - 1,
        );
    }

    #[test]
    fn parse_without_extension() {
        let (au, _) = test_au(10);
        // Clear the present bit (bit 1).
        let mut without = au.clone();
        crate::codec::usac::bitstream::clear_bits(&mut without, 1, 1);
        assert!(parse_auth_extension(&without).unwrap().is_none());
    }

    #[test]
    fn fragment_round_trip_preserves_flags() {
        let (au, audio_bits) = test_au(200);
        let payload = vec![0x11, 0x22, 0x33];
        let spliced = insert_auth_fragment(&au, &payload, true, true, false).unwrap();
        let parsed = parse_auth_fragment(&spliced, true).unwrap().unwrap();

        assert_eq!(parsed.payload, payload);
        assert!(parsed.fragment_start);
        assert!(!parsed.fragment_stop);
        assert_eq!(parsed.payload_bit_start, 2 + 1 + 8 + 2); // flag + present + length + start/stop
        assert_bits_equal(
            &au,
            1,
            &spliced,
            parsed.payload_bit_start + parsed.payload_bit_len,
            audio_bits - 1,
        );
    }

    #[test]
    fn detects_audio_preroll_only_when_independent_and_present() {
        let mut writer = BitWriter::new();
        writer.write_bit(true).unwrap();
        writer.write_bit(true).unwrap();
        writer.write_bit(false).unwrap();
        let au = writer.into_bytes();
        assert!(audio_preroll_present(&au).unwrap());

        let mut not_present = au.clone();
        crate::codec::usac::bitstream::clear_bits(&mut not_present, 1, 1);
        assert!(!audio_preroll_present(&not_present).unwrap());

        let mut not_independent = au.clone();
        crate::codec::usac::bitstream::clear_bits(&mut not_independent, 0, 1);
        assert!(!audio_preroll_present(&not_independent).unwrap());
    }

    #[test]
    fn zero_bit_ranges_only_touches_requested_bits() {
        let data = vec![0xff, 0xff, 0xff];
        let zeroed = zero_bit_ranges(&data, &[(3, 10)]);
        assert_eq!(zeroed, vec![0xe0, 0x07, 0xff]);
    }
}
