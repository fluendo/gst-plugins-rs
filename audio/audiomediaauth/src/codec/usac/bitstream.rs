// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! MSB-first bit reader and writer used by the USAC config/frame/auth syntax.
//!
//! The syntax in ISO/IEC 23003-3 is expressed as `uimsbf` fields. This module
//! deliberately keeps bit positions explicit so callers can copy and zero
//! arbitrary bit ranges when constructing `gad_bytes`.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BitError {
    OutOfBounds {
        position: usize,
        requested: usize,
        available: usize,
    },
    ValueTooLarge {
        value: u64,
        bits: u32,
    },
}

impl fmt::Display for BitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BitError::OutOfBounds {
                position,
                requested,
                available,
            } => write!(
                f,
                "bit field of {requested} bits at position {position} exceeds the {available} available bits"
            ),
            BitError::ValueTooLarge { value, bits } => {
                write!(f, "value {value} does not fit in {bits} bits")
            }
        }
    }
}

impl std::error::Error for BitError {}

pub(crate) type BitResult<T> = Result<T, BitError>;

/// MSB-first bit reader.
#[derive(Clone)]
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    pub(crate) fn position(&self) -> usize {
        self.position
    }

    pub(crate) fn set_position(&mut self, position: usize) -> BitResult<()> {
        if position > self.bit_len() {
            return Err(BitError::OutOfBounds {
                position,
                requested: 0,
                available: self.bit_len(),
            });
        }
        self.position = position;
        Ok(())
    }

    pub(crate) fn bit_len(&self) -> usize {
        self.data.len() * 8
    }

    pub(crate) fn remaining_bits(&self) -> usize {
        self.bit_len().saturating_sub(self.position)
    }

    pub(crate) fn read_bit(&mut self) -> BitResult<bool> {
        Ok(self.read_bits(1)? != 0)
    }

    pub(crate) fn read_bits(&mut self, bits: u32) -> BitResult<u64> {
        if bits > 64 {
            return Err(BitError::ValueTooLarge {
                value: u64::MAX,
                bits,
            });
        }

        if self.position + bits as usize > self.bit_len() {
            return Err(BitError::OutOfBounds {
                position: self.position,
                requested: bits as usize,
                available: self.remaining_bits(),
            });
        }

        let mut value = 0u64;
        for _ in 0..bits {
            let byte = self.data[self.position / 8];
            let bit = (byte >> (7 - (self.position % 8))) & 1;
            value = (value << 1) | u64::from(bit);
            self.position += 1;
        }
        Ok(value)
    }

    pub(crate) fn read_bytes(&mut self, len: usize) -> BitResult<Vec<u8>> {
        if self.position + len * 8 > self.bit_len() {
            return Err(BitError::OutOfBounds {
                position: self.position,
                requested: len * 8,
                available: self.remaining_bits(),
            });
        }

        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(self.read_bits(8)? as u8);
        }
        Ok(bytes)
    }

    pub(crate) fn skip_bits(&mut self, bits: usize) -> BitResult<()> {
        if self.position + bits > self.bit_len() {
            return Err(BitError::OutOfBounds {
                position: self.position,
                requested: bits,
                available: self.remaining_bits(),
            });
        }
        self.position += bits;
        Ok(())
    }
}

/// MSB-first bit writer. Unwritten trailing bits are zero when the writer is
/// converted to bytes.
#[derive(Default)]
pub(crate) struct BitWriter {
    data: Vec<u8>,
    position: usize,
}

impl BitWriter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn write_bit(&mut self, value: bool) -> BitResult<()> {
        self.write_bits(u64::from(value), 1)
    }

    pub(crate) fn write_bits(&mut self, value: u64, bits: u32) -> BitResult<()> {
        if bits > 64 {
            return Err(BitError::ValueTooLarge { value, bits });
        }
        if bits < 64 && value >= (1u64 << bits) {
            return Err(BitError::ValueTooLarge { value, bits });
        }

        for i in (0..bits).rev() {
            if self.position.is_multiple_of(8) {
                self.data.push(0);
            }
            if ((value >> i) & 1) != 0 {
                let index = self.position / 8;
                self.data[index] |= 1 << (7 - (self.position % 8));
            } else {
                let index = self.position / 8;
                self.data[index] &= !(1 << (7 - (self.position % 8)));
            }
            self.position += 1;
        }
        Ok(())
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) -> BitResult<()> {
        for &byte in bytes {
            self.write_bits(u64::from(byte), 8)?;
        }
        Ok(())
    }

    pub(crate) fn copy_from(&mut self, reader: &mut BitReader<'_>, bits: usize) -> BitResult<()> {
        let mut remaining = bits;
        while remaining > 0 {
            let chunk = remaining.min(32) as u32;
            let value = reader.read_bits(chunk)?;
            self.write_bits(value, chunk)?;
            remaining -= chunk as usize;
        }
        Ok(())
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        // `write_bits()` allocates the byte for the first bit, so `data`
        // already contains the zero-padded final byte.
        self.data
    }
}

/// Clears `bits` bits at absolute `start` in `data` (MSB-first).
pub(crate) fn clear_bits(data: &mut [u8], start: usize, bits: usize) {
    for bit in start..start + bits {
        let byte = bit / 8;
        if byte >= data.len() {
            break;
        }
        data[byte] &= !(1 << (7 - (bit % 8)));
    }
}

/// Clears the given `(start, length)` bit ranges.
pub(crate) fn clear_bit_ranges(data: &mut [u8], ranges: &[(usize, usize)]) {
    for &(start, length) in ranges {
        clear_bits(data, start, length);
    }
}

pub(crate) type EscapedWidths = (u32, u32, u32);

/// Reads an `escapedValue(nbits1, nbits2, nbits3)` field.
pub(crate) fn read_escaped_value(
    reader: &mut BitReader<'_>,
    widths: EscapedWidths,
) -> BitResult<u64> {
    let (nbits1, nbits2, nbits3) = widths;
    let max1 = (1u64 << nbits1) - 1;
    let max2 = (1u64 << nbits2) - 1;

    let value = reader.read_bits(nbits1)?;
    if value == max1 {
        let add = reader.read_bits(nbits2)?;
        let value = value + add;
        if add == max2 {
            let add = reader.read_bits(nbits3)?;
            return Ok(value + add);
        }
        return Ok(value);
    }

    Ok(value)
}

/// Writes an `escapedValue(nbits1, nbits2, nbits3)` field.
pub(crate) fn write_escaped_value(
    writer: &mut BitWriter,
    widths: EscapedWidths,
    value: u64,
) -> BitResult<()> {
    let (nbits1, nbits2, nbits3) = widths;
    let max1 = (1u64 << nbits1) - 1;
    let max2 = (1u64 << nbits2) - 1;
    let max_total = max1 + max2 + ((1u64 << nbits3) - 1);

    if value > max_total {
        return Err(BitError::ValueTooLarge {
            value,
            bits: nbits1 + nbits2 + nbits3,
        });
    }

    if value < max1 {
        writer.write_bits(value, nbits1)
    } else if value < max1 + max2 {
        writer.write_bits(max1, nbits1)?;
        writer.write_bits(value - max1, nbits2)
    } else {
        writer.write_bits(max1, nbits1)?;
        writer.write_bits(max2, nbits2)?;
        writer.write_bits(value - max1 - max2, nbits3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_roundtrip() {
        let mut writer = BitWriter::new();
        writer.write_bit(true).unwrap();
        writer.write_bits(0b101, 3).unwrap();
        writer.write_bits(0x1234, 16).unwrap();
        writer.write_bytes(&[0xa5, 0x00, 0xff]).unwrap();

        let bytes = writer.into_bytes();
        let mut reader = BitReader::new(&bytes);
        assert!(reader.read_bit().unwrap());
        assert_eq!(reader.read_bits(3).unwrap(), 0b101);
        assert_eq!(reader.read_bits(16).unwrap(), 0x1234);
        assert_eq!(reader.read_bytes(3).unwrap(), vec![0xa5, 0x00, 0xff]);
    }

    #[test]
    fn escaped_value_roundtrip() {
        for widths in [
            (3, 8, 8),
            (4, 8, 8),
            (4, 4, 4),
            (8, 8, 16),
            (8, 16, 16),
            (12, 16, 32),
            (4, 8, 16),
        ] {
            let max_short = (1u64 << widths.0) - 1;
            let values = [
                0,
                1,
                max_short.saturating_sub(1),
                max_short,
                max_short + 1,
                max_short + (1u64 << widths.1) - 1,
                max_short + (1u64 << widths.1),
                max_short + (1u64 << widths.1) + 3,
            ];
            for value in values {
                let mut writer = BitWriter::new();
                write_escaped_value(&mut writer, widths, value).unwrap();
                let bytes = writer.into_bytes();
                let mut reader = BitReader::new(&bytes);
                assert_eq!(
                    read_escaped_value(&mut reader, widths).unwrap(),
                    value,
                    "widths={widths:?} value={value}"
                );
            }
        }
    }

    #[test]
    fn escaped_value_known_layout() {
        // AUTH_START type (15) with escapedValue(4, 8, 16) uses 4 bits of
        // escape followed by an 8-bit zero.
        let mut writer = BitWriter::new();
        write_escaped_value(&mut writer, (4, 8, 16), 15).unwrap();
        writer.write_bits(0, 4).unwrap();
        assert_eq!(writer.into_bytes(), vec![0xf0, 0x00]);
    }

    #[test]
    fn clear_bits_works_across_bytes() {
        let mut data = vec![0xff, 0xff, 0xff];
        clear_bits(&mut data, 3, 10);
        assert_eq!(data, vec![0xe0, 0x07, 0xff]);
    }
}
