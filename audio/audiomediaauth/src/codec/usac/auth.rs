// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! `authExtension()` syntax (ISO/IEC 23003-3 7.19, Tables 157-163).
//!
//! Only the subset implemented by this plugin is emitted: configuration,
//! timestamp, UUID, AU counter and signatures. Resilience tags and additional
//! extension-type lists are parsed only far enough to reject unsupported
//! streams.

use crate::codec::usac::bitstream::{
    BitReader, BitWriter, EscapedWidths, read_escaped_value, write_escaped_value,
};
use crate::common::HashMethod;

pub(crate) const AUTH_START: u8 = 0;
pub(crate) const AUTH_SIG: u8 = 1;
pub(crate) const AUTH_UUID: u8 = 2;
pub(crate) const AUTH_TIME: u8 = 3;
pub(crate) const AUTH_RESILIENCE: u8 = 4;
pub(crate) const AUTH_SEQUENCE_AU_COUNTER: u8 = 5;

pub(crate) const ID_EXT_ELE_AUTH_INFO: u64 = 15;

const AUTH_HASH_WIDTHS: EscapedWidths = (4, 8, 8);
const AUTH_KEY_ID_WIDTHS: EscapedWidths = (3, 8, 8);
const AUTH_PROV_ID_WIDTHS: EscapedWidths = (8, 8, 16);
const AUTH_TIME_LONG_WIDTHS: EscapedWidths = (12, 16, 32);
const AUTH_TIME_SHORT_WIDTHS: EscapedWidths = (4, 8, 8);
const AUTH_AU_COUNTER_WIDTHS: EscapedWidths = (8, 16, 16);

pub(crate) const AUTH_SOURCE_URI_MAX_BYTES: usize = 256;
pub(crate) const SIG_PARTIAL_MAX_BYTES: usize = 32;
pub(crate) const SIG_COMPLETE_MAX_BYTES: usize = 128;
pub(crate) const AUTH_UUID_MAX_BYTES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthExtConfig {
    pub(crate) auth_id: u8,
    pub(crate) hash_method: HashMethod,
    pub(crate) key_id: u64,
    pub(crate) add_ext_types: bool,
    pub(crate) prov_id: u64,
    pub(crate) source_uri: Vec<u8>,
    pub(crate) resilience_level_max: u8,
    pub(crate) has_au_counter: bool,
    pub(crate) is_first_sequence: bool,
    pub(crate) is_auth_crc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthExtSigSegment {
    pub(crate) start: bool,
    pub(crate) stop: bool,
    pub(crate) length_minus1: u8,
    pub(crate) data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthExtSig {
    pub(crate) auth_id: u8,
    pub(crate) partial: bool,
    pub(crate) abr_enable: u8,
    pub(crate) segments: Vec<AuthExtSigSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthUuid {
    pub(crate) segment_start: bool,
    pub(crate) segment_stop: bool,
    pub(crate) length_minus1: u8,
    pub(crate) uuid: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthTimestampValue {
    Long {
        auth_time: u64,
        auth_time_offset: u16,
    },
    Short {
        auth_time_s: u64,
        auth_time_offset_s: u64,
    },
    Tai {
        timestamp: u64,
        status_bits: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthTimestamp {
    pub(crate) auth_id: u8,
    pub(crate) time_type: u8,
    pub(crate) offset_type: u8,
    pub(crate) value: AuthTimestampValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthResilienceTag {
    pub(crate) auth_id: u8,
    pub(crate) levels: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthSequenceAUCounter {
    pub(crate) auth_id: u8,
    pub(crate) counter: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthElement {
    Config(AuthExtConfig),
    Sig(AuthExtSig),
    Uuid(AuthUuid),
    Time(AuthTimestamp),
    Resilience(AuthResilienceTag),
    AuCounter(AuthSequenceAUCounter),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthElementEntry {
    pub(crate) sequence: bool,
    pub(crate) element: AuthElement,
    /// Bit offset of the syntax element payload within `authExtension()`.
    pub(crate) payload_bit_start: usize,
    /// Payload length in bits.
    pub(crate) payload_bit_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct AuthExtension {
    pub(crate) entries: Vec<AuthElementEntry>,
}

impl AuthExtension {
    pub(crate) fn new(entries: Vec<AuthElementEntry>) -> Self {
        Self { entries }
    }

    pub(crate) fn parse(payload: &[u8], resilience_level_max: u8) -> Result<Self, String> {
        let mut reader = BitReader::new(payload);
        let count = read_escaped_value(&mut reader, (4, 4, 4)).map_err(|err| err.to_string())? + 1;
        if count > 64 {
            return Err(format!("authExtension contains too many elements: {count}"));
        }

        let mut entries = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let sequence = reader.read_bit().map_err(|err| err.to_string())?;
            let type_ = reader.read_bits(3).map_err(|err| err.to_string())? as u8;
            let payload_bit_start = reader.position();

            let element = match type_ {
                AUTH_START => AuthElement::Config(parse_config(&mut reader)?),
                AUTH_SIG => AuthElement::Sig(parse_sig(&mut reader, resilience_level_max)?),
                AUTH_UUID => AuthElement::Uuid(parse_uuid(&mut reader)?),
                AUTH_TIME => AuthElement::Time(parse_timestamp(&mut reader)?),
                AUTH_RESILIENCE => AuthElement::Resilience(parse_resilience(&mut reader)?),
                AUTH_SEQUENCE_AU_COUNTER => AuthElement::AuCounter(parse_au_counter(&mut reader)?),
                other => return Err(format!("unknown authExtType {other}")),
            };
            let payload_bit_len = reader.position() - payload_bit_start;
            entries.push(AuthElementEntry {
                sequence,
                element,
                payload_bit_start,
                payload_bit_len,
            });
        }

        Ok(Self { entries })
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, String> {
        if self.entries.is_empty() {
            return Err("authExtension must contain at least one element".to_string());
        }

        let mut writer = BitWriter::new();
        write_escaped_value(&mut writer, (4, 4, 4), (self.entries.len() - 1) as u64)
            .map_err(|err| err.to_string())?;

        for entry in &self.entries {
            writer
                .write_bit(entry.sequence)
                .map_err(|err| err.to_string())?;
            let type_ = match &entry.element {
                AuthElement::Config(_) => AUTH_START,
                AuthElement::Sig(_) => AUTH_SIG,
                AuthElement::Uuid(_) => AUTH_UUID,
                AuthElement::Time(_) => AUTH_TIME,
                AuthElement::Resilience(_) => AUTH_RESILIENCE,
                AuthElement::AuCounter(_) => AUTH_SEQUENCE_AU_COUNTER,
            };
            writer
                .write_bits(u64::from(type_), 3)
                .map_err(|err| err.to_string())?;

            match &entry.element {
                AuthElement::Config(config) => write_config(&mut writer, config)?,
                AuthElement::Sig(sig) => write_sig(&mut writer, sig)?,
                AuthElement::Uuid(uuid) => write_uuid(&mut writer, uuid)?,
                AuthElement::Time(timestamp) => write_timestamp(&mut writer, timestamp)?,
                AuthElement::Resilience(tag) => write_resilience(&mut writer, tag)?,
                AuthElement::AuCounter(counter) => write_au_counter(&mut writer, counter)?,
            }
        }

        Ok(writer.into_bytes())
    }

    pub(crate) fn config(&self) -> Option<&AuthExtConfig> {
        self.entries.iter().find_map(|entry| match &entry.element {
            AuthElement::Config(config) => Some(config),
            _ => None,
        })
    }

    pub(crate) fn counter(&self) -> Option<&AuthSequenceAUCounter> {
        self.entries.iter().find_map(|entry| match &entry.element {
            AuthElement::AuCounter(counter) => Some(counter),
            _ => None,
        })
    }

    pub(crate) fn timestamp(&self) -> Option<&AuthTimestamp> {
        self.entries
            .iter()
            .rev()
            .find_map(|entry| match &entry.element {
                AuthElement::Time(timestamp) => Some(timestamp),
                _ => None,
            })
    }

    pub(crate) fn signatures(&self) -> Vec<&AuthExtSig> {
        self.entries
            .iter()
            .filter_map(|entry| match &entry.element {
                AuthElement::Sig(sig) => Some(sig),
                _ => None,
            })
            .collect()
    }

    /// Bit ranges of all `authExtSig()` payloads relative to the auth
    /// extension payload start. These are zeroed before hashing.
    pub(crate) fn sig_bit_ranges(&self) -> Vec<(usize, usize)> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.element, AuthElement::Sig(_)))
            .map(|entry| (entry.payload_bit_start, entry.payload_bit_len))
            .collect()
    }

    /// Bit ranges of all `authUUID()` payloads relative to the auth extension
    /// payload start. UUIDs are excluded from the in-place hash input.
    pub(crate) fn uuid_bit_ranges(&self) -> Vec<(usize, usize)> {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.element, AuthElement::Uuid(_)))
            .map(|entry| (entry.payload_bit_start, entry.payload_bit_len))
            .collect()
    }

    /// Reassembles a UUID from `authUUID()` segments.
    pub(crate) fn uuid(&self) -> Option<[u8; 16]> {
        let mut uuid = [0u8; 16];
        let mut offset = 0usize;
        let mut started = false;

        for entry in &self.entries {
            let AuthElement::Uuid(segment) = &entry.element else {
                continue;
            };
            if segment.segment_start {
                uuid = [0u8; 16];
                offset = 0;
                started = true;
            }
            if !started {
                continue;
            }
            let len = usize::from(segment.length_minus1) + 1;
            if offset + len > uuid.len() {
                return None;
            }
            uuid[offset..offset + len].copy_from_slice(&segment.uuid[..len]);
            offset += len;
            if segment.segment_stop {
                if offset == uuid.len() {
                    return Some(uuid);
                }
                return None;
            }
        }

        None
    }

    /// Serializes the configuration element together with the containing
    /// `authExtension()` header fields. This is the opaque structure bound by
    /// the C2PA `c2pa.hash.data` assertion.
    pub(crate) fn config_binding_payload(&self) -> Option<Vec<u8>> {
        let (sequence, config) = self.entries.iter().find_map(|entry| match &entry.element {
            AuthElement::Config(config) => Some((entry.sequence, config)),
            _ => None,
        })?;
        let entry = AuthElementEntry {
            sequence,
            element: AuthElement::Config(config.clone()),
            payload_bit_start: 0,
            payload_bit_len: 0,
        };
        AuthExtension::new(vec![entry]).to_bytes().ok()
    }
}

fn parse_config(reader: &mut BitReader<'_>) -> Result<AuthExtConfig, String> {
    let auth_id = reader.read_bits(8).map_err(|err| err.to_string())? as u8;
    let hash_type = read_escaped_value(reader, AUTH_HASH_WIDTHS).map_err(|err| err.to_string())?;
    let hash_method = HashMethod::from_auth_hash_type(hash_type)
        .ok_or_else(|| format!("unsupported authHashType {hash_type}"))?;
    let key_id = read_escaped_value(reader, AUTH_KEY_ID_WIDTHS).map_err(|err| err.to_string())?;
    let add_ext_types = reader.read_bit().map_err(|err| err.to_string())?;
    let prov_id = read_escaped_value(reader, AUTH_PROV_ID_WIDTHS).map_err(|err| err.to_string())?;

    let source_uri = if prov_id == 0 {
        let len_minus1 = reader.read_bits(8).map_err(|err| err.to_string())? as usize;
        let len = len_minus1 + 1;
        if len > AUTH_SOURCE_URI_MAX_BYTES {
            return Err("authSourceURI exceeds the maximum length".to_string());
        }
        reader.read_bytes(len).map_err(|err| err.to_string())?
    } else {
        Vec::new()
    };

    let resilience_level_max = reader.read_bits(4).map_err(|err| err.to_string())? as u8;
    let has_au_counter = reader.read_bit().map_err(|err| err.to_string())?;
    let is_first_sequence = reader.read_bit().map_err(|err| err.to_string())?;
    let is_auth_crc = reader.read_bit().map_err(|err| err.to_string())?;

    if add_ext_types {
        return Err("authAddExtTypes is not supported".to_string());
    }
    if is_auth_crc {
        return Err("CRC-based authentication is not supported".to_string());
    }

    Ok(AuthExtConfig {
        auth_id,
        hash_method,
        key_id,
        add_ext_types,
        prov_id,
        source_uri,
        resilience_level_max,
        has_au_counter,
        is_first_sequence,
        is_auth_crc,
    })
}

fn write_config(writer: &mut BitWriter, config: &AuthExtConfig) -> Result<(), String> {
    writer
        .write_bits(u64::from(config.auth_id), 8)
        .map_err(|err| err.to_string())?;
    write_escaped_value(
        writer,
        AUTH_HASH_WIDTHS,
        config.hash_method.auth_hash_type(),
    )
    .map_err(|err| err.to_string())?;
    write_escaped_value(writer, AUTH_KEY_ID_WIDTHS, config.key_id)
        .map_err(|err| err.to_string())?;
    writer
        .write_bit(config.add_ext_types)
        .map_err(|err| err.to_string())?;
    write_escaped_value(writer, AUTH_PROV_ID_WIDTHS, config.prov_id)
        .map_err(|err| err.to_string())?;

    if config.prov_id == 0 {
        if config.source_uri.is_empty() || config.source_uri.len() > AUTH_SOURCE_URI_MAX_BYTES {
            return Err("authSourceURI must contain 1..=256 bytes".to_string());
        }
        writer
            .write_bits((config.source_uri.len() - 1) as u64, 8)
            .map_err(|err| err.to_string())?;
        writer
            .write_bytes(&config.source_uri)
            .map_err(|err| err.to_string())?;
    }

    writer
        .write_bits(u64::from(config.resilience_level_max), 4)
        .map_err(|err| err.to_string())?;
    writer
        .write_bit(config.has_au_counter)
        .map_err(|err| err.to_string())?;
    writer
        .write_bit(config.is_first_sequence)
        .map_err(|err| err.to_string())?;
    writer
        .write_bit(config.is_auth_crc)
        .map_err(|err| err.to_string())?;
    Ok(())
}

fn parse_sig(reader: &mut BitReader<'_>, resilience_level_max: u8) -> Result<AuthExtSig, String> {
    let auth_id = reader.read_bits(8).map_err(|err| err.to_string())? as u8;
    let partial = reader.read_bit().map_err(|err| err.to_string())?;
    let abr_enable = reader.read_bits(2).map_err(|err| err.to_string())? as u8;
    if abr_enable != 0 {
        return Err("ABR signatures are not supported".to_string());
    }

    let mut segments = Vec::new();
    for _ in 0..=resilience_level_max {
        if partial {
            let start = reader.read_bit().map_err(|err| err.to_string())?;
            let stop = reader.read_bit().map_err(|err| err.to_string())?;
            let length_minus1 = reader.read_bits(5).map_err(|err| err.to_string())? as u8;
            let len = usize::from(length_minus1) + 1;
            if len > SIG_PARTIAL_MAX_BYTES {
                return Err("sigPartial exceeds the maximum segment size".to_string());
            }
            let data = reader.read_bytes(len).map_err(|err| err.to_string())?;
            segments.push(AuthExtSigSegment {
                start,
                stop,
                length_minus1,
                data,
            });
        } else {
            let length_minus1 = reader.read_bits(7).map_err(|err| err.to_string())? as u8;
            let len = usize::from(length_minus1) + 1;
            if len > SIG_COMPLETE_MAX_BYTES {
                return Err("sigComplete exceeds the maximum size".to_string());
            }
            let data = reader.read_bytes(len).map_err(|err| err.to_string())?;
            segments.push(AuthExtSigSegment {
                start: true,
                stop: true,
                length_minus1,
                data,
            });
        }
    }

    Ok(AuthExtSig {
        auth_id,
        partial,
        abr_enable,
        segments,
    })
}

fn write_sig(writer: &mut BitWriter, sig: &AuthExtSig) -> Result<(), String> {
    if sig.abr_enable != 0 {
        return Err("ABR signatures are not supported".to_string());
    }
    writer
        .write_bits(u64::from(sig.auth_id), 8)
        .map_err(|err| err.to_string())?;
    writer
        .write_bit(sig.partial)
        .map_err(|err| err.to_string())?;
    writer
        .write_bits(u64::from(sig.abr_enable), 2)
        .map_err(|err| err.to_string())?;

    if sig.segments.is_empty() {
        return Err("authExtSig contains no signature segment".to_string());
    }
    for segment in &sig.segments {
        if sig.partial {
            if segment.length_minus1 as usize >= SIG_PARTIAL_MAX_BYTES {
                return Err("sigSegmentLength exceeds the maximum".to_string());
            }
            writer
                .write_bit(segment.start)
                .map_err(|err| err.to_string())?;
            writer
                .write_bit(segment.stop)
                .map_err(|err| err.to_string())?;
            writer
                .write_bits(u64::from(segment.length_minus1), 5)
                .map_err(|err| err.to_string())?;
        } else {
            if segment.length_minus1 as usize >= SIG_COMPLETE_MAX_BYTES {
                return Err("sigLength exceeds the maximum".to_string());
            }
            writer
                .write_bits(u64::from(segment.length_minus1), 7)
                .map_err(|err| err.to_string())?;
        }
        let expected = usize::from(segment.length_minus1) + 1;
        if segment.data.len() != expected {
            return Err("signature segment length does not match its data".to_string());
        }
        writer
            .write_bytes(&segment.data)
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn parse_uuid(reader: &mut BitReader<'_>) -> Result<AuthUuid, String> {
    let segment_start = reader.read_bit().map_err(|err| err.to_string())?;
    let segment_stop = reader.read_bit().map_err(|err| err.to_string())?;
    let length_minus1 = reader.read_bits(4).map_err(|err| err.to_string())? as u8;
    let len = usize::from(length_minus1) + 1;
    if len > AUTH_UUID_MAX_BYTES {
        return Err("uuidSegmentLength exceeds the maximum".to_string());
    }
    let bytes = reader.read_bytes(len).map_err(|err| err.to_string())?;
    let mut uuid = [0u8; 16];
    uuid[..len].copy_from_slice(&bytes);
    Ok(AuthUuid {
        segment_start,
        segment_stop,
        length_minus1,
        uuid,
    })
}

fn write_uuid(writer: &mut BitWriter, uuid: &AuthUuid) -> Result<(), String> {
    let len = usize::from(uuid.length_minus1) + 1;
    if len > AUTH_UUID_MAX_BYTES {
        return Err("uuidSegmentLength exceeds the maximum".to_string());
    }
    writer
        .write_bit(uuid.segment_start)
        .map_err(|err| err.to_string())?;
    writer
        .write_bit(uuid.segment_stop)
        .map_err(|err| err.to_string())?;
    writer
        .write_bits(u64::from(uuid.length_minus1), 4)
        .map_err(|err| err.to_string())?;
    writer
        .write_bytes(&uuid.uuid[..len])
        .map_err(|err| err.to_string())?;
    Ok(())
}

fn parse_timestamp(reader: &mut BitReader<'_>) -> Result<AuthTimestamp, String> {
    let auth_id = reader.read_bits(8).map_err(|err| err.to_string())? as u8;
    let time_type = reader.read_bits(7).map_err(|err| err.to_string())? as u8;
    let offset_type = reader.read_bits(1).map_err(|err| err.to_string())? as u8;

    let value = match time_type {
        0 => {
            let auth_time =
                read_escaped_value(reader, AUTH_TIME_LONG_WIDTHS).map_err(|err| err.to_string())?;
            let auth_time_offset = reader.read_bits(12).map_err(|err| err.to_string())? as u16;
            AuthTimestampValue::Long {
                auth_time,
                auth_time_offset,
            }
        }
        1 => {
            let auth_time_s = read_escaped_value(reader, AUTH_TIME_SHORT_WIDTHS)
                .map_err(|err| err.to_string())?;
            let auth_time_offset_s = read_escaped_value(reader, AUTH_TIME_SHORT_WIDTHS)
                .map_err(|err| err.to_string())?;
            AuthTimestampValue::Short {
                auth_time_s,
                auth_time_offset_s,
            }
        }
        2 => {
            let timestamp = reader.read_bits(64).map_err(|err| err.to_string())?;
            let status_bits = reader.read_bits(8).map_err(|err| err.to_string())? as u8;
            AuthTimestampValue::Tai {
                timestamp,
                status_bits,
            }
        }
        other => return Err(format!("unsupported authTimeType {other}")),
    };

    Ok(AuthTimestamp {
        auth_id,
        time_type,
        offset_type,
        value,
    })
}

fn write_timestamp(writer: &mut BitWriter, timestamp: &AuthTimestamp) -> Result<(), String> {
    writer
        .write_bits(u64::from(timestamp.auth_id), 8)
        .map_err(|err| err.to_string())?;
    writer
        .write_bits(u64::from(timestamp.time_type), 7)
        .map_err(|err| err.to_string())?;
    writer
        .write_bits(u64::from(timestamp.offset_type), 1)
        .map_err(|err| err.to_string())?;

    match &timestamp.value {
        AuthTimestampValue::Long {
            auth_time,
            auth_time_offset,
        } => {
            if timestamp.time_type != 0 {
                return Err("authTimeLong has the wrong authTimeType".to_string());
            }
            write_escaped_value(writer, AUTH_TIME_LONG_WIDTHS, *auth_time)
                .map_err(|err| err.to_string())?;
            writer
                .write_bits(u64::from(*auth_time_offset), 12)
                .map_err(|err| err.to_string())?;
        }
        AuthTimestampValue::Short {
            auth_time_s,
            auth_time_offset_s,
        } => {
            if timestamp.time_type != 1 {
                return Err("authTimeShort has the wrong authTimeType".to_string());
            }
            write_escaped_value(writer, AUTH_TIME_SHORT_WIDTHS, *auth_time_s)
                .map_err(|err| err.to_string())?;
            write_escaped_value(writer, AUTH_TIME_SHORT_WIDTHS, *auth_time_offset_s)
                .map_err(|err| err.to_string())?;
        }
        AuthTimestampValue::Tai {
            timestamp: tai,
            status_bits,
        } => {
            if timestamp.time_type != 2 {
                return Err("authTimeTAI has the wrong authTimeType".to_string());
            }
            writer.write_bits(*tai, 64).map_err(|err| err.to_string())?;
            writer
                .write_bits(u64::from(*status_bits), 8)
                .map_err(|err| err.to_string())?;
        }
    }
    Ok(())
}

fn parse_resilience(reader: &mut BitReader<'_>) -> Result<AuthResilienceTag, String> {
    let auth_id = reader.read_bits(8).map_err(|err| err.to_string())? as u8;
    let num_levels = reader.read_bits(4).map_err(|err| err.to_string())? as usize;
    let mut levels = Vec::with_capacity(num_levels);
    for _ in 0..num_levels {
        levels.push(reader.read_bits(4).map_err(|err| err.to_string())? as u8);
    }
    Ok(AuthResilienceTag { auth_id, levels })
}

fn write_resilience(writer: &mut BitWriter, tag: &AuthResilienceTag) -> Result<(), String> {
    if tag.levels.len() > 15 {
        return Err("authResilienceTag has too many levels".to_string());
    }
    writer
        .write_bits(u64::from(tag.auth_id), 8)
        .map_err(|err| err.to_string())?;
    writer
        .write_bits(tag.levels.len() as u64, 4)
        .map_err(|err| err.to_string())?;
    for &level in &tag.levels {
        writer
            .write_bits(u64::from(level), 4)
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn parse_au_counter(reader: &mut BitReader<'_>) -> Result<AuthSequenceAUCounter, String> {
    let auth_id = reader.read_bits(8).map_err(|err| err.to_string())? as u8;
    let counter =
        read_escaped_value(reader, AUTH_AU_COUNTER_WIDTHS).map_err(|err| err.to_string())?;
    Ok(AuthSequenceAUCounter { auth_id, counter })
}

fn write_au_counter(writer: &mut BitWriter, counter: &AuthSequenceAUCounter) -> Result<(), String> {
    writer
        .write_bits(u64::from(counter.auth_id), 8)
        .map_err(|err| err.to_string())?;
    write_escaped_value(writer, AUTH_AU_COUNTER_WIDTHS, counter.counter)
        .map_err(|err| err.to_string())?;
    Ok(())
}

/// Splits a signature into 32-byte `authExtSig()` segments. Each segment is
/// emitted as its own element in the final access unit.
pub(crate) fn segment_signature(
    auth_id: u8,
    signature: &[u8],
) -> Result<Vec<AuthElementEntry>, String> {
    if signature.is_empty() {
        return Err("cannot segment an empty signature".to_string());
    }

    let segment_count = signature.len().div_ceil(SIG_PARTIAL_MAX_BYTES);
    let mut entries = Vec::with_capacity(segment_count);
    for (index, chunk) in signature.chunks(SIG_PARTIAL_MAX_BYTES).enumerate() {
        entries.push(AuthElementEntry {
            sequence: false,
            element: AuthElement::Sig(AuthExtSig {
                auth_id,
                partial: true,
                abr_enable: 0,
                segments: vec![AuthExtSigSegment {
                    start: index == 0,
                    stop: index + 1 == segment_count,
                    length_minus1: (chunk.len() - 1) as u8,
                    data: chunk.to_vec(),
                }],
            }),
            payload_bit_start: 0,
            payload_bit_len: 0,
        });
    }
    Ok(entries)
}

/// Creates a complete (non-partial) signature element for digest-only mode.
pub(crate) fn complete_signature(auth_id: u8, digest: &[u8]) -> Result<AuthElementEntry, String> {
    if digest.is_empty() || digest.len() > SIG_COMPLETE_MAX_BYTES {
        return Err("invalid digest length".to_string());
    }
    Ok(AuthElementEntry {
        sequence: false,
        element: AuthElement::Sig(AuthExtSig {
            auth_id,
            partial: false,
            abr_enable: 0,
            segments: vec![AuthExtSigSegment {
                start: true,
                stop: true,
                length_minus1: (digest.len() - 1) as u8,
                data: digest.to_vec(),
            }],
        }),
        payload_bit_start: 0,
        payload_bit_len: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> AuthExtConfig {
        AuthExtConfig {
            auth_id: 3,
            hash_method: HashMethod::Sha256,
            key_id: 42,
            add_ext_types: false,
            prov_id: 0,
            source_uri: b"file:///tmp/test.c2pa".to_vec(),
            resilience_level_max: 0,
            has_au_counter: true,
            is_first_sequence: true,
            is_auth_crc: false,
        }
    }

    #[test]
    fn auth_extension_roundtrip() {
        let entries = vec![
            AuthElementEntry {
                sequence: false,
                element: AuthElement::Config(config()),
                payload_bit_start: 0,
                payload_bit_len: 0,
            },
            AuthElementEntry {
                sequence: false,
                element: AuthElement::Time(AuthTimestamp {
                    auth_id: 3,
                    time_type: 2,
                    offset_type: 0,
                    value: AuthTimestampValue::Tai {
                        timestamp: 0x0102030405060708,
                        status_bits: 0,
                    },
                }),
                payload_bit_start: 0,
                payload_bit_len: 0,
            },
            AuthElementEntry {
                sequence: false,
                element: AuthElement::Uuid(AuthUuid {
                    segment_start: true,
                    segment_stop: true,
                    length_minus1: 15,
                    uuid: [0x11; 16],
                }),
                payload_bit_start: 0,
                payload_bit_len: 0,
            },
            AuthElementEntry {
                sequence: false,
                element: AuthElement::AuCounter(AuthSequenceAUCounter {
                    auth_id: 3,
                    counter: 7,
                }),
                payload_bit_start: 0,
                payload_bit_len: 0,
            },
        ];

        let extension = AuthExtension::new(entries);
        let bytes = extension.to_bytes().unwrap();
        let parsed = AuthExtension::parse(&bytes, 0).unwrap();
        assert_eq!(parsed.config(), Some(&config()));
        assert_eq!(parsed.counter().unwrap().counter, 7);
        assert_eq!(parsed.uuid(), Some([0x11; 16]));
        assert_eq!(parsed.signatures().len(), 0);
        assert_eq!(parsed.sig_bit_ranges().len(), 0);
        assert_eq!(parsed.uuid_bit_ranges().len(), 1);
    }

    #[test]
    fn signature_roundtrip_and_zeroing() {
        let signature = vec![0xab; 70];
        let mut entries = vec![AuthElementEntry {
            sequence: false,
            element: AuthElement::Config(config()),
            payload_bit_start: 0,
            payload_bit_len: 0,
        }];
        entries.extend(segment_signature(3, &signature).unwrap());

        let extension = AuthExtension::new(entries);
        let bytes = extension.to_bytes().unwrap();
        let parsed = AuthExtension::parse(&bytes, 0).unwrap();
        assert_eq!(parsed.signatures().len(), 3);
        assert_eq!(parsed.sig_bit_ranges().len(), 3);

        let mut zeroed = bytes.clone();
        for (start, len) in parsed.sig_bit_ranges() {
            crate::codec::usac::bitstream::clear_bits(&mut zeroed, start, len);
        }
        assert_ne!(zeroed, bytes);
        // The config element precedes the signature elements and must not be
        // affected by clearing the signature payloads.
        let config_end = parsed.entries[0].payload_bit_start + parsed.entries[0].payload_bit_len;
        assert_eq!(zeroed[..config_end / 8], bytes[..config_end / 8]);
    }

    #[test]
    fn config_binding_payload_contains_uri() {
        let extension = AuthExtension::new(vec![AuthElementEntry {
            sequence: false,
            element: AuthElement::Config(config()),
            payload_bit_start: 0,
            payload_bit_len: 0,
        }]);
        let binding = extension.config_binding_payload().unwrap();
        assert!(
            binding
                .windows(b"file:///tmp/test.c2pa".len())
                .any(|w| w == b"file:///tmp/test.c2pa")
        );
    }

    #[test]
    fn timestamp_variants_roundtrip() {
        let values = [
            AuthTimestampValue::Long {
                auth_time: 123456789,
                auth_time_offset: 999,
            },
            AuthTimestampValue::Short {
                auth_time_s: 12,
                auth_time_offset_s: 34,
            },
            AuthTimestampValue::Tai {
                timestamp: 0x1122334455667788,
                status_bits: 0,
            },
        ];
        for (index, value) in values.into_iter().enumerate() {
            let extension = AuthExtension::new(vec![AuthElementEntry {
                sequence: false,
                element: AuthElement::Time(AuthTimestamp {
                    auth_id: 1,
                    time_type: index as u8,
                    offset_type: u8::from(index == 1),
                    value,
                }),
                payload_bit_start: 0,
                payload_bit_len: 0,
            }]);
            let bytes = extension.to_bytes().unwrap();
            let parsed = AuthExtension::parse(&bytes, 0).unwrap();
            assert_eq!(parsed.timestamp(), extension.timestamp());
        }
    }
}
