// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! MPEG-D USAC / xHE-AAC backend.

pub(crate) mod auth;
pub(crate) mod bitstream;
pub(crate) mod config;
pub(crate) mod frame;
pub(crate) mod sequence;

use std::sync::LazyLock;

use crate::codec::usac::auth::{AuthExtConfig, AuthExtension};
use crate::codec::{CodecBackend, CodecError, ParsedAuthExtension};

pub(crate) struct UsacCodec;

static CAT: LazyLock<gst::DebugCategory> = LazyLock::new(|| {
    gst::DebugCategory::new(
        "audiomediaauth",
        gst::DebugColorFlags::empty(),
        Some("Audio media authenticity"),
    )
});

static USAC_CAPS: LazyLock<gst::Caps> = LazyLock::new(|| {
    gst::Caps::builder("audio/mpeg")
        .field("mpegversion", 4i32)
        .field("stream-format", "raw")
        .field("framed", true)
        .build()
});

impl CodecBackend for UsacCodec {
    fn validate_caps(&self, caps: &gst::Caps) -> Result<(), CodecError> {
        if !USAC_CAPS.can_intersect(caps) {
            return Err(CodecError(
                "caps do not describe raw MPEG-D USAC access units".to_string(),
            ));
        }
        let structure = caps
            .structure(0)
            .ok_or_else(|| CodecError("empty caps".to_string()))?;
        if structure.name() != "audio/mpeg" {
            return Err(CodecError(format!(
                "unsupported media type {}; expected audio/mpeg",
                structure.name()
            )));
        }
        if structure.get::<i32>("mpegversion").ok() != Some(4) {
            return Err(CodecError(
                "unsupported mpegversion; expected 4".to_string(),
            ));
        }
        if structure.get::<&str>("stream-format").ok() != Some("raw") {
            return Err(CodecError(
                "unsupported stream-format; expected raw".to_string(),
            ));
        }
        if structure.get::<bool>("framed").ok() == Some(false) {
            return Err(CodecError("framed=false is not supported".to_string()));
        }

        let codec_data = crate::codec::codec_data(caps)
            .ok_or_else(|| CodecError("missing AudioSpecificConfig codec_data".to_string()))?;
        config::validate_usac_config(&codec_data)
    }

    fn prepare_config(
        &self,
        codec_data: &[u8],
        config: &AuthExtConfig,
        payload_frag: bool,
    ) -> Result<Vec<u8>, CodecError> {
        config::insert_auth_config(codec_data, config, payload_frag)
    }

    fn insert_auth_extension(&self, au: &[u8], payload: &[u8]) -> Result<Vec<u8>, CodecError> {
        frame::insert_auth_extension(au, payload)
    }

    fn insert_auth_fragment(
        &self,
        au: &[u8],
        payload: &[u8],
        start: bool,
        stop: bool,
    ) -> Result<Vec<u8>, CodecError> {
        frame::insert_auth_fragment(au, payload, true, start, stop)
    }

    fn parse_auth_extension(&self, au: &[u8]) -> Result<Option<ParsedAuthExtension>, CodecError> {
        let Some(frame_ext) = frame::parse_auth_extension(au)? else {
            return Ok(None);
        };

        let extension = self.parse_auth_payload(&frame_ext.payload)?;

        let absolute = |ranges: Vec<(usize, usize)>| {
            ranges
                .into_iter()
                .map(|(start, len)| (start + frame_ext.payload_bit_start, len))
                .collect::<Vec<_>>()
        };

        gst::trace!(
            CAT,
            "parsed auth extension payload at bit {} ({} bits)",
            frame_ext.payload_bit_start,
            frame_ext.payload_bit_len
        );

        Ok(Some(ParsedAuthExtension {
            sig_bit_ranges: absolute(extension.sig_bit_ranges()),
            uuid_bit_ranges: absolute(extension.uuid_bit_ranges()),
            extension,
        }))
    }

    fn parse_auth_fragment(
        &self,
        au: &[u8],
    ) -> Result<Option<crate::codec::ParsedAuthFragment>, CodecError> {
        let Some(frame_ext) = frame::parse_auth_fragment(au, true)? else {
            return Ok(None);
        };
        Ok(Some(crate::codec::ParsedAuthFragment {
            payload: frame_ext.payload,
            payload_bit_start: frame_ext.payload_bit_start,
            payload_bit_len: frame_ext.payload_bit_len,
            start: frame_ext.fragment_start,
            stop: frame_ext.fragment_stop,
        }))
    }

    fn parse_auth_payload(&self, payload: &[u8]) -> Result<AuthExtension, CodecError> {
        let mut extension = AuthExtension::parse(payload, 0)
            .map_err(|err| CodecError(format!("failed to parse authExtension: {err}")))?;
        if let Some(config) = extension.config()
            && config.resilience_level_max != 0
        {
            extension = AuthExtension::parse(payload, config.resilience_level_max)
                .map_err(|err| CodecError(format!("failed to parse authExtension: {err}")))?;
        }
        Ok(extension)
    }

    fn is_ipf(&self, au: &[u8], first_ext_type: Option<u64>) -> Result<bool, CodecError> {
        if first_ext_type != Some(config::ID_EXT_ELE_AUDIOPREROLL) {
            return Err(CodecError(
                "IPF alignment requires ID_EXT_ELE_AUDIOPREROLL as the first decoder element"
                    .to_string(),
            ));
        }
        frame::audio_preroll_present(au)
    }

    fn config_binding_payload(&self, extension: &AuthExtension) -> Result<Vec<u8>, CodecError> {
        extension
            .config_binding_payload()
            .ok_or_else(|| CodecError("auth extension has no configuration element".to_string()))
    }

    fn hash_access_unit(
        &self,
        au: &[u8],
        parsed: &ParsedAuthExtension,
    ) -> Result<Vec<u8>, CodecError> {
        let mut ranges = parsed.sig_bit_ranges.clone();
        ranges.extend_from_slice(&parsed.uuid_bit_ranges);
        Ok(frame::zero_bit_ranges(au, &ranges))
    }

    fn auth_uuid(&self, parsed: &ParsedAuthExtension) -> Option<[u8; 16]> {
        parsed.extension.uuid()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_match_raw_usac() {
        gst::init().unwrap();
        let caps = USAC_CAPS.clone();
        assert!(caps.can_intersect(&USAC_CAPS));
        assert_eq!(
            caps.structure(0)
                .unwrap()
                .get::<i32>("mpegversion")
                .unwrap(),
            4
        );
    }
}

#[cfg(test)]
mod hash_tests {
    use super::*;
    use crate::codec::usac::auth::{
        AuthElement, AuthElementEntry, AuthExtConfig, AuthExtension, AuthSequenceAUCounter,
        AuthTimestamp, AuthTimestampValue, AuthUuid, segment_signature,
    };
    use crate::codec::usac::bitstream::BitReader;
    use crate::common::HashMethod;

    fn config() -> AuthExtConfig {
        AuthExtConfig {
            auth_id: 0,
            hash_method: HashMethod::Sha256,
            key_id: 0,
            add_ext_types: false,
            prov_id: 1,
            source_uri: Vec::new(),
            resilience_level_max: 0,
            has_au_counter: true,
            is_first_sequence: true,
            is_auth_crc: false,
        }
    }

    fn extension() -> AuthExtension {
        let mut entries = vec![
            AuthElementEntry {
                sequence: false,
                element: AuthElement::Config(config()),
                payload_bit_start: 0,
                payload_bit_len: 0,
            },
            AuthElementEntry {
                sequence: false,
                element: AuthElement::Time(AuthTimestamp {
                    auth_id: 0,
                    time_type: 0,
                    offset_type: 0,
                    value: AuthTimestampValue::Long {
                        auth_time: 42,
                        auth_time_offset: 500,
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
                    uuid: [0x33; 16],
                }),
                payload_bit_start: 0,
                payload_bit_len: 0,
            },
            AuthElementEntry {
                sequence: false,
                element: AuthElement::AuCounter(AuthSequenceAUCounter {
                    auth_id: 0,
                    counter: 3,
                }),
                payload_bit_start: 0,
                payload_bit_len: 0,
            },
        ];
        entries.extend(segment_signature(0, &[0x5a; 64]).unwrap());
        AuthExtension::new(entries)
    }

    fn bit(data: &[u8], position: usize) -> bool {
        let mut reader = BitReader::new(data);
        reader.set_position(position).unwrap();
        reader.read_bit().unwrap()
    }

    #[test]
    fn hash_input_zeroes_signature_and_uuid_only() {
        let au = vec![0b1010_1010u8; 40];
        let payload = extension().to_bytes().unwrap();
        let spliced = frame::insert_auth_extension(&au, &payload).unwrap();
        let parsed = UsacCodec.parse_auth_extension(&spliced).unwrap().unwrap();
        let hashed = UsacCodec.hash_access_unit(&spliced, &parsed).unwrap();

        assert_ne!(hashed, spliced);
        for &(start, len) in parsed
            .sig_bit_ranges
            .iter()
            .chain(parsed.uuid_bit_ranges.iter())
        {
            for position in start..start + len {
                assert!(!bit(&hashed, position), "bit {position} was not zeroed");
            }
        }

        // Tampering an audio bit after the auth payload changes the hash input.
        let mut tampered_au = au.clone();
        tampered_au[20] ^= 0x01;
        let tampered_spliced = frame::insert_auth_extension(&tampered_au, &payload).unwrap();
        let tampered_parsed = UsacCodec
            .parse_auth_extension(&tampered_spliced)
            .unwrap()
            .unwrap();
        let tampered_hash = UsacCodec
            .hash_access_unit(&tampered_spliced, &tampered_parsed)
            .unwrap();
        assert_ne!(hashed, tampered_hash);
    }
}
