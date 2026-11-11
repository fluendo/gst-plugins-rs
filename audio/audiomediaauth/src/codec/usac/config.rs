// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! AudioSpecificConfig / UsacConfig parsing and authentication extension
//! insertion.
//!
//! The signer inserts a new `ID_USAC_EXT` element for
//! `ID_EXT_ELE_AUTH_INFO` as the first element of `UsacDecoderConfig`. All
//! remaining configuration bits are copied verbatim so SBR and any other
//! encoder-specific fields stay intact.

use crate::codec::CodecError;
use crate::codec::usac::auth::{AuthExtConfig, ID_EXT_ELE_AUTH_INFO};
use crate::codec::usac::bitstream::{
    BitReader, BitWriter, read_escaped_value, write_escaped_value,
};

const AOT_USAC: u64 = 42;
const ID_USAC_EXT: u64 = 3;
const ID_EXT_ELE_FILL: u64 = 0;
const ID_CONFIG_EXT_FILL: u64 = 0;
pub(crate) const ID_EXT_ELE_AUDIOPREROLL: u64 = 3;

#[derive(Debug, Clone)]
struct ConfigLayout {
    aot: u64,
    num_elements_bit: usize,
    num_elements_end_bit: usize,
    num_elements: u32,
    first_element_bit: usize,
    first_element_type: u64,
    first_ext_type: Option<u64>,
    has_auth_info: bool,
    auth_element_count: u32,
    auth_element_is_first: bool,
    auth_element_config_length: usize,
    auth_element_default_length_present: bool,
    auth_element_payload_frag: bool,
    has_fill: bool,
    total_bits: usize,
}

/// Authentication-related information extracted from a USAC decoder
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConfigInfo {
    pub(crate) first_element_type: u64,
    pub(crate) first_ext_type: Option<u64>,
    pub(crate) has_auth_info: bool,
    pub(crate) auth_element_count: u32,
    pub(crate) auth_element_is_first: bool,
    pub(crate) auth_element_config_length: usize,
    pub(crate) auth_element_default_length_present: bool,
    pub(crate) auth_element_payload_frag: bool,
    pub(crate) has_fill: bool,
}

fn parse_sbr_config(reader: &mut BitReader<'_>) -> Result<(), CodecError> {
    // SbrConfig() as carried in UsacConfig: harmonicSBR, bs_interTes, bs_pvc,
    // the default SBR header and its two optional extension blocks.
    reader
        .skip_bits(3)
        .map_err(|err| CodecError(format!("invalid SBR config flags: {err}")))?;
    reader
        .skip_bits(8)
        .map_err(|err| CodecError(format!("invalid SBR start/stop frequency: {err}")))?;
    let header_extra1 = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid SBR header extra1: {err}")))?;
    let header_extra2 = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid SBR header extra2: {err}")))?;
    if header_extra1 {
        reader
            .skip_bits(5)
            .map_err(|err| CodecError(format!("invalid SBR header extra1 data: {err}")))?;
    }
    if header_extra2 {
        reader
            .skip_bits(6)
            .map_err(|err| CodecError(format!("invalid SBR header extra2 data: {err}")))?;
    }
    Ok(())
}

struct ExtensionConfig {
    ext_type: u64,
    config_length: usize,
    default_length_present: bool,
    payload_frag: bool,
}

fn parse_extension_config(reader: &mut BitReader<'_>) -> Result<ExtensionConfig, CodecError> {
    let ext_type = read_escaped_value(reader, (4, 8, 16))
        .map_err(|err| CodecError(format!("invalid usacExtElementType: {err}")))?;
    let config_length = read_escaped_value(reader, (4, 8, 16))
        .map_err(|err| CodecError(format!("invalid usacExtElementConfigLength: {err}")))?;
    let default_length_present = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid usacExtElementDefaultLength: {err}")))?;
    if default_length_present {
        read_escaped_value(reader, (8, 16, 0))
            .map_err(|err| CodecError(format!("invalid usacExtElementDefaultLength: {err}")))?;
    }
    let payload_frag = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid usacExtElementPayloadFrag: {err}")))?;
    let config_bytes = usize::try_from(config_length)
        .map_err(|_| CodecError("usacExtElementConfigLength is too large".to_string()))?;
    reader
        .skip_bits(config_bytes * 8)
        .map_err(|err| CodecError(format!("invalid usacExtElementConfig: {err}")))?;
    Ok(ExtensionConfig {
        ext_type,
        config_length: config_bytes,
        default_length_present,
        payload_frag,
    })
}

fn parse_layout(codec_data: &[u8]) -> Result<ConfigLayout, CodecError> {
    let mut reader = BitReader::new(codec_data);
    let total_bits = reader.bit_len();

    let mut aot = reader
        .read_bits(5)
        .map_err(|err| CodecError(format!("invalid AudioSpecificConfig: {err}")))?;
    if aot == 31 {
        aot = 32
            + reader
                .read_bits(6)
                .map_err(|err| CodecError(format!("invalid AudioSpecificConfig AOT: {err}")))?;
    }
    if aot != AOT_USAC {
        return Err(CodecError(format!(
            "unsupported audio object type {aot}; only USAC (42) is supported"
        )));
    }

    // ASC: samplingFrequencyIndex and channelConfiguration.
    let sampling_index = reader
        .read_bits(4)
        .map_err(|err| CodecError(format!("invalid ASC sampling index: {err}")))?;
    if sampling_index == 0x0f {
        reader
            .skip_bits(24)
            .map_err(|err| CodecError(format!("invalid explicit sampling frequency: {err}")))?;
    }
    reader
        .skip_bits(4)
        .map_err(|err| CodecError(format!("invalid ASC channel configuration: {err}")))?;

    // UsacConfig: usacSamplingFrequencyIndex, coreSbrFrameLengthIndex,
    // channelConfigurationIndex and optional UsacChannelConfig.
    let usac_sampling_index = reader
        .read_bits(5)
        .map_err(|err| CodecError(format!("invalid usacSamplingFrequencyIndex: {err}")))?;
    if usac_sampling_index == 0x1f {
        reader
            .skip_bits(24)
            .map_err(|err| CodecError(format!("invalid usacSamplingFrequency: {err}")))?;
    }
    let core_sbr_frame_length_index = reader
        .read_bits(3)
        .map_err(|err| CodecError(format!("invalid coreSbrFrameLengthIndex: {err}")))?;
    let sbr_ratio = match core_sbr_frame_length_index {
        2 => 2,
        3 => 3,
        4 => 1,
        _ => 0,
    };
    let channel_configuration_index = reader
        .read_bits(5)
        .map_err(|err| CodecError(format!("invalid channelConfigurationIndex: {err}")))?;

    if channel_configuration_index == 0 {
        let num_out_channels = read_escaped_value(&mut reader, (5, 8, 16))
            .map_err(|err| CodecError(format!("invalid UsacChannelConfig: {err}")))?;
        if num_out_channels > 64 {
            return Err(CodecError(format!(
                "invalid UsacChannelConfig channel count {num_out_channels}"
            )));
        }
        reader
            .skip_bits(num_out_channels as usize * 5)
            .map_err(|err| CodecError(format!("invalid UsacChannelConfig positions: {err}")))?;
    }

    // UsacDecoderConfig: numElements is escapedValue(4, 8, 16) + 1.
    let num_elements_bit = reader.position();
    let num_elements_minus1 = read_escaped_value(&mut reader, (4, 8, 16))
        .map_err(|err| CodecError(format!("invalid UsacDecoderConfig numElements: {err}")))?;
    let num_elements_end_bit = reader.position();
    if num_elements_minus1 >= 64 {
        return Err(CodecError(format!(
            "UsacDecoderConfig declares too many elements: {}",
            num_elements_minus1 + 1
        )));
    }
    let num_elements = (num_elements_minus1 + 1) as u32;

    let first_element_bit = reader.position();
    let mut first_element_type = 0u64;
    let mut first_ext_type = None;
    let mut has_auth_info = false;
    let mut auth_element_count = 0u32;
    let mut auth_element_is_first = false;
    let mut auth_element_config_length = 0usize;
    let mut auth_element_default_length_present = false;
    let mut auth_element_payload_frag = false;
    let mut has_fill = false;

    // Walk all decoder elements. Only the configuration is parsed here; frame
    // payloads remain untouched. This is enough to detect extension types that
    // affect the authentication hash without implementing a USAC audio decoder.
    for index in 0..num_elements {
        let element_type = reader
            .read_bits(2)
            .map_err(|err| CodecError(format!("invalid usacElementType: {err}")))?;
        if index == 0 {
            first_element_type = element_type;
        }
        match element_type {
            0 => {
                // SCE: UsacCoreConfig() and optional SbrConfig().
                reader
                    .skip_bits(2)
                    .map_err(|err| CodecError(format!("invalid UsacCoreConfig: {err}")))?;
                if sbr_ratio > 0 {
                    parse_sbr_config(&mut reader)?;
                }
            }
            1 => {
                // CPE: UsacCoreConfig(), optional SbrConfig(), and
                // stereoConfigIndex. MPS payloads are outside this MVP.
                reader
                    .skip_bits(2)
                    .map_err(|err| CodecError(format!("invalid UsacCoreConfig: {err}")))?;
                if sbr_ratio > 0 {
                    parse_sbr_config(&mut reader)?;
                    let stereo_config_index = reader
                        .read_bits(2)
                        .map_err(|err| CodecError(format!("invalid stereoConfigIndex: {err}")))?;
                    if stereo_config_index != 0 {
                        return Err(CodecError(
                            "MPS/MPEG Surround stereo configurations are not supported".to_string(),
                        ));
                    }
                }
            }
            2 => {
                // LFE has no element configuration. FDK does not parse an SBR
                // header for LFE even when SBR upsampling is configured.
            }
            3 => {
                let extension = parse_extension_config(&mut reader)?;
                if index == 0 {
                    first_ext_type = Some(extension.ext_type);
                }
                if extension.ext_type == ID_EXT_ELE_AUTH_INFO {
                    has_auth_info = true;
                    auth_element_count += 1;
                    auth_element_config_length = extension.config_length;
                    auth_element_default_length_present = extension.default_length_present;
                    auth_element_payload_frag = extension.payload_frag;
                    if index == 0 {
                        auth_element_is_first = true;
                    }
                }
                if extension.ext_type == ID_EXT_ELE_FILL {
                    has_fill = true;
                }
            }
            _ => unreachable!(),
        }
    }

    // UsacConfigExtension().
    let config_extension_present = reader
        .read_bit()
        .map_err(|err| CodecError(format!("invalid usacConfigExtensionPresent: {err}")))?;
    if config_extension_present {
        let num_config_extensions = read_escaped_value(&mut reader, (2, 4, 8))
            .map_err(|err| CodecError(format!("invalid numConfigExtensions: {err}")))?
            + 1;
        for _ in 0..num_config_extensions {
            let config_type = read_escaped_value(&mut reader, (4, 8, 16))
                .map_err(|err| CodecError(format!("invalid usacConfigExtType: {err}")))?;
            let config_length = read_escaped_value(&mut reader, (4, 8, 16))
                .map_err(|err| CodecError(format!("invalid usacConfigExtLength: {err}")))?;
            if config_type == ID_CONFIG_EXT_FILL {
                has_fill = true;
            }
            let config_bytes = usize::try_from(config_length)
                .map_err(|_| CodecError("usacConfigExtLength is too large".to_string()))?;
            reader
                .skip_bits(config_bytes * 8)
                .map_err(|err| CodecError(format!("invalid usacConfigExtension: {err}")))?;
        }
    }

    Ok(ConfigLayout {
        aot,
        num_elements_bit,
        num_elements_end_bit,
        num_elements,
        first_element_bit,
        first_element_type,
        first_ext_type,
        has_auth_info,
        auth_element_count,
        auth_element_is_first,
        auth_element_config_length,
        auth_element_default_length_present,
        auth_element_payload_frag,
        has_fill,
        total_bits,
    })
}

/// Returns authentication-related configuration information.
pub(crate) fn inspect_config(codec_data: &[u8]) -> Result<ConfigInfo, CodecError> {
    let layout = parse_layout(codec_data)?;
    Ok(ConfigInfo {
        first_element_type: layout.first_element_type,
        first_ext_type: layout.first_ext_type,
        has_auth_info: layout.has_auth_info,
        auth_element_count: layout.auth_element_count,
        auth_element_is_first: layout.auth_element_is_first,
        auth_element_config_length: layout.auth_element_config_length,
        auth_element_default_length_present: layout.auth_element_default_length_present,
        auth_element_payload_frag: layout.auth_element_payload_frag,
        has_fill: layout.has_fill,
    })
}

/// Validates that `codec_data` is a structurally valid USAC configuration that
/// this MVP can authenticate without changing the spec-defined hash input.
/// Configurations declaring fill extension elements are rejected because
/// locating their frame payloads requires a full USAC frame walker.
pub(crate) fn validate_usac_config(codec_data: &[u8]) -> Result<(), CodecError> {
    let layout = parse_layout(codec_data)?;
    if layout.has_fill {
        return Err(CodecError(
            "stream declares ID_EXT_ELE_FILL or ID_CONFIG_EXT_FILL; fill extension normalization is not supported"
                .to_string(),
        ));
    }
    if layout.has_auth_info && !layout.auth_element_is_first {
        return Err(CodecError(
            "the authentication extension must be the first UsacDecoderConfig element".to_string(),
        ));
    }
    if layout.has_auth_info && layout.auth_element_config_length != 0 {
        return Err(CodecError(
            "authentication extension configuration payloads are not supported".to_string(),
        ));
    }
    if layout.has_auth_info && layout.auth_element_default_length_present {
        return Err(CodecError(
            "usacExtElementDefaultLength is not supported for authentication extensions"
                .to_string(),
        ));
    }
    Ok(())
}

/// Validates the configuration and rejects streams that already declare the
/// authentication information element or fill extensions.
pub(crate) fn validate_config(codec_data: &[u8]) -> Result<(), CodecError> {
    let layout = parse_layout(codec_data)?;
    if layout.has_fill {
        return Err(CodecError(
            "stream declares ID_EXT_ELE_FILL or ID_CONFIG_EXT_FILL; fill extension normalization is not supported"
                .to_string(),
        ));
    }
    if layout.has_auth_info {
        return Err(CodecError(
            "input already declares ID_EXT_ELE_AUTH_INFO (double signing is not supported)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Rewrites `codec_data`, inserting the authentication extension element as
/// the first `UsacDecoderConfig` element.
pub(crate) fn insert_auth_config(
    codec_data: &[u8],
    _config: &AuthExtConfig,
    payload_frag: bool,
) -> Result<Vec<u8>, CodecError> {
    let layout = parse_layout(codec_data)?;
    if layout.has_fill {
        return Err(CodecError(
            "stream declares ID_EXT_ELE_FILL or ID_CONFIG_EXT_FILL; fill extension normalization is not supported"
                .to_string(),
        ));
    }
    if layout.has_auth_info {
        return Err(CodecError(
            "input already declares ID_EXT_ELE_AUTH_INFO (double signing is not supported)"
                .to_string(),
        ));
    }
    if layout.num_elements >= 64 {
        return Err(CodecError(
            "UsacDecoderConfig has no room for the authentication extension".to_string(),
        ));
    }

    let mut reader = BitReader::new(codec_data);
    let mut writer = BitWriter::new();

    writer
        .copy_from(&mut reader, layout.num_elements_bit)
        .map_err(|err| CodecError(format!("failed to copy ASC header: {err}")))?;

    // New numElementsMinus1 is the old element count.
    write_escaped_value(&mut writer, (4, 8, 16), u64::from(layout.num_elements))
        .map_err(|err| CodecError(format!("failed to write numElements: {err}")))?;

    // New first element: ID_USAC_EXT with ID_EXT_ELE_AUTH_INFO and no config,
    // no default length.
    writer
        .write_bits(ID_USAC_EXT, 2)
        .map_err(|err| CodecError(format!("failed to write usacElementType: {err}")))?;
    write_escaped_value(&mut writer, (4, 8, 16), ID_EXT_ELE_AUTH_INFO)
        .map_err(|err| CodecError(format!("failed to write usacExtElementType: {err}")))?;
    write_escaped_value(&mut writer, (4, 8, 16), 0)
        .map_err(|err| CodecError(format!("failed to write ext config length: {err}")))?;
    writer
        .write_bit(false)
        .map_err(|err| CodecError(format!("failed to write default length: {err}")))?;
    writer
        .write_bit(payload_frag)
        .map_err(|err| CodecError(format!("failed to write payload fragmentation: {err}")))?;

    reader
        .set_position(layout.num_elements_end_bit)
        .map_err(|err| CodecError(format!("failed to seek in AudioSpecificConfig: {err}")))?;
    writer
        .copy_from(&mut reader, layout.total_bits - layout.num_elements_end_bit)
        .map_err(|err| CodecError(format!("failed to copy UsacDecoderConfig: {err}")))?;

    let rewritten = writer.into_bytes();
    let check = parse_layout(&rewritten)?;
    if !check.has_auth_info {
        return Err(CodecError(
            "internal error: rewritten config does not declare the auth extension".to_string(),
        ));
    }
    if check.num_elements != layout.num_elements + 1 {
        return Err(CodecError(
            "internal error: rewritten config element count mismatch".to_string(),
        ));
    }

    Ok(rewritten)
}

#[allow(dead_code)]
fn layout_debug(codec_data: &[u8]) -> Option<(u64, usize, usize, u32, usize, bool, usize)> {
    parse_layout(codec_data).ok().map(|layout| {
        (
            layout.aot,
            layout.num_elements_bit,
            layout.num_elements_end_bit,
            layout.num_elements,
            layout.first_element_bit,
            layout.has_auth_info,
            layout.total_bits,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::HashMethod;

    fn test_config() -> AuthExtConfig {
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

    fn minimal_asc() -> Vec<u8> {
        let mut writer = BitWriter::new();
        // ASC: AOT 42, sampling index 6, channel configuration 1.
        // AOT 42 is encoded with the 5-bit escape value 31 followed by 10.
        writer.write_bits(31, 5).unwrap();
        writer.write_bits(10, 6).unwrap();
        writer.write_bits(6, 4).unwrap();
        writer.write_bits(1, 4).unwrap();
        // UsacConfig: sampling index 6, coreSbrFrameLengthIndex 0,
        // channelConfigurationIndex 1.
        writer.write_bits(6, 5).unwrap();
        writer.write_bits(0, 3).unwrap();
        writer.write_bits(1, 5).unwrap();
        // UsacDecoderConfig: one LFE element (type 2).
        write_escaped_value(&mut writer, (4, 8, 16), 0).unwrap();
        writer.write_bits(2, 2).unwrap();
        // usacConfigExtensionPresent.
        writer.write_bit(false).unwrap();
        writer.into_bytes()
    }

    #[test]
    fn parses_usac_config() {
        let asc = minimal_asc();
        let layout = parse_layout(&asc).unwrap();
        assert_eq!(layout.aot, 42);
        assert_eq!(layout.num_elements, 1);
        assert!(!layout.has_auth_info);
        validate_config(&asc).unwrap();
    }

    #[test]
    fn inserts_auth_element_and_preserves_tail() {
        let asc = minimal_asc();
        let layout = parse_layout(&asc).unwrap();
        let rewritten = insert_auth_config(&asc, &test_config(), false).unwrap();
        let new_layout = parse_layout(&rewritten).unwrap();

        assert_eq!(new_layout.num_elements, 2);
        assert!(new_layout.has_auth_info);

        let mut old_reader = BitReader::new(&asc);
        let mut new_reader = BitReader::new(&rewritten);
        old_reader
            .set_position(layout.num_elements_end_bit)
            .unwrap();
        new_reader
            .set_position(new_layout.first_element_bit)
            .unwrap();
        // Skip the inserted extension element by parsing it.
        let element_type = new_reader.read_bits(2).unwrap();
        assert_eq!(element_type, ID_USAC_EXT);
        let ext_type = read_escaped_value(&mut new_reader, (4, 8, 16)).unwrap();
        assert_eq!(ext_type, ID_EXT_ELE_AUTH_INFO);
        let _config_length = read_escaped_value(&mut new_reader, (4, 8, 16)).unwrap();
        assert!(!new_reader.read_bit().unwrap());
        assert!(!new_reader.read_bit().unwrap());

        let old_bits = layout.total_bits - layout.num_elements_end_bit;
        let new_bits = new_layout.total_bits - new_reader.position();
        // The rewritten configuration can carry up to seven zero padding bits.
        assert!(new_bits >= old_bits);
        assert!(new_bits - old_bits < 8);
        for _ in 0..old_bits {
            assert_eq!(
                old_reader.read_bit().unwrap(),
                new_reader.read_bit().unwrap()
            );
        }
    }

    #[test]
    fn rejects_double_signing() {
        let asc = minimal_asc();
        let rewritten = insert_auth_config(&asc, &test_config(), false).unwrap();
        assert!(insert_auth_config(&rewritten, &test_config(), false).is_err());
        assert!(validate_config(&rewritten).is_err());
    }

    #[test]
    fn rejects_non_usac() {
        let mut writer = BitWriter::new();
        writer.write_bits(2, 5).unwrap(); // AAC-LC
        writer.write_bits(4, 4).unwrap();
        writer.write_bits(2, 4).unwrap();
        let asc = writer.into_bytes();
        assert!(parse_layout(&asc).is_err());
    }

    type TestElement = (u64, Option<(u64, Vec<u8>)>);

    fn asc_with_elements(
        elements: &[TestElement],
        config_extension: Option<(u64, Vec<u8>)>,
    ) -> Vec<u8> {
        asc_with_element_flags(elements, config_extension, false, false)
    }

    fn asc_with_element_flags(
        elements: &[TestElement],
        config_extension: Option<(u64, Vec<u8>)>,
        auth_payload_frag: bool,
        auth_default_length_present: bool,
    ) -> Vec<u8> {
        let mut writer = BitWriter::new();
        // ASC: AOT 42, sampling index 6, channel configuration 1.
        writer.write_bits(31, 5).unwrap();
        writer.write_bits(10, 6).unwrap();
        writer.write_bits(6, 4).unwrap();
        writer.write_bits(1, 4).unwrap();
        // UsacConfig: sampling index 6, coreSbrFrameLengthIndex 0,
        // channelConfigurationIndex 1.
        writer.write_bits(6, 5).unwrap();
        writer.write_bits(0, 3).unwrap();
        writer.write_bits(1, 5).unwrap();
        write_escaped_value(&mut writer, (4, 8, 16), elements.len() as u64 - 1).unwrap();

        for (element_type, extension) in elements {
            writer.write_bits(*element_type, 2).unwrap();
            match element_type {
                0 | 1 => {
                    // UsacCoreConfig: tw_mdct and noise_filling.
                    writer.write_bits(0, 2).unwrap();
                }
                2 => {}
                3 => {
                    let (ext_type, config) = extension.as_ref().unwrap();
                    let is_auth = *ext_type == ID_EXT_ELE_AUTH_INFO;
                    write_escaped_value(&mut writer, (4, 8, 16), *ext_type).unwrap();
                    write_escaped_value(&mut writer, (4, 8, 16), config.len() as u64).unwrap();
                    writer
                        .write_bit(is_auth && auth_default_length_present)
                        .unwrap();
                    if is_auth && auth_default_length_present {
                        write_escaped_value(&mut writer, (8, 16, 0), 0).unwrap();
                    }
                    writer.write_bit(is_auth && auth_payload_frag).unwrap();
                    writer.write_bytes(config).unwrap();
                }
                _ => unreachable!(),
            }
        }

        if let Some((config_type, payload)) = config_extension {
            writer.write_bit(true).unwrap();
            write_escaped_value(&mut writer, (2, 4, 8), 0).unwrap();
            write_escaped_value(&mut writer, (4, 8, 16), config_type).unwrap();
            write_escaped_value(&mut writer, (4, 8, 16), payload.len() as u64).unwrap();
            writer.write_bytes(&payload).unwrap();
        } else {
            writer.write_bit(false).unwrap();
        }

        writer.into_bytes()
    }

    #[test]
    fn inspects_real_fixture_config() {
        // AudioSpecificConfig from tests/assets/usac-test.m4a.
        let asc = hex_bytes("f94643221cc0585000200095f04770b0");
        let info = inspect_config(&asc).unwrap();
        assert!(!info.has_auth_info);
        assert!(!info.has_fill);
        assert_eq!(info.first_element_type, ID_USAC_EXT);
        assert_eq!(info.first_ext_type, Some(ID_EXT_ELE_AUDIOPREROLL));
        let layout = parse_layout(&asc).unwrap();
        assert_eq!(layout.num_elements, 2);
        validate_config(&asc).unwrap();
    }

    fn hex_bytes(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(text, 16).unwrap()
            })
            .collect()
    }

    #[test]
    fn rejects_frame_fill_extension() {
        let asc = asc_with_elements(&[(3, Some((ID_EXT_ELE_FILL, Vec::new()))), (2, None)], None);
        let info = inspect_config(&asc).unwrap();
        assert!(info.has_fill);
        assert!(validate_config(&asc).is_err());
        assert!(validate_usac_config(&asc).is_err());
        assert!(insert_auth_config(&asc, &test_config(), false).is_err());
    }

    #[test]
    fn rejects_config_fill_extension() {
        let asc = asc_with_elements(&[(2, None)], Some((ID_CONFIG_EXT_FILL, vec![0xa5])));
        let info = inspect_config(&asc).unwrap();
        assert!(info.has_fill);
        assert!(validate_config(&asc).is_err());
        assert!(validate_usac_config(&asc).is_err());
    }

    #[test]
    fn accepts_fragmented_auth_extension() {
        let asc = asc_with_element_flags(
            &[(3, Some((ID_EXT_ELE_AUTH_INFO, Vec::new()))), (2, None)],
            None,
            true,
            false,
        );
        let info = inspect_config(&asc).unwrap();
        assert!(info.has_auth_info);
        assert!(info.auth_element_payload_frag);
        validate_usac_config(&asc).unwrap();
    }

    #[test]
    fn rejects_default_length_auth_extension() {
        let asc = asc_with_element_flags(
            &[(3, Some((ID_EXT_ELE_AUTH_INFO, Vec::new()))), (2, None)],
            None,
            false,
            true,
        );
        let info = inspect_config(&asc).unwrap();
        assert!(info.has_auth_info);
        assert!(info.auth_element_default_length_present);
        assert!(validate_usac_config(&asc).is_err());
    }

    #[test]
    fn detects_auth_extension_position() {
        let first = asc_with_elements(
            &[(3, Some((ID_EXT_ELE_AUTH_INFO, Vec::new()))), (2, None)],
            None,
        );
        let first_info = inspect_config(&first).unwrap();
        assert!(first_info.has_auth_info);
        assert!(first_info.auth_element_is_first);
        assert!(validate_config(&first).is_err());
        assert!(validate_usac_config(&first).is_ok());

        let later = asc_with_elements(
            &[(2, None), (3, Some((ID_EXT_ELE_AUTH_INFO, Vec::new())))],
            None,
        );
        let later_info = inspect_config(&later).unwrap();
        assert!(later_info.has_auth_info);
        assert!(!later_info.auth_element_is_first);
        assert!(validate_usac_config(&later).is_err());
    }

    fn asc_with_sbr_cpe(stereo_config_index: u64) -> Vec<u8> {
        let mut writer = BitWriter::new();
        writer.write_bits(31, 5).unwrap();
        writer.write_bits(10, 6).unwrap();
        writer.write_bits(6, 4).unwrap();
        writer.write_bits(1, 4).unwrap();
        writer.write_bits(6, 5).unwrap();
        writer.write_bits(4, 3).unwrap(); // coreSbrFrameLengthIndex -> SBR ratio 1
        writer.write_bits(1, 5).unwrap();
        write_escaped_value(&mut writer, (4, 8, 16), 0).unwrap();
        writer.write_bits(1, 2).unwrap(); // CPE
        writer.write_bits(0, 2).unwrap(); // UsacCoreConfig
        writer.write_bits(0, 3).unwrap(); // harmonicSBR, interTes, pvc
        writer.write_bits(0, 4).unwrap(); // dflt_start_freq
        writer.write_bits(0, 4).unwrap(); // dflt_stop_freq
        writer.write_bit(false).unwrap(); // dflt_header_extra1
        writer.write_bit(false).unwrap(); // dflt_header_extra2
        writer.write_bits(stereo_config_index, 2).unwrap();
        writer.write_bit(false).unwrap(); // usacConfigExtensionPresent
        writer.into_bytes()
    }

    #[test]
    fn parses_sbr_cpe_config() {
        let asc = asc_with_sbr_cpe(0);
        let info = inspect_config(&asc).unwrap();
        assert!(!info.has_fill);
        assert!(!info.has_auth_info);
        let rewritten = insert_auth_config(&asc, &test_config(), false).unwrap();
        let info = inspect_config(&rewritten).unwrap();
        assert!(info.has_auth_info);
        assert!(info.auth_element_is_first);
    }

    #[test]
    fn rejects_mps_cpe_config() {
        let asc = asc_with_sbr_cpe(1);
        assert!(validate_usac_config(&asc).is_err());
    }
}
