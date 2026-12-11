// Copyright (C) 2026
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0
//
// References:
// - ETSI TS 103 190-1 V1.4.1 (2025-07) Digital Audio Compression (AC-4) Standard; Part 1: Channel based coding
// - ETSI TS 103 190-2 V1.3.1 (2025-07) Digital Audio Compression (AC-4) Standard; Part 2: Immersive and personalized audio

use crate::isobmff::CAT;

use anyhow::{Context, Error, Ok, bail};
use bitstream_io::{BitRead, BitWrite, FromBitStream, ToBitStream};

/// `presentation_version()` (ETSI TS 103 190-1, table 6).
fn read_presentation_version<R: BitRead + ?Sized>(r: &mut R) -> Result<u8, Error> {
    let mut val = 0u8;
    while r.read_bit().context("b_tmp")? {
        val = val
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("presentation_version out of range"))?;
    }
    Ok(val)
}

/// `variable_bits(n_bits)` (ETSI TS 103 190-1, clause 4.2.2).
fn read_variable_bits<R: BitRead + ?Sized>(r: &mut R, n_bits: u32) -> Result<u32, Error> {
    let mut value = 0u32;
    loop {
        value = value
            .checked_add(r.read_var::<u32>(n_bits).context("variable_bits")?)
            .ok_or_else(|| anyhow::anyhow!("variable_bits overflow"))?;
        let b_read_more = r.read_bit().context("b_read_more")?;
        if b_read_more {
            value <<= n_bits;
            value = value
                .checked_add(1 << n_bits)
                .ok_or_else(|| anyhow::anyhow!("variable_bits overflow"))?;
        } else {
            break;
        }
    }
    Ok(value)
}

/// `frame_rate_multiply_info()` (ETSI TS 103 190-1, table 7).
fn read_frame_rate_multiply_info<R: BitRead + ?Sized>(
    r: &mut R,
    frame_rate_index: u8,
) -> Result<(bool, bool), Error> {
    let mut b_multiplier = false;
    let mut multiplier_bit = false;

    match frame_rate_index {
        2..=4 => {
            b_multiplier = r.read_bit().context("b_multiplier")?;
            if b_multiplier {
                multiplier_bit = r.read_bit().context("multiplier_bit")?;
            }
        }
        0 | 1 | 7..=9 => {
            b_multiplier = r.read_bit().context("b_multiplier")?;
        }
        _ => {}
    }

    Ok((b_multiplier, multiplier_bit))
}

/// `frame_rate_factor` (ETSI TS 103 190-1, table 87).
fn lookup_frame_rate_factor(
    frame_rate_index: u8,
    b_multiplier: bool,
    multiplier_bit: bool,
) -> Result<u8, Error> {
    let factor = match frame_rate_index {
        2..=4 => match (b_multiplier, multiplier_bit) {
            (false, _) => 1,
            (true, false) => 2,
            (true, true) => 4,
        },
        0 | 1 | 7..=9 => {
            if b_multiplier {
                2
            } else {
                1
            }
        }
        5 | 6 | 10..=13 => 1,
        _ => bail!("invalid frame_rate_index {frame_rate_index}"),
    };
    Ok(factor)
}

/// `frame_rate_fractions_info()` (ETSI TS 103 190-2, clause 6.2.1.4).
fn read_frame_rate_fractions_info<R: BitRead + ?Sized>(
    r: &mut R,
    frame_rate_index: u8,
    frame_rate_factor: u8,
) -> Result<u8, Error> {
    let mut frame_rate_fraction = 1u8;

    if matches!(frame_rate_index, 5..=9)
        && frame_rate_factor == 1
        && r.read_bit().context("b_frame_rate_fraction")?
    {
        frame_rate_fraction = 2;
    }

    if matches!(frame_rate_index, 10..=12) && r.read_bit().context("b_frame_rate_fraction")? {
        frame_rate_fraction = if r.read_bit().context("b_frame_rate_fraction_is_4")? {
            4
        } else {
            2
        };
    }

    Ok(frame_rate_fraction)
}

/// `emdf_payloads_substream_info()` (ETSI TS 103 190-1, table 13).
fn emdf_payloads_substream_info<R: BitRead + ?Sized>(r: &mut R) -> Result<(), Error> {
    let substream_index = r.read::<2, u8>().context("substream_index")?;
    if substream_index == 3 {
        read_variable_bits(r, 2).context("substream_index ext")?;
    }
    Ok(())
}

/// `emdf_reserved()`, spelled `emdf_protection()` in ETSI TS 103 190-1 table 80.
fn emdf_reserved<R: BitRead + ?Sized>(r: &mut R) -> Result<(), Error> {
    let n_skip_bytes_length_primary = r.read::<2, u8>().context("n_skip_bytes_length_primary")?;
    let n_skip_bytes_length_secondary =
        r.read::<2, u8>().context("n_skip_bytes_length_secondary")?;

    let mut n_skip_bytes = 0u32;
    if n_skip_bytes_length_primary > 0 {
        n_skip_bytes += 1 << (2 * (n_skip_bytes_length_primary - 1));
    }
    if n_skip_bytes_length_secondary > 0 {
        n_skip_bytes += 1 << (2 * (n_skip_bytes_length_secondary - 1));
    }

    r.skip(8 * n_skip_bytes).context("reserved")?;
    Ok(())
}

/// `emdf_info()` (ETSI TS 103 190-1, table 8).
fn read_emdf_info<R: BitRead + ?Sized>(r: &mut R) -> Result<(u8, u32), Error> {
    let mut emdf_version = r.read::<2, u8>().context("emdf_version")?;
    if emdf_version == 3 {
        emdf_version = u8::try_from(read_variable_bits(r, 2)? + 3)
            .map_err(|_| anyhow::anyhow!("emdf_version out of range"))?;
    }

    let mut key_id = r.read::<3, u32>().context("key_id")?;
    if key_id == 7 {
        key_id += read_variable_bits(r, 3)?;
    }

    if r.read_bit().context("b_emdf_payloads_substream_info")? {
        emdf_payloads_substream_info(r)?;
    }

    emdf_reserved(r)?;

    Ok((emdf_version, key_id))
}

/// `content_type()` (ETSI TS 103 190-1, table 10).
fn read_content_type<R: BitRead + ?Sized>(r: &mut R) -> Result<TocContentType, Error> {
    let content_classifier = r.read::<3, u8>().context("content_classifier")?;

    let mut language_tag = None;
    if r.read_bit().context("b_language_indicator")? {
        if r.read_bit().context("b_serialized_language_tag")? {
            bail!("serialized AC-4 language tag is not supported yet");
        }

        let n_language_tag_bytes = r.read::<6, u8>().context("n_language_tag_bytes")?;
        let mut tag = Vec::with_capacity(n_language_tag_bytes as usize);
        for _ in 0..n_language_tag_bytes {
            tag.push(r.read::<8, u8>().context("language_tag_bytes")?);
        }
        language_tag = Some(tag);
    }

    Ok(TocContentType {
        content_classifier,
        language_tag,
    })
}

/// `channel_mode` as a prefix code (ETSI TS 103 190-2, table 56).
fn read_ch_mode<R: BitRead + ?Sized>(r: &mut R) -> Result<u8, Error> {
    // 0
    if !r.read_bit().context("channel_mode")? {
        return Ok(0);
    }
    // 10
    if !r.read_bit().context("channel_mode")? {
        return Ok(1);
    }
    // 110x
    if !r.read_bit().context("channel_mode")? {
        let bit = u8::from(r.read_bit().context("channel_mode")?);
        return Ok(2 + bit);
    }
    // 1110
    if !r.read_bit().context("channel_mode")? {
        return Ok(4);
    }

    // 1111xxx (three more bits)
    let bits = r.read::<3, u8>().context("channel_mode")?;
    if bits <= 5 {
        // 1111000 .. 1111101
        return Ok(5 + bits);
    }

    // 1111 110x / 1111 111x
    let bit = r.read_bit().context("channel_mode")?;
    match (bits, bit) {
        // 11111100 / 11111101
        (6, false) => Ok(11),
        (6, true) => Ok(12),
        // 11111110x / 11111111x
        (_, false) => {
            if r.read_bit().context("channel_mode")? {
                Ok(14)
            } else {
                Ok(13)
            }
        }
        (_, true) => {
            if !r.read_bit().context("channel_mode")? {
                Ok(15)
            } else {
                // ETSI TS 103 190-2, table 56 reserves 0b111111111 and
                // everything above it; no channel group set is defined there.
                bail!("reserved channel_mode (>= 16)")
            }
        }
    }
}

/// `substream_index`, a 2 bit value with a `variable_bits(2)` escape.
fn read_substream_index<R: BitRead + ?Sized>(r: &mut R) -> Result<u32, Error> {
    let index = r.read::<2, u32>().context("substream_index")?;
    if index == 3 {
        Ok(3 + read_variable_bits(r, 2).context("substream_index ext")?)
    } else {
        Ok(index)
    }
}

/// `bitrate_indicator` (ETSI TS 103 190-1, table 90).
fn read_bitrate_indicator<R: BitRead + ?Sized>(r: &mut R) -> Result<u8, Error> {
    match r.read::<3, u8>().context("bitrate_indicator")? {
        // Complete codewords
        0b000 => Ok(0),
        0b010 => Ok(1),
        0b100 => Ok(2),
        0b110 => Ok(3),
        // Extended codewords: two more bits select within the block
        0b001 => Ok(4 + r.read::<2, u8>().context("bitrate_indicator")?),
        0b011 => Ok(8 + r.read::<2, u8>().context("bitrate_indicator")?),
        0b101 => Ok(12 + r.read::<2, u8>().context("bitrate_indicator")?),
        _ => Ok(16 + r.read::<2, u8>().context("bitrate_indicator")?), // 0b111
    }
}

/// `dsi_sf_multiplier` (ETSI TS 103 190-1, table E.5d).
fn dsi_sf_multiplier(fs_index: u8, b_sf_multiplier: bool, sf_multiplier: bool) -> u8 {
    if fs_index == 0 || !b_sf_multiplier {
        0
    } else if sf_multiplier {
        2
    } else {
        1
    }
}

/// `ac4_hsf_ext_substream_info()` (ETSI TS 103 190-1, table 12).
fn read_hsf_ext_substream_info<R: BitRead + ?Sized>(
    r: &mut R,
    b_substreams_present: bool,
) -> Result<(), Error> {
    if b_substreams_present {
        read_substream_index(r).context("ac4_hsf_ext_substream_info")?;
    }
    Ok(())
}

/// `dsi_sf_multiplier` from `b_sf_multiplier`/`sf_multiplier` (ETSI TS 103 190-1,
/// table E.5d).
fn read_sf_multiplier<R: BitRead + ?Sized>(r: &mut R, fs_index: u8) -> Result<u8, Error> {
    if fs_index != 1 {
        return Ok(0);
    }

    let b_sf_multiplier = r.read_bit().context("b_sf_multiplier")?;
    if !b_sf_multiplier {
        return Ok(0);
    }

    let sf_multiplier = r.read_bit().context("sf_multiplier")?;
    Ok(dsi_sf_multiplier(fs_index, b_sf_multiplier, sf_multiplier))
}

/// `b_bitrate_info` and `bitrate_indicator`, shared by all substream infos.
fn read_bitrate_info<R: BitRead + ?Sized>(r: &mut R) -> Result<Option<u8>, Error> {
    if r.read_bit().context("b_bitrate_info")? {
        Ok(Some(read_bitrate_indicator(r)?))
    } else {
        Ok(None)
    }
}

/// `b_audio_ndot` per frame and `substream_index`, the tail shared by
/// `ac4_substream_info_chan()` and `ac4_substream_info_ajoc()`.
fn read_substream_info_end<R: BitRead + ?Sized>(
    r: &mut R,
    b_substreams_present: bool,
    frame_rate_factor: u8,
) -> Result<Option<u32>, Error> {
    for _ in 0..frame_rate_factor {
        r.read_bit().context("b_audio_ndot")?;
    }

    if b_substreams_present {
        Ok(Some(read_substream_index(r).context("substream_index")?))
    } else {
        Ok(None)
    }
}

/// `ac4_substream_info_chan()` (ETSI TS 103 190-2, clause 6.2.1.8).
fn read_substream_info_chan<R: BitRead + ?Sized>(
    r: &mut R,
    fs_index: u8,
    b_substreams_present: bool,
    frame_rate_factor: u8,
) -> Result<TocSubstreamChan, Error> {
    let ch_mode = read_ch_mode(r)?;

    let mut b_4_back_channels_present = false;
    let mut b_centre_present = false;
    let mut top_channels_present = 0;
    if matches!(ch_mode, 11..=14) {
        b_4_back_channels_present = r.read_bit().context("b_4_back_channels_present")?;
        b_centre_present = r.read_bit().context("b_centre_present")?;
        top_channels_present = r.read::<2, u8>().context("top_channels_present")?;
    }

    let dsi_sf_multiplier = read_sf_multiplier(r, fs_index)?;
    let bitrate_indicator = read_bitrate_info(r)?;

    if matches!(ch_mode, 7..=10) {
        r.skip(1).context("add_ch_base")?;
    }

    let substream_index = read_substream_info_end(r, b_substreams_present, frame_rate_factor)?;

    Ok(TocSubstreamChan {
        ch_mode,
        b_4_back_channels_present,
        b_centre_present,
        top_channels_present,
        dsi_sf_multiplier,
        bitrate_indicator,
        substream_index,
    })
}

/// `oamd_substream_info()` (ETSI TS 103 190-2, clause 6.2.1.13).
fn read_oamd_substream_info<R: BitRead + ?Sized>(
    r: &mut R,
    b_substreams_present: bool,
) -> Result<(), Error> {
    r.read_bit().context("b_oamd_ndot")?;

    if b_substreams_present {
        read_substream_index(r)?;
    }

    Ok(())
}

/// `oamd_common_data()` (ETSI TS 103 190-2, clause 6.2.8.1).
fn skip_oamd_common_data<R: BitRead + ?Sized>(r: &mut R) -> Result<(), Error> {
    if !r.read_bit().context("b_default_screen_size_ratio")? {
        r.read::<5, u8>().context("master_screen_size_ratio_code")?;
    }
    r.read_bit().context("b_bed_object_chan_distribute")?;

    if r.read_bit().context("b_additional_data")? {
        let mut add_data_bytes = u32::from(r.read::<1, u8>().context("add_data_bytes_minus1")?) + 1;
        if add_data_bytes == 2 {
            add_data_bytes += read_variable_bits(r, 2).context("add_data_bytes ext")?;
        }
        let bits = add_data_bytes
            .checked_mul(8)
            .ok_or_else(|| anyhow::anyhow!("add_data size out of range"))?;
        r.skip(bits).context("add_data")?;
    }

    Ok(())
}

/// Object composition of one `bed_dyn_obj_assignment()`, as needed by the DSI.
#[derive(Debug, Clone, Copy, Default)]
struct ObjectAssignment {
    contains_bed_objects: bool,
    contains_dynamic_objects: bool,
    contains_isf_objects: bool,
}

/// `bed_dyn_obj_assignment()` (ETSI TS 103 190-2, clause 6.2.1.10).
fn read_bed_dyn_obj_assignment<R: BitRead + ?Sized>(
    r: &mut R,
    n_signals: u32,
) -> Result<ObjectAssignment, Error> {
    if r.read_bit().context("b_dyn_objects_only")? {
        return Ok(ObjectAssignment {
            contains_dynamic_objects: true,
            ..Default::default()
        });
    }

    let mut assignment = ObjectAssignment::default();

    if r.read_bit().context("b_isf")? {
        let isf_config = r.read::<3, u8>().context("isf_config")?;
        // ETSI TS 103 190-2, table 61 defines 0b000..=0b101 only.
        let n_isf = match isf_config {
            0 => 4,
            1 => 8,
            2 => 10,
            3 => 14,
            4 => 15,
            5 => 30,
            _ => bail!("reserved isf_config {isf_config}"),
        };
        assignment.contains_isf_objects = true;
        assignment.contains_dynamic_objects = n_signals > n_isf;
        return Ok(assignment);
    }

    let n_bed = if r.read_bit().context("b_ch_assign_code")? {
        let code = r.read::<3, u8>().context("bed_chan_assign_code")?;
        // ETSI TS 103 190-2, table 63: A-JOC coded beds cannot contain an LFE.
        const CHANNELS: [u32; 8] = [2, 3, 5, 7, 9, 7, 9, 11];
        CHANNELS[usize::from(code)]
    } else if r.read_bit().context("b_channel_assignment_flags_present")? {
        if r.read_bit()
            .context("b_nonstd_bed_channel_assignment_flags_present")?
        {
            let flags = r
                .read::<17, u32>()
                .context("nonstd_bed_channel_assignment_flag")?;
            // Table 64 (ETSI TS 103 190-2)
            let mut n_bed = 0u32;
            for i in 0..17u32 {
                if i != 3 && i != 16 && flags & (1 << (16 - i)) != 0 {
                    n_bed += 1;
                }
            }
            n_bed
        } else {
            let flags = r
                .read::<10, u32>()
                .context("std_bed_channel_assignment_flag")?;
            // Table 65 (ETSI TS 103 190-2)
            const CHANNELS: [u32; 10] = [2, 1, 1, 2, 2, 2, 2, 2, 2, 1];
            let mut n_bed = 0u32;
            for (i, channels) in CHANNELS.iter().enumerate() {
                if i != 2 && i != 9 && flags & (1 << (9 - i)) != 0 {
                    n_bed += *channels;
                }
            }
            n_bed
        }
    } else {
        let n_bed_signals = if n_signals > 1 {
            let bed_ch_bits = 32 - (n_signals - 1).leading_zeros();
            r.read_var::<u32>(bed_ch_bits)
                .context("n_bed_signals_minus1")?
                + 1
        } else {
            1
        };
        let mut n_bed = 0u32;
        for _ in 0..n_bed_signals {
            // ETSI TS 103 190-2, table 66: value 3 does not describe a bed object.
            if r.read::<4, u8>().context("nonstd_bed_channel_assignment")? != 3 {
                n_bed += 1;
            }
        }
        n_bed
    };

    assignment.contains_bed_objects = n_bed > 0;
    assignment.contains_dynamic_objects = n_signals > n_bed;
    Ok(assignment)
}

/// `ac4_substream_info_ajoc()` (ETSI TS 103 190-2, clause 6.2.1.9).
fn read_substream_info_ajoc<R: BitRead + ?Sized>(
    r: &mut R,
    fs_index: u8,
    b_substreams_present: bool,
    frame_rate_factor: u8,
) -> Result<TocSubstreamAjoc, Error> {
    let b_lfe = r.read_bit().context("b_lfe")?;
    let b_static_dmx = r.read_bit().context("b_static_dmx")?;

    let n_fullband_dmx_signals_minus1 = if b_static_dmx {
        None
    } else {
        let n_dmx_signals =
            u32::from(r.read::<4, u8>().context("n_fullband_dmx_signals_minus1")?) + 1;
        // The downmix assignment is not part of the DSI.
        read_bed_dyn_obj_assignment(r, n_dmx_signals)?;
        Some((n_dmx_signals - 1) as u8)
    };

    let b_oamd_common_data_present = r.read_bit().context("b_oamd_common_data_present")?;
    if b_oamd_common_data_present {
        skip_oamd_common_data(r)?;
    }

    let mut n_umx_signals = u32::from(
        r.read::<4, u8>()
            .context("n_fullband_upmix_signals_minus1")?,
    ) + 1;
    if n_umx_signals == 16 {
        n_umx_signals += read_variable_bits(r, 3).context("n_fullband_upmix_signals ext")?;
    }
    // E.11 (ETSI TS 103 190-2): the upmix assignment gives the object composition flags.
    let assignment = read_bed_dyn_obj_assignment(r, n_umx_signals)?;

    let dsi_sf_multiplier = read_sf_multiplier(r, fs_index)?;
    let bitrate_indicator = read_bitrate_info(r)?;
    let substream_index = read_substream_info_end(r, b_substreams_present, frame_rate_factor)?;

    let n_fullband_upmix_signals_minus1 = u8::try_from(n_umx_signals - 1)
        .map_err(|_| anyhow::anyhow!("n_fullband_upmix_signals {n_umx_signals} out of range"))?;

    Ok(TocSubstreamAjoc {
        b_lfe,
        b_static_dmx,
        n_fullband_dmx_signals_minus1,
        n_fullband_upmix_signals_minus1,
        dsi_sf_multiplier,
        bitrate_indicator,
        contains_bed_objects: assignment.contains_bed_objects,
        // Derived from the assignments only. b_lfe (ETSI TS 103 190-2, clause
        // 6.3.2.8.2) marks an LFE in the dynamic object set, but the reference
        // encoder does not count it here and table E.15 requires matching the
        // transmitted values.
        contains_dynamic_objects: assignment.contains_dynamic_objects,
        contains_isf_objects: assignment.contains_isf_objects,
        substream_index,
    })
}

/// `ac4_substream_info_obj()` (ETSI TS 103 190-2, clause 6.2.1.11).
fn read_substream_info_obj<R: BitRead + ?Sized>(
    r: &mut R,
    fs_index: u8,
    b_substreams_present: bool,
    frame_rate_factor: u8,
) -> Result<TocSubstreamObj, Error> {
    let n_objects_code = r.read::<3, u8>().context("n_objects_code")?;
    if n_objects_code > 5 {
        bail!("reserved n_objects_code {n_objects_code}");
    }

    let mut contains_bed_objects = false;
    let mut contains_dynamic_objects = false;
    let mut contains_isf_objects = false;

    if r.read_bit().context("b_dynamic_objects")? {
        contains_dynamic_objects = true;
        r.read_bit().context("b_lfe")?;
    } else if r.read_bit().context("b_bed_objects")? {
        contains_bed_objects = true;
        if r.read_bit().context("b_bed_start")? {
            if r.read_bit().context("b_ch_assign_code")? {
                // ETSI TS 103 190-2, table 62: direct coded beds may contain an LFE.
                r.read::<3, u8>().context("bed_chan_assign_code")?;
            } else if r
                .read_bit()
                .context("b_nonstd_bed_channel_assignment_flags_present")?
            {
                r.read::<17, u32>()
                    .context("nonstd_bed_channel_assignment_flag")?;
            } else {
                r.read::<10, u32>()
                    .context("std_bed_channel_assignment_flag")?;
            }
        }
    } else if r.read_bit().context("b_isf")? {
        contains_isf_objects = true;
        if r.read_bit().context("b_isf_start")? {
            let isf_config = r.read::<3, u8>().context("isf_config")?;
            if isf_config > 5 {
                bail!("reserved isf_config {isf_config}");
            }
        }
    } else {
        let res_bytes = r.read::<4, u8>().context("res_bytes")?;
        r.skip(8 * u32::from(res_bytes)).context("reserved_data")?;
    }

    let dsi_sf_multiplier = read_sf_multiplier(r, fs_index)?;
    let bitrate_indicator = read_bitrate_info(r)?;
    let substream_index = read_substream_info_end(r, b_substreams_present, frame_rate_factor)?;

    Ok(TocSubstreamObj {
        dsi_sf_multiplier,
        bitrate_indicator,
        contains_bed_objects,
        contains_dynamic_objects,
        contains_isf_objects,
        substream_index,
    })
}

/// `ac4_substream_group_info()` (ETSI TS 103 190-2, clause 6.2.1.6).
fn read_substream_group_info<R: BitRead + ?Sized>(
    r: &mut R,
    fs_index: u8,
    frame_rate_factor: u8,
) -> Result<TocSubstreamGroup, Error> {
    let b_substreams_present = r.read_bit().context("b_substreams_present")?;
    let b_hsf_ext = r.read_bit().context("b_hsf_ext")?;

    let b_single_substream = r.read_bit().context("b_single_substream")?;
    let n_lf_substreams = if b_single_substream {
        1u32
    } else {
        let mut n = u32::from(r.read::<2, u8>().context("n_lf_substreams_minus2")?) + 2;
        if n == 5 {
            n += read_variable_bits(r, 2).context("n_lf_substreams ext")?;
        }
        n
    };

    let b_channel_coded = r.read_bit().context("b_channel_coded")?;

    let mut substreams = Vec::with_capacity(n_lf_substreams.min(64) as usize);
    if b_channel_coded {
        for _ in 0..n_lf_substreams {
            substreams.push(TocSubstream::Chan(read_substream_info_chan(
                r,
                fs_index,
                b_substreams_present,
                frame_rate_factor,
            )?));
            if b_hsf_ext {
                read_hsf_ext_substream_info(r, b_substreams_present)?;
            }
        }
    } else {
        if r.read_bit().context("b_oamd_substream")? {
            read_oamd_substream_info(r, b_substreams_present)?;
        }

        for _ in 0..n_lf_substreams {
            let substream = if r.read_bit().context("b_ajoc")? {
                TocSubstream::Ajoc(read_substream_info_ajoc(
                    r,
                    fs_index,
                    b_substreams_present,
                    frame_rate_factor,
                )?)
            } else {
                TocSubstream::Obj(read_substream_info_obj(
                    r,
                    fs_index,
                    b_substreams_present,
                    frame_rate_factor,
                )?)
            };
            substreams.push(substream);
            if b_hsf_ext {
                read_hsf_ext_substream_info(r, b_substreams_present)?;
            }
        }
    }

    let content_type = if r.read_bit().context("b_content_type")? {
        Some(read_content_type(r)?)
    } else {
        None
    };

    Ok(TocSubstreamGroup {
        b_substreams_present,
        b_hsf_ext,
        b_channel_coded,
        substreams,
        content_type,
    })
}

/// `ac4_sgi_specifier()` (ETSI TS 103 190-2, clause 6.2.1.7).
///
/// The bitstream_version 1 variant inlines an `ac4_substream_group_info()`
/// instead of referencing it by index; that version is rejected before any
/// presentation is parsed.
fn read_sgi_specifier<R: BitRead + ?Sized>(r: &mut R) -> Result<u8, Error> {
    let group_index = r.read::<3, u8>().context("group_index")?;
    if group_index == 7 {
        let ext = read_variable_bits(r, 2).context("group_index ext")?;
        u8::try_from(7 + ext).map_err(|_| anyhow::anyhow!("group_index {ext} out of range"))
    } else {
        Ok(group_index)
    }
}

/// `ac4_presentation_substream_info()` (ETSI TS 103 190-2, clause 6.2.1.12).
fn read_presentation_substream_info<R: BitRead + ?Sized>(r: &mut R) -> Result<(bool, u32), Error> {
    let b_alternative = r.read_bit().context("b_alternative")?;
    r.read_bit().context("b_pres_ndot")?;
    let substream_index = read_substream_index(r).context("substream_index")?;
    Ok((b_alternative, substream_index))
}

/// `ac4_presentation_substream()` (ETSI TS 103 190-2, clause 6.2.2.3) up to
/// `immersive_audio_indicator`; the remainder is not needed for the DSI.
fn read_presentation_substream_immersive<R: BitRead + ?Sized>(
    r: &mut R,
    b_alternative: bool,
) -> Result<Option<bool>, Error> {
    if b_alternative {
        return Ok(None);
    }

    if !r.read_bit().context("b_additional_data")? {
        return Ok(None);
    }

    let add_data_bytes_minus1 = r.read::<4, u8>().context("add_data_bytes_minus1")?;
    if add_data_bytes_minus1 == 15 {
        read_variable_bits(r, 2).context("add_data_bytes ext")?;
    }
    r.byte_align();

    Ok(Some(r.read_bit().context("immersive_audio_indicator")?))
}

/// `channel_mode_contains_*()` helpers (ETSI TS 103 190-1, clause 4.3.12.5).
fn ch_mode_contains_lfe(ch_mode: Option<u8>) -> bool {
    matches!(ch_mode, Some(4 | 6 | 8 | 10))
}

fn ch_mode_contains_c(ch_mode: Option<u8>) -> bool {
    ch_mode.is_some_and(|mode| mode == 0 || (2..=10).contains(&mode))
}

fn ch_mode_contains_lr(ch_mode: Option<u8>) -> bool {
    ch_mode.is_some_and(|mode| (1..=10).contains(&mode))
}

fn ch_mode_contains_ls_rs(ch_mode: Option<u8>) -> bool {
    ch_mode.is_some_and(|mode| (3..=10).contains(&mode))
}

fn ch_mode_contains_lb_rb(ch_mode: Option<u8>) -> bool {
    matches!(ch_mode, Some(5 | 6))
}

fn ch_mode_contains_lw_rw(ch_mode: Option<u8>) -> bool {
    matches!(ch_mode, Some(7 | 8))
}

fn ch_mode_contains_tfl_tfr(ch_mode: Option<u8>) -> bool {
    matches!(ch_mode, Some(9 | 10))
}

/// `further_loudness_info()` (ETSI TS 103 190-2, clause 6.2.7.3)
fn read_further_loudness_info<R: BitRead + ?Sized>(r: &mut R) -> Result<(), Error> {
    r.read_bit().context("b_loudcorr_dialgate")?;

    if r.read_bit().context("b_loudrelgat")? {
        r.read::<11, u16>().context("loudrelgat")?;
    }
    if r.read_bit().context("b_loudspchgat")? {
        r.read::<11, u16>().context("loudspchgat")?;
        r.read::<3, u8>().context("dialgate_prac_type")?;
    }
    if r.read_bit().context("b_loudstrm3s")? {
        r.read::<11, u16>().context("loudstrm3s")?;
    }
    if r.read_bit().context("b_max_loudstrm3s")? {
        r.read::<11, u16>().context("max_loudstrm3s")?;
    }
    if r.read_bit().context("b_truepk")? {
        r.read::<11, u16>().context("truepk")?;
    }
    if r.read_bit().context("b_max_truepk")? {
        r.read::<11, u16>().context("max_truepk")?;
    }
    // b_prgmbndy is only present for b_presentation_ldn or sus_ver == 0.
    if r.read_bit().context("b_lra")? {
        r.read::<10, u16>().context("lra")?;
        r.read::<3, u8>().context("lra_prac_type")?;
    }
    if r.read_bit().context("b_loudmntry")? {
        r.read::<11, u16>().context("loudmntry")?;
    }
    if r.read_bit().context("b_max_loudmntry")? {
        r.read::<11, u16>().context("max_loudmntry")?;
    }

    if r.read_bit().context("b_rtllcomp")? {
        r.read::<8, u8>().context("rtll_comp")?;
    }
    if r.read_bit().context("b_extension")? {
        let mut e_bits_size = u32::from(r.read::<5, u8>().context("e_bits_size")?);
        if e_bits_size == 31 {
            e_bits_size += read_variable_bits(r, 4).context("e_bits_size ext")?;
        }
        r.skip(e_bits_size).context("extensions_bits")?;
    }

    Ok(())
}

/// `basic_metadata()` (ETSI TS 103 190-2, clause 6.2.7.2) for `sus_ver = 1`.
fn read_basic_metadata<R: BitRead + ?Sized>(r: &mut R, ch_mode: Option<u8>) -> Result<(), Error> {
    if !r.read_bit().context("b_more_basic_metadata")? {
        return Ok(());
    }

    if r.read_bit().context("b_substream_loudness_info")? {
        r.read::<8, u8>().context("substream_loudness_bits")?;
        if r.read_bit().context("b_further_substream_loudness_info")? {
            read_further_loudness_info(r)?;
        }
    }

    if ch_mode == Some(1) && r.read_bit().context("b_prev_dmx_info")? {
        r.read::<3, u8>().context("pre_dmixtyp_2ch")?;
        r.read::<2, u8>().context("phase90_info_2ch")?;
    }

    if let Some(mode) = ch_mode.filter(|mode| *mode > 1) {
        if matches!(mode, 3 | 4) {
            if r.read_bit().context("b_predmixtyp_5ch")? {
                r.read::<3, u8>().context("pre_dmixtyp_5ch")?;
            }
            if r.read_bit().context("b_preupmixtyp_5ch")? {
                r.read::<4, u8>().context("pre_upmixtyp_5ch")?;
            }
        }
        if (5..=10).contains(&mode) && r.read_bit().context("b_upmixtyp_7ch")? {
            if (5..=6).contains(&mode) {
                r.read::<2, u8>().context("pre_upmixtyp_3_4")?;
            } else if (9..=10).contains(&mode) {
                r.read::<1, u8>().context("pre_upmixtyp_3_2_2")?;
            }
        }
        r.read::<2, u8>().context("phase90_info_mc")?;
        r.read_bit().context("b_surround_attenuation_known")?;
        r.read_bit().context("b_lfe_attenuation_known")?;
    }

    if r.read_bit().context("b_dc_blocking")? {
        r.read_bit().context("dc_block_on")?;
    }

    Ok(())
}

/// `extended_metadata()` (ETSI TS 103 190-2, clause 6.2.7.4) for `sus_ver = 1`
fn read_extended_metadata<R: BitRead + ?Sized>(
    r: &mut R,
    ch_mode: Option<u8>,
) -> Result<bool, Error> {
    if r.read_bit().context("b_dialog")? {
        if r.read_bit().context("b_dialog_max_gain")? {
            return Ok(true);
        }
        if r.read_bit().context("b_pan_dialog_present")? {
            if ch_mode == Some(0) {
                r.read::<8, u8>().context("pan_dialog")?;
            } else {
                r.read::<8, u8>().context("pan_dialog[0]")?;
                r.read::<8, u8>().context("pan_dialog[1]")?;
                r.read::<2, u8>().context("pan_signal_selector")?;
            }
        }
    }

    if r.read_bit().context("b_channels_classifier")? {
        if ch_mode_contains_c(ch_mode) && r.read_bit().context("b_c_active")? {
            r.read_bit().context("b_c_has_dialog")?;
        }
        if ch_mode_contains_lr(ch_mode) {
            if r.read_bit().context("b_l_active")? {
                r.read_bit().context("b_l_has_dialog")?;
            }
            if r.read_bit().context("b_r_active")? {
                r.read_bit().context("b_r_has_dialog")?;
            }
        }
        if ch_mode_contains_ls_rs(ch_mode) {
            r.read_bit().context("b_ls_active")?;
            r.read_bit().context("b_rs_active")?;
        }
        if ch_mode_contains_lb_rb(ch_mode) {
            r.read_bit().context("b_lb_active")?;
            r.read_bit().context("b_rb_active")?;
        }
        if ch_mode_contains_lw_rw(ch_mode) {
            r.read_bit().context("b_lw_active")?;
            r.read_bit().context("b_rw_active")?;
        }
        if ch_mode_contains_tfl_tfr(ch_mode) {
            r.read_bit().context("b_tfl_active")?;
            r.read_bit().context("b_tfr_active")?;
        }
        if ch_mode_contains_lfe(ch_mode) {
            r.read_bit().context("b_lfe_active")?;
        }
    }

    if r.read_bit().context("b_event_probability")? {
        r.read::<4, u8>().context("event_probability")?;
    }

    Ok(false)
}

/// `metadata()` (ETSI TS 103 190-2, clause 6.2.7.1) up to the dialogue
/// enhancement flags used by `de_indicator` (table E.15).
fn read_metadata_de_indicator<R: BitRead + ?Sized>(
    r: &mut R,
    ch_mode: Option<u8>,
) -> Result<bool, Error> {
    read_basic_metadata(r, ch_mode)?;
    if read_extended_metadata(r, ch_mode)? {
        return Ok(true);
    }
    r.read::<7, u8>().context("tools_metadata_size_value")?;
    if r.read_bit().context("b_more_bits")? {
        read_variable_bits(r, 3).context("tools_metadata_size ext")?;
    }
    // dialog_enhancement(): b_de_data_present is its first bit.
    r.read_bit().context("b_de_data_present")
}

/// `ac4_substream()` (ETSI TS 103 190-2, clause 6.2.2.2) 
fn read_ac4_substream_de_indicator<R: BitRead + ?Sized>(
    r: &mut R,
    ch_mode: Option<u8>,
) -> Result<bool, Error> {
    let mut audio_size = u32::from(r.read::<15, u16>().context("audio_size_value")?);
    if r.read_bit().context("b_more_bits")? {
        audio_size += read_variable_bits(r, 7).context("audio_size ext")? << 15;
    }
    let audio_bits = audio_size
        .checked_mul(8)
        .ok_or_else(|| anyhow::anyhow!("audio_size out of range"))?;
    r.skip(audio_bits).context("audio_data")?;

    read_metadata_de_indicator(r, ch_mode)
}

/// `substream_index_table()` (ETSI TS 103 190-1, table 14).
fn read_substream_index_table<R: BitRead + ?Sized>(r: &mut R) -> Result<Vec<u32>, Error> {
    let n_substreams = r.read::<2, u8>().context("n_substreams")?;
    let n_substreams = if n_substreams == 0 {
        read_variable_bits(r, 2).context("n_substreams ext")? + 4
    } else {
        u32::from(n_substreams)
    };

    let b_size_present = if n_substreams == 1 {
        r.read_bit().context("b_size_present")?
    } else {
        true
    };
    if !b_size_present {
        return Ok(Vec::new());
    }

    let mut sizes = Vec::with_capacity(n_substreams.min(64) as usize);
    for _ in 0..n_substreams {
        let b_more_bits = r.read_bit().context("b_more_bits")?;
        let mut size = u32::from(r.read::<10, u16>().context("substream_size")?);
        if b_more_bits {
            size += read_variable_bits(r, 2).context("substream_size ext")? << 10;
        }
        sizes.push(size);
    }

    Ok(sizes)
}

/// `ac4_presentation_v1_info()` (ETSI TS 103 190-2, clause 6.2.1.3).
fn read_presentation_v1<R: BitRead + ?Sized>(
    r: &mut R,
    frame_rate_index: u8,
) -> Result<TocPresentation, Error> {
    let b_single_substream_group = r.read_bit().context("b_single_substream_group")?;

    let mut presentation_config = None;
    if !b_single_substream_group {
        let mut config = r.read::<3, u8>().context("presentation_config")?;
        if config == 7 {
            config = u8::try_from(7 + read_variable_bits(r, 2).context("presentation_config ext")?)
                .map_err(|_| anyhow::anyhow!("presentation_config out of range"))?;
        }
        presentation_config = Some(config);
    }

    let presentation_version = read_presentation_version(r)?;

    let mut presentation = TocPresentation {
        presentation_version,
        b_single_substream_group,
        presentation_config,
        md_compat: 0,
        b_presentation_id: false,
        presentation_id: None,
        frame_rate_factor: 1,
        frame_rate_fraction: 1,
        emdf_version: 0,
        key_id: 0,
        b_presentation_filter: false,
        b_enable_presentation: false,
        b_multi_pid: false,
        group_indices: Vec::new(),
        n_substream_groups: 0,
        b_pre_virtualized: false,
        b_add_emdf_substreams: false,
        add_emdf: Vec::new(),
        skip_data: Vec::new(),
        b_alternative: false,
        presentation_substream_index: None,
    };

    // "if (b_single_substream_group != 1 and presentation_config == 6)"
    if b_single_substream_group || presentation_config != Some(6) {
        presentation.md_compat = r.read::<3, u8>().context("md_compat")?;

        presentation.b_presentation_id = r.read_bit().context("b_presentation_id")?;
        if presentation.b_presentation_id {
            presentation.presentation_id =
                Some(read_variable_bits(r, 2).context("presentation_id")?);
        }

        let (b_multiplier, multiplier_bit) = read_frame_rate_multiply_info(r, frame_rate_index)?;
        presentation.frame_rate_factor =
            lookup_frame_rate_factor(frame_rate_index, b_multiplier, multiplier_bit)?;
        presentation.frame_rate_fraction =
            read_frame_rate_fractions_info(r, frame_rate_index, presentation.frame_rate_factor)?;

        let (emdf_version, key_id) = read_emdf_info(r)?;
        presentation.emdf_version = emdf_version;
        presentation.key_id = key_id;

        presentation.b_presentation_filter = r.read_bit().context("b_presentation_filter")?;
        if presentation.b_presentation_filter {
            presentation.b_enable_presentation = r.read_bit().context("b_enable_presentation")?;
        }

        if b_single_substream_group {
            read_presentation_sgi_specifier(r, &mut presentation)?;
            presentation.n_substream_groups = 1;
        } else {
            presentation.b_multi_pid = r.read_bit().context("b_multi_pid")?;

            match presentation_config {
                Some(0) => {
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    presentation.n_substream_groups = 2;
                }
                Some(1) => {
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    presentation.n_substream_groups = 1;
                }
                Some(2) => {
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    presentation.n_substream_groups = 2;
                }
                Some(3) => {
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    presentation.n_substream_groups = 3;
                }
                Some(4) => {
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    read_presentation_sgi_specifier(r, &mut presentation)?;
                    presentation.n_substream_groups = 2;
                }
                Some(5) => {
                    let mut n =
                        u32::from(r.read::<2, u8>().context("n_substream_groups_minus2")?) + 2;
                    if n == 5 {
                        n += read_variable_bits(r, 2).context("n_substream_groups ext")?;
                    }
                    presentation.n_substream_groups = u8::try_from(n)
                        .map_err(|_| anyhow::anyhow!("n_substream_groups {n} out of range"))?;
                    for _ in 0..n {
                        read_presentation_sgi_specifier(r, &mut presentation)?;
                    }
                }
                // `default: presentation_config_ext_info();` (ETSI TS 103 190-2,
                // clause 6.2.1.5). Table 53 marks >= 7 as reserved, so the body
                // is an opaque byte blob that is passed through unchanged.
                Some(config) => {
                    let mut n_skip_bytes = u32::from(r.read::<5, u8>().context("n_skip_bytes")?);
                    if r.read_bit().context("b_more_skip_bytes")? {
                        n_skip_bytes += read_variable_bits(r, 2).context("n_skip_bytes ext")? << 5;
                    }
                    // ac4_presentation_v1_dsi() signals n_skip_bytes in 7 bits.
                    if n_skip_bytes > 0x7f {
                        bail!(
                            "presentation_config {config} skips {n_skip_bytes} bytes, \
                             more than ac4_presentation_v1_dsi() can signal"
                        );
                    }
                    for _ in 0..n_skip_bytes {
                        presentation
                            .skip_data
                            .push(r.read::<8, u8>().context("skip_data")?);
                    }
                }
                None => {
                    unreachable!("presentation_config is read when b_single_substream_group is 0")
                }
            }
        }

        presentation.b_pre_virtualized = r.read_bit().context("b_pre_virtualized")?;
        presentation.b_add_emdf_substreams = r.read_bit().context("b_add_emdf_substreams")?;

        let (b_alternative, presentation_substream_index) = read_presentation_substream_info(r)?;
        presentation.b_alternative = b_alternative;
        presentation.presentation_substream_index = Some(presentation_substream_index);
    } else {
        presentation.b_add_emdf_substreams = true;
    }

    if presentation.b_add_emdf_substreams {
        let mut n = u32::from(r.read::<2, u8>().context("n_add_emdf_substreams")?);
        if n == 0 {
            n = read_variable_bits(r, 2).context("n_add_emdf_substreams ext")? + 4;
        }
        for _ in 0..n {
            presentation.add_emdf.push(read_emdf_info(r)?);
        }
    }

    Ok(presentation)
}

fn read_presentation_sgi_specifier<R: BitRead + ?Sized>(
    r: &mut R,
    presentation: &mut TocPresentation,
) -> Result<(), Error> {
    let index = read_sgi_specifier(r)?;
    presentation.group_indices.push(index);
    Ok(())
}

// ---------------------------------------------------------------------------
// TOC -> DSI mapping (ETSI TS 103 190-2 V1.3.1, annexes E and A.3)
// ---------------------------------------------------------------------------

/// Audio channel groups (ETSI TS 103 190-2, table A.27, "channel group index"
/// column).
pub(crate) mod ch_group {
    pub const L_R: u32 = 1 << 0;
    pub const C: u32 = 1 << 1;
    pub const LS_RS: u32 = 1 << 2;
    pub const LB_RB: u32 = 1 << 3;
    pub const TFL_TFR: u32 = 1 << 4;
    pub const TBL_TBR: u32 = 1 << 5;
    pub const LFE: u32 = 1 << 6;
    pub const TSL_TSR: u32 = 1 << 7;
    // Group 8 is deprecated, a decoder shall read its speakers as group 7
    // (ETSI TS 103 190-2, table A.27, note 3), so it is never signalled.
    pub const TFC: u32 = 1 << 9;
    pub const TBC: u32 = 1 << 10;
    pub const TC: u32 = 1 << 11;
    pub const LFE2: u32 = 1 << 12;
    pub const BFL_BFR: u32 = 1 << 13;
    pub const BFC: u32 = 1 << 14;
    pub const CB: u32 = 1 << 15;
    // Group 16 (Lscr/Rscr) is not part of any channel mode of table 56 of
    // ETSI TS 103 190-2, and pseudocode E.3 hardcodes it to 0.
    pub const LW_RW: u32 = 1 << 17;
}

use ch_group::*;

/// Channel groups of each `ch_mode` (ETSI TS 103 190-2, tables 56 and A.27).
///
/// Table driven because pseudocode E.3 (ETSI TS 103 190-2) is incomplete: it
/// never sets the LFE group, its `pres_ch_mode >= 11` branch omits L/R and C,
/// and it writes the centre to index 2 (Ls/Rs in table A.27, C is group 1).
const CH_MODE_GROUPS: [u32; 16] = [
    C,                                                 // 0  mono
    L_R,                                               // 1  stereo
    L_R | C,                                           // 2  3.0
    L_R | C | LS_RS,                                   // 3  5.0
    L_R | C | LS_RS | LFE,                             // 4  5.1
    L_R | C | LS_RS | LB_RB,                           // 5  7.0 3/4/0
    L_R | C | LS_RS | LB_RB | LFE,                     // 6  7.1 3/4/0.1
    L_R | C | LS_RS | LW_RW,                           // 7  7.0 5/2/0
    L_R | C | LS_RS | LW_RW | LFE,                     // 8  7.1 5/2/0.1
    L_R | C | LS_RS | TFL_TFR,                         // 9  7.0 3/2/2
    L_R | C | LS_RS | TFL_TFR | LFE,                   // 10 7.1 3/2/2.1
    L_R | C | LS_RS | LB_RB | TFL_TFR | TBL_TBR,       // 11 7.0.4
    L_R | C | LS_RS | LB_RB | TFL_TFR | TBL_TBR | LFE, // 12 7.1.4
    L_R | C | LS_RS | LB_RB | TFL_TFR | TBL_TBR,       // 13 9.0.4
    L_R | C | LS_RS | LB_RB | TFL_TFR | TBL_TBR | LFE, // 14 9.1.4
    L_R | C
        | LS_RS
        | LB_RB
        | TFL_TFR
        | TBL_TBR
        | LFE
        | TSL_TSR
        | TFC
        | TBC
        | TC
        | LFE2
        | BFL_BFR
        | BFC
        | CB
        | LW_RW, // 15 22.2
];

/// `superset()` for `ch_mode` values (ETSI TS 103 190-2, clause 6.3.3.1.27):
/// the lowest channel mode that contains every channel of both inputs.
///
/// The clause's claim that `superset(0,1) == 1` contradicts its own definition
/// (mono C plus stereo L,R is 3.0); the definition is followed here.
fn superset_ch_mode(a: Option<u8>, b: Option<u8>) -> Option<u8> {
    let (a, b) = match (a, b) {
        (None, other) | (other, None) => return other,
        (Some(a), Some(b)) => (a, b),
    };

    let union = CH_MODE_GROUPS[usize::from(a)] | CH_MODE_GROUPS[usize::from(b)];
    (0..=15u8).find(|&mode| CH_MODE_GROUPS[usize::from(mode)] & union == union)
}

/// `ch_mode_core` of a single substream (ETSI TS 103 190-2, table 71), for
/// channel coded substreams only.
fn ch_mode_core(ch_mode: u8) -> Option<u8> {
    match ch_mode {
        11 | 13 => Some(5),
        12 | 14 => Some(6),
        _ => None,
    }
}

fn top_channel_pairs(top_channels_present: u8) -> u8 {
    match top_channels_present {
        1 | 2 => 1,
        3 => 2,
        _ => 0,
    }
}

/// `presentation_v1_channel_groups` / `dsi_substream_channel_groups`
/// (ETSI TS 103 190-2, pseudocode E.3, tables 57/58/59).
fn channel_groups(
    ch_mode: u8,
    b_centre_present: bool,
    b_4_back_channels_present: bool,
    pres_top_channel_pairs: u8,
) -> u32 {
    let mut groups = CH_MODE_GROUPS[usize::from(ch_mode)];

    if ch_mode >= 11 {
        // The layouts of table 56 (ETSI TS 103 190-2) list these groups; the
        // presence flags say which of them carry original content.
        if !b_centre_present {
            groups &= !C;
        }
        if !b_4_back_channels_present {
            groups &= !LB_RB;
        }
        groups &= !(TFL_TFR | TBL_TBR | TSL_TSR);
        match pres_top_channel_pairs {
            // ETSI TS 103 190-2, table 59: Tsl/Tsr are carried in Tfl/Tfr or Tbl/Tbr
            1 => groups |= TSL_TSR,
            // ETSI TS 103 190-2, table 59: all four top channels carry original content
            2 => groups |= TFL_TFR | TBL_TBR,
            _ => {}
        }
    }

    groups
}

/// `dsi_frame_rate_multiply_info` (ETSI TS 103 190-2, table E.12):
/// the `frame_rate_factor` of table 87 (ETSI TS 103 190-1)
/// recoded as 1 -> 00, 2 -> 01, 4 -> 10.
fn dsi_frame_rate_multiply_info(frame_rate_factor: u8) -> Result<u8, Error> {
    match frame_rate_factor {
        1 => Ok(0),
        2 => Ok(1),
        4 => Ok(2),
        other => bail!("unexpected frame_rate_factor {other}"),
    }
}

/// `dsi_frame_rate_fraction_info` (ETSI TS 103 190-2, table E.13):
/// the `frame_rate_fraction` from `frame_rate_fractions_info()`
/// (ETSI TS 103 190-2) recoded as 1 -> 00, 2 -> 01, 4 -> 10.
fn dsi_frame_rate_fraction_info(frame_rate_fraction: u8) -> Result<u8, Error> {
    match frame_rate_fraction {
        1 => Ok(0),
        2 => Ok(1),
        4 => Ok(2),
        other => bail!("unexpected frame_rate_fraction {other}"),
    }
}

fn dsi_ch_mode_core(ch_mode_core: u8) -> Result<u8, Error> {
    match ch_mode_core {
        3 => Ok(0),
        4 => Ok(1),
        5 => Ok(2),
        6 => Ok(3),
        other => bail!("unexpected ch_mode_core {other}"),
    }
}

impl SubstreamDsi {
    fn from_toc(substream: &TocSubstream) -> Result<Self, Error> {
        Ok(match substream {
            TocSubstream::Chan(chan) => Self {
                dsi_sf_multiplier: chan.dsi_sf_multiplier,
                substream_bitrate_indicator: chan.bitrate_indicator,
                kind: SubstreamKindDsi::Chan {
                    channel_groups: channel_groups(
                        chan.ch_mode,
                        chan.b_centre_present,
                        chan.b_4_back_channels_present,
                        top_channel_pairs(chan.top_channels_present),
                    ),
                },
            },
            TocSubstream::Ajoc(ajoc) => Self {
                dsi_sf_multiplier: ajoc.dsi_sf_multiplier,
                substream_bitrate_indicator: ajoc.bitrate_indicator,
                kind: SubstreamKindDsi::Ajoc {
                    b_static_dmx: ajoc.b_static_dmx,
                    n_dmx_objects_minus1: ajoc.n_fullband_dmx_signals_minus1,
                    n_umx_objects_minus1: ajoc.n_fullband_upmix_signals_minus1,
                    contains_bed_objects: ajoc.contains_bed_objects,
                    contains_dynamic_objects: ajoc.contains_dynamic_objects,
                    contains_isf_objects: ajoc.contains_isf_objects,
                },
            },
            TocSubstream::Obj(obj) => Self {
                dsi_sf_multiplier: obj.dsi_sf_multiplier,
                substream_bitrate_indicator: obj.bitrate_indicator,
                kind: SubstreamKindDsi::Obj {
                    contains_bed_objects: obj.contains_bed_objects,
                    contains_dynamic_objects: obj.contains_dynamic_objects,
                    contains_isf_objects: obj.contains_isf_objects,
                },
            },
        })
    }
}

impl SubstreamDsiGroup {
    fn from_toc(group: &TocSubstreamGroup) -> Result<Self, Error> {
        Ok(Self {
            b_substreams_present: group.b_substreams_present,
            b_hsf_ext: group.b_hsf_ext,
            b_channel_coded: group.b_channel_coded,
            substreams: group
                .substreams
                .iter()
                .map(SubstreamDsi::from_toc)
                .collect::<Result<_, _>>()?,
            content_type: group.content_type.clone(),
        })
    }
}

/// Aggregated channel information of one presentation, derived from the
/// substream groups it references (ETSI TS 103 190-2, pseudocode 25/26).
struct PresentationChannels {
    /// `None` when the presentation is not channel coded.
    ch_mode: Option<u8>,
    /// `None` when `pres_ch_mode_core` is undefined or equals `pres_ch_mode`.
    ch_mode_core: Option<u8>,
    b_centre_present: bool,
    b_4_back_channels_present: bool,
    top_channel_pairs: u8,
}

fn presentation_channels<'a>(
    groups: impl Iterator<Item = &'a TocSubstreamGroup>,
) -> PresentationChannels {
    let mut ch_mode = None;
    let mut core_mode = None;
    let mut b_centre_present = false;
    let mut b_4_back_channels_present = false;
    let mut top_pairs = 0u8;

    let mut b_obj_or_ajoc = false;
    let mut b_obj_or_ajoc_adaptive = false;

    for group in groups {
        for substream in &group.substreams {
            let chan = match substream {
                TocSubstream::Chan(chan) => chan,
                TocSubstream::Ajoc(ajoc) => {
                    b_obj_or_ajoc = true;
                    // ETSI TS 103 190-2, table 71: A-JOC with a static downmix
                    // has a 5.0/5.1 core.
                    if ajoc.b_static_dmx {
                        core_mode =
                            superset_ch_mode(core_mode, Some(if ajoc.b_lfe { 4 } else { 3 }));
                    } else {
                        b_obj_or_ajoc_adaptive = true;
                    }
                    continue;
                }
                TocSubstream::Obj(_) => {
                    // ac4_substream_info_obj() has no static downmix, so the
                    // presentation core mode stays undefined.
                    b_obj_or_ajoc = true;
                    b_obj_or_ajoc_adaptive = true;
                    continue;
                }
            };

            ch_mode = superset_ch_mode(ch_mode, Some(chan.ch_mode));
            if let Some(core) = ch_mode_core(chan.ch_mode) {
                core_mode = superset_ch_mode(core_mode, Some(core));
            }

            b_centre_present |= chan.b_centre_present;
            b_4_back_channels_present |= chan.b_4_back_channels_present;
            top_pairs = top_pairs.max(top_channel_pairs(chan.top_channels_present));
        }
    }

    if b_obj_or_ajoc {
        ch_mode = None;
    }
    if b_obj_or_ajoc_adaptive {
        core_mode = None;
    }

    if core_mode == ch_mode {
        core_mode = None;
    }

    PresentationChannels {
        ch_mode,
        ch_mode_core: core_mode,
        b_centre_present,
        b_4_back_channels_present,
        top_channel_pairs: top_pairs,
    }
}

impl Ac4PresentationV1Dsi {
    pub(crate) fn from_toc(
        presentation: &TocPresentation,
        groups: &[TocSubstreamGroup],
        de_indicator: Option<bool>,
        immersive_audio_indicator: Option<bool>,
    ) -> Result<Self, Error> {
        if presentation.b_alternative {
            bail!("alternative AC-4 presentations are not supported yet");
        }
        if presentation.presentation_version != 1 {
            bail!(
                "ac4_presentation_v1_dsi() needs presentation_version 1, got {}",
                presentation.presentation_version
            );
        }

        let referenced = presentation
            .group_indices
            .iter()
            .map(|index| {
                groups.get(usize::from(*index)).ok_or_else(|| {
                    anyhow::anyhow!(
                        "presentation references substream group {index}, but only {} are present",
                        groups.len()
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let channels = presentation_channels(referenced.iter().copied());

        // E.11 (ETSI TS 103 190-2): ids above the 5 bit presentation_id go to
        // the 9 bit extended id.
        let (b_extended_presentation_id, presentation_id, extended_presentation_id) =
            match presentation.presentation_id {
                Some(id) if id > 0x1ff => {
                    bail!("presentation_id {id} does not fit in the 9 bit extended_presentation_id")
                }
                Some(id) if id > 0x1f => (true, (id & 0x1f) as u8, id as u16),
                Some(id) => (false, id as u8, 0),
                None => (false, 0, 0),
            };

        if presentation.emdf_version > 0x1f {
            bail!(
                "presentation_emdf_version {} does not fit in 5 bits",
                presentation.emdf_version
            );
        }
        let presentation_key_id = u16::try_from(presentation.key_id)
            .ok()
            .filter(|id| *id <= 0x3ff)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "presentation_key_id {} does not fit in 10 bits",
                    presentation.key_id
                )
            })?;

        let mut add_emdf = Vec::with_capacity(presentation.add_emdf.len());
        for (emdf_version, key_id) in &presentation.add_emdf {
            let key_id = u16::try_from(*key_id)
                .ok()
                .filter(|id| *id <= 0x3ff)
                .ok_or_else(|| {
                    anyhow::anyhow!("substream_key_id {key_id} does not fit in 10 bits")
                })?;
            add_emdf.push((*emdf_version, key_id));
        }

        let ch_mode = channels.ch_mode;
        let ch_mode_core = channels.ch_mode_core;

        Ok(Self {
            presentation_config_v1: if presentation.b_single_substream_group {
                0x1f
            } else {
                presentation
                    .presentation_config
                    .ok_or_else(|| anyhow::anyhow!("missing presentation_config"))?
            },
            md_compat: presentation.md_compat,
            b_presentation_id: presentation.b_presentation_id,
            presentation_id,
            dsi_frame_rate_multiply_info: dsi_frame_rate_multiply_info(
                presentation.frame_rate_factor,
            )?,
            dsi_frame_rate_fraction_info: dsi_frame_rate_fraction_info(
                presentation.frame_rate_fraction,
            )?,
            presentation_emdf_version: presentation.emdf_version,
            presentation_key_id,
            b_presentation_channel_coded: ch_mode.is_some(),
            dsi_presentation_ch_mode: ch_mode.unwrap_or(0),
            pres_b_4_back_channels_present: channels.b_4_back_channels_present,
            pres_top_channel_pairs: channels.top_channel_pairs,
            presentation_v1_channel_groups: match ch_mode {
                Some(mode) => channel_groups(
                    mode,
                    channels.b_centre_present,
                    channels.b_4_back_channels_present,
                    channels.top_channel_pairs,
                ),
                // E.10.1 (ETSI TS 103 190-2): the field is not written without a
                // channel mode.
                None => 0,
            },
            // E.11 (ETSI TS 103 190-2) says "true if pres_ch_mode_core == -1",
            // but that would leave b_presentation_core_channel_coded and its
            // ch_mode_core never written; the reference encoder uses true when
            // it is defined.
            b_presentation_core_differs: ch_mode_core.is_some(),
            b_presentation_core_channel_coded: ch_mode_core.is_some(),
            dsi_presentation_channel_mode_core: match ch_mode_core {
                Some(core) => dsi_ch_mode_core(core)?,
                None => 0,
            },
            b_presentation_filter: presentation.b_presentation_filter,
            b_enable_presentation: presentation.b_enable_presentation,
            // n_filter_bytes is written as 0: filter data is reserved and
            // ignored by decoders (ETSI TS 103 190-2, table E.11).
            filter_data: Vec::new(),
            b_multi_pid: presentation.b_multi_pid,
            skip_data: presentation.skip_data.clone(),
            substream_groups: referenced
                .iter()
                .map(|group| SubstreamDsiGroup::from_toc(group))
                .collect::<Result<_, _>>()?,
            b_pre_virtualized: presentation.b_pre_virtualized,
            b_add_emdf_substreams: presentation.b_add_emdf_substreams,
            add_emdf,
            b_presentation_bitrate_info: false,
            bitrate: None,
            b_alternative: false,
            // Both come from the substream payloads rather than the TOC
            // (ETSI TS 103 190-2, table E.15).
            de_indicator: de_indicator.unwrap_or(false),
            immersive_audio_indicator: immersive_audio_indicator.unwrap_or(false),
            b_extended_presentation_id,
            extended_presentation_id,
        })
    }
}

impl PresentationDsi {
    pub(crate) fn from_toc(
        presentation: &TocPresentation,
        groups: &[TocSubstreamGroup],
        de_indicator: Option<bool>,
        immersive_audio_indicator: Option<bool>,
    ) -> Result<Self, Error> {
        match presentation.presentation_version {
            1 => Ok(Self::V1(Ac4PresentationV1Dsi::from_toc(
                presentation,
                groups,
                de_indicator,
                immersive_audio_indicator,
            )?)),
            0 => bail!("presentation_version 0 (ac4_presentation_v0_dsi()) is not supported yet"),
            version => Ok(Self::Other(version)),
        }
    }
}

// ------------------------------------------------ //
// READ TOC
#[derive(Debug, Clone)]
pub struct Ac4Toc {
    pub bitstream_version: u8,
    pub b_wait_frames: bool,
    pub wait_frames: u8,
    pub fs_index: u8,
    pub frame_rate_index: u8,
    pub b_program_id: bool,
    pub short_program_id: u16,
    pub b_program_uuid_present: bool,
    pub program_uuid: [u8; 16],
    pub presentations: Vec<TocPresentation>,
    /// Substream groups, in bitstream order; referenced by
    /// `TocPresentation::group_indices`.
    pub groups: Vec<TocSubstreamGroup>,
    /// Offset of substream 0 relative to the end of the byte-aligned TOC, in
    /// bytes (ETSI TS 103 190-1, clause 4.3.3.2.11).
    pub payload_base: u32,
    /// Sizes of the substreams in `substream_index_table()` order, in bytes
    /// (ETSI TS 103 190-1, table 14). Empty when no sizes are signalled.
    pub substream_sizes: Vec<u32>,
}

impl FromBitStream for Ac4Toc {
    type Error = Error;
    fn from_reader<R: bitstream_io::BitRead + ?Sized>(r: &mut R) -> Result<Self, Self::Error>
    where
        Self: Sized,
    {
        let mut bitstream_version = r.read::<2, u32>().context("bitstream_version")?;
        if bitstream_version == 3 {
            bitstream_version += read_variable_bits(r, 2).context("bitstream_version ext")?;
        }
        let bitstream_version = u8::try_from(bitstream_version)
            .map_err(|_| anyhow::anyhow!("bitstream_version out of range"))?;
        // ETSI TS 103 190-2, table 51 defines 0, 1 and 2 only; higher values are reserved.
        if bitstream_version > 2 {
            bail!("reserved AC-4 bitstream_version {bitstream_version}");
        }

        r.skip(10).context("sequence_number")?;

        let b_wait_frames = r.read_bit().context("b_wait_frames")?;
        let mut wait_frames = 0u8;

        if b_wait_frames {
            wait_frames = r.read::<3, u8>().context("wait_frames")?;
            if wait_frames > 0 {
                // br_code duplicates E.7's bit_rate_mode (ETSI TS 103 190-2).
                r.skip(2).context("br_code")?;
            }
        }

        let fs_index = r.read::<1, u8>().context("fs_index")?;

        let frame_rate_index = r.read::<4, u8>().context("frame_rate_index")?;

        r.skip(1).context("b_iframe_global")?;

        let b_single_presentation = r.read_bit().context("b_single_presentation")?;
        let n_presentations = if b_single_presentation {
            1
        } else if r.read_bit().context("b_more_presentations")? {
            read_variable_bits(r, 2)? + 2
        } else {
            0
        };

        let mut payload_base = 0u32;
        if r.read_bit().context("b_payload_base")? {
            payload_base = u32::from(r.read::<5, u8>().context("payload_base_minus1")?) + 1;
            if payload_base == 0x20 {
                payload_base += read_variable_bits(r, 3).context("payload_base ext")?;
            }
        }

        if bitstream_version <= 1 {
            bail!("AC-4 bitstream_version {bitstream_version} is not supported yet");
        }

        let b_program_id = r.read_bit().context("b_program_id")?;
        let mut short_program_id = 0u16;
        let mut b_program_uuid_present = false;
        let mut program_uuid = [0u8; 16];
        if b_program_id {
            short_program_id = r.read::<16, u16>().context("short_program_id")?;
            b_program_uuid_present = r.read_bit().context("b_program_uuid_present")?;
            if b_program_uuid_present {
                program_uuid = r.read::<128, u128>().context("program_uuid")?.to_be_bytes();
            }
        }
        let mut presentations = Vec::with_capacity(n_presentations as usize);
        for _ in 0..n_presentations {
            presentations.push(read_presentation_v1(r, frame_rate_index)?);
        }

        // total_n_substream_groups = 1 + max_group_index
        // (ETSI TS 103 190-2, clause 6.3.2.1.8).
        let n_groups = presentations
            .iter()
            .flat_map(|presentation| presentation.group_indices.iter().copied())
            .max()
            .map_or(0usize, |index| usize::from(index) + 1);

        // Groups are shared, so every referencing presentation must agree on
        // frame_rate_factor (it drives their b_audio_ndot count).
        let mut group_frame_rate_factor = vec![None; n_groups];
        for presentation in &presentations {
            for index in &presentation.group_indices {
                let slot = &mut group_frame_rate_factor[usize::from(*index)];
                if matches!(slot, Some(factor) if *factor != presentation.frame_rate_factor) {
                    bail!("substream group {index} is referenced with different frame_rate_factor");
                }
                *slot = Some(presentation.frame_rate_factor);
            }
        }

        let mut groups = Vec::with_capacity(n_groups);
        for factor in &group_frame_rate_factor {
            groups.push(read_substream_group_info(r, fs_index, factor.unwrap_or(1))?);
        }

        let substream_sizes = read_substream_index_table(r)?;
        r.byte_align();

        Ok(Ac4Toc {
            bitstream_version,
            b_wait_frames,
            wait_frames,
            fs_index,
            frame_rate_index,
            b_program_id,
            short_program_id,
            b_program_uuid_present,
            program_uuid,
            presentations,
            groups,
            payload_base,
            substream_sizes,
        })
    }
}

impl Ac4Toc {
    /// Reads `immersive_audio_indicator` from each presentation's
    /// `ac4_presentation_substream()` (ETSI TS 103 190-2, clause 6.2.2.3).
    ///
    /// `toc_end` is the offset of the first substream payload, i.e. the end of
    /// the byte-aligned `ac4_toc()`, in `frame`.
    pub(crate) fn presentation_immersive_flags(
        &self,
        frame: &[u8],
        toc_end: usize,
    ) -> Result<Vec<Option<bool>>, Error> {
        self.presentations
            .iter()
            .map(|presentation| {
                let Some(index) = presentation.presentation_substream_index else {
                    return Ok(None);
                };
                let Some(payload) = frame.get(self.substream_offset(toc_end, index)?..) else {
                    bail!("substream {index} is outside the AC-4 frame");
                };
                let mut reader = bitstream_io::BitReader::endian(
                    std::io::Cursor::new(payload),
                    bitstream_io::BigEndian,
                );
                read_presentation_substream_immersive(&mut reader, presentation.b_alternative)
            })
            .collect()
    }

    /// Per-presentation `de_indicator` (ETSI TS 103 190-2, table E.15).
    ///
    /// `None` when it cannot be derived; the DSI then falls back to false.
    pub(crate) fn presentation_de_indicators(
        &self,
        frame: &[u8],
        toc_end: usize,
    ) -> Vec<Option<bool>> {
        self.presentations
            .iter()
            .map(|presentation| {
                // alternative presentations are rejected when the DSI is built.
                if presentation.b_alternative {
                    return None;
                }
                self.presentation_de_indicator(presentation, frame, toc_end)
                    .map(Some)
                    .unwrap_or_else(|err| {
                        gst::warning!(CAT, "AC-4 de_indicator: {err:#}; writing false");
                        None
                    })
            })
            .collect()
    }

    fn presentation_de_indicator(
        &self,
        presentation: &TocPresentation,
        frame: &[u8],
        toc_end: usize,
    ) -> Result<bool, Error> {
        let mut inspected = 0usize;
        for group_index in &presentation.group_indices {
            let group = self.groups.get(usize::from(*group_index)).ok_or_else(|| {
                anyhow::anyhow!("substream group {group_index} is outside the TOC")
            })?;
            for substream in &group.substreams {
                let (substream_index, ch_mode) = substream.substream_index_and_ch_mode();
                let Some(first_index) = substream_index else {
                    bail!("substreams are not described in the AC-4 TOC");
                };
                // A substream index refers to `frame_rate_factor` consecutive
                // substreams (ETSI TS 103 190-1, clause 4.3.3.7.9).
                let last_index = first_index
                    .checked_add(u32::from(presentation.frame_rate_factor))
                    .ok_or_else(|| anyhow::anyhow!("substream index out of range"))?;
                for index in first_index..last_index {
                    let Some(payload) = frame.get(self.substream_offset(toc_end, index)?..) else {
                        bail!("substream {index} is outside the AC-4 frame");
                    };
                    let mut reader = bitstream_io::BitReader::endian(
                        std::io::Cursor::new(payload),
                        bitstream_io::BigEndian,
                    );
                    if read_ac4_substream_de_indicator(&mut reader, ch_mode)? {
                        return Ok(true);
                    }
                    inspected += 1;
                }
            }
        }

        if inspected == 0 {
            bail!("no substreams contribute to the presentation");
        }
        Ok(false)
    }

    /// Offset of substream `index` in the frame (ETSI TS 103 190-1, clause
    /// 4.3.3.12.4, pseudocode 1).
    fn substream_offset(&self, toc_end: usize, index: u32) -> Result<usize, Error> {
        if self.substream_sizes.is_empty() {
            if index == 0 {
                return Ok(toc_end + self.payload_base as usize);
            }
            bail!("no substream sizes for substream {index}");
        }
        if index as usize >= self.substream_sizes.len() {
            bail!("substream {index} is not in substream_index_table");
        }

        let mut offset = toc_end + self.payload_base as usize;
        for size in &self.substream_sizes[..index as usize] {
            offset += *size as usize;
        }
        Ok(offset)
    }
}

/// `ac4_presentation_v1_info()` (ETSI TS 103 190-2, clause 6.2.1.3).
#[derive(Debug, Clone)]
pub struct TocPresentation {
    pub presentation_version: u8,
    pub b_single_substream_group: bool,
    pub presentation_config: Option<u8>,
    pub md_compat: u8,
    pub b_presentation_id: bool,
    pub presentation_id: Option<u32>,
    /// Derived from `frame_rate_multiply_info()` (ETSI TS 103 190-1, table 87).
    pub frame_rate_factor: u8,
    /// Derived from `frame_rate_fractions_info()`: 1, 2 or 4.
    pub frame_rate_fraction: u8,
    pub emdf_version: u8,
    pub key_id: u32,
    pub b_presentation_filter: bool,
    pub b_enable_presentation: bool,
    pub b_multi_pid: bool,
    /// One entry per `ac4_sgi_specifier()`, indexing into `Ac4Toc::groups`.
    pub group_indices: Vec<u8>,
    pub n_substream_groups: u8,
    pub b_pre_virtualized: bool,
    pub b_add_emdf_substreams: bool,
    pub add_emdf: Vec<(u8, u32)>,
    /// Opaque payload of `presentation_config_ext_info()` for
    /// `presentation_config` >= 7 (ETSI TS 103 190-2, clause 6.2.1.5).
    pub skip_data: Vec<u8>,
    /// Must be false, `alternative_info()` is not supported yet.
    pub b_alternative: bool,
    /// `substream_index` of the presentation substream
    /// (`ac4_presentation_substream_info()`, ETSI TS 103 190-2, clause 6.2.1.12).
    pub presentation_substream_index: Option<u32>,
}

/// `ac4_substream_group_info()` (ETSI TS 103 190-2, clause 6.2.1.6).
#[derive(Debug, Clone)]
pub struct TocSubstreamGroup {
    pub b_substreams_present: bool,
    pub b_hsf_ext: bool,
    pub b_channel_coded: bool,
    pub substreams: Vec<TocSubstream>,
    pub content_type: Option<TocContentType>,
}

/// One substream of a substream group, depending on `b_channel_coded` and `b_ajoc`.
#[derive(Debug, Clone)]
pub enum TocSubstream {
    Chan(TocSubstreamChan),
    Ajoc(TocSubstreamAjoc),
    Obj(TocSubstreamObj),
}

impl TocSubstream {
    /// `substream_index` and the `channel_mode` passed to `metadata()`
    /// (ETSI TS 103 190-2, clause 6.2.2.2): undefined for object-based
    /// substreams.
    fn substream_index_and_ch_mode(&self) -> (Option<u32>, Option<u8>) {
        match self {
            TocSubstream::Chan(chan) => (chan.substream_index, Some(chan.ch_mode)),
            TocSubstream::Ajoc(ajoc) => (ajoc.substream_index, None),
            TocSubstream::Obj(obj) => (obj.substream_index, None),
        }
    }
}

/// `ac4_substream_info_chan()` (ETSI TS 103 190-2, clause 6.2.1.8).
#[derive(Debug, Clone, Copy)]
pub struct TocSubstreamChan {
    pub ch_mode: u8,
    pub b_4_back_channels_present: bool,
    pub b_centre_present: bool,
    pub top_channels_present: u8,
    /// Already mapped to its DSI value (ETSI TS 103 190-1, table E.5d): 0, 1 or 2.
    pub dsi_sf_multiplier: u8,
    pub bitrate_indicator: Option<u8>,
    /// `substream_index`, `None` when the substreams are not inside the track.
    pub substream_index: Option<u32>,
}

/// `ac4_substream_info_ajoc()` (ETSI TS 103 190-2, clause 6.2.1.9).
#[derive(Debug, Clone)]
pub struct TocSubstreamAjoc {
    pub b_lfe: bool,
    pub b_static_dmx: bool,
    pub n_fullband_dmx_signals_minus1: Option<u8>,
    pub n_fullband_upmix_signals_minus1: u8,
    pub dsi_sf_multiplier: u8,
    pub bitrate_indicator: Option<u8>,
    pub contains_bed_objects: bool,
    pub contains_dynamic_objects: bool,
    pub contains_isf_objects: bool,
    pub substream_index: Option<u32>,
}

/// `ac4_substream_info_obj()` (ETSI TS 103 190-2, clause 6.2.1.11).
#[derive(Debug, Clone)]
pub struct TocSubstreamObj {
    pub dsi_sf_multiplier: u8,
    pub bitrate_indicator: Option<u8>,
    pub contains_bed_objects: bool,
    pub contains_dynamic_objects: bool,
    pub contains_isf_objects: bool,
    pub substream_index: Option<u32>,
}

/// `content_type()` (ETSI TS 103 190-1, clause 4.2.3.7).
#[derive(Debug, Clone)]
pub struct TocContentType {
    pub content_classifier: u8,
    /// Complete BCP 47 language tag; `None` if it is only signalled as a
    /// serialized chunk that has to be assembled across frames.
    pub language_tag: Option<Vec<u8>>,
}

// --------------------------------------------------
// WRITE DSI

#[derive(Debug, Clone)]
pub(crate) struct Ac4PresentationV1Dsi {
    pub presentation_config_v1: u8,
    pub md_compat: u8,
    pub b_presentation_id: bool,
    pub presentation_id: u8,
    pub dsi_frame_rate_multiply_info: u8,
    pub dsi_frame_rate_fraction_info: u8,
    pub presentation_emdf_version: u8,
    pub presentation_key_id: u16,
    pub b_presentation_channel_coded: bool,
    pub dsi_presentation_ch_mode: u8,
    pub pres_b_4_back_channels_present: bool,
    pub pres_top_channel_pairs: u8,
    pub presentation_v1_channel_groups: u32,
    pub b_presentation_core_differs: bool,
    pub b_presentation_core_channel_coded: bool,
    pub dsi_presentation_channel_mode_core: u8,
    pub b_presentation_filter: bool,
    pub b_enable_presentation: bool,
    /// `n_filter_bytes` is derived from its length when writing.
    pub filter_data: Vec<u8>,
    pub b_multi_pid: bool,
    pub skip_data: Vec<u8>,
    pub substream_groups: Vec<SubstreamDsiGroup>,
    pub b_pre_virtualized: bool,
    pub b_add_emdf_substreams: bool,
    /// `n_add_emdf_substreams` is derived from its length when writing.
    pub add_emdf: Vec<(u8, u16)>,
    pub b_presentation_bitrate_info: bool,
    pub bitrate: Option<Ac4BitrateDsi>,
    pub b_alternative: bool,
    pub de_indicator: bool,
    pub immersive_audio_indicator: bool,
    pub b_extended_presentation_id: bool,
    pub extended_presentation_id: u16,
}

/// `ac4_substream_group_dsi()` (ETSI TS 103 190-2, clause E.11).
#[derive(Debug, Clone)]
pub(crate) struct SubstreamDsiGroup {
    pub b_substreams_present: bool,
    pub b_hsf_ext: bool,
    pub b_channel_coded: bool,
    pub substreams: Vec<SubstreamDsi>,

    /// Following table E.15 of ETSI TS 103 190-2: Group level, not per
    /// substream. E.11.1 indents `b_content_type` inside the substream loop, but
    /// E.11.2 (table E.15) defines it as `b_content_type` of the group level
    /// `ac4_substream_group_info()`
    pub content_type: Option<TocContentType>,
}

/// One substream of an `ac4_substream_group_dsi()` (ETSI TS 103 190-2, E.11).
#[derive(Debug, Clone)]
pub(crate) struct SubstreamDsi {
    pub dsi_sf_multiplier: u8,
    pub substream_bitrate_indicator: Option<u8>,
    pub kind: SubstreamKindDsi,
}

/// Channel or object specific part of `ac4_substream_group_dsi()`
/// (ETSI TS 103 190-2, E.11).
#[derive(Debug, Clone)]
pub(crate) enum SubstreamKindDsi {
    Chan {
        channel_groups: u32,
    },
    Ajoc {
        b_static_dmx: bool,
        n_dmx_objects_minus1: Option<u8>,
        n_umx_objects_minus1: u8,
        contains_bed_objects: bool,
        contains_dynamic_objects: bool,
        contains_isf_objects: bool,
    },
    Obj {
        contains_bed_objects: bool,
        contains_dynamic_objects: bool,
        contains_isf_objects: bool,
    },
}

fn write_content_type_dsi<W: BitWrite + ?Sized>(
    content_type: &Option<TocContentType>,
    w: &mut W,
) -> Result<(), Error> {
    w.write_bit(content_type.is_some())
        .context("b_content_type")?;

    let Some(content_type) = content_type else {
        return Ok(());
    };

    w.write::<3, u8>(content_type.content_classifier)
        .context("content_classifier")?;

    match &content_type.language_tag {
        None => w.write_bit(false).context("b_language_indicator")?,
        Some(tag) => {
            // ETSI TS 103 190-1, clause 4.3.3.8.6 reserves 0, 1 and 43..63, so
            // the tag is 2..=42 bytes.
            if !(2..=42).contains(&tag.len()) {
                bail!("invalid AC-4 language tag length {}", tag.len());
            }
            w.write_bit(true).context("b_language_indicator")?;
            w.write::<6, u8>(tag.len() as u8)
                .context("n_language_tag_bytes")?;
            for byte in tag {
                w.write::<8, u8>(*byte).context("language_tag_bytes")?;
            }
        }
    }

    Ok(())
}

impl ToBitStream for Ac4PresentationV1Dsi {
    type Error = Error;

    fn to_writer<W: BitWrite + ?Sized>(&self, w: &mut W) -> Result<(), Self::Error> {
        w.write::<5, u8>(self.presentation_config_v1)
            .context("presentation_config_v1")?;

        // 0x06 is "EMDF only": everything below belongs to the other configs
        // (ETSI TS 103 190-2, E.10.1).
        if self.presentation_config_v1 != 0x06 {
            w.write::<3, u8>(self.md_compat).context("md_compat")?;
            w.write_bit(self.b_presentation_id)
                .context("b_presentation_id")?;
            if self.b_presentation_id {
                w.write::<5, u8>(self.presentation_id)
                    .context("presentation_id")?;
            }
            w.write::<2, u8>(self.dsi_frame_rate_multiply_info)
                .context("dsi_frame_rate_multiply_info")?;
            w.write::<2, u8>(self.dsi_frame_rate_fraction_info)
                .context("dsi_frame_rate_fraction_info")?;
            w.write::<5, u8>(self.presentation_emdf_version)
                .context("presentation_emdf_version")?;
            w.write::<10, u16>(self.presentation_key_id)
                .context("presentation_key_id")?;

            w.write_bit(self.b_presentation_channel_coded)
                .context("b_presentation_channel_coded")?;
            if self.b_presentation_channel_coded {
                if self.dsi_presentation_ch_mode > 0x1f {
                    bail!(
                        "dsi_presentation_ch_mode {} does not fit in 5 bits",
                        self.dsi_presentation_ch_mode
                    );
                }
                w.write::<5, u8>(self.dsi_presentation_ch_mode)
                    .context("dsi_presentation_ch_mode")?;
                if matches!(self.dsi_presentation_ch_mode, 11..=14) {
                    w.write_bit(self.pres_b_4_back_channels_present)
                        .context("pres_b_4_back_channels_present")?;
                    w.write::<2, u8>(self.pres_top_channel_pairs)
                        .context("pres_top_channel_pairs")?;
                }
                if self.presentation_v1_channel_groups >= (1 << 18) {
                    bail!(
                        "presentation_v1_channel_groups 0x{:x} does not fit in 18 bits",
                        self.presentation_v1_channel_groups
                    );
                }
                w.write::<6, u8>(0).context("reserved_zero")?;
                w.write::<18, u32>(self.presentation_v1_channel_groups)
                    .context("presentation_v1_channel_groups")?;
            }

            w.write_bit(self.b_presentation_core_differs)
                .context("b_presentation_core_differs")?;
            if self.b_presentation_core_differs {
                w.write_bit(self.b_presentation_core_channel_coded)
                    .context("b_presentation_core_channel_coded")?;
                if self.b_presentation_core_channel_coded {
                    w.write::<2, u8>(self.dsi_presentation_channel_mode_core)
                        .context("dsi_presentation_channel_mode_core")?;
                }
            }

            w.write_bit(self.b_presentation_filter)
                .context("b_presentation_filter")?;
            if self.b_presentation_filter {
                w.write_bit(self.b_enable_presentation)
                    .context("b_enable_presentation")?;
                if self.filter_data.len() > 0xff {
                    bail!("filter_data too long: {}", self.filter_data.len());
                }
                w.write::<8, u8>(self.filter_data.len() as u8)
                    .context("n_filter_bytes")?;
                for byte in &self.filter_data {
                    w.write::<8, u8>(*byte).context("filter_data")?;
                }
            }

            if self.presentation_config_v1 == 0x1f {
                self.write_ac4_substream_group_dsi(w, 0)?;
            } else {
                w.write_bit(self.b_multi_pid).context("b_multi_pid")?;

                if matches!(self.presentation_config_v1, 0..=2) {
                    self.write_ac4_substream_group_dsi(w, 0)?;
                    self.write_ac4_substream_group_dsi(w, 1)?;
                }
                if matches!(self.presentation_config_v1, 3..=4) {
                    self.write_ac4_substream_group_dsi(w, 0)?;
                    self.write_ac4_substream_group_dsi(w, 1)?;
                    self.write_ac4_substream_group_dsi(w, 2)?;
                }
                if self.presentation_config_v1 == 5 {
                    // E.10.1 (ETSI TS 103 190-2): 3 bits hold
                    // n_substream_groups_minus2 with no escape, so only 2..=9
                    // groups can be signalled.
                    let n_substream_groups = self.substream_groups.len();
                    if !(2..=9).contains(&n_substream_groups) {
                        bail!(
                            "presentation_config_v1 5 has {n_substream_groups} substream \
                             groups, but n_substream_groups_minus2 only covers 2..=9"
                        );
                    }
                    w.write::<3, u8>((n_substream_groups - 2) as u8)
                        .context("n_substream_groups_minus2")?;
                    for index in 0..n_substream_groups {
                        self.write_ac4_substream_group_dsi(w, index)?;
                    }
                }
                if self.presentation_config_v1 > 5 {
                    // 0x06 and 0x1f never get here, see the conditions above.
                    if self.skip_data.len() > 0x7f {
                        bail!("skip_data too long: {}", self.skip_data.len());
                    }
                    w.write::<7, u8>(self.skip_data.len() as u8)
                        .context("n_skip_bytes")?;
                    for byte in &self.skip_data {
                        w.write::<8, u8>(*byte).context("skip_data")?;
                    }
                }
            }

            w.write_bit(self.b_pre_virtualized)
                .context("b_pre_virtualized")?;
            w.write_bit(self.b_add_emdf_substreams)
                .context("b_add_emdf_substreams")?;
        }

        // presentation_config_v1 == 0x06 implies b_add_emdf_substreams (E.10.1, TS 103 190-2).
        if self.presentation_config_v1 == 0x06 || self.b_add_emdf_substreams {
            if self.add_emdf.len() > 0x7f {
                bail!(
                    "too many additional EMDF substreams: {}",
                    self.add_emdf.len()
                );
            }
            w.write::<7, u8>(self.add_emdf.len() as u8)
                .context("n_add_emdf_substreams")?;
            for (emdf_version, key_id) in &self.add_emdf {
                w.write::<5, u8>(*emdf_version)
                    .context("substream_emdf_version")?;
                w.write::<10, u16>(*key_id).context("substream_key_id")?;
            }
        }

        w.write_bit(self.b_presentation_bitrate_info)
            .context("b_presentation_bitrate_info")?;
        if self.b_presentation_bitrate_info {
            let Some(bitrate) = &self.bitrate else {
                bail!("b_presentation_bitrate_info is set but no bitrate is available");
            };
            bitrate.to_writer(w).context("ac4_bitrate_dsi")?;
        }

        w.write_bit(self.b_alternative).context("b_alternative")?;
        if self.b_alternative {
            bail!("alternative_info() is not supported yet");
        }

        w.byte_align().context("byte_align")?;

        // The E.10.1 (ETSI TS 103 190-2) space check holds: pres_bytes comes
        // from this serialization.
        w.write_bit(self.de_indicator).context("de_indicator")?;
        w.write_bit(self.immersive_audio_indicator)
            .context("immersive_audio_indicator")?;
        w.write::<4, u8>(0).context("reserved")?;
        w.write_bit(self.b_extended_presentation_id)
            .context("b_extended_presentation_id")?;
        if self.b_extended_presentation_id {
            w.write::<9, u16>(self.extended_presentation_id)
                .context("extended_presentation_id")?;
        } else {
            w.write_bit(false).context("reserved")?;
        }

        Ok(())
    }
}

impl Ac4PresentationV1Dsi {
    fn write_ac4_substream_group_dsi<W: BitWrite + ?Sized>(
        &self,
        w: &mut W,
        index: usize,
    ) -> Result<(), Error> {
        let Some(group) = self.substream_groups.get(index) else {
            bail!(
                "presentation_config_v1 0x{:x} needs substream group {index}, \
                 but only {} are present",
                self.presentation_config_v1,
                self.substream_groups.len()
            );
        };

        w.write_bit(group.b_substreams_present)
            .context("b_substreams_present")?;
        w.write_bit(group.b_hsf_ext).context("b_hsf_ext")?;
        w.write_bit(group.b_channel_coded)
            .context("b_channel_coded")?;
        if group.substreams.len() > 0xff {
            bail!("too many substreams: {}", group.substreams.len());
        }
        w.write::<8, u8>(group.substreams.len() as u8)
            .context("n_substreams")?;

        for substream in &group.substreams {
            w.write::<2, u8>(substream.dsi_sf_multiplier)
                .context("dsi_sf_multiplier")?;
            w.write_bit(substream.substream_bitrate_indicator.is_some())
                .context("b_substream_bitrate_indicator")?;
            if let Some(bitrate_indicator) = substream.substream_bitrate_indicator {
                // E.11 (ETSI TS 103 190-2) carries the brate_ind from table 90
                // of ETSI TS 103 190-1, i.e. 0..19.
                if bitrate_indicator > 19 {
                    bail!("substream_bitrate_indicator {bitrate_indicator} is out of range");
                }
                w.write::<5, u8>(bitrate_indicator)
                    .context("substream_bitrate_indicator")?;
            }

            match (&substream.kind, group.b_channel_coded) {
                (SubstreamKindDsi::Chan { channel_groups }, true) => {
                    if *channel_groups >= (1 << 18) {
                        bail!(
                            "dsi_substream_channel_groups 0x{channel_groups:x} does not fit in 18 bits"
                        );
                    }
                    w.write::<6, u8>(0).context("reserved_zero")?;
                    w.write::<18, u32>(*channel_groups)
                        .context("dsi_substream_channel_groups")?;
                }
                (
                    SubstreamKindDsi::Ajoc {
                        b_static_dmx,
                        n_dmx_objects_minus1,
                        n_umx_objects_minus1,
                        contains_bed_objects,
                        contains_dynamic_objects,
                        contains_isf_objects,
                    },
                    false,
                ) => {
                    // This parser only implements A-JOC coded object substreams.
                    w.write_bit(true).context("b_ajoc")?;
                    w.write_bit(*b_static_dmx).context("b_static_dmx")?;
                    if !*b_static_dmx {
                        let n_dmx_objects_minus1 = n_dmx_objects_minus1
                            .ok_or_else(|| anyhow::anyhow!("A-JOC substream without downmix"))?;
                        w.write::<4, u8>(n_dmx_objects_minus1)
                            .context("n_dmx_objects_minus1")?;
                    }
                    if *n_umx_objects_minus1 > 0x3f {
                        bail!("n_umx_objects_minus1 {n_umx_objects_minus1} does not fit in 6 bits");
                    }
                    w.write::<6, u8>(*n_umx_objects_minus1)
                        .context("n_umx_objects_minus1")?;
                    w.write_bit(*contains_bed_objects)
                        .context("b_substream_contains_bed_objects")?;
                    w.write_bit(*contains_dynamic_objects)
                        .context("b_substream_contains_dynamic_objects")?;
                    w.write_bit(*contains_isf_objects)
                        .context("b_substream_contains_ISF_objects")?;
                    w.write_bit(false).context("reserved")?;
                }
                (
                    SubstreamKindDsi::Obj {
                        contains_bed_objects,
                        contains_dynamic_objects,
                        contains_isf_objects,
                    },
                    false,
                ) => {
                    w.write_bit(false).context("b_ajoc")?;
                    w.write_bit(*contains_bed_objects)
                        .context("b_substream_contains_bed_objects")?;
                    w.write_bit(*contains_dynamic_objects)
                        .context("b_substream_contains_dynamic_objects")?;
                    w.write_bit(*contains_isf_objects)
                        .context("b_substream_contains_ISF_objects")?;
                    w.write_bit(false).context("reserved")?;
                }
                _ => bail!("substream kind does not match b_channel_coded"),
            }
        }

        write_content_type_dsi(&group.content_type, w)?;
        Ok(())
    }
}

impl PresentationDsi {
    fn presentation_version(&self) -> u8 {
        match self {
            Self::V1(_) => 1,
            Self::Other(version) => *version,
        }
    }
}

impl ToBitStream for PresentationDsi {
    type Error = Error;

    fn to_writer<W: BitWrite + ?Sized>(&self, w: &mut W) -> Result<(), Self::Error> {
        match self {
            Self::V1(p) => p.to_writer(w),
            Self::Other(_) => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Ac4BitrateDsi {
    bit_rate_mode: u8,
    bit_rate: u32,
    bit_rate_precision: u32,
}
// bitrate is not in toc, so set the default to unknown
impl Ac4BitrateDsi {
    pub(crate) const UNKNOWN: Self = Self {
        bit_rate_mode: 0,
        bit_rate: 0,
        bit_rate_precision: 0xFFFF_FFFF,
    };
}

impl ToBitStream for Ac4BitrateDsi {
    type Error = Error;

    fn to_writer<W: bitstream_io::BitWrite + ?Sized>(&self, w: &mut W) -> Result<(), Self::Error>
    where
        Self: Sized,
    {
        w.write::<2, u8>(self.bit_rate_mode)
            .context("bit_rate_mode")?;
        w.write::<32, u32>(self.bit_rate).context("bit_rate")?;
        w.write::<32, u32>(self.bit_rate_precision)
            .context("bit_rate_precision")?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(crate) enum PresentationDsi {
    V1(Ac4PresentationV1Dsi),
    /// A `presentation_version` without a DSI body (ETSI TS 103 190-2, E.6.1
    /// leaves `presentation_bytes` at 0); `skip_area` covers the whole `pres_bytes`.
    Other(u8),
}

#[derive(Debug, Clone)]
pub struct Dac4 {
    pub bitstream_version: u8,
    pub fs_index: u8,
    pub frame_rate_index: u8,
    pub n_presentations: Vec<PresentationDsi>,
    pub b_program_id: bool,
    pub b_program_uuid_present: bool,
    pub short_program_id: u16,
    pub program_uuid: [u8; 16],
    pub bitrate: Ac4BitrateDsi,
}

impl Dac4 {
    /// Base sampling frequency of the track (ETSI TS 103 190-2, table E.3),
    /// as indicated by `ac4_toc/fs_index`: 44.1 kHz or 48 kHz.
    pub(crate) fn base_sample_rate(&self) -> u16 {
        if self.fs_index == 0 { 44100 } else { 48000 }
    }

    pub(crate) fn from_toc(
        toc: &Ac4Toc,
        de_indicator: &[Option<bool>],
        immersive_audio_indicator: &[Option<bool>],
    ) -> Result<Self, Error> {
        let presentations = toc
            .presentations
            .iter()
            .enumerate()
            .map(|(index, presentation)| {
                PresentationDsi::from_toc(
                    presentation,
                    &toc.groups,
                    de_indicator.get(index).copied().flatten(),
                    immersive_audio_indicator.get(index).copied().flatten(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            bitstream_version: toc.bitstream_version,
            fs_index: toc.fs_index,
            frame_rate_index: toc.frame_rate_index,
            n_presentations: presentations,
            b_program_id: toc.b_program_id,
            b_program_uuid_present: toc.b_program_uuid_present,
            short_program_id: toc.short_program_id,
            program_uuid: toc.program_uuid,
            bitrate: Ac4BitrateDsi {
                // E.7 (ETSI TS 103 190-2) bit_rate_mode; wait_frames only exists
                // with b_wait_frames, otherwise the mode stays "not specified".
                bit_rate_mode: if toc.b_wait_frames {
                    match toc.wait_frames {
                        0 => 1,
                        1..=6 => 2,
                        _ => 3,
                    }
                } else {
                    0
                },
                ..Ac4BitrateDsi::UNKNOWN
            },
        })
    }

    fn write_dsi<W: BitWrite + ?Sized>(&self, w: &mut W) -> Result<(), Error> {
        w.write::<3, u8>(1).context("ac4_dsi_version")?;
        w.write::<7, u8>(self.bitstream_version)
            .context("bitstream_version")?;
        w.write::<1, u8>(self.fs_index).context("fs_index")?;
        w.write::<4, u8>(self.frame_rate_index)
            .context("frame_rate_index")?;
        let n_presentations = u16::try_from(self.n_presentations.len())
            .ok()
            .filter(|n_presentations| *n_presentations < 0x200)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "{} presentations do not fit in 9 bits",
                    self.n_presentations.len()
                )
            })?;
        w.write::<9, u16>(n_presentations)
            .context("n_presentations")?;
        if self.bitstream_version > 1 {
            w.write_bit(self.b_program_id).context("b_program_id")?;
            if self.b_program_id {
                w.write::<16, u16>(self.short_program_id)
                    .context("short_program_id")?;
                w.write_bit(self.b_program_uuid_present).context("b_uuid")?;
                if self.b_program_uuid_present {
                    for b in self.program_uuid {
                        w.write::<8, u8>(b).context("program_uuid")?;
                    }
                }
            }
        }
        self.bitrate.to_writer(w).context("ac4_bitrate_dsi")?;
        w.byte_align().context("byte_align")?;
        for presentation in &self.n_presentations {
            // Serialize first: pres_bytes counts the bytes that follow it
            // (ETSI TS 103 190-2, E.6.1).
            let mut payload = Vec::new();
            {
                let mut bw = bitstream_io::BitWriter::endian(&mut payload, bitstream_io::BigEndian);
                presentation
                    .to_writer(&mut bw)
                    .context("presentation_bytes")?;
                bw.byte_align().context("presentation byte_align")?;
            }

            // `pres_bytes == 255` escapes to the 16 bit add_pres_bytes, so 255
            // can never be written directly (ETSI TS 103 190-2, E.6.1).
            let (pres_bytes, add_pres_bytes) = if payload.len() >= 0xff {
                let extra = payload.len() - 0xff;
                let extra = u16::try_from(extra).map_err(|_| {
                    anyhow::anyhow!(
                        "presentation DSI of {} bytes does not fit in pres_bytes",
                        payload.len()
                    )
                })?;
                (0xffu8, Some(extra))
            } else {
                (payload.len() as u8, None)
            };

            w.write::<8, u8>(presentation.presentation_version())
                .context("presentation_version")?;
            w.write::<8, u8>(pres_bytes).context("pres_bytes")?;
            if let Some(add_pres_bytes) = add_pres_bytes {
                w.write::<16, u16>(add_pres_bytes)
                    .context("add_pres_bytes")?;
            }
            w.write_bytes(&payload).context("presentation_bytes")?;
        }
        Ok(())
    }
}

impl ToBitStream for Dac4 {
    type Error = Error;

    fn to_writer<W: BitWrite + ?Sized>(&self, w: &mut W) -> Result<(), Self::Error>
    where
        Self: Sized,
    {
        // Write body first because the size field depends on the DSI length
        let mut body = Vec::with_capacity(12);
        {
            let mut bw = bitstream_io::BitWriter::endian(&mut body, bitstream_io::BigEndian);
            self.write_dsi(&mut bw)?;
            bw.byte_align().context("byte_align")?;
        }

        w.write_from::<u32>(8 + body.len() as u32).context("size")?;
        w.write_bytes(b"dac4").context("type")?;
        w.write_bytes(&body).context("bits")?;
        Ok(())
    }
}
