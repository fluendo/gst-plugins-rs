// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! Minimal codec backend abstraction.
//!
//! The generic signer/verifier own the authentication sequence, crypto, C2PA
//! and bus message handling. A backend only knows how to rewrite the codec
//! configuration and how to splice/parse the authentication extension in an
//! access unit. Only the USAC backend is present in this MVP.

pub(crate) mod usac;

use crate::codec::usac::auth::{AuthExtConfig, AuthExtension};

/// Returns `codec_data` from the first structure that carries it.
pub(crate) fn codec_data(caps: &gst::Caps) -> Option<Vec<u8>> {
    caps.iter().find_map(|structure| {
        structure
            .get::<&gst::Buffer>("codec_data")
            .ok()
            .and_then(|buffer| buffer.map_readable().ok().map(|map| map.to_vec()))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CodecError(pub(crate) String);

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CodecError {}

impl From<String> for CodecError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for CodecError {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

/// One authentication extension fragment parsed from an access unit.
pub(crate) struct ParsedAuthFragment {
    pub(crate) payload: Vec<u8>,
    pub(crate) payload_bit_start: usize,
    pub(crate) payload_bit_len: usize,
    pub(crate) start: bool,
    pub(crate) stop: bool,
}

/// An authentication extension parsed from one access unit.
pub(crate) struct ParsedAuthExtension {
    pub(crate) extension: AuthExtension,
    /// Absolute bit ranges of `authExtSig()` payloads in the AU.
    pub(crate) sig_bit_ranges: Vec<(usize, usize)>,
    /// Absolute bit ranges of `authUUID()` payloads in the AU.
    pub(crate) uuid_bit_ranges: Vec<(usize, usize)>,
}

pub(crate) trait CodecBackend: Send + Sync {
    /// Validates that `caps` describe an input this backend understands.
    fn validate_caps(&self, caps: &gst::Caps) -> Result<(), CodecError>;

    /// Inserts the authentication extension configuration into `codec_data`
    /// and returns the rewritten configuration bytes.
    fn prepare_config(
        &self,
        codec_data: &[u8],
        config: &AuthExtConfig,
        payload_frag: bool,
    ) -> Result<Vec<u8>, CodecError>;

    /// Splices a serialized `authExtension()` payload into an access unit.
    fn insert_auth_extension(&self, au: &[u8], payload: &[u8]) -> Result<Vec<u8>, CodecError>;

    /// Splices a fragment of `authExtension()` into an access unit.
    fn insert_auth_fragment(
        &self,
        au: &[u8],
        payload: &[u8],
        start: bool,
        stop: bool,
    ) -> Result<Vec<u8>, CodecError>;

    /// Extracts the first authentication extension from an access unit.
    fn parse_auth_extension(&self, au: &[u8]) -> Result<Option<ParsedAuthExtension>, CodecError>;

    /// Extracts one fragment of the authentication extension from an AU.
    fn parse_auth_fragment(&self, au: &[u8]) -> Result<Option<ParsedAuthFragment>, CodecError>;

    /// Parses a reassembled `authExtension()` payload.
    fn parse_auth_payload(&self, payload: &[u8]) -> Result<AuthExtension, CodecError>;

    /// Returns whether the AU starts an IPF, given the first configured
    /// decoder element type.
    fn is_ipf(&self, au: &[u8], first_ext_type: Option<u64>) -> Result<bool, CodecError>;

    /// Returns the serialized configuration binding payload used by C2PA.
    fn config_binding_payload(&self, extension: &AuthExtension) -> Result<Vec<u8>, CodecError>;

    /// Copies the access unit and zeroes the excluded authentication bits
    /// before appending it to `gad_bytes`.
    fn hash_access_unit(
        &self,
        au: &[u8],
        parsed: &ParsedAuthExtension,
    ) -> Result<Vec<u8>, CodecError>;

    /// Returns the raw UUID bytes to append at the end of the hash input.
    fn auth_uuid(&self, parsed: &ParsedAuthExtension) -> Option<[u8; 16]>;
}

/// Selects the backend for the given caps. Only USAC is implemented.
pub(crate) fn backend_for_caps(caps: &gst::Caps) -> Option<Box<dyn CodecBackend>> {
    let backend = usac::UsacCodec;
    backend
        .validate_caps(caps)
        .ok()
        .map(|()| Box::new(backend) as Box<dyn CodecBackend>)
}
