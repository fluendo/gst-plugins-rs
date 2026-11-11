// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! `audiomediaauthsigner`: signs raw MPEG-D USAC access units.

use std::collections::VecDeque;
use std::sync::{Arc, LazyLock, Mutex};

use gst::glib;
use gst::prelude::*;
use gst::subclass::prelude::*;
use gst_base::prelude::*;
use gst_base::subclass::base_transform::GenerateOutputSuccess;
use gst_base::subclass::prelude::*;
use rsa::RsaPrivateKey;
use rsa::traits::PublicKeyParts;

use crate::c2pa;
use crate::codec::usac::auth::{
    AuthElement, AuthElementEntry, AuthExtension, complete_signature, segment_signature,
};
use crate::codec::usac::sequence::{TimestampBuilder, full_uuid_element};
use crate::codec::{self, CodecBackend, ParsedAuthExtension};
use crate::common::time::system_time_parts;
use crate::common::{HashMethod, TimestampType, parse_uuid, uuid_to_string};
use crate::crypto;

static CAT: LazyLock<gst::DebugCategory> = LazyLock::new(|| {
    gst::DebugCategory::new(
        "audiomediaauth",
        gst::DebugColorFlags::empty(),
        Some("Audio media authenticity"),
    )
});

const DEFAULT_HASH_METHOD: HashMethod = HashMethod::Sha256;
const DEFAULT_AUTH_SEQUENCE_LENGTH: u32 = 30;
const DEFAULT_SEQUENCE_MODE: SequenceMode = SequenceMode::Ipf;
const DEFAULT_AUTH_ID: u32 = 0;
const DEFAULT_AUTH_KEY_ID: u32 = 0;
const DEFAULT_AU_COUNTER: bool = true;
const DEFAULT_TIMESTAMP_TYPE: TimestampType = TimestampType::None;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[repr(u32)]
#[enum_type(name = "GstAudioMediaauthSequenceMode")]
enum SequenceMode {
    #[enum_value(name = "Fixed length", nick = "fixed-length")]
    FixedLength,
    #[enum_value(name = "IPF aligned", nick = "ipf")]
    #[default]
    Ipf,
}

#[derive(Clone)]
struct Settings {
    hash_method: HashMethod,
    sequence_mode: SequenceMode,
    auth_sequence_length: u32,
    auth_id: u32,
    auth_key_id: u32,
    au_counter: bool,
    timestamp_type: TimestampType,
    content_uuid: Option<String>,
    private_key_path: Option<String>,
    public_key_uri: Option<String>,
    enable_c2pa: bool,
    c2pa_manifest_json: Option<String>,
    c2pa_manifest_uri_template: String,
    c2pa_manifest_path: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            hash_method: DEFAULT_HASH_METHOD,
            sequence_mode: DEFAULT_SEQUENCE_MODE,
            auth_sequence_length: DEFAULT_AUTH_SEQUENCE_LENGTH,
            auth_id: DEFAULT_AUTH_ID,
            auth_key_id: DEFAULT_AUTH_KEY_ID,
            au_counter: DEFAULT_AU_COUNTER,
            timestamp_type: DEFAULT_TIMESTAMP_TYPE,
            content_uuid: None,
            private_key_path: None,
            public_key_uri: None,
            enable_c2pa: false,
            c2pa_manifest_json: None,
            c2pa_manifest_uri_template: c2pa::DEFAULT_MANIFEST_URI_TEMPLATE.to_string(),
            c2pa_manifest_path: None,
        }
    }
}

struct PendingAu {
    input: gst::Buffer,
    au: Vec<u8>,
    entries: Vec<AuthElementEntry>,
}

type FragmentPlacements = Vec<(usize, usize, usize)>;
type SplicedFragments = (Vec<Vec<u8>>, FragmentPlacements);

struct SequenceState {
    /// Concatenated `gad_bytes` for the open fixed-length sequence.
    gad: Vec<u8>,
    counter: u64,
    frame_count: u32,
    timestamp: TimestampBuilder,
    uuid: Option<[u8; 16]>,
    pending: Option<PendingAu>,
    /// AUs buffered for an IPF-aligned fragmented sequence.
    buffered: Vec<PendingAu>,
}

fn new_sequence_state(settings: &Settings, uuid: Option<[u8; 16]>) -> SequenceState {
    // numAuthExtMinus1 is escapedValue(4,4,4), so one fragmented
    // authExtension() can carry at most 46 elements. IPF mode keeps only
    // config/UUID/signature; per-AU entries stay in fixed-length mode.
    let timestamp_type = if settings.sequence_mode == SequenceMode::Ipf {
        TimestampType::None
    } else {
        settings.timestamp_type
    };
    SequenceState {
        gad: Vec::new(),
        counter: 0,
        frame_count: 0,
        timestamp: TimestampBuilder::new(timestamp_type, settings.auth_id as u8),
        uuid,
        pending: None,
        buffered: Vec::new(),
    }
}

/// Splits `len` payload bytes across `count` AUs. The first AU always carries
/// the start and the last AU carries the stop; middle AUs may be empty when
/// the payload is smaller than the sequence.
fn fragment_slices(len: usize, count: usize) -> Result<Vec<(usize, usize)>, String> {
    if len == 0 || count == 0 {
        return Err("cannot fragment an empty authentication payload".to_string());
    }
    if count == 1 {
        return Ok(vec![(0, len)]);
    }
    if len < 2 {
        return Err("authentication payload is too small to span the sequence".to_string());
    }

    let mut slices = vec![(0usize, 0usize); count];
    if len >= count {
        for (index, slice) in slices.iter_mut().enumerate() {
            *slice = (index * len / count, (index + 1) * len / count);
        }
        return Ok(slices);
    }

    slices[0] = (0, 1);
    slices[count - 1] = (len - 1, len);
    for offset in 0..(len - 2) {
        let index = 1 + offset;
        if index < count - 1 {
            slices[index] = (1 + offset, 2 + offset);
        }
    }
    Ok(slices)
}

/// Maps bit ranges relative to the reassembled auth payload to absolute AU
/// bit positions.
fn map_fragment_ranges(
    placements: &[(usize, usize, usize)],
    ranges: &[(usize, usize)],
) -> Vec<Vec<(usize, usize)>> {
    let mut per_au = vec![Vec::new(); placements.len()];
    for &(start, len) in ranges {
        let end = start + len;
        for (index, &(bit_start, bit_len, byte_offset)) in placements.iter().enumerate() {
            if bit_len == 0 {
                continue;
            }
            let fragment_start = byte_offset * 8;
            let fragment_end = fragment_start + bit_len;
            let overlap_start = start.max(fragment_start);
            let overlap_end = end.min(fragment_end);
            if overlap_start < overlap_end {
                per_au[index].push((
                    bit_start + (overlap_start - fragment_start),
                    overlap_end - overlap_start,
                ));
            }
        }
    }
    per_au
}

#[derive(Default)]
struct State {
    private_key: Option<RsaPrivateKey>,
    private_key_pem: Option<Vec<u8>>,
    cert_chain_pem: Option<Vec<u8>>,
    rsa_mode: bool,
    uuid: Option<[u8; 16]>,
    auth_config: Option<crate::codec::usac::auth::AuthExtConfig>,
    first_ext_type: Option<u64>,
    backend: Option<Arc<dyn CodecBackend>>,
    sequence: Option<SequenceState>,
    output_queue: VecDeque<gst::Buffer>,
    c2pa_manifest_uri: Option<String>,
}

#[derive(Default)]
pub struct AudioMediaauthSigner {
    settings: Mutex<Settings>,
    state: Mutex<State>,
}

#[glib::object_subclass]
impl ObjectSubclass for AudioMediaauthSigner {
    const NAME: &'static str = "GstAudioMediaauthSigner";
    type Type = super::AudioMediaauthSigner;
    type ParentType = gst_base::BaseTransform;
}

impl ObjectImpl for AudioMediaauthSigner {
    fn properties() -> &'static [glib::ParamSpec] {
        static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
            vec![
                glib::ParamSpecEnum::builder::<HashMethod>("hash-method")
                    .nick("Hash method")
                    .blurb("Hash algorithm used for the authentication signature")
                    .default_value(DEFAULT_HASH_METHOD)
                    .readwrite()
                    .build(),
                glib::ParamSpecEnum::builder::<SequenceMode>("sequence-mode")
                    .nick("Sequence mode")
                    .blurb("Sequence boundary mode: IPF-aligned or a fixed number of access units")
                    .default_value(DEFAULT_SEQUENCE_MODE)
                    .readwrite()
                    .build(),
                glib::ParamSpecUInt::builder("auth-sequence-length")
                    .nick("Authentication sequence length")
                    .blurb("Number of access units per sequence in fixed-length mode")
                    .minimum(1)
                    .default_value(DEFAULT_AUTH_SEQUENCE_LENGTH)
                    .readwrite()
                    .build(),
                glib::ParamSpecUInt::builder("auth-id")
                    .nick("Authentication ID")
                    .blurb("Authentication ID (authID)")
                    .minimum(0)
                    .maximum(255)
                    .default_value(DEFAULT_AUTH_ID)
                    .readwrite()
                    .build(),
                glib::ParamSpecUInt::builder("auth-key-id")
                    .nick("Authentication key ID")
                    .blurb("Authentication key ID (authKeyID)")
                    .minimum(0)
                    .maximum(517)
                    .default_value(DEFAULT_AUTH_KEY_ID)
                    .readwrite()
                    .build(),
                glib::ParamSpecBoolean::builder("au-counter")
                    .nick("AU counter")
                    .blurb("Insert authSequenceAUCounter() into every access unit in fixed-length mode")
                    .default_value(DEFAULT_AU_COUNTER)
                    .readwrite()
                    .build(),
                glib::ParamSpecEnum::builder::<TimestampType>("timestamp-type")
                    .nick("Timestamp type")
                    .blurb("Timestamp signalling inserted into the authentication extension in fixed-length mode")
                    .default_value(DEFAULT_TIMESTAMP_TYPE)
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("content-uuid")
                    .nick("Content UUID")
                    .blurb(
                        "RFC 9562 UUID of the related stream in canonical hyphenated form; \
                         empty disables authUUID",
                    )
                    .readwrite()
                    .mutable_ready()
                    .build(),
                glib::ParamSpecString::builder("private-key-path")
                    .nick("Private key path")
                    .blurb(
                        "Path to the PEM RSA private key (PKCS#8 or PKCS#1); empty selects \
                         digest-only mode",
                    )
                    .readwrite()
                    .mutable_ready()
                    .build(),
                glib::ParamSpecString::builder("public-key-uri")
                    .nick("Public key URI")
                    .blurb(
                        "URI of the public key or certificate; with enable-c2pa it is the \
                         certificate chain used to sign the C2PA manifest",
                    )
                    .readwrite()
                    .mutable_ready()
                    .build(),
                glib::ParamSpecBoolean::builder("enable-c2pa")
                    .nick("Enable C2PA")
                    .blurb(
                        "Generate a C2PA sidecar manifest bound to the authentication \
                         configuration",
                    )
                    .default_value(false)
                    .readwrite()
                    .mutable_ready()
                    .build(),
                glib::ParamSpecString::builder("c2pa-manifest-json")
                    .nick("C2PA manifest JSON")
                    .blurb(
                        "Default C2PA manifest definition used when no request-c2pa-manifest \
                         signal handler is connected",
                    )
                    .readwrite()
                    .mutable_ready()
                    .build(),
                glib::ParamSpecString::builder("c2pa-manifest-uri-template")
                    .nick("C2PA manifest URI template")
                    .blurb(
                        "URI template for the C2PA sidecar; {uuid} is replaced with the \
                         content UUID",
                    )
                    .default_value(c2pa::DEFAULT_MANIFEST_URI_TEMPLATE)
                    .readwrite()
                    .mutable_ready()
                    .build(),
                glib::ParamSpecString::builder("c2pa-manifest-path")
                    .nick("C2PA manifest staging path")
                    .blurb(
                        "Local path where the generated JUMBF is staged; empty derives it \
                         from a file:// URI or the temporary directory",
                    )
                    .readwrite()
                    .mutable_ready()
                    .build(),
            ]
        });

        PROPERTIES.as_ref()
    }

    fn signals() -> &'static [glib::subclass::Signal] {
        static SIGNALS: LazyLock<Vec<glib::subclass::Signal>> = LazyLock::new(|| {
            vec![
                glib::subclass::Signal::builder("request-c2pa-manifest")
                    .param_types([String::static_type(), String::static_type()])
                    .return_type::<Option<glib::Bytes>>()
                    .build(),
            ]
        });

        SIGNALS.as_ref()
    }

    fn set_property(&self, _id: usize, value: &glib::Value, pspec: &glib::ParamSpec) {
        let mut settings = self.settings.lock().unwrap();
        match pspec.name() {
            "hash-method" => {
                settings.hash_method = value.get().expect("type checked upstream");
            }
            "sequence-mode" => {
                settings.sequence_mode = value.get().expect("type checked upstream");
            }
            "auth-sequence-length" => {
                settings.auth_sequence_length = value.get().expect("type checked upstream");
            }
            "auth-id" => {
                settings.auth_id = value.get().expect("type checked upstream");
            }
            "auth-key-id" => {
                settings.auth_key_id = value.get().expect("type checked upstream");
            }
            "au-counter" => {
                settings.au_counter = value.get().expect("type checked upstream");
            }
            "timestamp-type" => {
                settings.timestamp_type = value.get().expect("type checked upstream");
            }
            "content-uuid" => {
                settings.content_uuid = value.get::<Option<String>>().ok().flatten();
            }
            "private-key-path" => {
                settings.private_key_path = value.get::<Option<String>>().ok().flatten();
            }
            "public-key-uri" => {
                settings.public_key_uri = value.get::<Option<String>>().ok().flatten();
            }
            "enable-c2pa" => {
                settings.enable_c2pa = value.get().expect("type checked upstream");
            }
            "c2pa-manifest-json" => {
                settings.c2pa_manifest_json = value.get::<Option<String>>().ok().flatten();
            }
            "c2pa-manifest-uri-template" => {
                settings.c2pa_manifest_uri_template = value
                    .get::<Option<String>>()
                    .ok()
                    .flatten()
                    .filter(|template| !template.is_empty())
                    .unwrap_or_else(|| c2pa::DEFAULT_MANIFEST_URI_TEMPLATE.to_string());
            }
            "c2pa-manifest-path" => {
                settings.c2pa_manifest_path = value.get::<Option<String>>().ok().flatten();
            }
            _ => unimplemented!(),
        }
    }

    fn property(&self, _id: usize, pspec: &glib::ParamSpec) -> glib::Value {
        let settings = self.settings.lock().unwrap();
        match pspec.name() {
            "hash-method" => settings.hash_method.to_value(),
            "sequence-mode" => settings.sequence_mode.to_value(),
            "auth-sequence-length" => settings.auth_sequence_length.to_value(),
            "auth-id" => settings.auth_id.to_value(),
            "auth-key-id" => settings.auth_key_id.to_value(),
            "au-counter" => settings.au_counter.to_value(),
            "timestamp-type" => settings.timestamp_type.to_value(),
            "content-uuid" => settings.content_uuid.to_value(),
            "private-key-path" => settings.private_key_path.to_value(),
            "public-key-uri" => settings.public_key_uri.to_value(),
            "enable-c2pa" => settings.enable_c2pa.to_value(),
            "c2pa-manifest-json" => settings.c2pa_manifest_json.to_value(),
            "c2pa-manifest-uri-template" => settings.c2pa_manifest_uri_template.to_value(),
            "c2pa-manifest-path" => settings.c2pa_manifest_path.to_value(),
            _ => unimplemented!(),
        }
    }
}

impl GstObjectImpl for AudioMediaauthSigner {}

impl ElementImpl for AudioMediaauthSigner {
    fn metadata() -> Option<&'static gst::subclass::ElementMetadata> {
        static ELEMENT_METADATA: LazyLock<gst::subclass::ElementMetadata> = LazyLock::new(|| {
            gst::subclass::ElementMetadata::new(
                "USAC Media Authenticity Signer",
                "Filter/Audio",
                "Signs raw MPEG-D USAC / xHE-AAC access units with media authenticity",
                "Diego Nieto <dnieto@fluendo.com>",
            )
        });

        Some(&*ELEMENT_METADATA)
    }

    fn pad_templates() -> &'static [gst::PadTemplate] {
        static PAD_TEMPLATES: LazyLock<Vec<gst::PadTemplate>> = LazyLock::new(|| {
            let caps = gst::Caps::builder("audio/mpeg")
                .field("mpegversion", 4i32)
                .field("stream-format", "raw")
                .field("framed", true)
                .build();
            vec![
                gst::PadTemplate::new(
                    "sink",
                    gst::PadDirection::Sink,
                    gst::PadPresence::Always,
                    &caps,
                )
                .unwrap(),
                gst::PadTemplate::new(
                    "src",
                    gst::PadDirection::Src,
                    gst::PadPresence::Always,
                    &caps,
                )
                .unwrap(),
            ]
        });

        PAD_TEMPLATES.as_ref()
    }
}

impl AudioMediaauthSigner {
    fn c2pa_hash_alg(&self, method: HashMethod) -> gst_c2pa_core::HashAlg {
        match method {
            HashMethod::Sha256 => gst_c2pa_core::HashAlg::Sha256,
            HashMethod::Sha384 => gst_c2pa_core::HashAlg::Sha384,
            HashMethod::Sha512 => gst_c2pa_core::HashAlg::Sha512,
            HashMethod::Sha1 | HashMethod::Sha224 => {
                gst::warning!(
                    CAT,
                    imp = self,
                    "C2PA does not support {method:?} for c2pa.hash.data; using SHA-256"
                );
                gst_c2pa_core::HashAlg::Sha256
            }
        }
    }

    fn post_c2pa_manifest_result(&self, status: &str, uri: &str, path: &str, details: &str) {
        let structure = gst::Structure::builder("c2pa-manifest-result")
            .field("generation-status", status)
            .field("manifest-uri", uri)
            .field("manifest-path", path)
            .field("details", details)
            .build();
        let _ = self
            .obj()
            .post_message(gst::message::Element::new(structure));
    }

    fn generate_c2pa_manifest(
        &self,
        settings: &Settings,
        state: &mut State,
        config: &crate::codec::usac::auth::AuthExtConfig,
    ) -> Result<(), gst::ErrorMessage> {
        let Some(uri) = state.c2pa_manifest_uri.clone() else {
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["C2PA enabled but no manifest URI was resolved"]
            ));
        };
        let Some(uuid) = state.uuid else {
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["C2PA requires content-uuid"]
            ));
        };
        let uuid_str = uuid_to_string(&uuid);

        let manifest_json = self
            .obj()
            .emit_by_name::<Option<glib::Bytes>>("request-c2pa-manifest", &[&"audio", &uuid_str])
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| bytes.to_vec())
            .or_else(|| {
                settings
                    .c2pa_manifest_json
                    .as_ref()
                    .map(|json| json.as_bytes().to_vec())
            });

        let Some(private_key) = state.private_key_pem.clone() else {
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["C2PA requires a private key"]
            ));
        };
        let Some(cert_chain) = state.cert_chain_pem.clone() else {
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["C2PA requires a certificate chain (public-key-uri)"]
            ));
        };

        let binding_payload = AuthExtension::new(vec![AuthElementEntry {
            sequence: false,
            element: AuthElement::Config(config.clone()),
            payload_bit_start: 0,
            payload_bit_len: 0,
        }])
        .to_bytes()
        .map_err(|err| {
            self.post_c2pa_manifest_result("error", &uri, "", &format!("binding payload: {err}"));
            gst::error_msg!(
                gst::CoreError::Failed,
                ["failed to serialize config: {err}"]
            )
        })?;

        let Some(exclusion) = gst_c2pa_core::find_byte_range(&binding_payload, uri.as_bytes())
        else {
            self.post_c2pa_manifest_result(
                "error",
                &uri,
                "",
                "authSourceURI not found in the configuration binding payload",
            );
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["authSourceURI not found in the configuration binding payload"]
            ));
        };

        let binding = gst_c2pa_core::DataHashBinding {
            init_structure: binding_payload,
            exclusions: vec![exclusion],
            uri: uri.clone(),
            manifest_json,
            hash_alg: self.c2pa_hash_alg(settings.hash_method),
        };
        let signer = gst_c2pa_core::SignerConfig::new(private_key, cert_chain);

        let jumbf = match gst_c2pa_core::generate_manifest_jumbf(&binding, &signer) {
            Ok(jumbf) => jumbf,
            Err(err) => {
                self.post_c2pa_manifest_result(
                    "error",
                    &uri,
                    "",
                    &format!("failed to generate C2PA manifest: {err:#}"),
                );
                return Err(gst::error_msg!(
                    gst::CoreError::Failed,
                    ["failed to generate C2PA manifest: {err:#}"]
                ));
            }
        };

        let path = c2pa::manifest_path(&uri, settings.c2pa_manifest_path.as_deref(), &uuid_str);
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            self.post_c2pa_manifest_result(
                "error",
                &uri,
                "",
                &format!("failed to create manifest directory: {err}"),
            );
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["failed to create manifest directory: {err}"]
            ));
        }
        if let Err(err) = std::fs::write(&path, &jumbf) {
            self.post_c2pa_manifest_result(
                "error",
                &uri,
                "",
                &format!("failed to stage manifest: {err}"),
            );
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["failed to stage manifest: {err}"]
            ));
        }

        gst::info!(
            CAT,
            imp = self,
            "staged C2PA manifest ({} bytes) at {} for {uri}",
            jumbf.len(),
            path.display()
        );
        self.post_c2pa_manifest_result(
            "ok",
            &uri,
            &path.to_string_lossy(),
            "c2pa.hash.data bound to the USAC authentication configuration",
        );

        Ok(())
    }

    fn make_output_buffer(
        &self,
        input: &gst::Buffer,
        data: Vec<u8>,
    ) -> Result<gst::Buffer, gst::FlowError> {
        let mut output = gst::Buffer::from_slice(data);
        {
            let output_ref = output.get_mut().ok_or_else(|| {
                gst::error!(CAT, imp = self, "failed to make output buffer writable");
                gst::FlowError::Error
            })?;
            if let Err(err) = input.copy_into(output_ref, gst::BufferCopyFlags::META, ..) {
                gst::debug!(CAT, imp = self, "failed to copy buffer metadata: {err}");
            }
            output_ref.set_pts(input.pts());
            output_ref.set_dts(input.dts());
            output_ref.set_duration(input.duration());
            output_ref.set_offset(input.offset());
            output_ref.set_flags(input.flags());
        }
        Ok(output)
    }

    fn build_entries(
        &self,
        settings: &Settings,
        auth_config: Option<&crate::codec::usac::auth::AuthExtConfig>,
        uuid: Option<[u8; 16]>,
        sequence: &mut SequenceState,
        first: bool,
    ) -> Result<Vec<AuthElementEntry>, gst::FlowError> {
        let mut entries = Vec::new();

        if first {
            let Some(config) = auth_config else {
                gst::error!(CAT, imp = self, "authentication configuration is not ready");
                return Err(gst::FlowError::NotNegotiated);
            };
            entries.push(AuthElementEntry {
                sequence: false,
                element: AuthElement::Config(config.clone()),
                payload_bit_start: 0,
                payload_bit_len: 0,
            });
        }

        let (seconds, nanos) = system_time_parts();
        if let Some(timestamp) = sequence.timestamp.build(first, seconds, nanos) {
            entries.push(AuthElementEntry {
                sequence: false,
                element: AuthElement::Time(timestamp),
                payload_bit_start: 0,
                payload_bit_len: 0,
            });
        }

        if first && let Some(uuid) = uuid {
            entries.push(AuthElementEntry {
                sequence: false,
                element: AuthElement::Uuid(full_uuid_element(uuid)),
                payload_bit_start: 0,
                payload_bit_len: 0,
            });
        }

        if settings.au_counter && settings.sequence_mode == SequenceMode::FixedLength {
            entries.push(AuthElementEntry {
                sequence: false,
                element: AuthElement::AuCounter(crate::codec::usac::auth::AuthSequenceAUCounter {
                    auth_id: settings.auth_id as u8,
                    counter: sequence.counter,
                }),
                payload_bit_start: 0,
                payload_bit_len: 0,
            });
        }

        Ok(entries)
    }

    fn flush_pending(&self, state: &mut State, pending: PendingAu) -> Result<(), gst::FlowError> {
        let Some(backend) = state.backend.clone() else {
            gst::error!(CAT, imp = self, "codec backend is not negotiated");
            return Err(gst::FlowError::NotNegotiated);
        };
        let Some(sequence) = state.sequence.as_mut() else {
            gst::error!(CAT, imp = self, "no open authentication sequence");
            return Err(gst::FlowError::Error);
        };

        let payload = AuthExtension::new(pending.entries)
            .to_bytes()
            .map_err(|err| {
                gst::error!(CAT, imp = self, "failed to serialize auth extension: {err}");
                gst::FlowError::Error
            })?;
        let spliced = backend
            .insert_auth_extension(&pending.au, &payload)
            .map_err(|err| {
                gst::error!(CAT, imp = self, "failed to splice auth extension: {err}");
                gst::FlowError::Error
            })?;
        let parsed = backend
            .parse_auth_extension(&spliced)
            .map_err(|err| {
                gst::error!(CAT, imp = self, "failed to parse spliced AU: {err}");
                gst::FlowError::Error
            })?
            .ok_or_else(|| {
                gst::error!(CAT, imp = self, "spliced AU has no auth extension");
                gst::FlowError::Error
            })?;
        let hashed = backend.hash_access_unit(&spliced, &parsed).map_err(|err| {
            gst::error!(CAT, imp = self, "failed to prepare hash input: {err}");
            gst::FlowError::Error
        })?;
        sequence.gad.extend_from_slice(&hashed);

        let output = self.make_output_buffer(&pending.input, spliced)?;
        state.output_queue.push_back(output);
        Ok(())
    }

    fn finalize_sequence(
        &self,
        state: &mut State,
        mut sequence: SequenceState,
        pending: PendingAu,
    ) -> Result<(), gst::FlowError> {
        let Some(backend) = state.backend.clone() else {
            gst::error!(CAT, imp = self, "codec backend is not negotiated");
            return Err(gst::FlowError::NotNegotiated);
        };
        let settings = self.settings.lock().unwrap().clone();

        let digest_size = settings.hash_method.digest_size();
        let signature_size = if state.rsa_mode {
            state
                .private_key
                .as_ref()
                .map(|key| key.size())
                .ok_or_else(|| {
                    gst::error!(CAT, imp = self, "RSA mode without a private key");
                    gst::FlowError::Error
                })?
        } else {
            digest_size
        };

        let placeholder = if state.rsa_mode {
            let zeros = vec![0u8; signature_size];
            segment_signature(settings.auth_id as u8, &zeros)
        } else {
            let zeros = vec![0u8; digest_size];
            complete_signature(settings.auth_id as u8, &zeros).map(|entry| vec![entry])
        }
        .map_err(|err| {
            gst::error!(
                CAT,
                imp = self,
                "failed to build signature placeholder: {err}"
            );
            gst::FlowError::Error
        })?;

        let mut placeholder_entries = pending.entries.clone();
        placeholder_entries.extend(placeholder);
        let placeholder_payload =
            AuthExtension::new(placeholder_entries)
                .to_bytes()
                .map_err(|err| {
                    gst::error!(
                        CAT,
                        imp = self,
                        "failed to serialize final auth extension: {err}"
                    );
                    gst::FlowError::Error
                })?;
        let placeholder_au = backend
            .insert_auth_extension(&pending.au, &placeholder_payload)
            .map_err(|err| {
                gst::error!(
                    CAT,
                    imp = self,
                    "failed to splice final auth extension: {err}"
                );
                gst::FlowError::Error
            })?;
        let parsed = backend
            .parse_auth_extension(&placeholder_au)
            .map_err(|err| {
                gst::error!(
                    CAT,
                    imp = self,
                    "failed to parse final placeholder AU: {err}"
                );
                gst::FlowError::Error
            })?
            .ok_or_else(|| {
                gst::error!(
                    CAT,
                    imp = self,
                    "final placeholder AU has no auth extension"
                );
                gst::FlowError::Error
            })?;
        let hashed = backend
            .hash_access_unit(&placeholder_au, &parsed)
            .map_err(|err| {
                gst::error!(CAT, imp = self, "failed to prepare final hash input: {err}");
                gst::FlowError::Error
            })?;
        sequence.gad.extend_from_slice(&hashed);

        let mut hash_input = sequence.gad;
        if let Some(uuid) = sequence.uuid {
            hash_input.extend_from_slice(&uuid);
        }
        let digest = crypto::digest(settings.hash_method, &hash_input);

        let signature_entries = if state.rsa_mode {
            let key = state.private_key.as_ref().unwrap();
            let signature =
                crypto::rsa_sign_digest(settings.hash_method, key, &digest).map_err(|err| {
                    gst::error!(CAT, imp = self, "RSA signing failed: {err}");
                    gst::FlowError::Error
                })?;
            segment_signature(settings.auth_id as u8, &signature)
        } else {
            complete_signature(settings.auth_id as u8, &digest).map(|entry| vec![entry])
        }
        .map_err(|err| {
            gst::error!(CAT, imp = self, "failed to build signature: {err}");
            gst::FlowError::Error
        })?;

        let mut final_entries = pending.entries;
        final_entries.extend(signature_entries);
        let final_payload = AuthExtension::new(final_entries)
            .to_bytes()
            .map_err(|err| {
                gst::error!(
                    CAT,
                    imp = self,
                    "failed to serialize signed auth extension: {err}"
                );
                gst::FlowError::Error
            })?;
        let final_au = backend
            .insert_auth_extension(&pending.au, &final_payload)
            .map_err(|err| {
                gst::error!(
                    CAT,
                    imp = self,
                    "failed to splice signed auth extension: {err}"
                );
                gst::FlowError::Error
            })?;
        let output = self.make_output_buffer(&pending.input, final_au)?;
        state.output_queue.push_back(output);

        gst::debug!(
            CAT,
            imp = self,
            "signed authentication sequence ({} AUs, {} signature bytes)",
            sequence.frame_count,
            signature_size
        );
        Ok(())
    }

    fn process_au(
        &self,
        state: &mut State,
        input: &gst::Buffer,
        au: &[u8],
    ) -> Result<(), gst::FlowError> {
        let settings = self.settings.lock().unwrap().clone();
        if settings.sequence_mode == SequenceMode::Ipf {
            return self.process_ipf_au(state, input, au);
        }

        if state.sequence.is_none() {
            state.sequence = Some(new_sequence_state(&settings, state.uuid));
        }

        if let Some(pending) = state.sequence.as_mut().unwrap().pending.take() {
            self.flush_pending(state, pending)?;
        }

        let auth_config = state.auth_config.clone();
        let uuid = state.uuid;
        let sequence = state.sequence.as_mut().unwrap();
        let first = sequence.frame_count == 0;
        let entries = self.build_entries(&settings, auth_config.as_ref(), uuid, sequence, first)?;
        sequence.counter += 1;
        sequence.frame_count += 1;
        let is_final = sequence.frame_count >= settings.auth_sequence_length;

        let pending = PendingAu {
            input: input.clone(),
            au: au.to_vec(),
            entries,
        };

        if is_final {
            let sequence = state.sequence.take().unwrap();
            self.finalize_sequence(state, sequence, pending)?;
        } else {
            state.sequence.as_mut().unwrap().pending = Some(pending);
        }

        Ok(())
    }

    fn process_ipf_au(
        &self,
        state: &mut State,
        input: &gst::Buffer,
        au: &[u8],
    ) -> Result<(), gst::FlowError> {
        let settings = self.settings.lock().unwrap().clone();
        let Some(backend) = state.backend.clone() else {
            gst::error!(CAT, imp = self, "codec backend is not negotiated");
            return Err(gst::FlowError::NotNegotiated);
        };

        let is_ipf = backend.is_ipf(au, state.first_ext_type).map_err(|err| {
            gst::error!(CAT, imp = self, "cannot detect an IPF boundary: {err}");
            gst::FlowError::Error
        })?;

        if state.sequence.is_none() {
            if !is_ipf {
                gst::error!(
                    CAT,
                    imp = self,
                    "input does not start on an IPF boundary; set sequence-mode=fixed-length to sign it anyway"
                );
                return Err(gst::FlowError::Error);
            }
            state.sequence = Some(new_sequence_state(&settings, state.uuid));
        } else if is_ipf {
            let sequence = state.sequence.take().unwrap();
            self.finalize_ipf_sequence(state, sequence)?;
            state.sequence = Some(new_sequence_state(&settings, state.uuid));
        }

        let auth_config = state.auth_config.clone();
        let uuid = state.uuid;
        let sequence = state.sequence.as_mut().unwrap();
        let first = sequence.frame_count == 0;
        let entries = self.build_entries(&settings, auth_config.as_ref(), uuid, sequence, first)?;
        sequence.counter += 1;
        sequence.frame_count += 1;
        sequence.buffered.push(PendingAu {
            input: input.clone(),
            au: au.to_vec(),
            entries,
        });
        Ok(())
    }

    fn finalize_ipf_sequence(
        &self,
        state: &mut State,
        sequence: SequenceState,
    ) -> Result<(), gst::FlowError> {
        if sequence.buffered.is_empty() {
            return Ok(());
        }
        let Some(backend) = state.backend.clone() else {
            gst::error!(CAT, imp = self, "codec backend is not negotiated");
            return Err(gst::FlowError::NotNegotiated);
        };
        let settings = self.settings.lock().unwrap().clone();

        let signature_size = if state.rsa_mode {
            state
                .private_key
                .as_ref()
                .map(|key| key.size())
                .ok_or_else(|| {
                    gst::error!(CAT, imp = self, "RSA mode without a private key");
                    gst::FlowError::Error
                })?
        } else {
            settings.hash_method.digest_size()
        };

        let placeholder_signature = if state.rsa_mode {
            let zeros = vec![0u8; signature_size];
            segment_signature(settings.auth_id as u8, &zeros)
        } else {
            let zeros = vec![0u8; signature_size];
            complete_signature(settings.auth_id as u8, &zeros).map(|entry| vec![entry])
        }
        .map_err(|err| {
            gst::error!(
                CAT,
                imp = self,
                "failed to build signature placeholder: {err}"
            );
            gst::FlowError::Error
        })?;

        let mut base_entries = Vec::new();
        for pending in &sequence.buffered {
            base_entries.extend(pending.entries.iter().cloned());
        }

        let mut placeholder_entries = base_entries.clone();
        placeholder_entries.extend(placeholder_signature);
        let placeholder_payload =
            AuthExtension::new(placeholder_entries)
                .to_bytes()
                .map_err(|err| {
                    gst::error!(
                        CAT,
                        imp = self,
                        "failed to serialize placeholder auth extension: {err}"
                    );
                    gst::FlowError::Error
                })?;

        let extension = backend
            .parse_auth_payload(&placeholder_payload)
            .map_err(|err| {
                gst::error!(
                    CAT,
                    imp = self,
                    "failed to parse placeholder auth extension: {err}"
                );
                gst::FlowError::Error
            })?;

        let (placeholder_aus, placements) =
            self.splice_fragments(&*backend, &sequence.buffered, &placeholder_payload)?;
        let mapped_sig = map_fragment_ranges(&placements, &extension.sig_bit_ranges());
        let mapped_uuid = map_fragment_ranges(&placements, &extension.uuid_bit_ranges());

        let mut gad = Vec::new();
        for (index, placeholder_au) in placeholder_aus.iter().enumerate() {
            let parsed = ParsedAuthExtension {
                extension: extension.clone(),
                sig_bit_ranges: mapped_sig[index].clone(),
                uuid_bit_ranges: mapped_uuid[index].clone(),
            };
            let hashed = backend
                .hash_access_unit(placeholder_au, &parsed)
                .map_err(|err| {
                    gst::error!(CAT, imp = self, "failed to prepare hash input: {err}");
                    gst::FlowError::Error
                })?;
            gad.extend_from_slice(&hashed);
        }

        let mut hash_input = gad;
        if let Some(uuid) = sequence.uuid {
            hash_input.extend_from_slice(&uuid);
        }
        let digest = crypto::digest(settings.hash_method, &hash_input);

        let signature_entries = if state.rsa_mode {
            let key = state.private_key.as_ref().unwrap();
            let signature =
                crypto::rsa_sign_digest(settings.hash_method, key, &digest).map_err(|err| {
                    gst::error!(CAT, imp = self, "RSA signing failed: {err}");
                    gst::FlowError::Error
                })?;
            segment_signature(settings.auth_id as u8, &signature)
        } else {
            complete_signature(settings.auth_id as u8, &digest).map(|entry| vec![entry])
        }
        .map_err(|err| {
            gst::error!(CAT, imp = self, "failed to build signature: {err}");
            gst::FlowError::Error
        })?;

        let mut final_entries = base_entries;
        final_entries.extend(signature_entries);
        let final_payload = AuthExtension::new(final_entries)
            .to_bytes()
            .map_err(|err| {
                gst::error!(
                    CAT,
                    imp = self,
                    "failed to serialize signed auth extension: {err}"
                );
                gst::FlowError::Error
            })?;
        if final_payload.len() != placeholder_payload.len() {
            gst::error!(
                CAT,
                imp = self,
                "signed auth extension length changed ({} != {})",
                final_payload.len(),
                placeholder_payload.len()
            );
            return Err(gst::FlowError::Error);
        }

        let (final_aus, _) =
            self.splice_fragments(&*backend, &sequence.buffered, &final_payload)?;
        for (pending, final_au) in sequence.buffered.iter().zip(final_aus) {
            let output = self.make_output_buffer(&pending.input, final_au)?;
            state.output_queue.push_back(output);
        }

        gst::debug!(
            CAT,
            imp = self,
            "signed IPF authentication sequence ({} AUs, {} signature bytes)",
            sequence.frame_count,
            signature_size
        );
        Ok(())
    }

    fn splice_fragments(
        &self,
        backend: &dyn CodecBackend,
        aus: &[PendingAu],
        payload: &[u8],
    ) -> Result<SplicedFragments, gst::FlowError> {
        let slices = fragment_slices(payload.len(), aus.len()).map_err(|err| {
            gst::error!(CAT, imp = self, "{err}");
            gst::FlowError::Error
        })?;
        let mut spliced = Vec::with_capacity(aus.len());
        let mut placements = Vec::with_capacity(aus.len());

        for (index, pending) in aus.iter().enumerate() {
            let (start, end) = slices[index];
            if start == end {
                spliced.push(pending.au.clone());
                placements.push((0, 0, 0));
                continue;
            }
            let fragment = &payload[start..end];
            let au = backend
                .insert_auth_fragment(&pending.au, fragment, index == 0, end == payload.len())
                .map_err(|err| {
                    gst::error!(CAT, imp = self, "failed to splice auth fragment: {err}");
                    gst::FlowError::Error
                })?;
            let parsed = backend
                .parse_auth_fragment(&au)
                .map_err(|err| {
                    gst::error!(CAT, imp = self, "failed to parse spliced fragment: {err}");
                    gst::FlowError::Error
                })?
                .ok_or_else(|| {
                    gst::error!(CAT, imp = self, "spliced AU has no auth fragment");
                    gst::FlowError::Error
                })?;
            spliced.push(au);
            placements.push((parsed.payload_bit_start, parsed.payload_bit_len, start));
        }

        Ok((spliced, placements))
    }

    fn reset_sequence(&self) {
        let mut state = self.state.lock().unwrap();
        state.sequence = None;
        state.output_queue.clear();
    }
}

impl BaseTransformImpl for AudioMediaauthSigner {
    const MODE: gst_base::subclass::BaseTransformMode =
        gst_base::subclass::BaseTransformMode::NeverInPlace;
    const PASSTHROUGH_ON_SAME_CAPS: bool = false;
    const TRANSFORM_IP_ON_PASSTHROUGH: bool = false;

    fn start(&self) -> Result<(), gst::ErrorMessage> {
        let settings = self.settings.lock().unwrap().clone();
        if settings.sequence_mode == SequenceMode::Ipf
            && (settings.au_counter || settings.timestamp_type != TimestampType::None)
        {
            gst::info!(
                CAT,
                imp = self,
                "IPF mode carries only authExtConfig, authUUID and authExtSig;                  au-counter and timestamp-type are fixed-length mode options"
            );
        }
        let mut state = State::default();

        if let Some(path) = settings
            .private_key_path
            .as_deref()
            .filter(|p| !p.is_empty())
        {
            let pem = std::fs::read_to_string(path).map_err(|err| {
                gst::error_msg!(
                    gst::CoreError::Failed,
                    ["failed to read private key \"{path}\": {err}"]
                )
            })?;
            let key = crypto::parse_private_key_pem(&pem).map_err(|err| {
                gst::error_msg!(gst::CoreError::Failed, ["invalid private key: {err}"])
            })?;
            state.private_key = Some(key);
            state.private_key_pem = Some(pem.into_bytes());
            state.rsa_mode = true;
        }

        if let Some(value) = settings.content_uuid.as_deref().filter(|v| !v.is_empty()) {
            state.uuid = Some(parse_uuid(value).ok_or_else(|| {
                gst::error_msg!(
                    gst::CoreError::Failed,
                    ["content-uuid is not a canonical RFC 9562 UUID"]
                )
            })?);
        }

        if settings.enable_c2pa && !state.rsa_mode {
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["enable-c2pa requires private-key-path"]
            ));
        }
        if settings.enable_c2pa && state.uuid.is_none() {
            return Err(gst::error_msg!(
                gst::CoreError::Failed,
                ["enable-c2pa requires content-uuid"]
            ));
        }

        let (prov_id, source_uri) = if state.rsa_mode {
            let uri = if settings.enable_c2pa {
                let uuid = state.uuid.unwrap();
                let uri = c2pa::resolve_manifest_uri(
                    &settings.c2pa_manifest_uri_template,
                    &uuid_to_string(&uuid),
                );
                state.c2pa_manifest_uri = Some(uri.clone());
                uri
            } else {
                settings
                    .public_key_uri
                    .clone()
                    .filter(|uri| !uri.is_empty())
                    .ok_or_else(|| {
                        gst::error_msg!(
                            gst::CoreError::Failed,
                            ["RSA mode requires public-key-uri when C2PA is disabled"]
                        )
                    })?
            };

            if uri.len() > crate::codec::usac::auth::AUTH_SOURCE_URI_MAX_BYTES {
                return Err(gst::error_msg!(
                    gst::CoreError::Failed,
                    ["authSourceURI exceeds the 256-byte maximum"]
                ));
            }
            if settings.enable_c2pa && !c2pa::is_c2pa_uri(&uri) {
                return Err(gst::error_msg!(
                    gst::CoreError::Failed,
                    ["C2PA sidecar URI must end with .c2pa: {uri}"]
                ));
            }
            (0u64, uri.into_bytes())
        } else {
            (1u64, Vec::new())
        };

        let config = crate::codec::usac::auth::AuthExtConfig {
            auth_id: settings.auth_id as u8,
            hash_method: settings.hash_method,
            key_id: u64::from(settings.auth_key_id),
            add_ext_types: false,
            prov_id,
            source_uri,
            resilience_level_max: 0,
            has_au_counter: settings.au_counter
                && settings.sequence_mode == SequenceMode::FixedLength,
            is_first_sequence: true,
            is_auth_crc: false,
        };

        if settings.enable_c2pa {
            let cert_uri = settings
                .public_key_uri
                .as_deref()
                .filter(|uri| !uri.is_empty())
                .ok_or_else(|| {
                    gst::error_msg!(
                        gst::CoreError::Failed,
                        ["enable-c2pa requires public-key-uri (certificate chain)"]
                    )
                })?;
            let cert_chain = c2pa::fetch_uri(cert_uri).map_err(|err| {
                gst::error_msg!(
                    gst::CoreError::Failed,
                    ["failed to read C2PA certificate chain: {err}"]
                )
            })?;
            state.cert_chain_pem = Some(cert_chain);
            self.generate_c2pa_manifest(&settings, &mut state, &config)?;
        }

        state.auth_config = Some(config);
        *self.state.lock().unwrap() = state;
        Ok(())
    }

    fn stop(&self) -> Result<(), gst::ErrorMessage> {
        *self.state.lock().unwrap() = State::default();
        Ok(())
    }

    fn transform_caps(
        &self,
        direction: gst::PadDirection,
        caps: &gst::Caps,
        filter: Option<&gst::Caps>,
    ) -> Option<gst::Caps> {
        let mut out = caps.clone();

        if direction == gst::PadDirection::Sink {
            let payload_frag = self.settings.lock().unwrap().sequence_mode == SequenceMode::Ipf;
            let state = self.state.lock().unwrap();
            if let Some(config) = state.auth_config.as_ref()
                && let Some(backend) = codec::backend_for_caps(caps)
            {
                for structure in out.make_mut().iter_mut() {
                    let Ok(codec_data) = structure.get::<&gst::Buffer>("codec_data") else {
                        continue;
                    };
                    let codec_data = match codec_data.map_readable() {
                        Ok(map) => map.to_vec(),
                        Err(_) => continue,
                    };
                    match backend.prepare_config(&codec_data, config, payload_frag) {
                        Ok(rewritten) => {
                            structure.set("codec_data", gst::Buffer::from_slice(rewritten));
                        }
                        Err(err) => {
                            gst::debug!(
                                CAT,
                                imp = self,
                                "cannot rewrite codec_data during caps negotiation: {err}"
                            );
                        }
                    }
                }
            }
        }

        match filter {
            Some(filter) => Some(out.intersect(filter)),
            None => Some(out),
        }
    }

    fn set_caps(&self, incaps: &gst::Caps, outcaps: &gst::Caps) -> Result<(), gst::LoggableError> {
        let input_codec_data = codec::codec_data(incaps)
            .ok_or_else(|| gst::loggable_error!(CAT, "input caps have no codec_data"))?;
        let output_codec_data = codec::codec_data(outcaps)
            .ok_or_else(|| gst::loggable_error!(CAT, "output caps have no codec_data"))?;

        crate::codec::usac::config::validate_config(&input_codec_data)
            .map_err(|err| gst::loggable_error!(CAT, "unsupported input configuration: {err}"))?;
        let input_info = crate::codec::usac::config::inspect_config(&input_codec_data)
            .map_err(|err| gst::loggable_error!(CAT, "invalid input configuration: {err}"))?;
        let payload_frag = self.settings.lock().unwrap().sequence_mode == SequenceMode::Ipf;
        if payload_frag
            && input_info.first_ext_type
                != Some(crate::codec::usac::config::ID_EXT_ELE_AUDIOPREROLL)
        {
            return Err(gst::loggable_error!(
                CAT,
                "IPF sequence mode requires AudioPreRoll as the first decoder element"
            ));
        }
        let output_info = crate::codec::usac::config::inspect_config(&output_codec_data)
            .map_err(|err| gst::loggable_error!(CAT, "invalid output configuration: {err}"))?;
        if !output_info.has_auth_info
            || output_info.auth_element_count != 1
            || !output_info.auth_element_is_first
            || output_info.auth_element_config_length != 0
            || output_info.auth_element_default_length_present
            || output_info.auth_element_payload_frag != payload_frag
        {
            return Err(gst::loggable_error!(
                CAT,
                "output codec_data does not match the configured sequence mode"
            ));
        }

        let backend = codec::backend_for_caps(incaps)
            .ok_or_else(|| gst::loggable_error!(CAT, "unsupported input caps"))?;

        let mut state = self.state.lock().unwrap();
        state.backend = Some(Arc::from(backend));
        state.first_ext_type = input_info.first_ext_type;
        // A caps change starts a new stream; do not flush an old pending AU
        // through the new backend or emit buffers from the old caps.
        state.sequence = None;
        state.output_queue.clear();
        Ok(())
    }

    fn transform_size(
        &self,
        _direction: gst::PadDirection,
        _caps: &gst::Caps,
        size: usize,
        _othercaps: &gst::Caps,
    ) -> Option<usize> {
        Some(size.saturating_add(4096))
    }

    fn submit_input_buffer(
        &self,
        is_discont: bool,
        inbuf: gst::Buffer,
    ) -> Result<gst::FlowSuccess, gst::FlowError> {
        // BaseTransform reports `is_discont` until the first queued output has
        // actually been pushed, so it cannot be used to delimit sequences.
        // FLUSH_START/FLUSH_STOP handle real stream boundaries.
        let _ = is_discont;

        let map = inbuf.map_readable().map_err(|_| {
            gst::error!(CAT, imp = self, "failed to map input buffer");
            gst::FlowError::Error
        })?;

        let mut state = self.state.lock().unwrap();
        self.process_au(&mut state, &inbuf, map.as_slice())?;
        Ok(gst::FlowSuccess::Ok)
    }

    fn generate_output(&self) -> Result<GenerateOutputSuccess, gst::FlowError> {
        let mut state = self.state.lock().unwrap();
        if let Some(buffer) = state.output_queue.pop_front() {
            Ok(GenerateOutputSuccess::Buffer(buffer))
        } else {
            Ok(GenerateOutputSuccess::NoOutput)
        }
    }

    fn sink_event(&self, event: gst::Event) -> bool {
        match event.view() {
            gst::EventView::Eos(_) => {
                let mut state = self.state.lock().unwrap();
                let sequence_mode = self.settings.lock().unwrap().sequence_mode;
                if sequence_mode == SequenceMode::Ipf {
                    if let Some(sequence) = state.sequence.take()
                        && let Err(err) = self.finalize_ipf_sequence(&mut state, sequence)
                    {
                        gst::error!(
                            CAT,
                            imp = self,
                            "failed to finalize IPF sequence at EOS: {err:?}"
                        );
                        return false;
                    }
                } else if let Some(mut sequence) = state.sequence.take()
                    && let Some(pending) = sequence.pending.take()
                    && let Err(err) = self.finalize_sequence(&mut state, sequence, pending)
                {
                    gst::error!(
                        CAT,
                        imp = self,
                        "failed to finalize sequence at EOS: {err:?}"
                    );
                    return false;
                }
                let queued: Vec<_> = state.output_queue.drain(..).collect();
                drop(state);
                for buffer in queued {
                    if let Err(err) = self.obj().src_pad().push(buffer) {
                        gst::error!(CAT, imp = self, "failed to push buffered output: {err}");
                        return false;
                    }
                }
            }
            gst::EventView::FlushStop(_) | gst::EventView::FlushStart(_) => {
                self.reset_sequence();
            }
            _ => {}
        }

        self.parent_sink_event(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_slices_preserve_payload_order() {
        for (len, count) in [(100usize, 10usize), (10, 10), (5, 10), (2, 2), (1, 1)] {
            let payload: Vec<u8> = (0..len).map(|value| value as u8).collect();
            let slices = fragment_slices(len, count).unwrap();
            assert_eq!(slices.len(), count);
            assert!(slices[0].0 < slices[0].1);
            assert!(slices[count - 1].0 < slices[count - 1].1);

            let mut reassembled = Vec::new();
            for (start, end) in slices {
                reassembled.extend_from_slice(&payload[start..end]);
            }
            assert_eq!(reassembled, payload);
        }

        assert!(fragment_slices(1, 2).is_err());
    }
}
