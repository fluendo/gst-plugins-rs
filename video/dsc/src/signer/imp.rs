// Copyright (C) 2025, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

use glib::{ParamSpec, ParamSpecBoolean, ParamSpecString, ParamSpecUInt, Value};

use gst::glib;
use gst::prelude::*;
use gst::subclass::prelude::*;
use gst_base::subclass::prelude::*;

use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::LazyLock;

use anyhow::Result;

use crate::common::HashMethod;
use crate::nal_parser::{NalParser, VideoCodec};
use crate::dsc_substream::DscSubstreamManager;

use gst_c2pa_core;

static CAT: LazyLock<gst::DebugCategory> = LazyLock::new(|| {
    gst::DebugCategory::new(
        "dscsigner",
        gst::DebugColorFlags::empty(),
        Some("GstDscSigner"),
    )
});

struct GopSigningState {
    dsc_manager: Option<DscSubstreamManager>,
    gop_started: bool,
    buffers_in_substream: u32,
    nal_parser: Option<NalParser>,
    last_digest: Option<Vec<u8>>,
}

impl Default for GopSigningState {
    fn default() -> Self {
        Self {
            dsc_manager: None,
            gop_started: false,
            buffers_in_substream: 0,
            nal_parser: None,
            last_digest: None,
        }
    }
}

struct Settings {
    hash_method: HashMethod,
    private_key_path: Option<String>,
    public_key_uri: Option<String>,
    content_uuid: Option<[u8; 16]>,
    substream_length: u32,
    enable_c2pa: bool,
    c2pa_manifest_path: Option<String>,
    c2pa_manifest_json: Option<String>,
    c2pa_manifest_uri_template: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            hash_method: HashMethod::Sha512,
            private_key_path: None,
            public_key_uri: None,
            content_uuid: None,
            substream_length: 5,
            enable_c2pa: false,
            c2pa_manifest_path: None,
            c2pa_manifest_json: None,
            c2pa_manifest_uri_template: "file:///tmp/dsc-c2pa-{uuid}.c2pa".to_string(),
        }
    }
}

#[derive(Default)]
struct State {
    private_key: Option<PKey<Private>>,
    gop_state: GopSigningState,
    c2pa_manifest_cache: Option<Vec<u8>>,
    c2pa_manifest_uri: Option<String>,
}

#[derive(Default)]
pub struct DscSigner {
    settings: Mutex<Settings>,
    state: Mutex<State>,
}

#[glib::object_subclass]
impl ObjectSubclass for DscSigner {
    const NAME: &'static str = "GstDscSigner";
    type Type = super::DscSigner;
    type ParentType = gst_base::BaseTransform;
}

impl ObjectImpl for DscSigner {
    fn set_property(&self, _id: usize, value: &Value, pspec: &ParamSpec) {
        match pspec.name() {
            "hash-method" => {
                let method = value.get::<HashMethod>().unwrap();
                self.settings.lock().unwrap().hash_method = method;
                gst::info!(CAT, "Set hash-method property to {}", method);
            }
            "private-key-path" => {
                let path = value.get::<&str>().unwrap();
                self.settings.lock().unwrap().private_key_path = Some(path.to_string());
                self.state.lock().unwrap().private_key = None;
                gst::info!(CAT, "Set private-key-path property to {}", path);
            }
            "public-key-uri" => {
                let uri = value.get::<&str>().unwrap();
                self.settings.lock().unwrap().public_key_uri = Some(uri.to_string());
                gst::info!(CAT, "Set public-key-uri property to {}", uri);
            }
            "content-uuid" => {
                let uuid_str = value.get::<String>().unwrap();
                if uuid_str.len() == 32 {
                    let mut uuid = [0u8; 16];
                    if hex::decode_to_slice(&uuid_str, &mut uuid).is_ok() {
                        self.settings.lock().unwrap().content_uuid = Some(uuid);
                        gst::info!(CAT, "Set content-uuid property to {}", uuid_str);
                    } else {
                        gst::error!(CAT, "Invalid hex string for content-uuid: {}", uuid_str);
                    }
                } else {
                    gst::error!(CAT, "Content UUID must be 32 hex characters, got: {}", uuid_str.len());
                }
            }
            "substream-length" => {
                let length = value.get::<u32>().unwrap();
                self.settings.lock().unwrap().substream_length = length;
                gst::info!(CAT, "Set substream-length property to {}", length);
            }
            "enable-c2pa" => {
                let enable = value.get::<bool>().unwrap();
                self.settings.lock().unwrap().enable_c2pa = enable;
                gst::info!(CAT, "Set enable-c2pa property to {}", enable);
            }
            "c2pa-manifest-path" => {
                let path = value.get::<Option<&str>>().unwrap();
                self.settings.lock().unwrap().c2pa_manifest_path = path.map(|s| s.to_string());
                gst::info!(CAT, "Set c2pa-manifest-path property to {:?}", path);
            }
            "c2pa-manifest-json" => {
                let json = value.get::<Option<&str>>().unwrap();
                self.settings.lock().unwrap().c2pa_manifest_json = json.map(|s| s.to_string());
                // Reset the cached manifest so the next substream re-signs
                // with the new JSON (allows live manifest/source-type changes).
                self.state.lock().unwrap().c2pa_manifest_cache = None;
                gst::info!(CAT, "Set c2pa-manifest-json property to {:?} (cache reset)", json);
            }
            "c2pa-manifest-uri-template" => {
                let template = value.get::<&str>().unwrap();
                self.settings.lock().unwrap().c2pa_manifest_uri_template = template.to_string();
                gst::info!(CAT, "Set c2pa-manifest-uri-template property to {}", template);
            }
            _ => {}
        }
    }

    fn property(&self, _id: usize, pspec: &ParamSpec) -> Value {
        let settings = self.settings.lock().unwrap();
        match pspec.name() {
            "hash-method" => settings.hash_method.to_value(),
            "private-key-path" => settings.private_key_path.clone().to_value(),
            "public-key-uri" => settings.public_key_uri.clone().to_value(),
            "content-uuid" => {
                if let Some(uuid) = settings.content_uuid {
                    hex::encode(uuid).to_value()
                } else {
                    String::new().to_value()
                }
            }
            "substream-length" => settings.substream_length.to_value(),
            "enable-c2pa" => settings.enable_c2pa.to_value(),
            "c2pa-manifest-path" => settings
                .c2pa_manifest_path
                .as_ref()
                .map(|p| p.to_value())
                .unwrap_or_else(|| Value::from_type(pspec.value_type())),
            "c2pa-manifest-json" => settings
                .c2pa_manifest_json
                .as_ref()
                .map(|p| p.to_value())
                .unwrap_or_else(|| Value::from_type(pspec.value_type())),
            "c2pa-manifest-uri-template" => settings.c2pa_manifest_uri_template.to_value(),
            _ => Value::from_type(pspec.value_type()),
        }
    }

    fn properties() -> &'static [ParamSpec] {
        static PROPERTIES: LazyLock<Vec<ParamSpec>> = LazyLock::new(|| vec![
            glib::ParamSpecEnum::builder::<HashMethod>("hash-method")
                .nick("Hash Method")
                .blurb("Hash algorithm to use")
                .default_value(HashMethod::Sha512)
                .readwrite()
                .build(),
            ParamSpecString::builder("private-key-path")
                .nick("Private Key Path")
                .blurb("Path to PEM-encoded private key")
                .readwrite()
                .build(),
            ParamSpecString::builder("public-key-uri")
                .nick("Public Key URI")
                .blurb("URI of the public key for signature verification")
                .readwrite()
                .build(),
            ParamSpecString::builder("content-uuid")
                .nick("Content UUID")
                .blurb("Content UUID as hex string (32 characters)")
                .readwrite()
                .build(),
            ParamSpecUInt::builder("substream-length")
                .nick("Substream Length")
                .blurb("Number of buffers per substream (GOP length)")
                .default_value(5)
                .minimum(1)
                .readwrite()
                .build(),
            ParamSpecBoolean::builder("enable-c2pa")
                .nick("Enable C2PA")
                .blurb("Enable C2PA manifest generation alongside DSC signing")
                .default_value(false)
                .readwrite()
                .build(),
            ParamSpecString::builder("c2pa-manifest-path")
                .nick("C2PA Manifest Path")
                .blurb("File path for the generated C2PA manifest (default: temp dir with content_uuid)")
                .readwrite()
                .build(),
            ParamSpecString::builder("c2pa-manifest-json")
                .nick("C2PA Manifest JSON")
                .blurb("Default C2PA manifest JSON used when no request-c2pa-manifest signal handler is connected")
                .readwrite()
                .build(),
            ParamSpecString::builder("c2pa-manifest-uri-template")
                .nick("C2PA Manifest URI Template")
                .blurb("URI template for the C2PA manifest. Use {uuid} placeholder for content UUID (default: file:///tmp/dsc-c2pa-{uuid}.c2pa)")
                .default_value("file:///tmp/dsc-c2pa-{uuid}.c2pa")
                .readwrite()
                .build(),
        ]);
        PROPERTIES.as_ref()
    }

    fn signals() -> &'static [glib::subclass::Signal] {
        static SIGNALS: LazyLock<Vec<glib::subclass::Signal>> = LazyLock::new(|| vec![
            glib::subclass::Signal::builder("request-c2pa-manifest")
                .param_types([String::static_type(), String::static_type()])
                .return_type::<Option<glib::Bytes>>()
                .build(),
        ]);
        SIGNALS.as_ref()
    }
}

impl GstObjectImpl for DscSigner {}
impl ElementImpl for DscSigner {
    fn metadata() -> Option<&'static gst::subclass::ElementMetadata> {
        static ELEMENT_METADATA: LazyLock<gst::subclass::ElementMetadata> = LazyLock::new(|| {
            gst::subclass::ElementMetadata::new(
                "DSC Signer",
                "Generic",
                "Signs video buffers using H.274 DSC SEI metadata",
                "Diego Nieto <dnieto@fluendo.com>",
            )
        });

        Some(&*ELEMENT_METADATA)
    }

    fn pad_templates() -> &'static [gst::PadTemplate] {
        static TEMPLATES: LazyLock<Vec<gst::PadTemplate>> = LazyLock::new(|| {
            let caps = [
                gst::Structure::builder("video/x-h265")
                    .field("alignment", "au")
                    .field("stream-format", gst::List::new(["byte-stream", "hvc1", "hev1"]))
                    .build(),
                gst::Structure::builder("video/x-h266")
                    .field("alignment", "au")
                    .field("stream-format", gst::List::new(["byte-stream", "vvc1", "vvi1"]))
                    .build(),
            ]
            .into_iter()
            .collect::<gst::Caps>();
            vec![
                gst::PadTemplate::new(
                    "sink",
                    gst::PadDirection::Sink,
                    gst::PadPresence::Always,
                    &caps,
                ).unwrap(),
                gst::PadTemplate::new(
                    "src",
                    gst::PadDirection::Src,
                    gst::PadPresence::Always,
                    &caps,
                ).unwrap(),
            ]
        });
        TEMPLATES.as_ref()
    }
}

impl BaseTransformImpl for DscSigner {
    const MODE: gst_base::subclass::BaseTransformMode = gst_base::subclass::BaseTransformMode::AlwaysInPlace;
    const PASSTHROUGH_ON_SAME_CAPS: bool = false;
    const TRANSFORM_IP_ON_PASSTHROUGH: bool = false;

    fn start(&self) -> Result<(), gst::ErrorMessage> {
        let private_key_path = self.settings.lock().unwrap().private_key_path.clone();
        let mut state = self.state.lock().unwrap();

        state.gop_state = GopSigningState::default();
        state.private_key = None;

        if let Some(path) = private_key_path {
            let key_data = fs::read(&path).map_err(|e| {
                gst::error_msg!(
                    gst::ResourceError::NotFound,
                    ["Failed to read private key file {}: {}", path, e]
                )
            })?;

            let pkey = PKey::private_key_from_pem(&key_data)
                .map_err(|e| {
                    gst::error_msg!(
                        gst::CoreError::Failed,
                        ["Invalid private key at {}: {}", path, e]
                    )
                })?;

            state.private_key = Some(pkey);
            gst::info!(CAT, "Loaded private key from {}", path);
        } else {
            gst::warning!(CAT, "No private-key-path configured at start");
        }

        Ok(())
    }

    fn stop(&self) -> Result<(), gst::ErrorMessage> {
        let mut state = self.state.lock().unwrap();
        state.private_key = None;
        state.gop_state = GopSigningState::default();

        Ok(())
    }

    fn set_caps(&self, incaps: &gst::Caps, outcaps: &gst::Caps) -> Result<(), gst::LoggableError> {
        gst::debug!(CAT, imp = self, "Negotiating caps");
        gst::debug!(CAT, imp = self, "Input caps: {}", incaps);
        gst::debug!(CAT, imp = self, "Output caps: {}", outcaps);

        if let Ok((codec, stream_format)) = VideoCodec::from_caps(incaps) {
            let mut state = self.state.lock().unwrap();
            state.gop_state.nal_parser = Some(NalParser::new(codec, stream_format));
            gst::info!(CAT, imp = self, "Initialized NAL parser for codec: {:?}, stream-format: {:?}", codec, stream_format);
        } else {
            gst::warning!(CAT, imp = self, "Could not determine codec from caps");
        }

        Ok(())
    }

    fn transform_ip(
        &self,
        buffer: &mut gst::BufferRef,
    ) -> Result<gst::FlowSuccess, gst::FlowError> {
        gst::trace!(CAT, imp = self, "DscSigner transform_ip called");

        let obj = self.obj();
        let (hash_method, substream_length, content_uuid, public_key_uri, enable_c2pa) = {
            let settings = self.settings.lock().unwrap();
            (
                settings.hash_method,
                settings.substream_length,
                settings.content_uuid,
                settings.public_key_uri.clone(),
                settings.enable_c2pa,
            )
        };

        let nal_parser = {
            let mut state = self.state.lock().unwrap();

            // C2PA hook: call before gop_state borrow to avoid conflicts
            if state.gop_state.buffers_in_substream == 0 {
                self.handle_c2pa_on_first_buffer(&obj, &mut state, content_uuid, substream_length);
            }

            // Extract C2PA manifest URI before borrowing gop_state mutably
            let c2pa_uri = state.c2pa_manifest_uri.clone();

            let gop_state = &mut state.gop_state;

            let is_first_buffer_in_substream = gop_state.buffers_in_substream == 0;

            if is_first_buffer_in_substream {
                gst::info!(CAT, imp = self, "Starting new substream (buffer 1/{})", substream_length);

                let hash_method_byte: u8 = hash_method.into();

                // When C2PA is enabled, dsci_key_source_uri must point to the C2PA
                // trust record (manifest), NOT the DSC certificate file.
                // mode_idc=0 means "trust record" per JVET spec.
                let effective_key_source_uri = if enable_c2pa {
                    c2pa_uri.as_deref()
                } else {
                    public_key_uri.as_deref()
                };

                self.add_initialization_meta(buffer, hash_method_byte, content_uuid.as_ref(), effective_key_source_uri, enable_c2pa)?;

                let new_dsc_manager = match DscSubstreamManager::new(
                    hash_method,
                    hash_method_byte,
                    content_uuid,
                ) {
                    Ok(mut manager) => {
                        if let Some(ref last) = gop_state.last_digest {
                            manager.last_digest = Some(last.clone());
                        }
                        manager
                    },
                    Err(e) => {
                        gst::element_error!(obj, gst::CoreError::Failed, ["Failed to create DscSubstreamManager: {}", e]);
                        return Err(gst::FlowError::Error);
                    }
                };

                gop_state.dsc_manager = Some(new_dsc_manager);
                gop_state.gop_started = true;
            }

            gop_state.nal_parser.clone()
        };

        self.add_selection_meta(buffer, 0)?;

        let map = buffer.map_readable().map_err(|_| {
            gst::error!(CAT, imp = self, "Failed to map buffer for reading");
            gst::FlowError::Error
        })?;

        let nal_units_to_hash = if let Some(ref nal_parser) = nal_parser {
            match nal_parser.extract_signable_data(&map) {
                Ok(nal_units) => {
                    gst::debug!(CAT, imp = self, "Extracted {} NAL units from {} raw bytes",
                        nal_units.len(), map.len());
                    nal_units
                },
                Err(e) => {
                    gst::element_error!(obj, gst::CoreError::Failed, ["NAL parsing failed: {}", e]);
                    return Err(gst::FlowError::Error);
                }
            }
        } else {
            gst::element_error!(obj, gst::CoreError::Failed, ["No NAL parser available"]);
            return Err(gst::FlowError::Error);
        };

        drop(map);

        let mut state = self.state.lock().unwrap();
        let private_key = state.private_key.clone();
        let gop_state = &mut state.gop_state;

        if let Some(ref mut dsc_manager) = gop_state.dsc_manager {
            for nal_data in &nal_units_to_hash {
                if let Err(e) = dsc_manager.add_to_substream(0, nal_data) {
                    gst::error!(CAT, imp = self, "Failed to add NAL to substream: {}", e);
                    return Err(gst::FlowError::Error);
                }

                gst::trace!(CAT, imp = self, "Added NAL to substream, size: {}", nal_data.len());
            }
        }

        gop_state.buffers_in_substream += 1;
        gst::debug!(CAT, imp = self, "Buffer {}/{} in current substream", 
            gop_state.buffers_in_substream, substream_length);

        let is_last_buffer_in_substream = gop_state.buffers_in_substream >= substream_length;

        if is_last_buffer_in_substream {
            gst::info!(CAT, imp = self, "Last buffer in substream - creating signature");

            if let Some(ref mut dsc_manager) = gop_state.dsc_manager {
                match dsc_manager.create_data_packet(0) {
                    Ok(data_packet) => {
                        gst::debug!(CAT, imp = self, "Created data packet: {} bytes", data_packet.len());

                        let signature = self.create_signature_from_data_packet(
                            &data_packet,
                            hash_method,
                            private_key.as_ref(),
                        )?;
                        gst::info!(CAT, imp = self, "Created signature ({} bytes) for substream", signature.len());

                        self.add_verification_meta(buffer, &signature, 0)?;

                        gst::info!(CAT, imp = self, "Attached verification metadata to last buffer");
                    },
                    Err(e) => {
                        gst::error!(CAT, imp = self, "Failed to create data packet: {}", e);
                        return Err(gst::FlowError::Error);
                    }
                }
            }

            let completed_last_digest = gop_state
                .dsc_manager
                .as_ref()
                .and_then(|m| m.last_digest.clone());

            gop_state.dsc_manager = None;
            gop_state.gop_started = false;
            gop_state.buffers_in_substream = 0;
            gop_state.last_digest = completed_last_digest;
        }

        Ok(gst::FlowSuccess::Ok)
    }
}

impl DscSigner {
    fn load_private_key_from_settings_for_runtime(&self) -> Result<PKey<Private>, gst::FlowError> {
        let path = match self.settings.lock().unwrap().private_key_path.clone() {
            Some(path) => path,
            None => {
                gst::error!(CAT, imp = self, "No private-key-path configured");
                return Err(gst::FlowError::Error);
            }
        };

        let key_data = fs::read(&path).map_err(|e| {
            gst::error!(CAT, imp = self, "Failed to read private key file {}: {}", path, e);
            gst::FlowError::Error
        })?;

        let pkey = PKey::private_key_from_pem(&key_data)
            .map_err(|e| {
                gst::error!(CAT, imp = self, "Invalid private key at {}: {}", path, e);
                gst::FlowError::Error
            })?;

        gst::info!(CAT, imp = self, "Loaded private key from {} (lazy runtime load)", path);

        Ok(pkey)
    }

    fn add_initialization_meta(
        &self,
        buffer: &mut gst::BufferRef,
        hash_method_type: u8,
        content_uuid: Option<&[u8; 16]>,
        key_source_uri: Option<&str>,
        enable_c2pa: bool,
    ) -> Result<(), gst::FlowError> {
        use gst_video::video_meta::VideoDSCInitializationMeta;

        if buffer.meta::<gst_video::video_meta::VideoDSCInitializationMeta>().is_some() {
            gst::warning!(CAT, imp = self, "Stale initialization meta on input buffer — replacing");
            let _ = buffer
                .meta_mut::<gst_video::video_meta::VideoDSCInitializationMeta>()
                .map(|m| m.remove());
        }

        let mut dsc_init = gst_video::H274DigitallySignedContentInitialization::new(
            hash_method_type,
            content_uuid.map(|uuid| *uuid),
            key_source_uri,
        );

        // H.274: mode_idc=0 → trust record (C2PA), mode_idc=1 → certificate (DSC-only)
        dsc_init.set_key_retrieval_mode_idc(if enable_c2pa { 0 } else { 1 });

        VideoDSCInitializationMeta::add(buffer, &dsc_init);
        
        gst::info!(CAT, imp = self, "Added DSC initialization metadata");

        Ok(())
    }

    fn add_selection_meta(
        &self,
        buffer: &mut gst::BufferRef,
        substream_id: u8,
    ) -> Result<(), gst::FlowError> {
        use gst_video::video_meta::VideoDSCSelectionMeta;

        if buffer.meta::<gst_video::video_meta::VideoDSCSelectionMeta>().is_some() {
            gst::warning!(CAT, imp = self, "Stale selection meta on input buffer — replacing");
            let _ = buffer
                .meta_mut::<gst_video::video_meta::VideoDSCSelectionMeta>()
                .map(|m| m.remove());
        }

        let dsc_selection = gst_video::H274DigitallySignedContentSelection::new(substream_id);

        VideoDSCSelectionMeta::add(buffer, &dsc_selection);

        Ok(())
    }

    fn add_verification_meta(
        &self,
        buffer: &mut gst::BufferRef,
        signature: &[u8],
        substream_id: u8,
    ) -> Result<(), gst::FlowError> {
        use gst_video::video_meta::VideoDSCVerificationMeta;

        if buffer.meta::<gst_video::video_meta::VideoDSCVerificationMeta>().is_some() {
            gst::warning!(CAT, imp = self, "Stale verification meta on input buffer — replacing");
            let _ = buffer
                .meta_mut::<gst_video::video_meta::VideoDSCVerificationMeta>()
                .map(|m| m.remove());
        }

        let dsc_verification = gst_video::H274DigitallySignedContentVerification::new(
            substream_id,
            signature,
        );

        VideoDSCVerificationMeta::add(buffer, &dsc_verification);

        gst::info!(CAT, imp = self, "Added DSC verification metadata (signature: {} bytes)", signature.len());

        Ok(())
    }

    fn create_signature_from_data_packet(
        &self,
        data_packet: &[u8],
        hash_method: HashMethod,
        pkey: Option<&PKey<Private>>,
    ) -> Result<Vec<u8>, gst::FlowError> {
        let loaded_key = if pkey.is_none() {
            Some(self.load_private_key_from_settings_for_runtime()?)
        } else {
            None
        };

        let pkey = match pkey.or(loaded_key.as_ref()) {
            Some(k) => k,
            None => {
                gst::error!(CAT, imp = self, "No private key loaded");
                return Err(gst::FlowError::Error);
            }
        };

        gst::debug!(CAT, imp = self, "SIGNER: Data packet first 32: {:02x?}", 
            &data_packet[..std::cmp::min(32, data_packet.len())]);
        gst::debug!(CAT, imp = self, "SIGNER: Data packet last 32: {:02x?}", 
            &data_packet[data_packet.len().saturating_sub(32)..]);

        let signature = self
            .create_rsa_pkcs1v15_signature(hash_method, pkey, data_packet)
            .map_err(|e| {
                gst::error!(
                    CAT,
                    imp = self,
                    "Failed to create RSA PKCS#1 v1.5 signature with {:?}: {}",
                    hash_method,
                    e
                );
                gst::FlowError::Error
            })?;

        gst::debug!(CAT, imp = self, "Created signature: {} bytes", signature.len());
        Ok(signature)
    }

    fn create_rsa_pkcs1v15_signature(
        &self,
        hash_method: HashMethod,
        pkey: &PKey<Private>,
        data_packet: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
        let md = match hash_method {
            HashMethod::Sha1 => MessageDigest::sha1(),
            HashMethod::Sha224 => MessageDigest::sha224(),
            HashMethod::Sha256 => MessageDigest::sha256(),
            HashMethod::Sha384 => MessageDigest::sha384(),
            HashMethod::Sha512 => MessageDigest::sha512(),
        };

        let mut signer = Signer::new(md, pkey)
            .map_err(|e| format!("Failed to create signer for {:?}: {}", hash_method, e))?;
        signer.update(data_packet)
            .map_err(|e| format!("Signing failed: {}", e))?;
        signer.sign_to_vec()
            .map_err(|e| format!("Failed to finalize signature: {}", e))
    }

    /// C2PA manifest generation hook — called when a new substream begins.
    /// Extracted into its own method to keep `transform_ip` clean.
    fn handle_c2pa_on_first_buffer(
        &self,
        obj: &super::DscSigner,
        state: &mut State,
        content_uuid: Option<[u8; 16]>,
        substream_length: u32,
    ) {
        let settings = self.settings.lock().unwrap();
        gst::debug!(CAT, imp = self, "C2PA hook: enable_c2pa={} cache={}", settings.enable_c2pa, state.c2pa_manifest_cache.is_some());
        if !settings.enable_c2pa || state.c2pa_manifest_cache.is_some() {
            return;
        }

        gst::debug!(CAT, imp = self, "Triggering request-c2pa-manifest signal...");

        let content_uuid_str = content_uuid
            .map(|u| hex::encode(u))
            .unwrap_or_default();
        let manifest_uri = state
            .c2pa_manifest_uri
            .get_or_insert_with(|| {
                // Resolve {uuid} placeholder in the URI template
                settings.c2pa_manifest_uri_template.replace("{uuid}", &content_uuid_str)
            })
            .clone();

        let app_reply = obj.emit_by_name::<Option<glib::Bytes>>(
            "request-c2pa-manifest",
            &[&"live-stream", &content_uuid_str],
        );

        let app_reply = match app_reply {
            Some(bytes) if !bytes.is_empty() => bytes,
            _ => {
                // Fallback: use c2pa-manifest-json property if set
                match &settings.c2pa_manifest_json {
                    Some(json) => glib::Bytes::from(json.as_bytes()),
                    None => return,
                }
            }
        };

        // C2PA uses the same keys as DSC: private-key-path + public-key-uri.
        let (pkey_bytes, cert_bytes) = match (
            settings.private_key_path.as_deref().map(fs::read).transpose(),
            settings.public_key_uri.as_deref().map(|p| Self::read_cert_from_uri(p)).transpose(),
        ) {
            (Ok(Some(pk)), Ok(Some(cert))) => {
                gst::info!(CAT, imp = self, "C2PA signing with DSC keys (same for both layers)");
                (pk, cert)
            }
            _ => {
                gst::warning!(CAT, imp = self, "C2PA requires private-key-path and public-key-uri");
                return;
            }
        };

        let sei_bytes = self.build_dsci_sei_bytes(
            settings.hash_method,
            content_uuid,
            &manifest_uri,
            substream_length,
        );

        let exclusion = gst_c2pa_core::find_byte_range(&sei_bytes, manifest_uri.as_bytes());
        let binding = gst_c2pa_core::DataHashBinding {
            init_structure: sei_bytes,
            exclusions: exclusion.into_iter().collect(),
            uri: manifest_uri.clone(),
            manifest_json: Some(app_reply.to_vec()),
            hash_alg: gst_c2pa_core::HashAlg::Sha256,
        };
        let signer = gst_c2pa_core::SignerConfig::new(pkey_bytes, cert_bytes);

        let jumbf_result = gst_c2pa_core::generate_manifest_jumbf(&binding, &signer);

        match jumbf_result {
            Ok(jumbf_block) => {
                gst::info!(
                    CAT,
                    imp = self,
                    "Compiled C2PA JUMBF block ({} bytes) with c2pa.hash.data binding",
                    jumbf_block.len()
                );
                state.c2pa_manifest_cache = Some(jumbf_block.clone());

                // Stage the JUMBF locally for the application to pick up and
                // upload. The URI in dsci_key_source_uri comes from the URI
                // template and can differ from this local staging path.
                let staging = Self::c2pa_manifest_staging_path(
                    &manifest_uri,
                    settings.c2pa_manifest_path.as_deref(),
                    &content_uuid_str,
                );
                if let Some(parent) = staging.parent().filter(|path| !path.as_os_str().is_empty()) {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        gst::warning!(
                            CAT,
                            imp = self,
                            "Failed to create C2PA manifest directory {}: {}",
                            parent.display(),
                            e
                        );
                    }
                }
                let staging_str = staging.to_string_lossy();
                if let Err(e) = std::fs::write(&staging, &jumbf_block) {
                    gst::warning!(
                        CAT,
                        imp = self,
                        "Failed to stage C2PA manifest to {}: {}",
                        staging.display(),
                        e
                    );
                } else {
                    gst::info!(
                        CAT,
                        imp = self,
                        "C2PA manifest staged to {}",
                        staging.display()
                    );
                }

                let s = gst::Structure::builder("c2pa-manifest-result")
                    .field("generation-status", "ok")
                    .field("manifest-uri", manifest_uri.as_str())
                    .field("manifest-path", staging_str.as_ref())
                    .field("details", "c2pa.hash.data bound to DSCI SEI with exclusions for key_source_uri")
                    .build();
                let _ = obj.post_message(
                    gst::message::Element::builder(s)
                        .src(obj)
                        .build(),
                );
            }
            Err(e) => {
                gst::warning!(CAT, imp = self, "Failed to compile C2PA manifest: {}", e);
            }
        }
    }

    /// Resolves the local staging path for a generated C2PA manifest.
    ///
    /// A configured `c2pa-manifest-path` takes precedence, then a `file://`
    /// manifest URI, and finally the system temporary directory.
    fn c2pa_manifest_staging_path(
        manifest_uri: &str,
        configured: Option<&str>,
        uuid: &str,
    ) -> PathBuf {
        if let Some(path) = configured.filter(|path| !path.is_empty()) {
            return PathBuf::from(path.replace("{uuid}", uuid));
        }

        if let Ok(url) = url::Url::parse(manifest_uri) {
            if url.scheme() == "file" {
                if let Ok(path) = url.to_file_path() {
                    return path;
                }
            }
        }

        std::env::temp_dir().join(format!("dsc-c2pa-{uuid}.c2pa"))
    }

    /// Reads certificate bytes from a URI (supports file:// and http(s):// schemes).
    fn read_cert_from_uri(uri: &str) -> std::io::Result<Vec<u8>> {
        crate::common::fetch_uri(uri, std::time::Duration::from_secs(5))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::NotFound, e))
    }

    /// Builds the serialized DSCI SEI payload bytes for C2PA `c2pa.hash.data` binding.
    ///
    /// The returned byte buffer represents the DSCI SEI message as it appears in the bitstream
    /// (excluding the NAL unit header and SEI payload type). The `dsci_key_source_uri` bytes
    /// are embedded so that `gst-c2pa-core` can locate and exclude them when computing the hash.
    fn build_dsci_sei_bytes(
        &self,
        hash_method: HashMethod,
        content_uuid: Option<[u8; 16]>,
        key_source_uri: &str,
        _substream_length: u32,
    ) -> Vec<u8> {
        // DSCI SEI payload — simplified serialization for hashing.
        // Fields: dsci_id | hash_method_type | flags_byte | num_vss_minus1 |
        //         vss_flags | signed_content_start | key_source_uri | content_uuid (if present)
        let hash_method_byte: u8 = hash_method.into();

        let mut buf = Vec::new();

        // dsci_id (8 bits) — always 0 for single verification system
        buf.push(0x00);

        // dsci_hash_method_type (8 bits)
        buf.push(hash_method_byte);

        // Flags byte:
        //   dsci_key_retrieval_mode_idc (1 bit) = 0 (trust record / C2PA)
        //   dsci_use_key_register_idx_flag (1 bit) = 0 (URI specifies certificate directly)
        //   dsci_content_uuid_present_flag (1 bit) = 1 if uuid present
        //   dsci_num_verification_substreams_minus1 (5 bits) = 0 (1 substream)
        let uuid_present = content_uuid.is_some();
        let flags: u8 = if uuid_present { 0x20 } else { 0x00 }; // bit 5: content_uuid_present
        buf.push(flags);

        // dsci_vss_implicit_association_mode_flag (1 bit) = 0
        // dsci_signed_content_start_flag (1 bit) = 1  (first DSCI in stream)
        // dsci_sei_signing_flag (1 bit) = 0
        // dsci_alignment_zero_bit (1 bit) = 0
        // padding (4 bits)
        buf.push(0x40); // 0100_0000: signed_content_start_flag=1

        // dsci_key_source_uri — variable-length string (null-terminated for ease of exclusion)
        // The byte offset of this field within `buf` is what gst-c2pa-core will exclude.
        buf.extend_from_slice(key_source_uri.as_bytes());
        buf.push(0x00); // null terminator (optional, ensures clean exclusion boundary)

        // dsci_content_uuid (128 bits) — if present
        if let Some(uuid) = content_uuid {
            buf.extend_from_slice(&uuid);
        }

        buf
    }
}