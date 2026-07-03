// Copyright (C) 2025, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

use glib::{ParamSpec, ParamSpecString, Value};

use gst::glib;
use gst::prelude::*;
use gst::subclass::prelude::*;

use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Public};
use openssl::sign::Verifier;
use openssl::x509::X509;

use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::LazyLock;
use std::collections::{HashMap, VecDeque};
use url::Url;

use anyhow::Result;

use uuid::Uuid;

use crate::common::HashMethod;
use crate::nal_parser::{NalParser, NalUnits, VideoCodec};
use crate::dsc_substream::DscSubstreamManager;

/// Reconstruct DSCI SEI payload bytes from parsed fields, matching the
/// serialization format used by the signer's `build_dsci_sei_bytes`.
pub(crate) fn reconstruct_dsci_sei_bytes(
    hash_method_type: u8,
    content_uuid: Option<[u8; 16]>,
    key_source_uri: &str,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0x00); // dsci_id
    buf.push(hash_method_type); // dsci_hash_method_type
    let uuid_present = content_uuid.is_some();
    let flags: u8 = if uuid_present { 0x20 } else { 0x00 };
    buf.push(flags);
    buf.push(0x40); // signed_content_start_flag=1
    buf.extend_from_slice(key_source_uri.as_bytes());
    buf.push(0x00); // null terminator
    if let Some(uuid) = content_uuid {
        buf.extend_from_slice(&uuid);
    }
    buf
}

static CAT: LazyLock<gst::DebugCategory> = LazyLock::new(|| {
    gst::DebugCategory::new(
        "dscverifier",
        gst::DebugColorFlags::empty(),
        Some("GstDscVerifier"),
    )
});

#[derive(Debug, Clone, Copy, PartialEq)]
enum CertVerificationStatus {
    Unverified,
    Verified,
    Untrusted,
    Error,
}

#[derive(Clone, Debug)]
struct C2paVerificationResult {
    status: &'static str,
    result: Option<gst_c2pa_core::C2paValidationResult>,
    error: Option<String>,
}

struct GopVerificationState {
    dsc_manager: Option<DscSubstreamManager>,
    gop_started: bool,
    nal_parser: Option<NalParser>,
    public_key_cache: HashMap<String, PKey<Public>>,
    cert_verification_cache: HashMap<String, CertVerificationStatus>,
    current_hash_method: Option<HashMethod>,
    current_cert_uri: Option<String>,
    current_cert_status: CertVerificationStatus,
    current_dsci_key_source_uri: Option<String>,
    current_content_uuid: Option<[u8; 16]>,
    current_hash_method_type: u8,
    // C2PA: raw DSCI SEI bytes for hash verification
    current_dsci_sei_bytes: Option<Vec<u8>>,
    // C2PA: key_retrieval_mode_idc from DSCI SEI (0=trust record, 1=certificate)
    current_key_retrieval_mode_idc: u32,
    // C2PA: cached manifest JUMBF bytes keyed by URI, avoids re-fetching on every GOP
    c2pa_manifest_cache: Option<(String, Vec<u8>)>,
    // C2PA: validation outcome for the current GOP
    current_c2pa_result: Option<C2paVerificationResult>,
    // C2PA: cached validation outcome keyed by URI and DSCI bytes
    c2pa_result_cache: Option<(String, Vec<u8>, C2paVerificationResult)>,
}

impl Default for GopVerificationState {
    fn default() -> Self {
        Self {
            dsc_manager: None,
            gop_started: false,
            nal_parser: None,
            public_key_cache: HashMap::new(),
            cert_verification_cache: HashMap::new(),
            current_hash_method: None,
            current_cert_uri: None,
            current_cert_status: CertVerificationStatus::Unverified,
            current_dsci_key_source_uri: None,
            current_content_uuid: None,
            current_hash_method_type: 0,
            current_dsci_sei_bytes: None,
            current_key_retrieval_mode_idc: 1,
            c2pa_manifest_cache: None,
            current_c2pa_result: None,
            c2pa_result_cache: None,
        }
    }
}

struct Settings {
    key_store_path: Option<String>,
    trust_store_path: Option<String>,
    fail_on_verification_error: bool,
    buffer: bool,
    cache_c2pa_manifest: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            key_store_path: None,
            trust_store_path: None,
            fail_on_verification_error: false,
            buffer: true,
            cache_c2pa_manifest: false,
        }
    }
}

#[derive(Default)]
struct State {
    gop_state: GopVerificationState,
    sinkpad: Option<gst::Pad>,
    srcpad: Option<gst::Pad>,
    /// Buffered access units when `buffer=true` (not yet output)
    queued_buffers: VecDeque<gst::Buffer>,
    /// Measured GOP duration, updated after each drained GOP (used for latency reporting)
    gop_latency: Option<gst::ClockTime>,
}

#[derive(Default)]
pub struct DscVerifier {
    settings: Mutex<Settings>,
    state: Mutex<State>,
}

#[glib::object_subclass]
impl ObjectSubclass for DscVerifier {
    const NAME: &'static str = "GstDscVerifier";
    type Type = super::DscVerifier;
    type ParentType = gst::Element;
}

impl ObjectImpl for DscVerifier {
    fn set_property(&self, _id: usize, value: &Value, pspec: &ParamSpec) {
        match pspec.name() {
            "key-store-path" => {
                let path = value.get::<&str>().unwrap();
                self.settings.lock().unwrap().key_store_path = Some(path.to_string());
                gst::info!(CAT, "Set key-store-path property to {}", path);
            }
            "trust-store-path" => {
                let path = value.get::<&str>().unwrap();
                self.settings.lock().unwrap().trust_store_path = Some(path.to_string());
                gst::info!(CAT, "Set trust-store-path property to {}", path);
            }
            "fail-on-verification-error" => {
                let fail = value.get::<bool>().unwrap();
                self.settings.lock().unwrap().fail_on_verification_error = fail;
                gst::info!(CAT, "Set fail-on-verification-error property to {}", fail);
            }
            "buffer" => {
                let buffer = value.get::<bool>().unwrap();
                self.settings.lock().unwrap().buffer = buffer;
                gst::info!(CAT, "Set buffer property to {}", buffer);
            }
            "cache-c2pa-manifest" => {
                let enable = value.get::<bool>().unwrap();
                self.settings.lock().unwrap().cache_c2pa_manifest = enable;
                gst::info!(CAT, "Set cache-c2pa-manifest property to {}", enable);
            }
            _ => {}
        }
    }

    fn property(&self, _id: usize, pspec: &ParamSpec) -> Value {
        let settings = self.settings.lock().unwrap();
        match pspec.name() {
            "key-store-path" => settings.key_store_path.clone().to_value(),
            "trust-store-path" => settings.trust_store_path.clone().to_value(),
            "fail-on-verification-error" => settings.fail_on_verification_error.to_value(),
            "buffer" => settings.buffer.to_value(),
            "cache-c2pa-manifest" => settings.cache_c2pa_manifest.to_value(),
            _ => Value::from_type(pspec.value_type()),
        }
    }

    fn properties() -> &'static [ParamSpec] {
        static PROPERTIES: LazyLock<Vec<ParamSpec>> = LazyLock::new(|| vec![
            ParamSpecString::builder("key-store-path")
                .nick("Key Store Path")
                .blurb("Directory path where public key files are stored (keyStoreDir)")
                .readwrite()
                .build(),
            ParamSpecString::builder("trust-store-path")
                .nick("Trust Store Path")
                .blurb("PEM file or directory with trusted CA certificates (trustStoreDir)")
                .readwrite()
                .build(),
            glib::ParamSpecBoolean::builder("fail-on-verification-error")
                .nick("Fail on Verification Error")
                .blurb("Whether to fail the pipeline when signature verification fails (default: false)")
                .default_value(false)
                .readwrite()
                .build(),
            glib::ParamSpecBoolean::builder("buffer")
                .nick("Buffer GOP")
                .blurb("Whether to buffer the full GOP before outputting after verification (default: true)")
                .default_value(true)
                .build(),
            glib::ParamSpecBoolean::builder("cache-c2pa-manifest")
                .nick("Cache C2PA Manifest")
                .blurb("Whether to cache the fetched C2PA manifest across GOPs (default: false)")
                .default_value(false)
                .build(),
        ]);
        PROPERTIES.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();

        let obj = self.obj();
        let class = obj.class();
        let templ = class.pad_template("sink").unwrap();
        let sinkpad = gst::Pad::builder_from_template(&templ)
            .name("sink")
            .chain_function(|pad, parent, buffer| {
                DscVerifier::catch_panic_pad_function(
                    parent,
                    || Err(gst::FlowError::Error),
                    |verifier| verifier.sink_chain(pad, buffer),
                )
            })
            .event_function(|pad, parent, event| {
                DscVerifier::catch_panic_pad_function(
                    parent,
                    || false,
                    |verifier| verifier.sink_event(pad, event),
                )
            })
            .iterate_internal_links_function(|pad, parent| {
                DscVerifier::catch_panic_pad_function(
                    parent,
                    || gst::Pad::iterate_internal_links_default(pad, parent),
                    |verifier| verifier.iterate_internal_links(pad),
                )
            })
            .flags(gst::PadFlags::PROXY_CAPS)
            .build();
        obj.add_pad(&sinkpad).unwrap();

        let templ = class.pad_template("src").unwrap();
        let srcpad = gst::Pad::builder_from_template(&templ)
            .name("src")
            .query_function(|pad, parent, query| {
                DscVerifier::catch_panic_pad_function(
                    parent,
                    || false,
                    |verifier| verifier.src_query(pad, query),
                )
            })
            .iterate_internal_links_function(|pad, parent| {
                DscVerifier::catch_panic_pad_function(
                    parent,
                    || gst::Pad::iterate_internal_links_default(pad, parent),
                    |verifier| verifier.iterate_internal_links(pad),
                )
            })
            .build();
        obj.add_pad(&srcpad).unwrap();

        let mut state = self.state.lock().unwrap();
        state.sinkpad = Some(sinkpad);
        state.srcpad = Some(srcpad);
    }
}

impl GstObjectImpl for DscVerifier {}

impl ElementImpl for DscVerifier {
    fn metadata() -> Option<&'static gst::subclass::ElementMetadata> {
        static ELEMENT_METADATA: LazyLock<gst::subclass::ElementMetadata> = LazyLock::new(|| {
            gst::subclass::ElementMetadata::new(
                "DSC Verifier",
                "Generic",
                "Verifies video buffer signatures using metadata-provided keys",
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

impl DscVerifier {
    fn resolve_cert_path(&self, cert_uri: &str, key_store_path: Option<&str>) -> String {
        // If cert_uri is an absolute file:// URL, use its path directly
        // (e.g. file:///tmp/dsc-c2pa-xxx.c2pa → /tmp/dsc-c2pa-xxx.c2pa)
        if let Ok(url) = Url::parse(cert_uri) {
            if url.scheme() == "file" {
                if let Ok(path) = url.to_file_path() {
                    if path.is_absolute() {
                        let s = path.to_string_lossy().to_string();
                        gst::debug!(CAT, imp = self, "Using absolute file path from URI '{}': {}", cert_uri, s);
                        return s;
                    }
                }
            }
        }

        if let Some(key_store_path) = key_store_path {
            let key_store_dir = Path::new(key_store_path);

            let file_name = match Url::parse(cert_uri) {
                Ok(url) => {
                    if url.scheme() != "file" {
                        gst::warning!(CAT, imp = self, "Unsupported URI scheme '{}' in key-source-uri '{}', using basename", url.scheme(), cert_uri);
                    }

                    url.path_segments()
                        .and_then(|segments| segments.filter(|s| !s.is_empty()).last())
                        .map(|s| s.to_string())
                }
                Err(_) => Path::new(cert_uri)
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string()),
            }
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| cert_uri.to_string());

            let final_path = key_store_dir.join(&file_name);
            gst::debug!(CAT, imp = self, "Resolved certificate file '{}' from key_source_uri '{}'", file_name, cert_uri);
            return final_path.to_string_lossy().to_string();
        }

        match Url::parse(cert_uri) {
            Ok(url) if url.scheme() == "file" => {
                if let Ok(path) = url.to_file_path() {
                    return path.to_string_lossy().to_string();
                }
            }
            Ok(_) | Err(_) => {}
        }

        cert_uri.to_string()
    }

    fn verify_certificate_openssl(
        &self,
        cert: &X509,
        cert_path: &str,
    ) -> CertVerificationStatus {
        gst::trace!(CAT, imp = self, "verify_certificate: called for cert_path={}", cert_path);
        let trust_store_path = self.settings.lock().unwrap().trust_store_path.clone();

        if trust_store_path.is_none() {
            gst::warning!(CAT, imp = self, "No trust store path configured, skipping certificate validation");
            return CertVerificationStatus::Unverified;
        }

        let trust_dir = trust_store_path.as_ref().unwrap();
        gst::debug!(CAT, imp = self, "Verifying certificate against trust store: {}", trust_dir);

        let subject = format!("{:?}", cert.subject_name());
        gst::info!(CAT, imp = self, "Certificate Subject: {}", subject);

        let trust_path = Path::new(trust_dir);
        if trust_path.is_dir() {
            match fs::read_dir(trust_path) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        gst::trace!(CAT, imp = self, "verify_certificate: checking CA file {}", path.display());
                        if let Some(ext) = path.extension() {
                            if ext == "crt" || ext == "pem" {
                                if let Ok(ca_data) = fs::read(&path) {
                                    if let Ok(ca_cert) = X509::from_pem(&ca_data) {
                                        let issuer_match = format!("{:?}", ca_cert.subject_name()) == format!("{:?}", cert.issuer_name());
                                        let sig_ok = ca_cert.public_key()
                                            .map(|ca_pkey| cert.verify(&ca_pkey).unwrap_or(false))
                                            .unwrap_or(false);
                                        if issuer_match && sig_ok {
                                            let issuer = format!("{:?}", cert.issuer_name());
                                            gst::info!(CAT, imp = self, "Certificate Issuer (CA): {}", issuer);
                                            gst::info!(CAT, imp = self, "\x1b[1;32mCertificate validation passed.\x1b[0m");
                                            return CertVerificationStatus::Verified;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    gst::warning!(CAT, imp = self, "\x1b[1;31mCertificate validation failed\x1b[0m");
                    CertVerificationStatus::Untrusted
                }
                Err(e) => {
                    gst::error!(CAT, imp = self, "Failed to read trust store directory: {}", e);
                    CertVerificationStatus::Error
                }
            }
        } else {
            gst::error!(CAT, imp = self, "Trust store path is not a directory: {}", trust_dir);
            CertVerificationStatus::Error
        }
    }

    fn load_public_key_from_cert_uri(
        &self,
        cert_uri: &str,
        gop_state: &mut GopVerificationState,
    ) -> std::result::Result<PKey<Public>, String> {
        if let Some(cached_key) = gop_state.public_key_cache.get(cert_uri) {
            gst::debug!(CAT, imp = self, "Using cached public key for cert_uri: {}", cert_uri);
            if let Some(&cached_status) = gop_state.cert_verification_cache.get(cert_uri) {
                gop_state.current_cert_status = cached_status;
                gst::debug!(CAT, imp = self, "Restored cached certificate status: {:?}", cached_status);
            }
            return Ok(cached_key.clone());
        }

        gst::info!(CAT, imp = self, "Loading public key from cert_uri: {}", cert_uri);

        let cert_status = if let Some(&cached_status) = gop_state.cert_verification_cache.get(cert_uri) {
            gst::debug!(CAT, imp = self, "Using cached certificate verification status for: {}", cert_uri);
            cached_status
        } else {
            CertVerificationStatus::Unverified
        };

        // Try the raw URI first; if it fails, resolve via key_store_path
        let cert_data = match fetch_uri(cert_uri, std::time::Duration::from_secs(5)) {
            Ok(data) => data,
            Err(e) => {
                gst::debug!(CAT, imp = self,
                    "Cannot load cert directly from {}: {}. Trying key-store-path fallback.",
                    cert_uri, e);

                let ks_path = self.settings.lock().unwrap().key_store_path.clone();
                match ks_path {
                    Some(ref ks) => {
                        let resolved = self.resolve_cert_path(cert_uri, Some(ks));
                        let resolved_uri = format!("file://{}", resolved);
                        gst::info!(CAT, imp = self,
                            "Fallback: resolved cert_uri '{}' → '{}'", cert_uri, resolved_uri);
                        fetch_uri(&resolved_uri, std::time::Duration::from_secs(5))
                            .map_err(|e2| format!(
                                "Failed to read certificate from {} (also tried fallback {}): {}",
                                cert_uri, resolved_uri, e2))?
                    }
                    None => {
                        return Err(format!(
                            "Failed to read certificate from {}: {}. \
                             No key-store-path configured for fallback.",
                            cert_uri, e));
                    }
                }
            }
        };

        let cert = X509::from_pem(&cert_data)
            .map_err(|e| format!("Failed to parse X.509 certificate from {}: {}", cert_uri, e))?;

        let _verification_status = if cert_status == CertVerificationStatus::Unverified {
            let status = self.verify_certificate_openssl(&cert, cert_uri);
            gop_state.cert_verification_cache.insert(cert_uri.to_string(), status);
            gop_state.current_cert_status = status;
            status
        } else {
            gop_state.current_cert_status = cert_status;
            cert_status
        };

        let pkey = cert.public_key()
            .map_err(|e| format!("Failed to extract public key from certificate {}: {}", cert_uri, e))?;

        gop_state.public_key_cache.insert(cert_uri.to_string(), pkey.clone());
        gst::info!(CAT, imp = self, "Loaded and cached public key from certificate: {}", cert_uri);
        Ok(pkey)
    }

    fn verify_rsa_pkcs1v15_signature(
        &self,
        hash_method: HashMethod,
        pkey: &PKey<Public>,
        data_packet: &[u8],
        signature: &[u8],
    ) -> std::result::Result<bool, String> {
        let md = match hash_method {
            HashMethod::Sha1 => MessageDigest::sha1(),
            HashMethod::Sha224 => MessageDigest::sha224(),
            HashMethod::Sha256 => MessageDigest::sha256(),
            HashMethod::Sha384 => MessageDigest::sha384(),
            HashMethod::Sha512 => MessageDigest::sha512(),
        };

        let mut verifier = Verifier::new(md, pkey)
            .map_err(|e| format!("Failed to create verifier for {:?}: {}", hash_method, e))?;
        verifier.update(data_packet)
            .map_err(|e| format!("Verification failed: {}", e))?;
        verifier.verify(signature)
            .map_err(|e| format!("Signature verification error: {}", e))
    }

    fn handle_initialization_meta(
        &self,
        init_meta: &gst_video::video_meta::VideoDSCInitializationMeta,
        gop_state: &mut GopVerificationState,
    ) -> Result<(), gst::FlowError> {
        let obj = self.obj();
        let dsc_init = init_meta.dsc_initialization();

        gst::debug!(CAT, imp = self, "DSC initialization - id: {}, hash_method: {}, key_retrieval_mode: {}",
            dsc_init.id(), dsc_init.hash_method_type(), dsc_init.key_retrieval_mode_idc());

        let hash_method = HashMethod::from(dsc_init.hash_method_type());
        let cert_uri = dsc_init.key_source_uri().map(|s| s.to_string());

        let current_uri = gop_state.current_cert_uri.as_deref();
        let new_uri = cert_uri.as_deref();
        let uri_changed = current_uri != new_uri;
        let is_segment_start = dsc_init.signed_content_start_flag();

        let manager_exists = gop_state.dsc_manager.is_some();
        gst::info!(CAT, imp = self,
            "State check - manager_exists: {}, Current: {:?}, New: {:?}, Changed: {}, SegmentStart: {}",
            manager_exists, current_uri, new_uri, uri_changed, is_segment_start);

        if manager_exists && !uri_changed {
            gst::info!(CAT, imp = self, "Continuing existing segment - creating new substream for next GOP");

            if let Some(ref mut manager) = gop_state.dsc_manager {
                *manager = match DscSubstreamManager::new(
                    hash_method,
                    dsc_init.hash_method_type(),
                    if dsc_init.content_uuid_present_flag() { Some(*dsc_init.content_uuid()) } else { None },
                ) {
                    Ok(mut new_manager) => {
                        new_manager.last_digest = manager.last_digest.clone();
                        new_manager
                    },
                    Err(e) => {
                        gst::error!(CAT, imp = self, "Failed to create new substream: {}", e);
                        return Err(gst::FlowError::Error);
                    }
                };
            }

            gop_state.gop_started = true;

            return Ok(());
        }

        if manager_exists {
            if uri_changed && is_segment_start {
                gst::warning!(CAT, imp = self,
                    "⚠️ DSC re-initializing with DIFFERENT certificate URI - creating NEW signed segment");
            }
            gst::info!(CAT, imp = self, "DscSubstreamManager reset for new segment");
        } else {
            gst::info!(CAT, imp = self, "First DSC initialization");
        }

        gop_state.dsc_manager = None;
        gop_state.gop_started = false;

        gop_state.current_hash_method = Some(hash_method);
        gop_state.current_cert_uri = cert_uri.clone();

        // C2PA: store DSCI data for later verification
        gop_state.current_dsci_key_source_uri = dsc_init.key_source_uri().map(|s| s.to_string());
        gop_state.current_hash_method_type = dsc_init.hash_method_type();
        gop_state.current_key_retrieval_mode_idc = dsc_init.key_retrieval_mode_idc();
        gop_state.current_content_uuid = if dsc_init.content_uuid_present_flag() {
            Some(*dsc_init.content_uuid())
        } else {
            None
        };

        // C2PA: reconstruct DSCI SEI bytes for hash verification
        gop_state.current_dsci_sei_bytes = Some(reconstruct_dsci_sei_bytes(
            gop_state.current_hash_method_type,
            gop_state.current_content_uuid,
            gop_state.current_dsci_key_source_uri.as_deref().unwrap_or(""),
        ));

        let content_uuid = gop_state.current_content_uuid;

        let new_dsc_manager = match DscSubstreamManager::new(
            hash_method,
            dsc_init.hash_method_type(),
            content_uuid,
        ) {
            Ok(manager) => manager,
            Err(e) => {
                gst::element_error!(obj, gst::CoreError::Failed, ["Failed to create DscSubstreamManager: {}", e]);
                return Err(gst::FlowError::Error);
            }
        };

        gop_state.dsc_manager = Some(new_dsc_manager);
        gop_state.gop_started = true;

        gst::debug!(CAT, imp = self, "DSC parameters - hash_method: {:?}, content_uuid_present: {}, cert_uri: {:?}",
            hash_method, dsc_init.content_uuid_present_flag(), cert_uri);

        Ok(())
    }

    fn extract_nal_units(
        &self,
        buffer: &gst::BufferRef,
        gop_state: &GopVerificationState,
    ) -> Result<NalUnits, gst::FlowError> {
        let obj = self.obj();

        let map = match buffer.map_readable() {
            Ok(m) => m,
            Err(_) => {
                gst::element_error!(obj, gst::CoreError::Failed, ["Failed to map buffer for reading"]);
                return Err(gst::FlowError::Error);
            }
        };

        if let Some(ref nal_parser) = gop_state.nal_parser {
            match nal_parser.extract_signable_data(&map) {
                Ok(nal_units) => {
                    gst::trace!(CAT, imp = self, "Extracted {} NAL units from {} raw bytes",
                        nal_units.len(), map.len());
                    Ok(nal_units)
                },
                Err(e) => {
                    gst::element_error!(obj, gst::CoreError::Failed, ["NAL parsing failed: {}", e]);
                    Err(gst::FlowError::Error)
                }
            }
        } else {
            gst::element_error!(obj, gst::CoreError::Failed, ["No NAL parser available"]);
            Err(gst::FlowError::Error)
        }
    }

    fn add_nal_units_to_substream(
        &self,
        nal_units: &NalUnits,
        substream_id: usize,
        gop_state: &mut GopVerificationState,
        is_verification_buffer: bool,
    ) -> Result<(), gst::FlowError> {
        if let Some(ref mut dsc_manager) = gop_state.dsc_manager {
            for nal_data in nal_units {
                if let Err(e) = dsc_manager.add_to_substream(substream_id, nal_data) {
                    gst::error!(CAT, imp = self, "Failed to add NAL to substream: {}", e);
                    return Err(gst::FlowError::Error);
                }

                if is_verification_buffer {
                    gst::debug!(CAT, imp = self, "Added verification NAL to substream {}, size: {}, first 32: {:02x?}",
                        substream_id, nal_data.len(), &nal_data[..std::cmp::min(32, nal_data.len())]);
                } else {
                    gst::trace!(CAT, imp = self, "Added NAL to substream {}, size: {}, first 32: {:02x?}, last 32: {:02x?}",
                        substream_id, nal_data.len(),
                        &nal_data[..std::cmp::min(32, nal_data.len())],
                        &nal_data[nal_data.len().saturating_sub(32)..]);
                }
            }
        }
        Ok(())
    }

    fn get_substream_id(
        &self,
        selection_meta: Option<&gst_video::video_meta::VideoDSCSelectionMeta>,
        default_id: usize,
    ) -> usize {
        if let Some(sel_meta) = selection_meta {
            let substream = sel_meta.dsc_selection().verification_substream_id() as usize;
            gst::trace!(CAT, imp = self, "Found DSC selection metadata, using substream: {}", substream);
            substream
        } else {
            default_id
        }
    }

    fn get_verification_params(
        &self,
        gop_state: &mut GopVerificationState,
    ) -> Result<(HashMethod, PKey<Public>), gst::FlowError> {
        let obj = self.obj();

        let hash_method = match gop_state.current_hash_method {
            Some(method) => method,
            None => {
                gst::element_error!(obj, gst::CoreError::Failed, ["No hash method stored from initialization metadata"]);
                return Err(gst::FlowError::Error);
            }
        };

        let cert_uri = gop_state.current_cert_uri.clone();

        let pkey = if let Some(ref uri) = cert_uri {
            // Route based on key_retrieval_mode_idc:
            //   0 = trust record → extract cert from C2PA manifest if .c2pa,
            //       otherwise try loading directly (may still be a valid cert URI)
            //   1 = direct cert  → load from URI (file:// or http(s)://)
            if gop_state.current_key_retrieval_mode_idc == 0 {
                if uri.ends_with(".c2pa") {
                    gst::info!(CAT, imp = self,
                        "C2PA mode (mode_idc=0): verifying manifest at '{}'", uri);
                    self.verify_c2pa_manifest_and_extract_key(uri, gop_state)
                        .map_err(|e| {
                            gst::error!(CAT, imp = self, "Failed to verify C2PA manifest and extract cert: {}", e);
                            gst::FlowError::Error
                        })?
                } else {
                    gst::warning!(CAT, imp = self,
                        "C2PA mode (mode_idc=0) but URI doesn't end with .c2pa: '{}'. Attempting to load as direct cert.",
                        uri);
                    self.load_public_key_from_cert_uri(uri, gop_state)
                        .map_err(|e| {
                            gst::error!(CAT, imp = self, "Failed to load public key: {}", e);
                            gst::FlowError::Error
                        })?
                }
            } else {
                self.load_public_key_from_cert_uri(uri, gop_state)
                    .map_err(|e| {
                        gst::error!(CAT, imp = self, "Failed to load public key: {}", e);
                        gst::FlowError::Error
                    })?
            }
        } else {
            gst::element_error!(obj, gst::CoreError::Failed, ["No key_source_uri stored from DSC initialization metadata"]);
            return Err(gst::FlowError::Error);
        };

        Ok((hash_method, pkey))
    }

    /// Verifies the C2PA manifest and extracts the signer's public key.
    ///
    /// The manifest is the key source in `key_retrieval_mode_idc=0`, so its
    /// signature, trust chain and `c2pa.hash.data` binding must be checked
    /// before the key is used to verify the DSC signature.
    fn verify_c2pa_manifest_and_extract_key(
        &self,
        manifest_uri: &str,
        gop_state: &mut GopVerificationState,
    ) -> std::result::Result<PKey<Public>, String> {
        let jumbf_data = self.fetch_or_cache_c2pa_manifest(manifest_uri, gop_state)?;

        let cert_pem = gst_c2pa_core::extract_cert_chain_from_manifest(&jumbf_data)
            .map_err(|e| format!("Failed to extract cert from C2PA manifest: {}", e))?;

        let cert = X509::from_pem(cert_pem.as_bytes())
            .map_err(|e| format!("Failed to parse X.509 cert from C2PA manifest: {}", e))?;
        let pkey = cert.public_key()
            .map_err(|e| format!("Failed to extract public key from C2PA cert: {}", e))?;

        let dsci_sei_bytes = gop_state
            .current_dsci_sei_bytes
            .clone()
            .ok_or_else(|| "No DSCI SEI bytes available for C2PA verification".to_string())?;

        let cached = gop_state
            .c2pa_result_cache
            .as_ref()
            .filter(|(uri, bytes, _)| {
                uri.as_str() == manifest_uri && bytes.as_slice() == dsci_sei_bytes.as_slice()
            })
            .map(|(_, _, result)| result.clone());

        let c2pa_result = if let Some(cached) = cached {
            cached
        } else {
            let result = self.verify_c2pa_record(manifest_uri, &jumbf_data, &dsci_sei_bytes);
            gop_state.c2pa_result_cache =
                Some((manifest_uri.to_string(), dsci_sei_bytes, result.clone()));
            result
        };

        gop_state.current_cert_status = match c2pa_result.result.as_ref() {
            Some(result) if result.is_valid && result.hash_binding_valid => {
                CertVerificationStatus::Verified
            }
            Some(_) => CertVerificationStatus::Untrusted,
            None => CertVerificationStatus::Error,
        };
        gop_state.current_c2pa_result = Some(c2pa_result);

        gst::info!(CAT, imp = self,
            "Successfully verified C2PA manifest and extracted signer cert");
        Ok(pkey)
    }

    fn verify_c2pa_record(
        &self,
        manifest_uri: &str,
        jumbf_data: &[u8],
        dsci_sei_bytes: &[u8],
    ) -> C2paVerificationResult {
        let binding = gst_c2pa_core::DataHashBinding {
            init_structure: dsci_sei_bytes.to_vec(),
            exclusions: Vec::new(),
            uri: manifest_uri.to_string(),
            manifest_json: None,
            hash_alg: gst_c2pa_core::HashAlg::Sha256,
        };

        let trust_pem = match self.load_trust_store() {
            Ok(trust_pem) => trust_pem,
            Err(err) => {
                gst::warning!(CAT, imp = self, "C2PA trust store error: {}", err);
                return C2paVerificationResult {
                    status: "verification-error",
                    result: None,
                    error: Some(err),
                };
            }
        };

        match gst_c2pa_core::verify_manifest_jumbf(jumbf_data, &binding, &trust_pem) {
            Ok(result) => C2paVerificationResult {
                status: c2pa_status(&result),
                result: Some(result),
                error: None,
            },
            Err(err) => {
                gst::warning!(CAT, imp = self, "C2PA verification error: {}", err);
                C2paVerificationResult {
                    status: "verification-error",
                    result: None,
                    error: Some(format!("C2PA verification failed: {err}")),
                }
            }
        }
    }

    fn finalize_and_verify(
        &self,
        dsc_verification: &gst_video::H274DigitallySignedContentVerification,
        substream_id: usize,
        gop_state: &mut GopVerificationState,
    ) -> Result<(), gst::FlowError> {
        let obj = self.obj();

        let (hash_method, pkey) = self.get_verification_params(gop_state)?;
        let cert_status = gop_state.current_cert_status;
        if let Some(ref mut dsc_manager) = gop_state.dsc_manager {
            gst::debug!(CAT, imp = self, "About to create data packet from accumulated substream data");
            match dsc_manager.create_data_packet(substream_id) {
                Ok(data_packet) => {
                    self.verify_signature(
                        dsc_verification,
                        &data_packet,
                        hash_method,
                        &pkey,
                        cert_status,
                        gop_state,
                    )?;
                },
                Err(e) => {
                    gst::element_error!(obj, gst::CoreError::Failed, ["Failed to create data packet for verification: {}", e]);
                    return Err(gst::FlowError::Error);
                }
            }

            gop_state.gop_started = false;
        } else {
            gst::warning!(CAT, imp = self, "Received verification metadata but no DSC manager available");
        }

        Ok(())
    }

    fn verify_signature(
        &self,
        dsc_verification: &gst_video::H274DigitallySignedContentVerification,
        data_packet: &[u8],
        hash_method: HashMethod,
        pkey: &PKey<Public>,
        cert_status: CertVerificationStatus,
        gop_state: &mut GopVerificationState,
    ) -> Result<(), gst::FlowError> {
        let obj = self.obj();
        gst::debug!(CAT, imp = self, "Verifying substream data packet: {} bytes with hash method: {:?}", data_packet.len(), hash_method);
        let signature = dsc_verification.signature();
        gst::log!(CAT, imp = self, "Data packet content (first 32 bytes): {:02x?}", &data_packet[..std::cmp::min(32, data_packet.len())]);
        gst::log!(CAT, imp = self, "Signature content (hex): {:02x?}", &signature[..std::cmp::min(32, signature.len())]);
        gst::log!(CAT, imp = self, "Verifying signature ({} bytes) against substream data packet", signature.len());

        let fail_on_error = self.settings.lock().unwrap().fail_on_verification_error;
        match self.verify_rsa_pkcs1v15_signature(hash_method, pkey, data_packet, signature) {
            Ok(true) => {
                match cert_status {
                    CertVerificationStatus::Verified => {
                        gst::info!(CAT, imp = self, "✅ Signature is valid");
                    }
                    CertVerificationStatus::Untrusted => {
                        gst::warning!(CAT, imp = self, "⚠️ Signature is valid, but CA is untrusted");
                    }
                    CertVerificationStatus::Unverified => {
                        gst::info!(CAT, imp = self, "✅ Signature is valid (certificate not verified)");
                    }
                    CertVerificationStatus::Error => {
                        gst::warning!(CAT, imp = self, "✅ Signature is valid (certificate verification error)");
                    }
                }

                // This message reports the DSC signature only. In C2PA mode
                // the aggregate verdict is carried by
                // dsc-c2pa-verification-result.dsc-status.
                let c2pa_mode = is_c2pa_gop_state(gop_state);
                let c2pa_valid = gop_state
                    .current_c2pa_result
                    .as_ref()
                    .and_then(|c2pa| c2pa.result.as_ref())
                    .is_some_and(|result| result.is_valid && result.hash_binding_valid);

                let content_uuid = gop_state
                    .current_content_uuid
                    .as_ref()
                    .map(uuid_to_string)
                    .unwrap_or_default();
                let s = gst::Structure::builder("dsc-verification-result")
                    .field("verified", true)
                    .field("certificate-trusted", cert_status == CertVerificationStatus::Verified)
                    .field("certificate-status", format!("{:?}", cert_status))
                    .field("data-packet-size", data_packet.len() as u64)
                    .field("signature-size", signature.len() as u64)
                    .field("content-uuid", content_uuid.as_str())
                    .build();
                let msg = gst::message::Element::new(s);
                let _ = obj.post_message(msg);

                // C2PA verification alongside DSC
                self.emit_c2pa_verification_result(&obj, true, gop_state);

                if c2pa_mode && !c2pa_valid {
                    if fail_on_error {
                        gst::error!(CAT, imp = self, "C2PA verification failed");
                        return Err(gst::FlowError::Error);
                    } else {
                        gst::warning!(CAT, imp = self, "C2PA verification failed, continuing due to fail-on-verification-error=false");
                    }
                } else if cert_status == CertVerificationStatus::Untrusted {
                    if fail_on_error {
                        gst::error!(CAT, imp = self, "Signature valid but certificate is untrusted");
                        return Err(gst::FlowError::Error);
                    } else {
                        gst::warning!(CAT, imp = self, "Signature valid but certificate is untrusted, continuing due to fail-on-verification-error=false");
                    }
                }

                Ok(())
            },
            Ok(false) => {
                gst::error!(CAT, imp = self, "Substream signature verification failed");

                let s = gst::Structure::builder("dsc-verification-result")
                    .field("verified", false)
                    .field("data-packet-size", data_packet.len() as u64)
                    .field("signature-size", signature.len() as u64)
                    .field("error", "Signature verification failed")
                    .build();
                let msg = gst::message::Element::new(s);
                let _ = obj.post_message(msg);

                self.emit_c2pa_verification_result(&obj, false, gop_state);

                if fail_on_error {
                    gst::error!(CAT, imp = self, "Failing due to verification failure (fail-on-verification-error=true)");
                    Err(gst::FlowError::Error)
                } else {
                    gst::warning!(CAT, imp = self, "Continuing despite verification failure (fail-on-verification-error=false)");
                    Ok(())
                }
            },
            Err(e) => {
                gst::error!(CAT, imp = self, "Error during signature verification: {}", e);

                let s = gst::Structure::builder("dsc-verification-result")
                    .field("verified", false)
                    .field("data-packet-size", data_packet.len() as u64)
                    .field("signature-size", signature.len() as u64)
                    .field("error", format!("Verification error: {}", e))
                    .build();
                let msg = gst::message::Element::new(s);
                let _ = obj.post_message(msg);

                self.emit_c2pa_verification_result(&obj, false, gop_state);

                if fail_on_error {
                    gst::error!(CAT, imp = self, "Failing due to verification error (fail-on-verification-error=true)");
                    Err(gst::FlowError::Error)
                } else {
                    gst::warning!(CAT, imp = self, "Continuing despite verification error (fail-on-verification-error=false)");
                    Ok(())
                }
            }
        }
    }

    fn iterate_internal_links(&self, pad: &gst::Pad) -> gst::Iterator<gst::Pad> {
        let state = self.state.lock().unwrap();
        let otherpad = match pad.direction() {
            gst::PadDirection::Src => state.sinkpad.clone(),
            gst::PadDirection::Sink => state.srcpad.clone(),
            _ => unreachable!(),
        };
        if let Some(otherpad) = otherpad {
            gst::Iterator::from_vec(vec![otherpad])
        } else {
            gst::Iterator::from_vec(vec![])
        }
    }

    fn sink_chain(
        &self,
        _pad: &gst::Pad,
        buffer: gst::Buffer,
    ) -> Result<gst::FlowSuccess, gst::FlowError> {
        let buffer_mode = self.settings.lock().unwrap().buffer;

        let srcpad = {
            let state = self.state.lock().unwrap();
            state.srcpad.clone().ok_or(gst::FlowError::Error)?
        };

        let mut state = self.state.lock().unwrap();
        let gop_state = &mut state.gop_state;

        let initialization_meta = buffer.meta::<gst_video::video_meta::VideoDSCInitializationMeta>();
        let verification_meta = buffer.meta::<gst_video::video_meta::VideoDSCVerificationMeta>();
        let selection_meta = buffer.meta::<gst_video::video_meta::VideoDSCSelectionMeta>();

        let was_gop_started_before = gop_state.gop_started;

        if let Some(init_meta) = initialization_meta {
            self.handle_initialization_meta(&init_meta, gop_state)?;
        }

        // Capture whether the GOP was active BEFORE processing metas —
        // finalize_and_verify() resets gop_started, but we still need to drain.
        let gop_was_active = was_gop_started_before || gop_state.gop_started;

        let is_verification = verification_meta.is_some();

        if let Some(verif_meta) = verification_meta {
            self.handle_verification_meta_inner(&buffer, &verif_meta, selection_meta.as_deref(), gop_state)?;
        } else {
            self.handle_regular_buffer_inner(&buffer, selection_meta.as_deref(), gop_state)?;
        }

        if buffer_mode && gop_was_active {
            // Buffering mode: queue the buffer, do not output yet
            state.queued_buffers.push_back(buffer);

            if is_verification {
                // Verification completed (bus message already posted by verify_signature).
                // Measure GOP duration from timestamps for latency reporting.
                let gop_duration = {
                    let first_pts = state.queued_buffers.front()
                        .and_then(|b| b.pts());
                    let last_buf = state.queued_buffers.back().unwrap();
                    let last_end = last_buf.pts().opt_add(last_buf.duration());
                    match (first_pts, last_end) {
                        (Some(first), Some(last)) => last.opt_sub(first),
                        _ => None,
                    }
                };

                // Now drain all queued buffers: push them in order to srcpad.
                gst::debug!(CAT, imp = self, "Draining {} queued buffers after verification (GOP duration: {:?})",
                    state.queued_buffers.len(),
                    gop_duration);
                let buffers: Vec<_> = state.queued_buffers.drain(..).collect();
                drop(state);

                // Update measured latency and trigger pipeline renegotiation
                if let Some(duration) = gop_duration {
                    self.state.lock().unwrap().gop_latency = Some(duration);
                    self.post_message(gst::message::Latency::builder().src(&*self.obj()).build());
                }

                for buf in buffers {
                    srcpad.push(buf)?;
                }
            }

            Ok(gst::FlowSuccess::Ok)
        } else {
            // Passthrough mode or GOP not yet started: push immediately
            drop(state);
            srcpad.push(buffer)
        }
    }

    fn sink_event(&self, pad: &gst::Pad, event: gst::Event) -> bool {
        let obj = self.obj();
        match event.view() {
            gst::EventView::Caps(caps) => {
                gst::debug!(CAT, imp = self, "Received caps: {}", caps.caps());
                if let Ok((codec, stream_format)) = VideoCodec::from_caps(caps.caps()) {
                    let mut state = self.state.lock().unwrap();
                    state.gop_state.nal_parser = Some(NalParser::new(codec, stream_format));
                    gst::info!(CAT, imp = self, "Initialized NAL parser for codec: {:?}, stream-format: {:?}", codec, stream_format);
                } else {
                    gst::warning!(CAT, imp = self, "Could not determine codec from caps");
                }
            }
            gst::EventView::FlushStop(_flush) => {
                gst::debug!(CAT, obj = obj, "flushing stored data");
                let mut state = self.state.lock().unwrap();
                state.gop_state = GopVerificationState {
                    nal_parser: state.gop_state.nal_parser.clone(),
                    ..Default::default()
                };
                state.queued_buffers.clear();
                state.gop_latency = None;
            }
            gst::EventView::Eos(_eos) => {
                // Drain any buffered data and forward EOS
                let mut state = self.state.lock().unwrap();
                state.queued_buffers.clear();
                state.gop_latency = None;
                drop(state);
            }
            _ => (),
        }

        gst::Pad::event_default(pad, Some(&*obj), event)
    }

    fn src_query(&self, pad: &gst::Pad, query: &mut gst::QueryRef) -> bool {
        let obj = self.obj();
        match query.view_mut() {
            gst::QueryViewMut::Latency(latency) => {
                let mut upstream_query = gst::query::Latency::new();
                let otherpad = {
                    let state = self.state.lock().unwrap();
                    state.sinkpad.clone()
                };
                let Some(otherpad) = otherpad else {
                    return false;
                };
                let ret = otherpad.peer_query(&mut upstream_query);

                if ret {
                    let (live, mut min, mut max) = upstream_query.result();
                    let buffer_mode = self.settings.lock().unwrap().buffer;
                    if buffer_mode {
                        if let Some(gop_lat) = self.state.lock().unwrap().gop_latency {
                            min += gop_lat;
                            max = max.opt_add(gop_lat);
                        }
                        // If no measurement yet, first GOP passes through and latency
                        // will be updated when it drains (via post_message(Latency)).
                    }
                    latency.set(live, min, max);
                    gst::debug!(
                        CAT,
                        obj = pad,
                        "Latency query response: live {} min {} max {} (buffer_mode={})",
                        live,
                        min,
                        max.display(),
                        buffer_mode
                    );
                }
                ret
            }
            _ => gst::Pad::query_default(pad, Some(&*obj), query),
        }
    }

    /// Internal: handles regular buffer (non-DSC metadata) for the chain path.
    /// Takes a buffer reference instead of borrowing the full buffer to allow
    /// the caller to own and push the buffer afterward.
    fn handle_regular_buffer_inner(
        &self,
        buffer: &gst::BufferRef,
        selection_meta: Option<&gst_video::video_meta::VideoDSCSelectionMeta>,
        gop_state: &mut GopVerificationState,
    ) -> Result<(), gst::FlowError> {
        if !gop_state.gop_started || gop_state.dsc_manager.is_none() {
            return Ok(());
        }

        let nal_units_to_hash = self.extract_nal_units(buffer, gop_state)?;
        let substream_id = self.get_substream_id(selection_meta, 0);

        self.add_nal_units_to_substream(&nal_units_to_hash, substream_id, gop_state, false)?;

        Ok(())
    }

    /// Internal: handles verification buffer for the chain path.
    fn handle_verification_meta_inner(
        &self,
        buffer: &gst::BufferRef,
        verif_meta: &gst_video::video_meta::VideoDSCVerificationMeta,
        selection_meta: Option<&gst_video::video_meta::VideoDSCSelectionMeta>,
        gop_state: &mut GopVerificationState,
    ) -> Result<(), gst::FlowError> {
        let dsc_verification = verif_meta.dsc_verification();

        gst::debug!(CAT, imp = self, "Found DSC verification metadata - verifying substream, signature length: {}",
            dsc_verification.signature().len());

        if !gop_state.gop_started {
            gst::warning!(CAT, imp = self, "Received verification metadata but no initialization metadata was received");
            return Ok(());
        }

        let nal_units_to_hash = self.extract_nal_units(buffer, gop_state)?;
        let substream_id = self.get_substream_id(selection_meta, dsc_verification.verification_substream_id() as usize);

        self.add_nal_units_to_substream(&nal_units_to_hash, substream_id, gop_state, true)?;
        self.finalize_and_verify(&dsc_verification, substream_id, gop_state)?;

        Ok(())
    }

    /// Emits a `dsc-c2pa-verification-result` bus message alongside the existing
    /// DSC verification result. C2PA validation is auto-detected from
    /// key_retrieval_mode_idc (0 = trust record) and the .c2pa URI extension.
    /// The validation result was produced by `get_verification_params()`.
    fn emit_c2pa_verification_result(
        &self,
        obj: &super::DscVerifier,
        dsc_verified: bool,
        gop_state: &mut GopVerificationState,
    ) {
        if !is_c2pa_gop_state(gop_state) {
            return;
        }

        let dsci_uri = match &gop_state.current_dsci_key_source_uri {
            Some(uri) => uri.clone(),
            None => {
                gst::debug!(CAT, imp = self, "C2PA: no dsci_key_source_uri available, skipping");
                return;
            }
        };
        let c2pa = match &gop_state.current_c2pa_result {
            Some(c2pa) => c2pa,
            None => {
                gst::debug!(CAT, imp = self, "C2PA: no verification result available, skipping");
                return;
            }
        };
        let c2pa_result = c2pa.result.as_ref();
        let c2pa_valid =
            c2pa_result.is_some_and(|result| result.is_valid && result.hash_binding_valid);
        // dsc-status is the aggregate verdict: DSC signature and C2PA record.
        // c2pa-status is the C2PA component only.
        let aggregate_valid = dsc_verified && c2pa_valid;

        let validation_errors = match (c2pa_result, &c2pa.error) {
            (Some(result), _) => result.validation_errors.join("; "),
            (None, Some(error)) => error.clone(),
            (None, None) => String::new(),
        };
        let content_uuid = gop_state
            .current_content_uuid
            .as_ref()
            .map(uuid_to_string)
            .unwrap_or_default();
        let unified = gst::Structure::builder("dsc-c2pa-verification-result")
            .field(
                "dsc-status",
                if aggregate_valid { "valid" } else { "invalid" },
            )
            .field("c2pa-status", c2pa.status)
            .field("dsci-key-source-uri", dsci_uri.as_str())
            .field("content-uuid", content_uuid.as_str())
            .field("c2pa-claim-generator", c2pa_result.map(|r| r.claim_generator.as_str()).unwrap_or(""))
            .field("c2pa-manifest-title", c2pa_result.and_then(|r| r.manifest_title.as_deref()).unwrap_or(""))
            .field("c2pa-provenance", c2pa_result.and_then(|r| r.c2pa_provenance.as_deref()).unwrap_or(""))
            .field("c2pa-actions", c2pa_result.and_then(|r| r.c2pa_actions.as_deref()).unwrap_or(""))
            .field("c2pa-digital-source-type", c2pa_result.map(|r| r.c2pa_digital_source_types.as_str()).unwrap_or(""))
            .field("c2pa-signer", signer_cn_from_chain(c2pa_result.and_then(|r| r.signer_cert_chain.as_deref())).as_str())
            .field("c2pa-validation-errors", validation_errors.as_str())
            .build();
        let _ = obj.post_message(
            gst::message::Element::builder(unified)
                .src(obj)
                .build(),
        );
    }

    /// Fetches the C2PA manifest JUMBF from the given URI, caching the result
    /// in `gop_state.c2pa_manifest_cache`. Subsequent calls with the same URI
    /// return the cached bytes without re-fetching.
    fn fetch_or_cache_c2pa_manifest(
        &self,
        uri: &str,
        gop_state: &mut GopVerificationState,
    ) -> std::result::Result<Vec<u8>, String> {
        let cache_enabled = self.settings.lock().unwrap().cache_c2pa_manifest;
        if cache_enabled {
            if let Some((ref cached_uri, ref cached_bytes)) = gop_state.c2pa_manifest_cache {
                if cached_uri == uri {
                    gst::debug!(CAT, imp = self, "C2PA manifest cache hit for '{}'", uri);
                    return Ok(cached_bytes.clone());
                }
                gst::debug!(CAT, imp = self, "C2PA manifest URI changed (old='{}', new='{}'), evicting cache", cached_uri, uri);
            }
        } else {
            gop_state.c2pa_manifest_cache = None;
            gop_state.c2pa_result_cache = None;
        }
        gst::debug!(CAT, imp = self, "C2PA manifest cache miss, fetching '{}'", uri);
        let data = fetch_uri(uri, std::time::Duration::from_secs(5))
            .map_err(|e| format!("Failed to fetch C2PA manifest '{}': {}", uri, e))?;
        gop_state.c2pa_manifest_cache = Some((uri.to_string(), data.clone()));
        Ok(data)
    }

    /// Loads the trust store PEM from the configured `trust-store-path` setting.
    /// Returns an empty bundle when no path is configured.
    fn load_trust_store(&self) -> std::result::Result<Vec<u8>, String> {
        let path = self.settings.lock().unwrap().trust_store_path.clone();
        match path.as_deref().filter(|path| !path.is_empty()) {
            Some(path) => gst_c2pa_core::load_trust_store_pem(path),
            None => Ok(Vec::new()),
        }
    }
}

/// Returns true when the current GOP carries a C2PA trust record.
fn is_c2pa_gop_state(gop_state: &GopVerificationState) -> bool {
    gop_state.current_key_retrieval_mode_idc == 0
        && gop_state
            .current_dsci_key_source_uri
            .as_deref()
            .is_some_and(|uri| uri.ends_with(".c2pa"))
}

fn c2pa_status(result: &gst_c2pa_core::C2paValidationResult) -> &'static str {
    if result.is_valid && result.hash_binding_valid {
        "valid"
    } else if result.is_valid {
        "c2pa-valid-hash-mismatch"
    } else {
        "c2pa-invalid"
    }
}

pub fn uuid_to_string(uuid_bytes: &[u8; 16]) -> String {
    Uuid::from_bytes(*uuid_bytes).to_string()
}

/// Extracts the Common Name (CN) from the leaf certificate of a PEM chain,
/// reporting the C2PA signer identity for the verification result.
fn signer_cn_from_chain(pem_chain: Option<&str>) -> String {
    let Some(chain) = pem_chain else {
        return String::new();
    };
    let Ok(cert) = X509::from_pem(chain.as_bytes()) else {
        return String::new();
    };
    cert.subject_name()
        .entries_by_nid(openssl::nid::Nid::COMMONNAME)
        .next()
        .and_then(|e| e.data().as_utf8().ok())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

use crate::common::fetch_uri;