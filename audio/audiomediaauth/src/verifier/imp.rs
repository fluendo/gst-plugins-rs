// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! `audiomediaauthverifier`: verifies raw MPEG-D USAC access units.

use std::sync::{Arc, LazyLock, Mutex};

use gst::glib;
use gst::prelude::*;
use gst::subclass::prelude::*;
use gst_base::subclass::prelude::*;

use crate::c2pa;
use crate::codec::usac::auth::{AuthElement, AuthExtConfig, AuthExtension, AuthTimestampValue};
use crate::codec::usac::sequence::{CounterValidator, SignatureAssembler};
use crate::codec::{self, CodecBackend, ParsedAuthExtension};
use crate::common::{HashMethod, uuid_to_string};
use crate::crypto;

static CAT: LazyLock<gst::DebugCategory> = LazyLock::new(|| {
    gst::DebugCategory::new(
        "audiomediaauth",
        gst::DebugColorFlags::empty(),
        Some("Audio media authenticity"),
    )
});

#[derive(Clone)]
struct Settings {
    fail_on_verification_error: bool,
    trust_store_path: Option<String>,
    public_key_uri: Option<String>,
    cache_c2pa_manifest: bool,
    fail_on_c2pa_error: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            fail_on_verification_error: false,
            trust_store_path: None,
            public_key_uri: None,
            cache_c2pa_manifest: true,
            fail_on_c2pa_error: false,
        }
    }
}

struct VerifySequence {
    config: AuthExtConfig,
    config_binding: Vec<u8>,
    source_uri: String,
    uuid: Option<[u8; 16]>,
    gad: Vec<u8>,
    counter_validator: CounterValidator,
    signature_assembler: SignatureAssembler,
    last_long_time: Option<u64>,
    last_tai_timestamp: Option<u64>,
    invalid_reason: Option<String>,
    start_pts: Option<gst::ClockTime>,
    end_pts: Option<gst::ClockTime>,
}

struct BufferedAuthAu {
    au: Vec<u8>,
    payload_bit_start: usize,
    payload_bit_len: usize,
    /// Byte offset of this AU's fragment in the reassembled payload.
    payload_offset: usize,
}

struct FragmentSequence {
    payload: Vec<u8>,
    aus: Vec<BufferedAuthAu>,
    start_pts: Option<gst::ClockTime>,
    end_pts: Option<gst::ClockTime>,
}

/// Maps bit ranges relative to the reassembled auth payload to absolute AU
/// bit positions.
fn mapped_ranges(aus: &[BufferedAuthAu], ranges: &[(usize, usize)]) -> Vec<Vec<(usize, usize)>> {
    let mut per_au = vec![Vec::new(); aus.len()];
    for &(start, len) in ranges {
        let end = start + len;
        for (index, buffered) in aus.iter().enumerate() {
            if buffered.payload_bit_len == 0 {
                continue;
            }
            let fragment_start = buffered.payload_offset * 8;
            let fragment_end = fragment_start + buffered.payload_bit_len;
            let overlap_start = start.max(fragment_start);
            let overlap_end = end.min(fragment_end);
            if overlap_start < overlap_end {
                per_au[index].push((
                    buffered.payload_bit_start + (overlap_start - fragment_start),
                    overlap_end - overlap_start,
                ));
            }
        }
    }
    per_au
}

#[derive(Default)]
struct State {
    backend: Option<Arc<dyn CodecBackend>>,
    sequence: Option<VerifySequence>,
    fragmented: Option<FragmentSequence>,
    payload_frag: bool,
    declares_auth: bool,
    missing_reported: bool,
    trust_store_pem: Vec<u8>,
    c2pa_manifest_cache: Option<(String, Vec<u8>)>,
    c2pa_result_cache: Option<(
        String,
        Vec<u8>,
        Vec<u8>,
        gst_c2pa_core::C2paValidationResult,
    )>,
}

#[derive(Default)]
pub struct AudioMediaauthVerifier {
    settings: Mutex<Settings>,
    state: Mutex<State>,
}

#[glib::object_subclass]
impl ObjectSubclass for AudioMediaauthVerifier {
    const NAME: &'static str = "GstAudioMediaauthVerifier";
    type Type = super::AudioMediaauthVerifier;
    type ParentType = gst_base::BaseTransform;
}

impl ObjectImpl for AudioMediaauthVerifier {
    fn properties() -> &'static [glib::ParamSpec] {
        static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
            vec![
                glib::ParamSpecBoolean::builder("fail-on-verification-error")
                    .nick("Fail on verification error")
                    .blurb(
                        "Return a flow error when the aggregate media authenticity result is \
                         invalid",
                    )
                    .default_value(false)
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("trust-store-path")
                    .nick("Trust store path")
                    .blurb("PEM file or directory with trusted CA certificates for C2PA")
                    .readwrite()
                    .mutable_ready()
                    .build(),
                glib::ParamSpecString::builder("public-key-uri")
                    .nick("Public key URI")
                    .blurb(
                        "URI of the public key or certificate used to verify RSA signatures \
                         when the stream is not bound to a C2PA sidecar",
                    )
                    .readwrite()
                    .mutable_ready()
                    .build(),
                glib::ParamSpecBoolean::builder("cache-c2pa-manifest")
                    .nick("Cache C2PA manifest")
                    .blurb("Cache fetched C2PA sidecar manifests by URI")
                    .default_value(true)
                    .readwrite()
                    .build(),
                glib::ParamSpecBoolean::builder("fail-on-c2pa-error")
                    .nick("Fail on C2PA error")
                    .blurb("Return a flow error when C2PA verification fails")
                    .default_value(false)
                    .readwrite()
                    .build(),
            ]
        });

        PROPERTIES.as_ref()
    }

    fn set_property(&self, _id: usize, value: &glib::Value, pspec: &glib::ParamSpec) {
        let mut settings = self.settings.lock().unwrap();
        match pspec.name() {
            "fail-on-verification-error" => {
                settings.fail_on_verification_error = value.get().expect("type checked upstream");
            }
            "trust-store-path" => {
                settings.trust_store_path = value.get::<Option<String>>().ok().flatten();
            }
            "public-key-uri" => {
                settings.public_key_uri = value.get::<Option<String>>().ok().flatten();
            }
            "cache-c2pa-manifest" => {
                settings.cache_c2pa_manifest = value.get().expect("type checked upstream");
            }
            "fail-on-c2pa-error" => {
                settings.fail_on_c2pa_error = value.get().expect("type checked upstream");
            }
            _ => unimplemented!(),
        }
    }

    fn property(&self, _id: usize, pspec: &glib::ParamSpec) -> glib::Value {
        let settings = self.settings.lock().unwrap();
        match pspec.name() {
            "fail-on-verification-error" => settings.fail_on_verification_error.to_value(),
            "trust-store-path" => settings.trust_store_path.to_value(),
            "public-key-uri" => settings.public_key_uri.to_value(),
            "cache-c2pa-manifest" => settings.cache_c2pa_manifest.to_value(),
            "fail-on-c2pa-error" => settings.fail_on_c2pa_error.to_value(),
            _ => unimplemented!(),
        }
    }
}

impl GstObjectImpl for AudioMediaauthVerifier {}

impl ElementImpl for AudioMediaauthVerifier {
    fn metadata() -> Option<&'static gst::subclass::ElementMetadata> {
        static ELEMENT_METADATA: LazyLock<gst::subclass::ElementMetadata> = LazyLock::new(|| {
            gst::subclass::ElementMetadata::new(
                "USAC Media Authenticity Verifier",
                "Filter/Audio",
                "Verifies media authenticity of raw MPEG-D USAC / xHE-AAC access units",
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

impl AudioMediaauthVerifier {
    fn c2pa_hash_alg(&self, method: HashMethod) -> gst_c2pa_core::HashAlg {
        match method {
            HashMethod::Sha256 => gst_c2pa_core::HashAlg::Sha256,
            HashMethod::Sha384 => gst_c2pa_core::HashAlg::Sha384,
            HashMethod::Sha512 => gst_c2pa_core::HashAlg::Sha512,
            HashMethod::Sha1 | HashMethod::Sha224 => gst_c2pa_core::HashAlg::Sha256,
        }
    }

    fn fetch_c2pa_manifest(
        &self,
        state: &mut State,
        settings: &Settings,
        uri: &str,
    ) -> Result<Vec<u8>, String> {
        if settings.cache_c2pa_manifest
            && let Some((cached_uri, bytes)) = &state.c2pa_manifest_cache
            && cached_uri == uri
        {
            return Ok(bytes.clone());
        }

        let bytes = c2pa::fetch_uri(uri)?;
        if settings.cache_c2pa_manifest {
            state.c2pa_manifest_cache = Some((uri.to_string(), bytes.clone()));
        }
        Ok(bytes)
    }

    fn verify_c2pa_manifest(
        &self,
        state: &mut State,
        sequence: &VerifySequence,
        jumbf: &[u8],
    ) -> Result<gst_c2pa_core::C2paValidationResult, String> {
        let uri = sequence.source_uri.as_str();
        if let Some((cached_uri, cached_binding, cached_jumbf, result)) = &state.c2pa_result_cache
            && cached_uri == uri
            && cached_binding == &sequence.config_binding
            && cached_jumbf == jumbf
        {
            return Ok(result.clone());
        }

        let exclusion = gst_c2pa_core::find_byte_range(&sequence.config_binding, uri.as_bytes())
            .ok_or_else(|| {
                "authSourceURI not found in the configuration binding payload".to_string()
            })?;
        let binding = gst_c2pa_core::DataHashBinding {
            init_structure: sequence.config_binding.clone(),
            exclusions: vec![exclusion],
            uri: uri.to_string(),
            manifest_json: None,
            hash_alg: self.c2pa_hash_alg(sequence.config.hash_method),
        };

        let result = gst_c2pa_core::verify_manifest_jumbf(jumbf, &binding, &state.trust_store_pem)
            .map_err(|err| format!("C2PA verification failed: {err:#}"))?;

        state.c2pa_result_cache = Some((
            uri.to_string(),
            sequence.config_binding.clone(),
            jumbf.to_vec(),
            result.clone(),
        ));
        Ok(result)
    }

    fn post_result(
        &self,
        sequence: &VerifySequence,
        verified: bool,
        signature_size: usize,
        certificate_status: crypto::CertStatus,
        error: Option<&str>,
    ) {
        let uuid = sequence
            .uuid
            .map(|uuid| uuid_to_string(&uuid))
            .unwrap_or_default();
        let structure = gst::Structure::builder("audiomediaauth-verification-result")
            .field("verified", verified)
            .field("auth-id", u32::from(sequence.config.auth_id))
            .field("auth-sequence", 0u32)
            .field("hash-method", format!("{:?}", sequence.config.hash_method))
            .field("signature-size", signature_size as u32)
            .field("certificate-status", certificate_status.name())
            .field("content-uuid", uuid.as_str())
            .field("error", error.unwrap_or(""))
            .build();
        let _ = self
            .obj()
            .post_message(gst::message::Element::new(structure));
    }

    fn post_no_auth_result(&self, error: &str) {
        let structure = gst::Structure::builder("audiomediaauth-verification-result")
            .field("verified", false)
            .field("error", error)
            .build();
        let _ = self
            .obj()
            .post_message(gst::message::Element::new(structure));

        let structure = gst::Structure::builder("audiomediaauth-c2pa-verification-result")
            .field("mediaauth-status", "invalid")
            .field("c2pa-status", "not-present")
            .field("auth-source-uri", "")
            .field("error", error)
            .build();
        let _ = self
            .obj()
            .post_message(gst::message::Element::new(structure));
    }

    fn post_c2pa_result(
        &self,
        sequence: &VerifySequence,
        media_verified: bool,
        certificate_status: crypto::CertStatus,
        c2pa_status: &str,
        result: Option<&gst_c2pa_core::C2paValidationResult>,
        error: Option<&str>,
    ) {
        let c2pa_ok = c2pa_status == "valid";
        let mediaauth_ok = media_verified && (c2pa_ok || c2pa_status == "not-present");
        let mediaauth_status = if mediaauth_ok { "valid" } else { "invalid" };

        let mut builder = gst::Structure::builder("audiomediaauth-c2pa-verification-result")
            .field("mediaauth-status", mediaauth_status)
            .field("c2pa-status", c2pa_status)
            .field("auth-source-uri", sequence.source_uri.as_str())
            .field("auth-id", u32::from(sequence.config.auth_id))
            .field("certificate-status", certificate_status.name())
            .field("error", error.unwrap_or(""));

        if let Some(start_pts) = sequence.start_pts {
            builder = builder.field("start-pts", start_pts);
        }
        if let Some(end_pts) = sequence.end_pts {
            builder = builder.field("end-pts", end_pts);
        }

        if let Some(result) = result {
            let errors = result.validation_errors.join("; ");
            let signer = crypto::signer_cn_from_chain(result.signer_cert_chain.as_deref());
            builder = builder
                .field("c2pa-claim-generator", result.claim_generator.as_str())
                .field(
                    "c2pa-manifest-title",
                    result.manifest_title.as_deref().unwrap_or(""),
                )
                .field(
                    "c2pa-provenance",
                    result.c2pa_provenance.as_deref().unwrap_or(""),
                )
                .field("c2pa-actions", result.c2pa_actions.as_deref().unwrap_or(""))
                .field(
                    "c2pa-digital-source-type",
                    result.c2pa_digital_source_types.as_str(),
                )
                .field("c2pa-signer", signer.as_str())
                .field("c2pa-validation-errors", errors.as_str());
        }

        let _ = self
            .obj()
            .post_message(gst::message::Element::new(builder.build()));
    }

    fn finish_sequence(
        &self,
        state: &mut State,
        sequence: VerifySequence,
    ) -> Result<(), gst::FlowError> {
        let settings = self.settings.lock().unwrap().clone();
        let mut media_verified = false;
        let mut certificate_status = crypto::CertStatus::Unverified;
        let mut c2pa_status = "not-present".to_string();
        let mut c2pa_result = None;
        let mut media_error = sequence.invalid_reason.clone();
        let mut c2pa_error: Option<String> = None;
        let signature_size = sequence.signature_assembler.signature().len();

        if media_error.is_none() {
            if !sequence.counter_validator.is_valid() {
                media_error = Some(
                    "authSequenceAUCounter values are missing or not strictly increasing"
                        .to_string(),
                );
            } else if !sequence.signature_assembler.is_valid()
                || !sequence.signature_assembler.is_finished()
            {
                media_error = Some("invalid or incomplete authentication signature".to_string());
            } else {
                let mut hash_input = sequence.gad.clone();
                if let Some(uuid) = sequence.uuid {
                    hash_input.extend_from_slice(&uuid);
                }
                let digest = crypto::digest(sequence.config.hash_method, &hash_input);

                if sequence.config.prov_id == 1 {
                    if sequence.config.key_id != 0 {
                        media_error = Some("digest-only mode requires authKeyID=0".to_string());
                    } else if sequence.signature_assembler.is_partial() {
                        media_error =
                            Some("digest-only mode requires a complete signature".to_string());
                    } else {
                        let signature = sequence.signature_assembler.signature();
                        if signature.is_empty()
                            || signature.len() > digest.len()
                            || signature != &digest[..signature.len()]
                        {
                            media_error = Some("message digest mismatch".to_string());
                        } else {
                            media_verified = true;
                        }
                    }
                } else if sequence.config.prov_id == 0 {
                    if c2pa::is_c2pa_uri(&sequence.source_uri) {
                        match self.fetch_c2pa_manifest(state, &settings, &sequence.source_uri) {
                            Ok(jumbf) => {
                                let key = gst_c2pa_core::extract_cert_chain_from_manifest(&jumbf)
                                    .map_err(|err| {
                                        format!("failed to extract signer certificate: {err:#}")
                                    })
                                    .and_then(|chain| {
                                        crypto::load_public_key_from_cert_chain_pem(&chain)
                                    });
                                match key {
                                    Ok(key) => {
                                        media_verified = crypto::rsa_verify_digest(
                                            sequence.config.hash_method,
                                            &key,
                                            &digest,
                                            sequence.signature_assembler.signature(),
                                        );
                                        if !media_verified {
                                            media_error = Some(
                                                "RSA signature verification failed".to_string(),
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        media_error = Some(err);
                                    }
                                }

                                match self.verify_c2pa_manifest(state, &sequence, &jumbf) {
                                    Ok(result) => {
                                        c2pa_status =
                                            if result.is_valid && result.hash_binding_valid {
                                                "valid"
                                            } else if result.is_valid {
                                                "c2pa-valid-hash-mismatch"
                                            } else {
                                                "c2pa-invalid"
                                            }
                                            .to_string();
                                        certificate_status = if result.is_valid {
                                            crypto::CertStatus::Verified
                                        } else {
                                            crypto::CertStatus::Untrusted
                                        };
                                        c2pa_result = Some(result);
                                    }
                                    Err(err) => {
                                        c2pa_status = "c2pa-invalid".to_string();
                                        c2pa_error = Some(err);
                                    }
                                }
                            }
                            Err(err) => {
                                c2pa_status = "c2pa-invalid".to_string();
                                c2pa_error = Some(err.clone());
                                media_error = Some(format!(
                                    "cannot verify the media signature without the C2PA signer certificate: {err}"
                                ));
                            }
                        }
                    } else if let Some(uri) = settings
                        .public_key_uri
                        .as_deref()
                        .filter(|uri| !uri.is_empty())
                    {
                        match c2pa::fetch_uri(uri) {
                            Ok(data) => {
                                match crypto::load_public_key_from_bytes(
                                    &data,
                                    (!state.trust_store_pem.is_empty())
                                        .then_some(state.trust_store_pem.as_slice()),
                                ) {
                                    Ok((key, status)) => {
                                        certificate_status = status;
                                        media_verified = crypto::rsa_verify_digest(
                                            sequence.config.hash_method,
                                            &key,
                                            &digest,
                                            sequence.signature_assembler.signature(),
                                        );
                                        if !media_verified {
                                            media_error = Some(
                                                "RSA signature verification failed".to_string(),
                                            );
                                        }
                                    }
                                    Err(err) => media_error = Some(err),
                                }
                            }
                            Err(err) => media_error = Some(err),
                        }
                    } else {
                        media_error =
                            Some("public-key-uri is required to verify RSA signatures".to_string());
                    }
                } else {
                    media_error = Some(format!(
                        "unsupported authProvID {}",
                        sequence.config.prov_id
                    ));
                }
            }
        }

        if media_error.is_some() {
            media_verified = false;
        }

        let message_error = media_error.as_deref().or(c2pa_error.as_deref());
        self.post_result(
            &sequence,
            media_verified,
            signature_size,
            certificate_status,
            media_error.as_deref(),
        );
        self.post_c2pa_result(
            &sequence,
            media_verified,
            certificate_status,
            &c2pa_status,
            c2pa_result.as_ref(),
            message_error,
        );

        let c2pa_failed =
            c2pa_status == "c2pa-invalid" || c2pa_status == "c2pa-valid-hash-mismatch";
        let aggregate_valid =
            media_verified && (c2pa_status == "valid" || c2pa_status == "not-present");
        if (!aggregate_valid && settings.fail_on_verification_error)
            || (c2pa_failed && settings.fail_on_c2pa_error)
        {
            gst::error!(
                CAT,
                imp = self,
                "media authenticity verification failed: {}",
                message_error.unwrap_or("invalid aggregate result")
            );
            return Err(gst::FlowError::Error);
        }

        Ok(())
    }

    fn process_au(
        &self,
        state: &mut State,
        au: &[u8],
        pts: Option<gst::ClockTime>,
    ) -> Result<gst::FlowSuccess, gst::FlowError> {
        if !state.declares_auth {
            if !state.missing_reported {
                state.missing_reported = true;
                self.post_no_auth_result(
                    "codec configuration does not declare the authentication extension",
                );
                let settings = self.settings.lock().unwrap().clone();
                if settings.fail_on_verification_error {
                    return Err(gst::FlowError::Error);
                }
            }
            return Ok(gst::FlowSuccess::Ok);
        }

        if state.payload_frag {
            return self.process_fragmented_au(state, au, pts);
        }

        let Some(backend) = state.backend.clone() else {
            gst::error!(CAT, imp = self, "codec backend is not negotiated");
            return Err(gst::FlowError::NotNegotiated);
        };

        let parsed = match backend.parse_auth_extension(au) {
            Ok(parsed) => parsed,
            Err(err) => {
                let error = format!("malformed authentication extension: {err}");
                gst::warning!(CAT, imp = self, "{error}");
                if let Some(mut sequence) = state.sequence.take() {
                    sequence.invalid_reason = Some(error);
                    self.finish_sequence(state, sequence)?;
                } else {
                    self.post_no_auth_result(&error);
                }
                if self.settings.lock().unwrap().fail_on_verification_error {
                    return Err(gst::FlowError::Error);
                }
                return Ok(gst::FlowSuccess::Ok);
            }
        };

        let Some(parsed) = parsed else {
            if state.sequence.is_some() {
                let mut sequence = state.sequence.take().unwrap();
                sequence.invalid_reason = Some("missing authentication extension".to_string());
                self.finish_sequence(state, sequence)?;
            } else if !state.missing_reported {
                state.missing_reported = true;
                self.post_no_auth_result("missing authentication extension");
                let settings = self.settings.lock().unwrap().clone();
                if settings.fail_on_verification_error {
                    return Err(gst::FlowError::Error);
                }
            }
            return Ok(gst::FlowSuccess::Ok);
        };

        if let Some(config) = parsed.extension.config() {
            if state.sequence.is_some() {
                let mut sequence = state.sequence.take().unwrap();
                sequence.invalid_reason =
                    Some("new authentication sequence started before its signature".to_string());
                self.finish_sequence(state, sequence)?;
            }

            let config = config.clone();
            let uuid = backend.auth_uuid(&parsed);
            match self.build_sequence(&*backend, config, &parsed.extension, uuid, pts, pts) {
                Ok(sequence) => {
                    state.sequence = Some(sequence);
                    state.missing_reported = false;
                }
                Err(err) => {
                    gst::error!(CAT, imp = self, "{err}");
                    return Err(gst::FlowError::Error);
                }
            }
        }

        let Some(sequence) = state.sequence.as_mut() else {
            if !state.missing_reported {
                state.missing_reported = true;
                self.post_no_auth_result("missing authentication extension");
            }
            let settings = self.settings.lock().unwrap().clone();
            if settings.fail_on_verification_error {
                return Err(gst::FlowError::Error);
            }
            return Ok(gst::FlowSuccess::Ok);
        };

        if pts.is_some() {
            sequence.end_pts = pts;
        }

        if let Some(counter) = parsed.extension.counter() {
            if counter.auth_id != sequence.config.auth_id {
                sequence.invalid_reason = Some("authSequenceAUCounter authID mismatch".to_string());
            }
            sequence.counter_validator.validate(Some(counter.counter));
        } else {
            sequence.counter_validator.validate(None);
        }

        if let Some(timestamp) = parsed.extension.timestamp() {
            if timestamp.auth_id != sequence.config.auth_id {
                sequence.invalid_reason = Some("authTimestamp authID mismatch".to_string());
            }
            self.apply_timestamp(sequence, &timestamp.value);
        }

        for sig in parsed.extension.signatures() {
            if sig.auth_id != sequence.config.auth_id {
                sequence.invalid_reason = Some("authExtSig authID mismatch".to_string());
            }
            sequence.signature_assembler.add(sig);
        }

        if !sequence.signature_assembler.is_valid() {
            sequence.invalid_reason = Some("invalid signature segment ordering".to_string());
        }

        let hashed = backend.hash_access_unit(au, &parsed).map_err(|err| {
            gst::error!(CAT, imp = self, "failed to build hash input: {err}");
            gst::FlowError::Error
        })?;
        sequence.gad.extend_from_slice(&hashed);

        let finished = sequence.signature_assembler.is_finished();
        if finished {
            let sequence = state.sequence.take().unwrap();
            self.finish_sequence(state, sequence)?;
        }

        Ok(gst::FlowSuccess::Ok)
    }

    fn process_fragmented_au(
        &self,
        state: &mut State,
        au: &[u8],
        pts: Option<gst::ClockTime>,
    ) -> Result<gst::FlowSuccess, gst::FlowError> {
        let Some(backend) = state.backend.clone() else {
            gst::error!(CAT, imp = self, "codec backend is not negotiated");
            return Err(gst::FlowError::NotNegotiated);
        };

        let fragment = match backend.parse_auth_fragment(au) {
            Ok(fragment) => fragment,
            Err(err) => {
                let error = format!("malformed authentication extension: {err}");
                gst::warning!(CAT, imp = self, "{error}");
                if let Some(sequence) = state.fragmented.take() {
                    self.finish_fragmented_error(sequence, error)?;
                } else {
                    self.post_invalid_result(&error, pts, pts);
                    if self.settings.lock().unwrap().fail_on_verification_error {
                        return Err(gst::FlowError::Error);
                    }
                }
                return Ok(gst::FlowSuccess::Ok);
            }
        };

        let Some(fragment) = fragment else {
            if let Some(sequence) = state.fragmented.as_mut() {
                sequence.aus.push(BufferedAuthAu {
                    au: au.to_vec(),
                    payload_bit_start: 0,
                    payload_bit_len: 0,
                    payload_offset: sequence.payload.len(),
                });
                if pts.is_some() {
                    sequence.end_pts = pts;
                }
                return Ok(gst::FlowSuccess::Ok);
            }

            if !state.missing_reported {
                state.missing_reported = true;
                self.post_no_auth_result("missing authentication extension");
                let settings = self.settings.lock().unwrap().clone();
                if settings.fail_on_verification_error {
                    return Err(gst::FlowError::Error);
                }
            }
            return Ok(gst::FlowSuccess::Ok);
        };

        if fragment.start {
            if let Some(sequence) = state.fragmented.take() {
                self.finish_fragmented_error(
                    sequence,
                    "new authentication sequence started before its signature".to_string(),
                )?;
            }
            state.fragmented = Some(FragmentSequence {
                payload: Vec::new(),
                aus: Vec::new(),
                start_pts: pts,
                end_pts: pts,
            });
            state.missing_reported = false;
        } else if state.fragmented.is_none() {
            let error = "authentication fragment without a start".to_string();
            gst::warning!(CAT, imp = self, "{error}");
            self.post_invalid_result(&error, pts, pts);
            if self.settings.lock().unwrap().fail_on_verification_error {
                return Err(gst::FlowError::Error);
            }
            return Ok(gst::FlowSuccess::Ok);
        }

        let sequence = state.fragmented.as_mut().unwrap();
        let payload_offset = sequence.payload.len();
        sequence.aus.push(BufferedAuthAu {
            au: au.to_vec(),
            payload_bit_start: fragment.payload_bit_start,
            payload_bit_len: fragment.payload_bit_len,
            payload_offset,
        });
        sequence.payload.extend_from_slice(&fragment.payload);
        if pts.is_some() {
            sequence.end_pts = pts;
        }

        if fragment.stop {
            let sequence = state.fragmented.take().unwrap();
            self.finish_fragmented_sequence(state, sequence)?;
        }

        Ok(gst::FlowSuccess::Ok)
    }

    fn build_sequence(
        &self,
        backend: &dyn CodecBackend,
        config: AuthExtConfig,
        extension: &AuthExtension,
        uuid: Option<[u8; 16]>,
        start_pts: Option<gst::ClockTime>,
        end_pts: Option<gst::ClockTime>,
    ) -> Result<VerifySequence, String> {
        if config.resilience_level_max != 0 {
            return Err("resilience levels are not supported".to_string());
        }
        if config.is_auth_crc {
            return Err("CRC-based authentication is not supported".to_string());
        }
        if config.prov_id != 0 && config.prov_id != 1 {
            return Err(format!("unsupported authProvID {}", config.prov_id));
        }
        let source_uri = String::from_utf8(config.source_uri.clone())
            .map_err(|_| "authSourceURI is not valid UTF-8".to_string())?;
        if config.prov_id == 0 && source_uri.is_empty() {
            return Err("authProvID=0 requires authSourceURI".to_string());
        }
        let config_binding = backend
            .config_binding_payload(extension)
            .map_err(|err| format!("failed to serialize config binding: {err}"))?;

        Ok(VerifySequence {
            counter_validator: CounterValidator::new(config.has_au_counter),
            config,
            config_binding,
            source_uri,
            uuid,
            gad: Vec::new(),
            signature_assembler: SignatureAssembler::new(),
            last_long_time: None,
            last_tai_timestamp: None,
            invalid_reason: None,
            start_pts,
            end_pts,
        })
    }

    fn apply_timestamp(&self, sequence: &mut VerifySequence, value: &AuthTimestampValue) {
        match value {
            AuthTimestampValue::Long { auth_time, .. } => {
                if let Some(previous) = sequence.last_long_time
                    && *auth_time < previous
                {
                    sequence.invalid_reason = Some("authTimeLong is not monotonic".to_string());
                }
                sequence.last_long_time = Some(*auth_time);
            }
            AuthTimestampValue::Short { .. } => {
                if sequence.last_long_time.is_none() {
                    sequence.invalid_reason =
                        Some("authTimeShort without an initial authTimeLong".to_string());
                }
            }
            AuthTimestampValue::Tai { timestamp, .. } => {
                if let Some(previous) = sequence.last_tai_timestamp
                    && *timestamp < previous
                {
                    sequence.invalid_reason = Some("authTimeTAI is not monotonic".to_string());
                }
                sequence.last_tai_timestamp = Some(*timestamp);
            }
        }
    }

    fn finish_fragmented_sequence(
        &self,
        state: &mut State,
        sequence: FragmentSequence,
    ) -> Result<(), gst::FlowError> {
        let Some(backend) = state.backend.clone() else {
            gst::error!(CAT, imp = self, "codec backend is not negotiated");
            return Err(gst::FlowError::NotNegotiated);
        };

        let extension = match backend.parse_auth_payload(&sequence.payload) {
            Ok(extension) => extension,
            Err(err) => {
                return self.finish_fragmented_error(
                    sequence,
                    format!("malformed authentication extension: {err}"),
                );
            }
        };
        let Some(config) = extension.config().cloned() else {
            return self.finish_fragmented_error(
                sequence,
                "authentication sequence has no configuration".to_string(),
            );
        };
        if !extension
            .entries
            .first()
            .is_some_and(|entry| matches!(entry.element, AuthElement::Config(_)))
        {
            return self.finish_fragmented_error(
                sequence,
                "authentication configuration is not the first element".to_string(),
            );
        }
        let uuid = extension.uuid();
        let start_pts = sequence.start_pts;
        let end_pts = sequence.end_pts;

        let mut verify_sequence =
            match self.build_sequence(&*backend, config, &extension, uuid, start_pts, end_pts) {
                Ok(sequence) => sequence,
                Err(err) => {
                    return self.finish_fragmented_error(sequence, err);
                }
            };

        let mut counter_count = 0usize;
        for entry in &extension.entries {
            match &entry.element {
                AuthElement::Config(_) | AuthElement::Uuid(_) => {}
                AuthElement::Sig(sig) => {
                    if sig.auth_id != verify_sequence.config.auth_id {
                        verify_sequence.invalid_reason =
                            Some("authExtSig authID mismatch".to_string());
                    }
                    verify_sequence.signature_assembler.add(sig);
                }
                AuthElement::Time(timestamp) => {
                    if timestamp.auth_id != verify_sequence.config.auth_id {
                        verify_sequence.invalid_reason =
                            Some("authTimestamp authID mismatch".to_string());
                    }
                    self.apply_timestamp(&mut verify_sequence, &timestamp.value);
                }
                AuthElement::Resilience(_) => {
                    verify_sequence.invalid_reason =
                        Some("resilience levels are not supported".to_string());
                }
                AuthElement::AuCounter(counter) => {
                    if counter.auth_id != verify_sequence.config.auth_id {
                        verify_sequence.invalid_reason =
                            Some("authSequenceAUCounter authID mismatch".to_string());
                    }
                    verify_sequence
                        .counter_validator
                        .validate(Some(counter.counter));
                    counter_count += 1;
                }
            }
        }

        if verify_sequence.config.has_au_counter && counter_count != sequence.aus.len() {
            verify_sequence.invalid_reason = Some(
                "authSequenceAUCounter values are missing or not strictly increasing".to_string(),
            );
        }
        if !verify_sequence.signature_assembler.is_valid() {
            verify_sequence.invalid_reason = Some("invalid signature segment ordering".to_string());
        }

        let sig_ranges = extension.sig_bit_ranges();
        let uuid_ranges = extension.uuid_bit_ranges();
        let per_au_sig = mapped_ranges(&sequence.aus, &sig_ranges);
        let per_au_uuid = mapped_ranges(&sequence.aus, &uuid_ranges);

        for (index, buffered) in sequence.aus.iter().enumerate() {
            let parsed = ParsedAuthExtension {
                extension: extension.clone(),
                sig_bit_ranges: per_au_sig[index].clone(),
                uuid_bit_ranges: per_au_uuid[index].clone(),
            };
            match backend.hash_access_unit(&buffered.au, &parsed) {
                Ok(hashed) => verify_sequence.gad.extend_from_slice(&hashed),
                Err(err) => {
                    let error = format!("failed to build hash input: {err}");
                    gst::error!(CAT, imp = self, "{error}");
                    self.post_invalid_result(&error, start_pts, end_pts);
                    if self.settings.lock().unwrap().fail_on_verification_error {
                        return Err(gst::FlowError::Error);
                    }
                    return Ok(());
                }
            }
        }

        self.finish_sequence(state, verify_sequence)
    }

    fn finish_fragmented_error(
        &self,
        sequence: FragmentSequence,
        error: String,
    ) -> Result<(), gst::FlowError> {
        gst::warning!(CAT, imp = self, "{error}");
        self.post_invalid_result(&error, sequence.start_pts, sequence.end_pts);
        if self.settings.lock().unwrap().fail_on_verification_error {
            return Err(gst::FlowError::Error);
        }
        Ok(())
    }

    fn post_invalid_result(
        &self,
        error: &str,
        start_pts: Option<gst::ClockTime>,
        end_pts: Option<gst::ClockTime>,
    ) {
        let structure = gst::Structure::builder("audiomediaauth-verification-result")
            .field("verified", false)
            .field("error", error)
            .build();
        let _ = self
            .obj()
            .post_message(gst::message::Element::new(structure));

        let mut builder = gst::Structure::builder("audiomediaauth-c2pa-verification-result")
            .field("mediaauth-status", "invalid")
            .field("c2pa-status", "not-present")
            .field("auth-source-uri", "")
            .field("error", error);
        if let Some(start_pts) = start_pts {
            builder = builder.field("start-pts", start_pts);
        }
        if let Some(end_pts) = end_pts {
            builder = builder.field("end-pts", end_pts);
        }
        let _ = self
            .obj()
            .post_message(gst::message::Element::new(builder.build()));
    }

    fn reset_stream_state(&self) {
        let mut state = self.state.lock().unwrap();
        state.sequence = None;
        state.fragmented = None;
        state.missing_reported = false;
    }
}

impl BaseTransformImpl for AudioMediaauthVerifier {
    const MODE: gst_base::subclass::BaseTransformMode =
        gst_base::subclass::BaseTransformMode::AlwaysInPlace;
    const PASSTHROUGH_ON_SAME_CAPS: bool = false;
    const TRANSFORM_IP_ON_PASSTHROUGH: bool = false;

    fn start(&self) -> Result<(), gst::ErrorMessage> {
        let settings = self.settings.lock().unwrap().clone();
        let mut state = State::default();

        if let Some(path) = settings
            .trust_store_path
            .as_deref()
            .filter(|p| !p.is_empty())
        {
            state.trust_store_pem = gst_c2pa_core::load_trust_store_pem(path).map_err(|err| {
                gst::error_msg!(
                    gst::CoreError::Failed,
                    ["failed to load trust store \"{path}\": {err}"]
                )
            })?;
        }

        *self.state.lock().unwrap() = state;
        Ok(())
    }

    fn stop(&self) -> Result<(), gst::ErrorMessage> {
        *self.state.lock().unwrap() = State::default();
        Ok(())
    }

    fn transform_caps(
        &self,
        _direction: gst::PadDirection,
        caps: &gst::Caps,
        filter: Option<&gst::Caps>,
    ) -> Option<gst::Caps> {
        match filter {
            Some(filter) => Some(caps.intersect(filter)),
            None => Some(caps.clone()),
        }
    }

    fn set_caps(&self, incaps: &gst::Caps, _outcaps: &gst::Caps) -> Result<(), gst::LoggableError> {
        let codec_data = codec::codec_data(incaps)
            .ok_or_else(|| gst::loggable_error!(CAT, "input caps have no codec_data"))?;
        let info = crate::codec::usac::config::inspect_config(&codec_data)
            .map_err(|err| gst::loggable_error!(CAT, "unsupported input configuration: {err}"))?;
        if info.has_fill {
            return Err(gst::loggable_error!(
                CAT,
                "stream declares a fill extension; fill normalization is not supported"
            ));
        }
        if info.has_auth_info && info.auth_element_count != 1 {
            return Err(gst::loggable_error!(
                CAT,
                "exactly one authentication extension element is supported"
            ));
        }
        if info.has_auth_info && !info.auth_element_is_first {
            return Err(gst::loggable_error!(
                CAT,
                "the authentication extension must be the first decoder element"
            ));
        }
        if info.has_auth_info && info.auth_element_config_length != 0 {
            return Err(gst::loggable_error!(
                CAT,
                "authentication extension configuration payloads are not supported"
            ));
        }
        if info.has_auth_info && info.auth_element_default_length_present {
            return Err(gst::loggable_error!(
                CAT,
                "default-length authentication extension payloads are not supported"
            ));
        }
        let declares_auth = info.has_auth_info;
        let backend = codec::backend_for_caps(incaps)
            .ok_or_else(|| gst::loggable_error!(CAT, "unsupported input caps"))?;

        let mut state = self.state.lock().unwrap();
        state.backend = Some(Arc::from(backend));
        state.declares_auth = declares_auth;
        state.payload_frag = info.auth_element_payload_frag;
        state.sequence = None;
        state.fragmented = None;
        state.missing_reported = false;
        Ok(())
    }

    fn transform_size(
        &self,
        _direction: gst::PadDirection,
        _caps: &gst::Caps,
        size: usize,
        _othercaps: &gst::Caps,
    ) -> Option<usize> {
        Some(size)
    }

    fn transform_ip(&self, buf: &mut gst::BufferRef) -> Result<gst::FlowSuccess, gst::FlowError> {
        let map = buf.map_readable().map_err(|_| {
            gst::error!(CAT, imp = self, "failed to map input buffer");
            gst::FlowError::Error
        })?;
        let au = map.as_slice().to_vec();
        drop(map);

        let pts = buf.pts();
        let mut state = self.state.lock().unwrap();
        self.process_au(&mut state, &au, pts)
    }

    fn sink_event(&self, event: gst::Event) -> bool {
        match event.view() {
            gst::EventView::Eos(_) => {
                let mut state = self.state.lock().unwrap();
                if let Some(sequence) = state.fragmented.take()
                    && let Err(err) = self.finish_fragmented_error(
                        sequence,
                        "fragmented authentication sequence ended without a stop".to_string(),
                    )
                {
                    gst::error!(CAT, imp = self, "verification failed at EOS: {err:?}");
                    return false;
                }
                if let Some(mut sequence) = state.sequence.take() {
                    if sequence.invalid_reason.is_none()
                        && !sequence.signature_assembler.is_finished()
                    {
                        sequence.invalid_reason =
                            Some("authentication sequence ended without a signature".to_string());
                    }
                    if let Err(err) = self.finish_sequence(&mut state, sequence) {
                        gst::error!(CAT, imp = self, "verification failed at EOS: {err:?}");
                        return false;
                    }
                }
            }
            gst::EventView::FlushStop(_) | gst::EventView::FlushStart(_) => {
                self.reset_stream_state();
            }
            _ => {}
        }

        self.parent_sink_event(event)
    }
}
