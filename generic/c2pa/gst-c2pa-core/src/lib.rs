// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! `gst-c2pa-core` is a codec-agnostic helper library that wraps
//! [`c2pa`](https://crates.io/crates/c2pa) (c2pa-rs) for the GStreamer plugins.
//!
//! It exposes a generic `c2pa.hash.data` hard-binding layer ([`datahash`])
//! shared by the DSC and audio media-authenticity signers/verifiers, and a
//! BMFF/CMAF signing & verification layer ([`bmff`]).
//!
//! The crate has no GStreamer dependencies: all codec-specific parsing
//! (DSC SEI/NAL handling, MHAS/USAC/AAC auth syntax) lives in the plugins that
//! consume this library.

pub mod bmff;
pub mod datahash;
pub mod trust;

pub use datahash::{
    C2paValidationResult, DataHashBinding, ExclusionRange, HashAlg, build_manifest_definition,
    extract_cert_chain_from_manifest, find_byte_range, generate_manifest_jumbf,
    hash_with_exclusions, verify_manifest_jumbf,
};
pub use trust::load_trust_store_pem;

use anyhow::Result;

use c2pa::{CallbackSigner, Signer, SigningAlg};

/// Signing configuration shared by every signing path in this crate.
///
/// C2PA/COSE mandates RSASSA-PSS for RSA signing, so the callback signer uses
/// SHA-256 with RSA-PSS padding (`Ps256`). This is independent of the hash
/// algorithm used for the `c2pa.hash.data` binding, which is configured on
/// [`DataHashBinding`].
pub struct SignerConfig {
    pub private_key_pem: Vec<u8>,
    pub cert_chain_pem: Vec<u8>,
    pub alg: SigningAlg,
}

impl SignerConfig {
    pub fn new(private_key_pem: Vec<u8>, cert_chain_pem: Vec<u8>) -> Self {
        Self {
            private_key_pem,
            cert_chain_pem,
            alg: SigningAlg::Ps256,
        }
    }

    /// Builds a boxed [`Signer`] using the configured RSA key and certificate
    /// chain. The signing callback applies RSASSA-PSS (SHA-256).
    pub fn build_signer(&self) -> Result<Box<dyn Signer + Send + Sync>> {
        let pkey = self.private_key_pem.clone();
        let certs = self.cert_chain_pem.clone();
        let alg = self.alg;
        let signer = CallbackSigner::new(
            move |_ctx, data| sign_rsa_sha256_pkcs8(&pkey, data),
            alg,
            certs,
        );
        Ok(Box::new(signer))
    }
}

/// Builds a c2pa [`Context`], configuring the given PEM trust anchors (when
/// non-empty) as user anchors so c2pa-rs can validate the signer chain.
pub(crate) fn build_context(trust_store_pem: &[u8]) -> c2pa::Context {
    if trust_store_pem.is_empty() {
        return c2pa::Context::new();
    }

    let Ok(trust_anchors) = std::str::from_utf8(trust_store_pem) else {
        return c2pa::Context::new();
    };
    let trust_json = serde_json::json!({
        "trust": {
            "user_anchors": trust_anchors,
        }
    });
    c2pa::Context::new()
        .with_settings(trust_json.to_string().as_str())
        .unwrap_or_else(|_| c2pa::Context::new())
}

/// Signs data with an RSA PEM key using SHA-256 with RSA-PSS padding (`Ps256`).
/// C2PA/COSE mandates RSASSA-PSS for RSA signing — NOT PKCS#1 v1.5.
pub(crate) fn sign_rsa_sha256_pkcs8(
    pem_bytes: &[u8],
    data: &[u8],
) -> std::result::Result<Vec<u8>, c2pa::Error> {
    let pkey = openssl::pkey::PKey::private_key_from_pem(pem_bytes)
        .map_err(|e| c2pa::Error::BadParam(format!("Failed to parse private key: {}", e)))?;
    let mut signer = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &pkey)
        .map_err(|e| c2pa::Error::BadParam(format!("Failed to create signer: {}", e)))?;
    signer
        .set_rsa_padding(openssl::rsa::Padding::PKCS1_PSS)
        .map_err(|e| c2pa::Error::BadParam(format!("Failed to set PSS padding: {}", e)))?;
    signer
        .set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::DIGEST_LENGTH)
        .map_err(|e| c2pa::Error::BadParam(format!("Failed to set PSS salt length: {}", e)))?;
    signer
        .update(data)
        .map_err(|e| c2pa::Error::BadParam(format!("Signing failed: {}", e)))?;
    signer
        .sign_to_vec()
        .map_err(|e| c2pa::Error::BadParam(format!("Failed to finalize signature: {}", e)))
}

/// Populates a [`C2paValidationResult`] from a verified [`c2pa::Reader`].
///
/// This is shared between the `c2pa.hash.data` (DSC/audio) verification path
/// and the BMFF/CMAF verification path so the bus messages stay consistent.
pub(crate) fn result_from_reader(reader: &c2pa::Reader) -> C2paValidationResult {
    let is_valid = reader.validation_status().is_none();

    let hash_binding_valid = match reader.validation_status() {
        None => true,
        Some(errors) => !errors
            .iter()
            .any(|v| v.code() == "assertion.dataHash.mismatch"),
    };

    let claim_generator = reader
        .active_manifest()
        .map(|m| {
            m.claim_generator()
                .map(|s| s.to_string())
                .unwrap_or_else(|| match &m.claim_generator_info {
                    Some(entries) if !entries.is_empty() => entries
                        .iter()
                        .map(|e| {
                            if let Some(ref ver) = e.version {
                                format!("{} {}", e.name, ver)
                            } else {
                                e.name.clone()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" "),
                    _ => "unknown".to_string(),
                })
        })
        .unwrap_or_else(|| "unknown".to_string());

    let signer_cert_chain = reader
        .active_manifest()
        .and_then(|m| m.signature_info())
        .map(|s| s.cert_chain().to_string());

    let manifest_title = reader
        .active_manifest()
        .and_then(|m| m.title())
        .map(|s| s.to_string());

    let c2pa_provenance = reader.active_manifest().map(|m| {
        let ingredients: Vec<serde_json::Value> = m
            .ingredients()
            .iter()
            .map(|ing| {
                serde_json::json!({
                    "title": ing.title(),
                    "instance_id": ing.instance_id(),
                    "format": ing.format(),
                    "relationship": ing.relationship().as_str(),
                })
            })
            .collect();
        serde_json::to_string(&ingredients).unwrap_or_default()
    });

    let c2pa_actions = reader.active_manifest().and_then(|m| {
        m.assertions()
            .iter()
            .find(|a| a.label().starts_with("c2pa.actions"))
            .and_then(|a| a.value().ok())
            .and_then(|v| serde_json::to_string(v).ok())
    });

    let c2pa_digital_source_types = reader
        .active_manifest()
        .and_then(|m| {
            m.assertions()
                .iter()
                .find(|a| a.label().starts_with("c2pa.actions"))
                .and_then(|a| a.value().ok())
        })
        .map(|v| {
            v.get("actions")
                .and_then(|actions| actions.as_array())
                .map(|actions| {
                    actions
                        .iter()
                        .filter_map(|action| {
                            action
                                .get("digitalSourceType")
                                .and_then(|t| t.as_str())
                                .map(|t| t.to_string())
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();

    let validation_errors: Vec<String> = reader
        .validation_status()
        .map(|errors| {
            errors
                .iter()
                .map(|v| format!("{}: {}", v.code(), v.explanation().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();

    C2paValidationResult {
        is_valid,
        hash_binding_valid,
        claim_generator,
        signer_cert_chain,
        validation_errors,
        c2pa_provenance,
        c2pa_actions,
        c2pa_digital_source_types,
        manifest_title,
    }
}
