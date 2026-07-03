// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! Generic `c2pa.hash.data` hard-binding layer.
//!
//! This module is codec-agnostic: it binds a single opaque "init structure"
//! (provided by the caller) into a signed C2PA manifest via a `c2pa.hash.data`
//! assertion whose exclusion range covers the URI bytes carried by the structure.
//!
//! Callers construct a [`DataHashBinding`] and call the same functions here,
//! regardless of the codec or the structure being bound.

use anyhow::{Context, Result};

use c2pa::{Builder, Reader};

use sha2::{Digest, Sha256, Sha384, Sha512};

use std::io::Cursor;

use crate::{SignerConfig, result_from_reader};

/// A single byte range excluded from the hash computation.
#[derive(Debug, Clone)]
pub struct ExclusionRange {
    /// Starting byte offset of the excluded range.
    pub start: u64,
    /// Number of bytes to exclude.
    pub length: u64,
}

/// Hash algorithm used for the `c2pa.hash.data` binding.
///
/// c2pa-rs supports SHA-256, SHA-384 and SHA-512 for `DataHash` assertions.
/// This is independent of the COSE signature algorithm configured on the
/// signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashAlg {
    #[default]
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    /// Returns the c2pa-rs algorithm identifier string.
    pub fn as_str(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha384 => "sha384",
            HashAlg::Sha512 => "sha512",
        }
    }
}

/// Result of verifying a C2PA manifest against a bound init structure.
#[derive(Debug, Clone)]
pub struct C2paValidationResult {
    /// Whether the C2PA manifest signature is valid (trust chain verified).
    pub is_valid: bool,
    /// Whether the `c2pa.hash.data` assertion cryptographically binds to the init structure.
    pub hash_binding_valid: bool,
    /// The claim generator string from the verified manifest.
    pub claim_generator: String,
    /// PEM certificate chain of the signer (from manifest's SignatureInfo).
    pub signer_cert_chain: Option<String>,
    /// Validation error codes from c2pa-rs (empty if validation passed).
    pub validation_errors: Vec<String>,
    /// JSON array of ingredients describing the provenance source(s).
    pub c2pa_provenance: Option<String>,
    /// JSON array of `c2pa.actions` describing what transformations were applied.
    pub c2pa_actions: Option<String>,
    /// Comma-separated `digitalSourceType` values from the `c2pa.actions` assertion.
    pub c2pa_digital_source_types: String,
    /// Human-readable title from the manifest (`dc:title`).
    pub manifest_title: Option<String>,
}

/// A generic content binding: an opaque init structure plus the byte ranges to
/// exclude from the `c2pa.hash.data` hash.
///
/// The init structure and its URI byte-range exclusion are supplied entirely by
/// the caller; this module treats them as opaque bytes.
pub struct DataHashBinding {
    /// The opaque init structure bytes to bind.
    pub init_structure: Vec<u8>,
    /// Byte ranges excluded from the `c2pa.hash.data` hash.
    pub exclusions: Vec<ExclusionRange>,
    /// The URI carried by the init structure (referenced by the binding).
    pub uri: String,
    /// Optional caller-supplied manifest definition (merged with the defaults).
    pub manifest_json: Option<Vec<u8>>,
    /// Hash algorithm to use for the `c2pa.hash.data` binding.
    pub hash_alg: HashAlg,
}

// ── Public API ─────────────────────────────────────────────────────

/// Extracts the signer's PEM certificate chain from a C2PA manifest (JUMBF)
/// without performing full validation.
pub fn extract_cert_chain_from_manifest(jumbf_data: &[u8]) -> Result<String> {
    let context = c2pa::Context::new();
    let reader = c2pa::Reader::from_context(context)
        .with_manifest_data_and_stream(jumbf_data, "application/c2pa", &mut Cursor::new(vec![]))
        .with_context(|| "Failed to parse C2PA manifest for cert extraction")?;

    reader
        .active_manifest()
        .and_then(|m| m.signature_info())
        .map(|s| s.cert_chain().to_string())
        .with_context(|| "No certificate chain found in C2PA manifest")
}

/// Compiles an application-supplied JSON manifest schema into a signed binary
/// JUMBF block with a `c2pa.hash.data` hard-binding assertion over
/// [`DataHashBinding::init_structure`] (with the given exclusions applied).
pub fn generate_manifest_jumbf(
    binding: &DataHashBinding,
    signer: &SignerConfig,
) -> Result<Vec<u8>> {
    // 1. Build merged JSON definition (without c2pa.hash.data — c2pa-rs manages it).
    let caller: Option<serde_json::Value> = match &binding.manifest_json {
        Some(json) => {
            let s = std::str::from_utf8(json)
                .with_context(|| "JSON manifest definition is not valid UTF-8")?;
            Some(
                serde_json::from_str(s)
                    .with_context(|| "Failed to parse caller's JSON manifest definition")?,
            )
        }
        None => None,
    };
    let mut merged = build_manifest_definition(caller.as_ref());
    // Set the claim-level hash algorithm so c2pa-rs binds `c2pa.hash.data` with
    // the requested algorithm.
    if let Some(obj) = merged.as_object_mut() {
        obj.insert(
            "hash_alg".to_string(),
            serde_json::Value::String(binding.hash_alg.as_str().to_string()),
        );
    }
    let merged_str = serde_json::to_string(&merged)?;

    // 2. Create the c2pa signer from the configured keys.
    let c2pa_signer = signer.build_signer()?;
    let reserve_size = c2pa_signer.reserve_size();

    let context = c2pa::Context::new();
    let mut builder = Builder::from_context(context)
        .with_definition(merged_str)
        .with_context(|| "Failed to parse JSON manifest definition")?;

    let _placeholder = builder
        .data_hashed_placeholder(reserve_size, "application/c2pa")
        .with_context(|| "Failed to create data-hashed placeholder")?;

    // 3. Build the DataHash for the c2pa.hash.data assertion with our exclusions.
    let mut dh = c2pa::assertions::DataHash::new("jumbf manifest", binding.hash_alg.as_str());
    dh.exclusions = Some(
        binding
            .exclusions
            .iter()
            .map(|e| c2pa::HashRange::new(e.start, e.length))
            .collect(),
    );

    let computed_hash = hash_with_exclusions(
        &binding.init_structure,
        &binding.exclusions,
        binding.hash_alg,
    );
    dh.set_hash(computed_hash);

    // 4. Sign — sign_data_hashed_embeddable takes the DataHash we built.
    let jumbf = builder
        .sign_data_hashed_embeddable(&*c2pa_signer, &dh, "application/c2pa")
        .with_context(|| "sign_data_hashed_embeddable() failed")?;

    Ok(jumbf)
}

/// Parses and cryptographically validates a raw JUMBF byte stream (a C2PA trust
/// record), and verifies the `c2pa.hash.data` hard binding against the init
/// structure in [`DataHashBinding`].
pub fn verify_manifest_jumbf(
    jumbf_data: &[u8],
    binding: &DataHashBinding,
    trust_store_pem: &[u8],
) -> Result<C2paValidationResult> {
    let context = crate::build_context(trust_store_pem);

    let mut cursor = Cursor::new(&binding.init_structure);
    let reader = Reader::from_context(context)
        .with_manifest_data_and_stream(jumbf_data, "application/c2pa", &mut cursor)
        .with_context(|| "Failed to read C2PA manifest")?;

    Ok(result_from_reader(&reader))
}

/// Builds a merged JSON manifest definition from an optional caller definition.
///
/// The caller may supply component-specific fields (assertions, ingredients,
/// `claim_generator_info`, title); the shared defaults (`claim_generator`,
/// mandatory `c2pa.actions` `c2pa.created`) are injected and the caller fields
/// are merged over them.
pub fn build_manifest_definition(caller: Option<&serde_json::Value>) -> serde_json::Value {
    use serde_json::json;

    let mut def = json!({
        "claim_generator": format!("gst-c2pa/{}", env!("CARGO_PKG_VERSION")),
        "claim_generator_info": [{
            "name": "gst-c2pa-core",
            "version": env!("CARGO_PKG_VERSION"),
        }],
        "assertions": [],
    });

    if let Some(caller) = caller {
        if let (Some(obj), Some(caller_obj)) = (def.as_object_mut(), caller.as_object()) {
            for (k, v) in caller_obj {
                if k == "claim_generator_info" {
                    continue;
                }
                if k == "assertions" {
                    if let (Some(caller_assertions), Some(base_assertions)) = (
                        v.as_array(),
                        obj.get_mut("assertions").and_then(|a| a.as_array_mut()),
                    ) {
                        for a in caller_assertions {
                            base_assertions.push(a.clone());
                        }
                    }
                } else {
                    obj.insert(k.clone(), v.clone());
                }
            }
            if let Some(cgi) = caller_obj.get("claim_generator_info") {
                obj.insert("claim_generator_info".to_string(), cgi.clone());
            }
            if let Some(cg) = caller_obj.get("claim_generator").and_then(|v| v.as_str()) {
                if !caller_obj.contains_key("claim_generator_info") {
                    obj.insert("claim_generator_info".to_string(), json!([{"name": cg}]));
                }
            }
        }
    }

    if let Some(assertions) = def.get("assertions").and_then(|a| a.as_array()) {
        let has_actions = assertions.iter().any(|a| {
            a.get("label")
                .and_then(|l| l.as_str())
                .map(|l| l.starts_with("c2pa.actions"))
                .unwrap_or(false)
        });
        if !has_actions {
            if let Some(arr) = def.get_mut("assertions").and_then(|a| a.as_array_mut()) {
                arr.push(json!({
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [{
                            "action": "c2pa.created",
                            "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"
                        }]
                    }
                }));
            }
        }
    }

    def
}

// ── Public helpers ────────────────────────────────────────────────

/// Finds the byte range of `needle` within `haystack`.
pub fn find_byte_range(haystack: &[u8], needle: &[u8]) -> Option<ExclusionRange> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|start| ExclusionRange {
            start: start as u64,
            length: needle.len() as u64,
        })
}

/// Computes a hash of `data` using the given algorithm, skipping the byte
/// ranges in `exclusions`.
pub fn hash_with_exclusions(data: &[u8], exclusions: &[ExclusionRange], alg: HashAlg) -> Vec<u8> {
    match alg {
        HashAlg::Sha256 => hash_with_exclusions_impl::<Sha256>(data, exclusions),
        HashAlg::Sha384 => hash_with_exclusions_impl::<Sha384>(data, exclusions),
        HashAlg::Sha512 => hash_with_exclusions_impl::<Sha512>(data, exclusions),
    }
}

fn hash_with_exclusions_impl<D: Digest>(data: &[u8], exclusions: &[ExclusionRange]) -> Vec<u8> {
    let mut hasher = D::new();
    let mut pos = 0usize;
    for range in exclusions {
        if (range.start as usize) > pos {
            hasher.update(&data[pos..range.start as usize]);
        }
        pos = (range.start + range.length) as usize;
    }
    if pos < data.len() {
        hasher.update(&data[pos..]);
    }
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256,
    };
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::rand_core::OsRng;

    /// Generates a C2PA-profile-compliant two-tier RSA certificate chain.
    /// Returns `(end_entity_private_key_pem, end_entity_cert_pem, ca_cert_pem)`.
    fn create_test_ca_chain() -> (String, String, String) {
        let mut rng = OsRng;

        let ca_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let ca_private_pem = ca_private_key
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .to_string();
        let ca_key_pair =
            KeyPair::from_pkcs8_pem_and_sign_algo(&ca_private_pem, &PKCS_RSA_SHA256).unwrap();

        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CountryName, "US");
        ca_dn.push(DnType::OrganizationName, "Test CA");
        ca_dn.push(DnType::CommonName, "test-ca.example.com");
        ca_params.distinguished_name = ca_dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let ca_cert = ca_params.self_signed(&ca_key_pair).unwrap();

        let ee_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let ee_private_pem = ee_private_key
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .to_string();
        let ee_key_pair =
            KeyPair::from_pkcs8_pem_and_sign_algo(&ee_private_pem, &PKCS_RSA_SHA256).unwrap();

        let mut ee_params = CertificateParams::new(vec![]).unwrap();
        let mut ee_dn = DistinguishedName::new();
        ee_dn.push(DnType::CountryName, "US");
        ee_dn.push(DnType::OrganizationName, "Test Signer");
        ee_dn.push(DnType::CommonName, "test-signer.example.com");
        ee_params.distinguished_name = ee_dn;
        ee_params.is_ca = IsCa::ExplicitNoCa;
        ee_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        ee_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
        ee_params.use_authority_key_identifier_extension = true;

        let issuer = Issuer::new(ca_params, ca_key_pair);
        let ee_cert = ee_params.signed_by(&ee_key_pair, &issuer).unwrap();

        (ee_private_pem, ee_cert.pem(), ca_cert.pem())
    }

    /// Opaque init structure with the URI embedded at a fixed offset, so
    /// `find_byte_range` can locate it for exclusion.
    fn make_test_init_structure(uri: &str) -> Vec<u8> {
        let mut buf = vec![0x00, 0x01];
        buf.extend_from_slice(uri.as_bytes());
        buf.push(0x00);
        buf.extend_from_slice(b"rest-of-init-structure-for-hash");
        buf
    }

    #[test]
    fn test_find_byte_range() {
        let haystack = b"prefix--URI-BYTES-HERE--suffix";
        let needle = b"URI-BYTES-HERE";
        let range = find_byte_range(haystack, needle).unwrap();
        assert_eq!(range.start, 8);
        assert_eq!(range.length, 14);
    }

    #[test]
    fn test_hash_binding_detects_tampering() {
        let uri = "file:///tmp/test-tamper.c2pa";
        let init = make_test_init_structure(uri);

        let range = find_byte_range(&init, uri.as_bytes()).unwrap();
        let exclusions = [range.clone()];
        let original_hash = hash_with_exclusions(&init, &exclusions, HashAlg::Sha256);

        let mut tampered = init.clone();
        let suffix_start = 2 + uri.len() + 1;
        if suffix_start < tampered.len() {
            tampered[suffix_start] ^= 0xFF;
        }
        let tampered_hash = hash_with_exclusions(&tampered, &exclusions, HashAlg::Sha256);
        assert_ne!(original_hash, tampered_hash);

        let mut uri_tampered = init;
        uri_tampered[3] ^= 0x01;
        let uri_tampered_hash = hash_with_exclusions(&uri_tampered, &exclusions, HashAlg::Sha256);
        assert_eq!(original_hash, uri_tampered_hash);
    }

    #[test]
    fn test_hash_with_exclusions_consistent() {
        let uri = "file:///tmp/test-exclusion.c2pa";
        let init = make_test_init_structure(uri);
        let range = find_byte_range(&init, uri.as_bytes()).unwrap();
        let exclusions = [range.clone()];

        for alg in [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512] {
            let hash1 = hash_with_exclusions(&init, &exclusions, alg);
            let hash2 = hash_with_exclusions(&init, &exclusions, alg);
            assert_eq!(hash1, hash2);
            let expected_len = match alg {
                HashAlg::Sha256 => 32,
                HashAlg::Sha384 => 48,
                HashAlg::Sha512 => 64,
            };
            assert_eq!(hash1.len(), expected_len);

            let mut modified = init.clone();
            modified[0] ^= 0x01;
            let hash3 = hash_with_exclusions(&modified, &exclusions, alg);
            assert_ne!(hash1, hash3);
        }
    }

    #[test]
    fn test_e2e_generate_and_verify_roundtrip() {
        let (ee_key_pem, ee_cert_pem, ca_cert_pem) = create_test_ca_chain();
        let manifest_json = r#"{"claim_generator": "gstc2pa-e2e-test/0.1", "assertions": []}"#;
        let uri = "file:///tmp/test-e2e-roundtrip.c2pa";
        let init_structure = make_test_init_structure(uri);
        let exclusion = find_byte_range(&init_structure, uri.as_bytes()).unwrap();

        let signer = SignerConfig::new(
            ee_key_pem.as_bytes().to_vec(),
            ee_cert_pem.as_bytes().to_vec(),
        );

        for alg in [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512] {
            let binding = DataHashBinding {
                init_structure: init_structure.clone(),
                exclusions: vec![exclusion.clone()],
                uri: uri.to_string(),
                manifest_json: Some(manifest_json.as_bytes().to_vec()),
                hash_alg: alg,
            };

            let jumbf = generate_manifest_jumbf(&binding, &signer).expect("generate");
            assert!(!jumbf.is_empty());

            // Positive: the correct init structure binds and validates.
            let result =
                verify_manifest_jumbf(&jumbf, &binding, ca_cert_pem.as_bytes()).expect("verify");
            assert!(
                result.is_valid,
                "alg {:?}: manifest must be valid: {:?}",
                alg, result.validation_errors
            );
            assert!(result.hash_binding_valid);

            // Negative: tampered data must be detected as a hash mismatch.
            let mut tampered = binding.init_structure.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xFF;
            let tampered_binding = DataHashBinding {
                init_structure: tampered,
                exclusions: vec![exclusion.clone()],
                uri: uri.to_string(),
                manifest_json: Some(manifest_json.as_bytes().to_vec()),
                hash_alg: alg,
            };
            let tampered_result =
                verify_manifest_jumbf(&jumbf, &tampered_binding, ca_cert_pem.as_bytes())
                    .expect("verify tampered");
            assert!(
                !tampered_result.hash_binding_valid,
                "tampered data must fail the hash binding"
            );
            assert!(
                tampered_result
                    .validation_errors
                    .iter()
                    .any(|e| e.contains("dataHash.mismatch")),
                "tampered data must report a dataHash mismatch: {:?}",
                tampered_result.validation_errors
            );
        }
    }
}
