// Copyright (C) 2025, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

use gst::prelude::*;
use gstdsc::HashMethod;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256,
};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::rand_core::OsRng;
use rsa::RsaPrivateKey;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};

static KEY_COUNTER: AtomicU64 = AtomicU64::new(0);

fn init() {
    use std::sync::Once;
    static INIT: Once = Once::new();

    INIT.call_once(|| {
        gst::init().unwrap();
        gstdsc::plugin_register_static().expect("dsc test");
    });
}

fn create_test_keys() -> (PathBuf, PathBuf) {
    let temp_dir = std::env::temp_dir();
    let unique_id = KEY_COUNTER.fetch_add(1, Ordering::SeqCst);
    let private_key_path = temp_dir.join(format!("test_private_key_{}.pem", unique_id));
    let cert_path = temp_dir.join(format!("test_cert_{}.pem", unique_id));

    let mut rng = OsRng;
    let private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();

    let private_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap()
        .to_string();
    fs::write(&private_key_path, private_pem.as_bytes()).unwrap();

    let signing_key = KeyPair::from_pkcs8_pem_and_sign_algo(&private_pem, &PKCS_RSA_SHA256)
        .unwrap();

    let mut params = CertificateParams::new(vec!["test.example.com".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CountryName, "US");
    dn.push(DnType::StateOrProvinceName, "Test");
    dn.push(DnType::OrganizationName, "Test Org");
    dn.push(DnType::CommonName, "test.example.com");
    params.distinguished_name = dn;

    let cert = params.self_signed(&signing_key).unwrap();
    let cert_pem = cert.pem();
    fs::write(&cert_path, cert_pem).unwrap();

    (private_key_path, cert_path)
}

/// Generates a C2PA-profile-compliant two-tier certificate chain (a self-signed
/// CA and an end-entity certificate signed by it) using RSA-2048.
///
/// The end-entity certificate carries the extensions c2pa-rs requires for
/// signing (Basic Constraints cA=FALSE, digitalSignature key usage,
/// emailProtection EKU, and Authority/Subject Key Identifiers), which the
/// simpler self-signed `create_test_keys()` certificate does not provide.
///
/// Returns `(end_entity_private_key_path, end_entity_cert_path, ca_cert_path)`.
fn create_test_ca_chain() -> (PathBuf, PathBuf, PathBuf) {
    let temp_dir = std::env::temp_dir();
    let unique_id = KEY_COUNTER.fetch_add(1, Ordering::SeqCst);
    let ca_cert_path = temp_dir.join(format!("test_ca_cert_{}.pem", unique_id));
    let ee_key_path = temp_dir.join(format!("test_ee_key_{}.pem", unique_id));
    let ee_cert_path = temp_dir.join(format!("test_ee_cert_{}.pem", unique_id));

    // CA key pair.
    let mut rng = OsRng;
    let ca_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let ca_private_pem = ca_private_key
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap()
        .to_string();
    let ca_key_pair = KeyPair::from_pkcs8_pem_and_sign_algo(&ca_private_pem, &PKCS_RSA_SHA256)
        .unwrap();

    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CountryName, "US");
    ca_dn.push(DnType::OrganizationName, "Test CA");
    ca_dn.push(DnType::CommonName, "test-ca.example.com");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let ca_cert = ca_params.self_signed(&ca_key_pair).unwrap();

    // End-entity key pair.
    let ee_private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let ee_private_pem = ee_private_key
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap()
        .to_string();
    let ee_key_pair = KeyPair::from_pkcs8_pem_and_sign_algo(&ee_private_pem, &PKCS_RSA_SHA256)
        .unwrap();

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

    fs::write(&ee_key_path, ee_private_pem.as_bytes()).unwrap();
    fs::write(&ee_cert_path, ee_cert.pem()).unwrap();
    fs::write(&ca_cert_path, ca_cert.pem()).unwrap();

    (ee_key_path, ee_cert_path, ca_cert_path)
}

fn create_test_h264_buffer(index: usize, is_i_frame: bool) -> gst::Buffer {
    create_test_h265_buffer(index, is_i_frame)
}

fn create_test_h265_buffer(index: usize, is_first_au: bool) -> gst::Buffer {
    fn append_h265_nal(data: &mut Vec<u8>, nal_type: u8, payload_seed: usize) {
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        data.push((nal_type << 1) & 0x7E);
        data.push(0x01);
        for j in 0..32 {
            data.push(((payload_seed + j) % 256) as u8);
        }
    }

    let mut data = Vec::new();

    if is_first_au {
        // HM-minimum parameter-set coverage
        append_h265_nal(&mut data, 32, index * 100 + 1); // VPS
        append_h265_nal(&mut data, 33, index * 100 + 2); // SPS
        append_h265_nal(&mut data, 34, index * 100 + 3); // PPS
        append_h265_nal(&mut data, 19, index * 100 + 4); // IDR_W_RADL (VCL)
    } else {
        append_h265_nal(&mut data, 1, index * 100 + 5); // TRAIL_R (VCL)
    }

    let mut buffer = gst::Buffer::from_slice(data);
    {
        let buffer_ref = buffer.get_mut().unwrap();
        if !is_first_au {
            buffer_ref.set_flags(gst::BufferFlags::DELTA_UNIT);
        }
    }
    buffer
}

fn cleanup_test_keys(private_key_path: &PathBuf, cert_path: &PathBuf) {
    let _ = fs::remove_file(private_key_path);
    let _ = fs::remove_file(cert_path);
}

#[test]
fn test_signer_verifier_sha256() {
    test_signer_verifier_with_hash("sha256");
}

#[test]
fn test_signer_verifier_sha384() {
    test_signer_verifier_with_hash("sha384");
}

#[test]
fn test_signer_verifier_sha512() {
    test_signer_verifier_with_hash("sha512");
}

#[test]
fn test_signer_verifier_sha1() {
    test_signer_verifier_with_hash("sha1");
}

#[test]
fn test_signer_verifier_sha224() {
    test_signer_verifier_with_hash("sha224");
}

fn hash_method_from_str(hash_method: &str) -> HashMethod {
    match hash_method {
        "sha1" => HashMethod::Sha1,
        "sha224" => HashMethod::Sha224,
        "sha256" => HashMethod::Sha256,
        "sha384" => HashMethod::Sha384,
        "sha512" => HashMethod::Sha512,
        _ => HashMethod::Sha256,
    }
}

fn test_signer_verifier_with_hash(hash_method: &str) {
    init();

    let (private_key_path, cert_path) = create_test_keys();
    let key_store_path = cert_path.parent().unwrap().to_str().unwrap();

    let pipeline = gst::Pipeline::new();

    let videotestsrc = gst::ElementFactory::make("videotestsrc")
        .property("num-buffers", 10i32)
        .build()
        .unwrap();

    let capsfilter1 = gst::ElementFactory::make("capsfilter")
        .build()
        .unwrap();
    let caps1 = gst::Caps::builder("video/x-raw")
        .field("framerate", gst::Fraction::new(30, 1))
        .build();
    capsfilter1.set_property("caps", caps1);

    let videoconvert = gst::ElementFactory::make("videoconvert")
        .build()
        .unwrap();

    let x265enc = gst::ElementFactory::make("x265enc")
        .property("key-int-max", 5i32)
        .build()
        .unwrap();

    let capsfilter2 = gst::ElementFactory::make("capsfilter")
        .build()
        .unwrap();
    let caps2 = gst::Caps::builder("video/x-h265")
        .field("stream-format", "byte-stream")
        .field("alignment", "au")
        .build();
    capsfilter2.set_property("caps", caps2);

    let signer = gst::ElementFactory::make("dscsigner")
        .property("hash-method", hash_method_from_str(hash_method))
        .property("private-key-path", private_key_path.to_str().unwrap())
        .property("public-key-uri", cert_path.to_str().unwrap())
        .property("substream-length", 5u32)
        .property("enable-c2pa", false)
        .build()
        .unwrap();

    let verifier = gst::ElementFactory::make("dscverifier")
        .property("key-store-path", key_store_path)
        .build()
        .unwrap();

    let fakesink = gst::ElementFactory::make("fakesink")
        .build()
        .unwrap();

    pipeline.add_many([
        &videotestsrc,
        &capsfilter1,
        &videoconvert,
        &x265enc,
        &capsfilter2,
        &signer,
        &verifier,
        &fakesink,
    ]).unwrap();

    gst::Element::link_many([
        &videotestsrc,
        &capsfilter1,
        &videoconvert,
        &x265enc,
        &capsfilter2,
        &signer,
        &verifier,
        &fakesink,
    ]).unwrap();

    let bus = pipeline.bus().unwrap();
    let mut verification_count = 0;
    let mut verification_success = true;
    let mut pipeline_finished = false;

    pipeline.set_state(gst::State::Playing).unwrap();

    while !pipeline_finished {
        let msg = bus.timed_pop(gst::ClockTime::from_seconds(5));

        match msg {
            Some(msg) => {
                use gst::MessageView;

                match msg.view() {
                    MessageView::Eos(..) => {
                        println!("EOS received");
                        pipeline_finished = true;
                    }
                    MessageView::Error(err) => {
                        panic!(
                            "Error from {:?}: {} ({:?})",
                            err.src().map(|s| s.path_string()),
                            err.error(),
                            err.debug()
                        );
                    }
                    MessageView::Element(element_msg) => {
                        if let Some(structure) = element_msg.structure() {
                            if structure.name() == "dsc-verification-result" {
                                if let Ok(verified) = structure.get::<bool>("verified") {
                                    verification_count += 1;
                                    verification_success &= verified;

                                    if verified {
                                        println!("Verification #{} succeeded", verification_count);
                                    } else {
                                        eprintln!("Verification #{} failed", verification_count);
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            None => {
                eprintln!("Timeout waiting for message");
                pipeline_finished = true;
            }
        }
    }

    pipeline.set_state(gst::State::Null).unwrap();

    assert_eq!(verification_count, 2,
        "Expected 2 verification messages (one per GOP), got {}", verification_count);
    assert!(verification_success,
        "All verifications should succeed");

    cleanup_test_keys(&private_key_path, &cert_path);
}

#[test]
fn test_signer_without_key() {
    init();

    let mut h = gst_check::Harness::new("dscsigner");
    h.play();

    let caps = gst::Caps::builder("video/x-h265")
        .field("stream-format", "byte-stream")
        .field("alignment", "au")
        .build();
    h.set_src_caps(caps);

    let buffer1 = create_test_h264_buffer(0, true);
    let mut got_error = h.push(buffer1).is_err();

    for i in 1..5 {
        let buffer = create_test_h264_buffer(i, false);
        got_error |= h.push(buffer).is_err();
    }

    assert!(
        got_error,
        "Expected signer to fail without private key when signature is required"
    );
}

#[test]
fn test_verifier_without_signature_meta() {
    init();

    let (_, cert_path) = create_test_keys();
    let key_store_path = cert_path.parent().unwrap().to_str().unwrap();

    let mut h = gst_check::Harness::new("dscverifier");
    h.play();

    let verifier = h.element().unwrap();
    verifier.set_property("key-store-path", key_store_path);

    let caps = gst::Caps::builder("video/x-h265")
        .field("stream-format", "byte-stream")
        .field("alignment", "au")
        .build();
    h.set_src_caps(caps);

    let buffer = create_test_h264_buffer(0, true);

    let result = h.push(buffer);
    assert!(result.is_ok(), "First I-frame without signature should pass");

    cleanup_test_keys(&PathBuf::new(), &cert_path);
}

#[test]
fn test_signature_meta_preservation() {
    init();

    let (private_key_path, cert_path) = create_test_keys();

    let mut h = gst_check::Harness::new("dscsigner");

    let caps = gst::Caps::builder("video/x-h265")
        .field("stream-format", "byte-stream")
        .field("alignment", "au")
        .build();
    h.set_src_caps(caps);

    let signer = h.element().unwrap();
    signer.set_property("hash-method", HashMethod::Sha256);
    signer.set_property(
        "private-key-path",
        private_key_path.to_str().unwrap(),
    );
    signer.set_property("public-key-uri", cert_path.to_str().unwrap());
    signer.set_property("substream-length", 5u32);

    h.play();

    let buffer1 = create_test_h264_buffer(0, true);
    h.push(buffer1).unwrap();

    for i in 1..5 {
        let buffer = create_test_h264_buffer(i, false);
        h.push(buffer).unwrap();
    }

    h.push_event(gst::event::Eos::new());

    let mut signed_buffer_with_meta = None;
    for _ in 0..5 {
        let signed_buffer = h.pull().unwrap();
        if signed_buffer.meta::<gst_video::video_meta::VideoDSCVerificationMeta>().is_some() {
            signed_buffer_with_meta = Some(signed_buffer);
            break;
        }
    }

    // Verify signature meta exists on at least one buffer
    let signed_buffer = signed_buffer_with_meta.expect("Should have at least one buffer with signature meta");

    let has_signature_meta = signed_buffer.foreach_meta(|meta| {
        if meta.api().name() == "GstVideoDSCVerificationMeta" {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    });

    assert!(has_signature_meta, "Buffer should have signature meta");

    // Test that signature meta is preserved when copying
    let copied_buffer = signed_buffer.copy_deep().unwrap();
    let copied_has_signature_meta = copied_buffer.foreach_meta(|meta| {
        if meta.api().name() == "GstVideoDSCVerificationMeta" {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    });

    assert!(copied_has_signature_meta, "Copied buffer should have signature meta");

    cleanup_test_keys(&private_key_path, &cert_path);
}

#[test]
fn test_multiple_hash_methods_sequential() {
    init();

    let (private_key_path, cert_path) = create_test_keys();
    let key_store_path = cert_path.parent().unwrap().to_str().unwrap();
    let hash_methods = ["sha1", "sha224", "sha256", "sha384", "sha512"];

    for hash_method in &hash_methods {
        println!("Testing hash method: {}", hash_method);

        let pipeline = gst::Pipeline::new();

        let videotestsrc = gst::ElementFactory::make("videotestsrc")
            .property("num-buffers", 10i32)
            .build()
            .unwrap();

        let capsfilter1 = gst::ElementFactory::make("capsfilter").build().unwrap();
        capsfilter1.set_property("caps", gst::Caps::builder("video/x-raw")
            .field("framerate", gst::Fraction::new(30, 1))
            .build());

        let videoconvert = gst::ElementFactory::make("videoconvert").build().unwrap();
        let x265enc = gst::ElementFactory::make("x265enc")
            .property("key-int-max", 5i32)
            .build()
            .unwrap();

        let capsfilter2 = gst::ElementFactory::make("capsfilter").build().unwrap();
        capsfilter2.set_property("caps", gst::Caps::builder("video/x-h265")
            .field("stream-format", "byte-stream")
            .field("alignment", "au")
            .build());

        let signer = gst::ElementFactory::make("dscsigner")
            .property("hash-method", hash_method_from_str(hash_method))
            .property("private-key-path", private_key_path.to_str().unwrap())
            .property("public-key-uri", cert_path.to_str().unwrap())
            .property("enable-c2pa", false)
            .build()
            .unwrap();

        let verifier = gst::ElementFactory::make("dscverifier")
            .property("key-store-path", key_store_path)
            .build()
            .unwrap();

        let fakesink = gst::ElementFactory::make("fakesink").build().unwrap();

        pipeline.add_many([&videotestsrc, &capsfilter1, &videoconvert, &x265enc,
                          &capsfilter2, &signer, &verifier, &fakesink]).unwrap();
        gst::Element::link_many([&videotestsrc, &capsfilter1, &videoconvert, &x265enc,
                                &capsfilter2, &signer, &verifier, &fakesink]).unwrap();

        let bus = pipeline.bus().unwrap();
        pipeline.set_state(gst::State::Playing).unwrap();

        let mut pipeline_finished = false;
        while !pipeline_finished {
            if let Some(msg) = bus.timed_pop(gst::ClockTime::from_seconds(5)) {
                use gst::MessageView;
                match msg.view() {
                    MessageView::Eos(..) => pipeline_finished = true,
                    MessageView::Error(err) => {
                        panic!("Error in {}: {} ({:?})", hash_method, err.error(), err.debug());
                    }
                    _ => {}
                }
            } else {
                pipeline_finished = true;
            }
        }

        pipeline.set_state(gst::State::Null).unwrap();
    }

    cleanup_test_keys(&private_key_path, &cert_path);
}

#[test]
fn test_signer_verifier_h265_hm_minimum_roundtrip() {
    init();

    let (private_key_path, cert_path) = create_test_keys();
    let key_store_path = cert_path.parent().unwrap().to_str().unwrap();

    let mut signer_h = gst_check::Harness::new("dscsigner");
    let signer = signer_h.element().unwrap();
    signer.set_property("hash-method", HashMethod::Sha256);
    signer.set_property("private-key-path", private_key_path.to_str().unwrap());
    signer.set_property("public-key-uri", cert_path.to_str().unwrap());
    // Use substream-length == total buffers: one substream, one verification meta.
    // Cross-substream chain-digest behaviour is a separate pre-existing concern.
    signer.set_property("substream-length", 5u32);
    signer.set_property("enable-c2pa", false);

    let h265_caps = gst::Caps::builder("video/x-h265")
        .field("stream-format", "byte-stream")
        .field("alignment", "au")
        .build();

    signer_h.set_src_caps(h265_caps.clone());
    signer_h.play();

    let mut signed_buffers = Vec::new();
    for i in 0..5 {
        let buffer = create_test_h265_buffer(i, i == 0);
        signer_h.push(buffer).unwrap();
        let signed = signer_h.pull().unwrap();
        signed_buffers.push(signed);
    }

    let verification_meta_count = signed_buffers
        .iter()
        .filter(|b| b.meta::<gst_video::video_meta::VideoDSCVerificationMeta>().is_some())
        .count();

    assert_eq!(verification_meta_count, 1,
        "Expected 1 verification meta for 5 buffers with substream-length=5");

    let mut verifier_h = gst_check::Harness::new("dscverifier");
    let verifier = verifier_h.element().unwrap();
    verifier.set_property("key-store-path", key_store_path);
    verifier.set_property("fail-on-verification-error", true);

    verifier_h.set_src_caps(h265_caps);
    verifier_h.play();

    for buffer in signed_buffers.iter() {
        let result = verifier_h.push(buffer.clone());
        assert!(result.is_ok(), "Verifier rejected a signed H.265 buffer");
    }

    cleanup_test_keys(&private_key_path, &cert_path);
}

#[derive(Default)]
struct C2paPipelineResult {
    dsc_result_count: usize,
    c2pa_result_count: usize,
    dsc_verified: Option<bool>,
    dsc_status_valid: bool,
    c2pa_status_valid: bool,
    last_c2pa_status: Option<String>,
    pipeline_error: Option<String>,
    eos: bool,
    timed_out: bool,
}

fn run_dsc_c2pa_pipeline() -> C2paPipelineResult {
    init();

    let (ee_key_path, ee_cert_path, ca_cert_path) = create_test_ca_chain();
    let key_store_path = ee_cert_path.parent().unwrap().to_path_buf();
    let hash_method = "sha256";
    let content_uuid = format!("{:032x}", KEY_COUNTER.fetch_add(1, Ordering::SeqCst));
    let temp_dir = std::env::temp_dir();
    let manifest_path = temp_dir.join(format!("dsc-c2pa-{content_uuid}.c2pa"));
    let manifest_uri_template = format!("file://{}/dsc-c2pa-{{uuid}}.c2pa", temp_dir.display());
    let trust_dir = temp_dir.join(format!("test_dsc_trust_{content_uuid}"));
    fs::create_dir_all(&trust_dir).unwrap();
    fs::copy(&ca_cert_path, trust_dir.join("ca.pem")).unwrap();

    let manifest_json = r#"{"claim_generator": "dsc-test/0.1", "assertions": []}"#;

    let pipeline = gst::Pipeline::new();

    let videotestsrc = gst::ElementFactory::make("videotestsrc")
        .property("num-buffers", 15i32)
        .build()
        .unwrap();

    let capsfilter1 = gst::ElementFactory::make("capsfilter").build().unwrap();
    capsfilter1.set_property("caps", gst::Caps::builder("video/x-raw")
        .field("framerate", gst::Fraction::new(30, 1))
        .build());

    let videoconvert = gst::ElementFactory::make("videoconvert").build().unwrap();
    let x265enc = gst::ElementFactory::make("x265enc")
        .property("key-int-max", 5i32)
        .build()
        .unwrap();

    let capsfilter2 = gst::ElementFactory::make("capsfilter").build().unwrap();
    capsfilter2.set_property("caps", gst::Caps::builder("video/x-h265")
        .field("stream-format", "byte-stream")
        .field("alignment", "au")
        .build());

    let signer = gst::ElementFactory::make("dscsigner")
        .property("hash-method", hash_method_from_str(hash_method))
        .property("private-key-path", ee_key_path.to_str().unwrap())
        .property("public-key-uri", ee_cert_path.to_str().unwrap())
        .property("content-uuid", content_uuid.as_str())
        .property("substream-length", 5u32)
        .property("enable-c2pa", true)
        .property("c2pa-manifest-uri-template", manifest_uri_template.as_str())
        .build()
        .unwrap();

    let verifier = gst::ElementFactory::make("dscverifier")
        .property("key-store-path", key_store_path.to_str().unwrap())
        .property("trust-store-path", trust_dir.to_str().unwrap())
        .build()
        .unwrap();

    let fakesink = gst::ElementFactory::make("fakesink").build().unwrap();

    // Connect a mock C2PA manifest provider signal
    signer.connect("request-c2pa-manifest", false, move |_args| {
        Some(glib::Bytes::from(manifest_json.as_bytes()).to_value())
    });

    pipeline.add_many([
        &videotestsrc, &capsfilter1, &videoconvert, &x265enc,
        &capsfilter2, &signer, &verifier, &fakesink,
    ]).unwrap();

    gst::Element::link_many([
        &videotestsrc, &capsfilter1, &videoconvert, &x265enc,
        &capsfilter2, &signer, &verifier, &fakesink,
    ]).unwrap();

    let bus = pipeline.bus().unwrap();
    let mut result = C2paPipelineResult {
        dsc_status_valid: true,
        c2pa_status_valid: true,
        ..Default::default()
    };

    pipeline.set_state(gst::State::Playing).unwrap();

    while !result.eos && result.pipeline_error.is_none() && !result.timed_out {
        let Some(msg) = bus.timed_pop(gst::ClockTime::from_seconds(10)) else {
            eprintln!("Timeout waiting for message");
            result.timed_out = true;
            break;
        };

        use gst::MessageView;
        match msg.view() {
            MessageView::Eos(..) => result.eos = true,
            MessageView::Error(err) => {
                result.pipeline_error = Some(format!(
                    "Error from {:?}: {} ({:?})",
                    err.src().map(|s| s.path_string()),
                    err.error(),
                    err.debug()
                ));
            }
            MessageView::Element(elem) => {
                if let Some(structure) = elem.structure() {
                    if structure.name() == "dsc-verification-result" {
                        result.dsc_result_count += 1;
                        if let Ok(verified) = structure.get::<bool>("verified") {
                            result.dsc_verified = Some(verified);
                        }
                    }
                    if structure.name() == "dsc-c2pa-verification-result" {
                        result.c2pa_result_count += 1;
                        if let Ok(dsc_status) = structure.get::<String>("dsc-status") {
                            eprintln!("C2PA: dsc-status={}", dsc_status);
                            result.dsc_status_valid &= dsc_status == "valid";
                        }
                        if let Ok(c2pa_status) = structure.get::<String>("c2pa-status") {
                            eprintln!("C2PA: c2pa-status={}", c2pa_status);
                            result.c2pa_status_valid &= c2pa_status == "valid";
                            result.last_c2pa_status = Some(c2pa_status);
                        }
                    }
                    if structure.name() == "c2pa-manifest-result" {
                        if let Ok(status) = structure.get::<String>("generation-status") {
                            eprintln!("C2PA manifest generation: {}", status);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    pipeline.set_state(gst::State::Null).unwrap();

    let _ = fs::remove_file(&ee_key_path);
    let _ = fs::remove_file(&ee_cert_path);
    let _ = fs::remove_file(&ca_cert_path);
    let _ = fs::remove_file(&manifest_path);
    let _ = fs::remove_dir_all(&trust_dir);

    result
}

#[test]
fn test_dsc_c2pa_application() {
    let result = run_dsc_c2pa_pipeline();

    assert!(!result.timed_out, "Timed out waiting for EOS");
    assert!(
        result.pipeline_error.is_none(),
        "Unexpected pipeline error: {:?}",
        result.pipeline_error
    );
    assert!(
        result.dsc_result_count > 0,
        "Expected at least one dsc-verification-result message"
    );
    assert_eq!(result.dsc_verified, Some(true));
    assert!(
        result.c2pa_result_count > 0,
        "Expected at least one dsc-c2pa-verification-result message"
    );
    assert!(result.dsc_status_valid, "DSC signature must verify as valid");
    assert!(result.c2pa_status_valid, "C2PA manifest must verify as valid");
}

#[test]
fn test_dsc_c2pa_manifest_path_property() {
    init();

    let (ee_key_path, ee_cert_path, ca_cert_path) = create_test_ca_chain();
    let content_uuid = format!("{:032x}", KEY_COUNTER.fetch_add(1, Ordering::SeqCst));
    let manifest_dir = std::env::temp_dir().join(format!("test-dsc-c2pa-path-{content_uuid}"));
    let manifest_path_template = manifest_dir.join("manifest-{uuid}.c2pa");
    let expected_path = manifest_dir.join(format!("manifest-{content_uuid}.c2pa"));
    let manifest_uri_template = format!("file://{}/manifest-{{uuid}}.c2pa", manifest_dir.display());
    let expected_uri = manifest_uri_template.replace("{uuid}", &content_uuid);
    let manifest_json = r#"{"claim_generator": "dsc-test/0.1", "assertions": []}"#;

    let mut signer_h = gst_check::Harness::new("dscsigner");
    let signer = signer_h.element().unwrap();
    signer.set_property("hash-method", HashMethod::Sha256);
    signer.set_property("private-key-path", ee_key_path.to_str().unwrap());
    signer.set_property("public-key-uri", ee_cert_path.to_str().unwrap());
    signer.set_property("content-uuid", content_uuid.as_str());
    signer.set_property("substream-length", 5u32);
    signer.set_property("enable-c2pa", true);
    signer.set_property("c2pa-manifest-uri-template", manifest_uri_template.as_str());
    signer.set_property(
        "c2pa-manifest-path",
        manifest_path_template.to_str().unwrap(),
    );
    signer.connect("request-c2pa-manifest", false, move |_args| {
        Some(glib::Bytes::from(manifest_json.as_bytes()).to_value())
    });

    let messages = Arc::new(Mutex::new(Vec::<gst::Structure>::new()));
    let messages_clone = messages.clone();
    let bus = gst::Bus::new();
    signer.set_bus(Some(&bus));
    bus.set_sync_handler(move |_bus, msg| {
        if let Some(structure) = msg.structure() {
            if structure.name() == "c2pa-manifest-result" {
                messages_clone.lock().unwrap().push(structure.to_owned());
            }
        }
        gst::BusSyncReply::Pass
    });

    let h265_caps = gst::Caps::builder("video/x-h265")
        .field("stream-format", "byte-stream")
        .field("alignment", "au")
        .build();
    signer_h.set_src_caps(h265_caps);
    signer_h.play();

    for i in 0..5 {
        let buffer = create_test_h265_buffer(i, i == 0);
        signer_h.push(buffer).unwrap();
        signer_h.pull().unwrap();
    }

    assert!(
        expected_path.exists(),
        "C2PA manifest must be staged at the configured path: {}",
        expected_path.display()
    );
    let messages = messages.lock().unwrap();
    let result = messages
        .iter()
        .find(|structure| {
            structure.get::<String>("generation-status").ok().as_deref() == Some("ok")
        })
        .expect("missing c2pa-manifest-result message");
    assert_eq!(
        result.get::<String>("manifest-path").unwrap(),
        expected_path.to_string_lossy()
    );
    assert_eq!(result.get::<String>("manifest-uri").unwrap(), expected_uri);

    let _ = fs::remove_file(&ee_key_path);
    let _ = fs::remove_file(&ee_cert_path);
    let _ = fs::remove_file(&ca_cert_path);
    let _ = fs::remove_dir_all(&manifest_dir);
}

#[test]
fn test_dsc_c2pa_tampered_manifest() {
    init();

    let (ee_key_path, ee_cert_path, ca_cert_path) = create_test_ca_chain();
    let key_store_path = ee_cert_path.parent().unwrap().to_path_buf();
    let content_uuid = format!("{:032x}", KEY_COUNTER.fetch_add(1, Ordering::SeqCst));
    let temp_dir = std::env::temp_dir();
    let manifest_path = temp_dir.join(format!("dsc-c2pa-{content_uuid}.c2pa"));
    let manifest_uri_template = format!("file://{}/dsc-c2pa-{{uuid}}.c2pa", temp_dir.display());
    let trust_dir = temp_dir.join(format!("test_dsc_trust_{content_uuid}"));
    fs::create_dir_all(&trust_dir).unwrap();
    fs::copy(&ca_cert_path, trust_dir.join("ca.pem")).unwrap();

    let manifest_json = r#"{"claim_generator": "dsc-test/0.1", "assertions": []}"#;
    let h265_caps = gst::Caps::builder("video/x-h265")
        .field("stream-format", "byte-stream")
        .field("alignment", "au")
        .build();

    // Sign a substream and let the signer stage the C2PA manifest.
    let mut signer_h = gst_check::Harness::new("dscsigner");
    let signer = signer_h.element().unwrap();
    signer.set_property("hash-method", HashMethod::Sha256);
    signer.set_property("private-key-path", ee_key_path.to_str().unwrap());
    signer.set_property("public-key-uri", ee_cert_path.to_str().unwrap());
    signer.set_property("content-uuid", content_uuid.as_str());
    signer.set_property("substream-length", 5u32);
    signer.set_property("enable-c2pa", true);
    signer.set_property("c2pa-manifest-uri-template", manifest_uri_template.as_str());
    signer.connect("request-c2pa-manifest", false, move |_args| {
        Some(glib::Bytes::from(manifest_json.as_bytes()).to_value())
    });
    signer_h.set_src_caps(h265_caps.clone());
    signer_h.play();

    let mut signed_buffers = Vec::new();
    for i in 0..5 {
        let buffer = create_test_h265_buffer(i, i == 0);
        signer_h.push(buffer).unwrap();
        signed_buffers.push(signer_h.pull().unwrap());
    }

    // Replace the staged manifest with a validly signed record bound to
    // different DSCI bytes. The DSC signature still verifies with the same
    // certificate, but the C2PA hard binding does not.
    let binding = gst_c2pa_core::DataHashBinding {
        init_structure: b"not the real DSCI".to_vec(),
        exclusions: Vec::new(),
        uri: format!("file://{}", manifest_path.display()),
        manifest_json: Some(manifest_json.as_bytes().to_vec()),
        hash_alg: gst_c2pa_core::HashAlg::Sha256,
    };
    let signer_config = gst_c2pa_core::SignerConfig::new(
        fs::read(&ee_key_path).unwrap(),
        fs::read(&ee_cert_path).unwrap(),
    );
    let wrong_manifest = gst_c2pa_core::generate_manifest_jumbf(&binding, &signer_config).unwrap();
    fs::write(&manifest_path, wrong_manifest).unwrap();

    #[derive(Default)]
    struct Messages {
        dsc_verified: Option<bool>,
        dsc_status_valid: bool,
        c2pa_status_valid: bool,
        last_c2pa_status: Option<String>,
        c2pa_count: usize,
    }

    let messages = Arc::new(Mutex::new(Messages {
        dsc_status_valid: true,
        c2pa_status_valid: true,
        ..Default::default()
    }));
    let messages_clone = messages.clone();
    let bus = gst::Bus::new();

    let mut verifier_h = gst_check::Harness::new("dscverifier");
    let verifier = verifier_h.element().unwrap();
    verifier.set_property("key-store-path", key_store_path.to_str().unwrap());
    verifier.set_property("trust-store-path", trust_dir.to_str().unwrap());
    verifier.set_property("fail-on-verification-error", true);
    verifier.set_bus(Some(&bus));
    bus.set_sync_handler(move |_bus, msg| {
        if let Some(structure) = msg.structure() {
            if structure.name() == "dsc-verification-result" {
                if let Ok(verified) = structure.get::<bool>("verified") {
                    messages_clone.lock().unwrap().dsc_verified = Some(verified);
                }
            }
            if structure.name() == "dsc-c2pa-verification-result" {
                let mut messages = messages_clone.lock().unwrap();
                messages.c2pa_count += 1;
                if let Ok(status) = structure.get::<String>("dsc-status") {
                    messages.dsc_status_valid &= status == "valid";
                }
                if let Ok(status) = structure.get::<String>("c2pa-status") {
                    messages.c2pa_status_valid &= status == "valid";
                    messages.last_c2pa_status = Some(status);
                }
            }
        }
        gst::BusSyncReply::Pass
    });

    verifier_h.set_src_caps(h265_caps);
    verifier_h.play();

    let mut push_error = None;
    for buffer in signed_buffers {
        if let Err(err) = verifier_h.push(buffer) {
            push_error = Some(err);
            break;
        }
    }

    assert_eq!(push_error, Some(gst::FlowError::Error));

    let messages = messages.lock().unwrap();
    // dsc-verification-result is the DSC signature only, which is still valid.
    assert_eq!(messages.dsc_verified, Some(true));
    assert!(messages.c2pa_count > 0);
    // dsc-status is the aggregate (DSC signature + C2PA record), so it fails.
    assert!(!messages.dsc_status_valid);
    assert!(!messages.c2pa_status_valid);
    assert_ne!(messages.last_c2pa_status.as_deref(), Some("valid"));

    let _ = fs::remove_file(&ee_key_path);
    let _ = fs::remove_file(&ee_cert_path);
    let _ = fs::remove_file(&ca_cert_path);
    let _ = fs::remove_file(&manifest_path);
    let _ = fs::remove_dir_all(&trust_dir);
}
