// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

use gst::prelude::*;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256,
};
use rsa::RsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::rand_core::OsRng;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static KEY_COUNTER: AtomicU64 = AtomicU64::new(0);

fn init() {
    use std::sync::Once;
    static INIT: Once = Once::new();

    INIT.call_once(|| {
        gst::init().unwrap();
        gstc2pa::plugin_register_static().expect("c2pa test");
        gstisobmff::plugin_register_static().expect("isobmff test");
    });
}

/// Generates a C2PA-profile-compliant two-tier RSA certificate chain.
/// Returns `(end_entity_private_key_path, end_entity_cert_path, ca_cert_path)`.
fn create_test_ca_chain() -> (PathBuf, PathBuf, PathBuf) {
    let temp_dir = std::env::temp_dir();
    let unique_id = KEY_COUNTER.fetch_add(1, Ordering::SeqCst);
    let ca_cert_path = temp_dir.join(format!("test_ca_cert_{}.pem", unique_id));
    let ee_key_path = temp_dir.join(format!("test_ee_key_{}.pem", unique_id));
    let ee_cert_path = temp_dir.join(format!("test_ee_cert_{}.pem", unique_id));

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

    fs::write(&ee_key_path, ee_private_pem.as_bytes()).unwrap();
    fs::write(&ee_cert_path, ee_cert.pem()).unwrap();
    fs::write(&ca_cert_path, ca_cert.pem()).unwrap();

    (ee_key_path, ee_cert_path, ca_cert_path)
}

/// Generates a real MP4 file using `isomp4mux`, returning its path.
fn generate_test_mp4() -> PathBuf {
    let temp_dir = std::env::temp_dir();
    let unique_id = KEY_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = temp_dir.join(format!("test_c2pa_input_{}.mp4", unique_id));

    let pipeline = gst::parse::launch(&format!(
        "videotestsrc num-buffers=30 ! x265enc key-int-max=15 ! h265parse ! isomp4mux ! filesink location={}",
        path.to_str().unwrap()
    ))
    .unwrap()
    .downcast::<gst::Pipeline>()
    .unwrap();

    pipeline.set_state(gst::State::Playing).unwrap();

    let bus = pipeline.bus().unwrap();
    loop {
        let msg = bus.timed_pop(gst::ClockTime::from_seconds(10));
        match msg {
            Some(msg) => match msg.view() {
                gst::MessageView::Eos(..) => break,
                gst::MessageView::Error(err) => {
                    panic!("Error generating MP4: {} ({:?})", err.error(), err.debug());
                }
                _ => {}
            },
            None => break,
        }
    }

    pipeline.set_state(gst::State::Null).unwrap();

    assert!(path.exists(), "generated MP4 must exist");
    path
}

/// Runs a padless element to completion inside a pipeline and returns the first
/// bus message with the given name.
fn run_to_bus(element: &gst::Element, result_name: &str) -> gst::Structure {
    let pipeline = gst::Pipeline::new();
    pipeline.add(element).unwrap();
    pipeline.set_state(gst::State::Playing).unwrap();

    let bus = pipeline.bus().unwrap();
    let mut result = None;
    while result.is_none() {
        let msg = bus.timed_pop(gst::ClockTime::from_seconds(10));
        match msg {
            Some(msg) => match msg.view() {
                gst::MessageView::Element(elem) => {
                    if let Some(structure) = elem.structure() {
                        if structure.name() == result_name {
                            result = Some(structure.to_owned());
                        }
                    }
                }
                gst::MessageView::Error(err) => {
                    panic!("Error: {} ({:?})", err.error(), err.debug());
                }
                _ => {}
            },
            None => panic!("timeout waiting for {result_name}"),
        }
    }

    pipeline.set_state(gst::State::Null).unwrap();
    result.unwrap()
}

#[test]
fn test_bmff_sign_verify() {
    init();

    let (ee_key_path, ee_cert_path, ca_cert_path) = create_test_ca_chain();
    let input_path = generate_test_mp4();

    let temp_dir = std::env::temp_dir();
    let unique_id = KEY_COUNTER.fetch_add(1, Ordering::SeqCst);
    let signed_path = temp_dir.join(format!("test_c2pa_signed_{}.mp4", unique_id));

    let signer = gst::ElementFactory::make("c2pasigner")
        .property("mode", gstc2pa::C2paMode::File)
        .property("private-key-path", ee_key_path.to_str().unwrap())
        .property("cert-path", ee_cert_path.to_str().unwrap())
        .property("input-path", input_path.to_str().unwrap())
        .property("dest-path", signed_path.to_str().unwrap())
        .property("manifest-json", r#"{"claim_generator": "c2pa-test/0.1"}"#)
        .build()
        .unwrap();

    let sign_result = run_to_bus(&signer, "c2pa-sign-result");
    assert_eq!(
        sign_result.get::<String>("status").unwrap(),
        "ok",
        "c2pasigner must report status ok"
    );
    assert!(signed_path.exists(), "signed file must exist");
    assert!(
        fs::metadata(&signed_path).unwrap().len() > 0,
        "signed file must not be empty"
    );

    let verifier = gst::ElementFactory::make("c2paverifier")
        .property("mode", gstc2pa::C2paMode::File)
        .property("input-path", signed_path.to_str().unwrap())
        .property("trust-store-path", ca_cert_path.to_str().unwrap())
        .build()
        .unwrap();

    let verify_result = run_to_bus(&verifier, "c2pa-verification-result");
    assert!(
        verify_result.get::<bool>("verified").unwrap(),
        "c2paverifier must report verified true"
    );

    let _ = fs::remove_file(&ee_key_path);
    let _ = fs::remove_file(&ee_cert_path);
    let _ = fs::remove_file(&ca_cert_path);
    let _ = fs::remove_file(&input_path);
    let _ = fs::remove_file(&signed_path);
}
