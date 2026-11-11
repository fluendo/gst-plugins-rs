// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};

use gst::prelude::*;
use gst_app::AppSrc;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256,
};
use rsa::RsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::rand_core::OsRng;

const TEST_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

fn init() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        gst::init().unwrap();
        gstaudiomediaauth::plugin_register_static().expect("audiomediaauth plugin");
    });
}

fn fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/assets/usac-test.m4a")
}

fn ipf_fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/assets/usac-ipf-test.m4a")
}

fn has_element(name: &str) -> bool {
    gst::ElementFactory::find(name).is_some()
}

struct Credentials {
    private_key: PathBuf,
    public_key: PathBuf,
    chain: PathBuf,
    ca: PathBuf,
}

fn create_credentials(dir: &Path) -> Credentials {
    let mut rng = OsRng;

    let ca_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let ca_key_pem = ca_key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let ca_pair = KeyPair::from_pkcs8_pem_and_sign_algo(&ca_key_pem, &PKCS_RSA_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CountryName, "US");
    ca_dn.push(DnType::OrganizationName, "GStreamer Test CA");
    ca_dn.push(DnType::CommonName, "test-ca.example.com");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_pair).unwrap();

    let leaf_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let leaf_key_pem = leaf_key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let leaf_pair = KeyPair::from_pkcs8_pem_and_sign_algo(&leaf_key_pem, &PKCS_RSA_SHA256).unwrap();
    let mut leaf_params = CertificateParams::new(vec![]).unwrap();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CountryName, "US");
    leaf_dn.push(DnType::OrganizationName, "GStreamer Test Signer");
    leaf_dn.push(DnType::CommonName, "test-signer.example.com");
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
    leaf_params.use_authority_key_identifier_extension = true;
    let issuer = Issuer::new(ca_params, ca_pair);
    let leaf_cert = leaf_params.signed_by(&leaf_pair, &issuer).unwrap();

    let private_key = dir.join("leaf-key.pem");
    let public_key = dir.join("leaf-pub.pem");
    let chain = dir.join("chain.pem");
    let ca = dir.join("ca.pem");

    std::fs::write(&private_key, leaf_key_pem).unwrap();
    std::fs::write(
        &public_key,
        leaf_key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap(),
    )
    .unwrap();
    std::fs::write(&chain, format!("{}{}", leaf_cert.pem(), ca_cert.pem())).unwrap();
    std::fs::write(&ca, ca_cert.pem()).unwrap();

    Credentials {
        private_key,
        public_key,
        chain,
        ca,
    }
}

#[derive(Default)]
struct Results {
    verified: Vec<bool>,
    mediaauth_status: Vec<String>,
    c2pa_status: Vec<String>,
    start_pts: Vec<Option<gst::ClockTime>>,
    end_pts: Vec<Option<gst::ClockTime>>,
    errors: Vec<String>,
}

fn run_pipeline(pipeline: &gst::Pipeline) -> Results {
    let mut results = Results::default();
    let bus = pipeline.bus().unwrap();
    if let Err(err) = pipeline.set_state(gst::State::Playing) {
        while let Some(message) = bus.timed_pop(gst::ClockTime::from_mseconds(100)) {
            if let gst::MessageView::Error(error) = message.view() {
                panic!(
                    "pipeline failed to start: {} ({:?})",
                    error.error(),
                    error.debug()
                );
            }
        }
        panic!("pipeline failed to start: {err:?}");
    }

    for message in bus.iter_timed(gst::ClockTime::NONE) {
        use gst::MessageView;
        match message.view() {
            MessageView::Eos(..) => break,
            MessageView::Error(err) => {
                results.errors.push(format!("{}", err.error()));
                break;
            }
            MessageView::Element(element) => {
                let Some(structure) = element.structure() else {
                    continue;
                };
                match structure.name().as_str() {
                    "audiomediaauth-verification-result" => {
                        results
                            .verified
                            .push(structure.get::<bool>("verified").unwrap_or(false));
                    }
                    "audiomediaauth-c2pa-verification-result" => {
                        if let Ok(status) = structure.get::<&str>("mediaauth-status") {
                            results.mediaauth_status.push(status.to_string());
                        }
                        if let Ok(status) = structure.get::<&str>("c2pa-status") {
                            results.c2pa_status.push(status.to_string());
                        }
                        results
                            .start_pts
                            .push(structure.get::<gst::ClockTime>("start-pts").ok());
                        results
                            .end_pts
                            .push(structure.get::<gst::ClockTime>("end-pts").ok());
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let _ = pipeline.set_state(gst::State::Null);
    results
}

fn add_sign_verify_pipeline(
    pipeline: &gst::Pipeline,
    fixture: &Path,
    credentials: &Credentials,
    c2pa_dir: Option<&Path>,
    decode: bool,
) -> Option<Arc<AtomicUsize>> {
    add_sign_verify_pipeline_with_mode(pipeline, fixture, credentials, c2pa_dir, decode, "ipf")
}

fn add_sign_verify_pipeline_with_mode(
    pipeline: &gst::Pipeline,
    fixture: &Path,
    credentials: &Credentials,
    c2pa_dir: Option<&Path>,
    decode: bool,
    sequence_mode: &str,
) -> Option<Arc<AtomicUsize>> {
    let filesrc = gst::ElementFactory::make("filesrc")
        .property("location", fixture.to_string_lossy().as_ref())
        .build()
        .unwrap();
    let qtdemux = gst::ElementFactory::make("qtdemux").build().unwrap();
    let signer = gst::ElementFactory::make("audiomediaauthsigner")
        .build()
        .unwrap();
    let verifier = gst::ElementFactory::make("audiomediaauthverifier")
        .build()
        .unwrap();
    let sink = gst::ElementFactory::make("fakesink")
        .property("sync", false)
        .build()
        .unwrap();

    signer.set_property(
        "private-key-path",
        credentials.private_key.to_string_lossy().as_ref(),
    );
    signer.set_property(
        "public-key-uri",
        credentials.public_key.to_string_lossy().as_ref(),
    );
    signer.set_property("auth-sequence-length", 10u32);
    signer.set_property_from_str("sequence-mode", sequence_mode);
    signer.set_property_from_str("timestamp-type", "short");

    verifier.set_property(
        "public-key-uri",
        credentials.public_key.to_string_lossy().as_ref(),
    );

    if let Some(dir) = c2pa_dir {
        let uri = format!("file://{}/manifest-{{uuid}}.c2pa", dir.display());
        let path = format!("{}/manifest-{{uuid}}.c2pa", dir.display());
        signer.set_property("enable-c2pa", true);
        signer.set_property("content-uuid", TEST_UUID);
        signer.set_property(
            "public-key-uri",
            credentials.chain.to_string_lossy().as_ref(),
        );
        signer.set_property("c2pa-manifest-uri-template", uri);
        signer.set_property("c2pa-manifest-path", path);
        verifier.set_property(
            "trust-store-path",
            credentials.ca.to_string_lossy().as_ref(),
        );
    }

    pipeline
        .add_many([&filesrc, &qtdemux, &signer, &verifier, &sink])
        .unwrap();
    filesrc.link(&qtdemux).unwrap();

    let signer_sink = signer.static_pad("sink").unwrap();
    qtdemux.connect_pad_added(move |_, pad| {
        if pad.name().starts_with("audio_") {
            let _ = pad.link(&signer_sink);
        }
    });

    signer.link(&verifier).unwrap();
    verifier.link(&sink).unwrap();

    if decode && has_element("fdkaacdec") {
        let decoder = gst::ElementFactory::make("fdkaacdec").build().unwrap();
        pipeline.add(&decoder).unwrap();
        verifier.unlink(&sink);
        verifier.link(&decoder).unwrap();
        decoder.link(&sink).unwrap();

        let decoded = Arc::new(AtomicUsize::new(0));
        let decoded_clone = decoded.clone();
        decoder
            .static_pad("src")
            .unwrap()
            .add_probe(gst::PadProbeType::BUFFER, move |_, info| {
                if info.buffer().is_some() {
                    decoded_clone.fetch_add(1, Ordering::Relaxed);
                }
                gst::PadProbeReturn::Ok
            });
        return Some(decoded);
    }

    None
}

fn capture_signed(
    fixture: &Path,
    credentials: &Credentials,
    c2pa_dir: Option<&Path>,
) -> (gst::Caps, Vec<gst::Buffer>) {
    capture_signed_with_mode(fixture, credentials, c2pa_dir, "ipf")
}

fn capture_signed_with_mode(
    fixture: &Path,
    credentials: &Credentials,
    c2pa_dir: Option<&Path>,
    sequence_mode: &str,
) -> (gst::Caps, Vec<gst::Buffer>) {
    let pipeline = gst::Pipeline::new();
    let filesrc = gst::ElementFactory::make("filesrc")
        .property("location", fixture.to_string_lossy().as_ref())
        .build()
        .unwrap();
    let qtdemux = gst::ElementFactory::make("qtdemux").build().unwrap();
    let signer = gst::ElementFactory::make("audiomediaauthsigner")
        .build()
        .unwrap();
    let sink = gst::ElementFactory::make("fakesink")
        .property("sync", false)
        .build()
        .unwrap();

    signer.set_property(
        "private-key-path",
        credentials.private_key.to_string_lossy().as_ref(),
    );
    signer.set_property(
        "public-key-uri",
        credentials.public_key.to_string_lossy().as_ref(),
    );
    signer.set_property("auth-sequence-length", 10u32);
    signer.set_property_from_str("sequence-mode", sequence_mode);
    signer.set_property_from_str("timestamp-type", "short");

    if let Some(dir) = c2pa_dir {
        let uri = format!("file://{}/manifest-{{uuid}}.c2pa", dir.display());
        let path = format!("{}/manifest-{{uuid}}.c2pa", dir.display());
        signer.set_property("enable-c2pa", true);
        signer.set_property("content-uuid", TEST_UUID);
        signer.set_property(
            "public-key-uri",
            credentials.chain.to_string_lossy().as_ref(),
        );
        signer.set_property("c2pa-manifest-uri-template", uri);
        signer.set_property("c2pa-manifest-path", path);
    }

    pipeline
        .add_many([&filesrc, &qtdemux, &signer, &sink])
        .unwrap();
    filesrc.link(&qtdemux).unwrap();
    let signer_sink = signer.static_pad("sink").unwrap();
    qtdemux.connect_pad_added(move |_, pad| {
        if pad.name().starts_with("audio_") {
            let _ = pad.link(&signer_sink);
        }
    });
    signer.link(&sink).unwrap();

    let captured = Arc::new(Mutex::new(Vec::<gst::Buffer>::new()));
    let captured_clone = captured.clone();
    signer
        .static_pad("src")
        .unwrap()
        .add_probe(gst::PadProbeType::BUFFER, move |_, info| {
            if let Some(buffer) = info.buffer() {
                captured_clone.lock().unwrap().push(buffer.clone());
            }
            gst::PadProbeReturn::Ok
        });

    pipeline.set_state(gst::State::Playing).unwrap();
    let bus = pipeline.bus().unwrap();
    for message in bus.iter_timed(gst::ClockTime::NONE) {
        use gst::MessageView;
        match message.view() {
            MessageView::Eos(..) => break,
            MessageView::Error(err) => panic!("signing pipeline failed: {}", err.error()),
            _ => {}
        }
    }

    let caps = sink
        .static_pad("sink")
        .and_then(|pad| pad.current_caps())
        .expect("signed caps");
    let buffers = captured.lock().unwrap().clone();

    let _ = pipeline.set_state(gst::State::Null);
    (caps, buffers)
}

fn run_verifier(
    caps: gst::Caps,
    buffers: Vec<gst::Buffer>,
    credentials: &Credentials,
    c2pa: bool,
    fail_on_verification_error: bool,
) -> Results {
    let pipeline = gst::Pipeline::new();
    let appsrc = gst::ElementFactory::make("appsrc")
        .property("format", gst::Format::Time)
        .property("is-live", false)
        .property("block", true)
        .build()
        .unwrap()
        .downcast::<AppSrc>()
        .unwrap();
    let verifier = gst::ElementFactory::make("audiomediaauthverifier")
        .build()
        .unwrap();
    let sink = gst::ElementFactory::make("fakesink")
        .property("sync", false)
        .build()
        .unwrap();

    verifier.set_property(
        "public-key-uri",
        credentials.public_key.to_string_lossy().as_ref(),
    );
    verifier.set_property("fail-on-verification-error", fail_on_verification_error);
    if c2pa {
        verifier.set_property(
            "trust-store-path",
            credentials.ca.to_string_lossy().as_ref(),
        );
    }

    let appsrc_element = appsrc.clone().upcast::<gst::Element>();
    pipeline
        .add_many([&appsrc_element, &verifier, &sink])
        .unwrap();
    appsrc_element.link(&verifier).unwrap();
    verifier.link(&sink).unwrap();
    appsrc.set_caps(Some(&caps));

    pipeline.set_state(gst::State::Playing).unwrap();
    for buffer in buffers {
        appsrc.push_buffer(buffer).unwrap();
    }
    appsrc.end_of_stream().unwrap();

    let results = run_pipeline(&pipeline);
    let _ = pipeline.set_state(gst::State::Null);
    results
}

fn require_fixture_and_qtdemux() -> Option<PathBuf> {
    init();
    let fixture = fixture_path();
    if !fixture.exists() || !has_element("qtdemux") {
        eprintln!("skipping: USAC fixture or qtdemux is unavailable");
        return None;
    }
    Some(fixture)
}

fn require_ipf_fixture_and_qtdemux() -> Option<PathBuf> {
    init();
    let fixture = ipf_fixture_path();
    if !fixture.exists() || !has_element("qtdemux") {
        eprintln!("skipping: USAC IPF fixture or qtdemux is unavailable");
        return None;
    }
    Some(fixture)
}

#[test]
fn sign_verify_and_decode() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let pipeline = gst::Pipeline::new();
    let decoded = add_sign_verify_pipeline(
        &pipeline,
        &fixture,
        &credentials,
        None,
        has_element("fdkaacdec"),
    );

    let results = run_pipeline(&pipeline);
    assert!(
        results.errors.is_empty(),
        "pipeline errors: {:?}",
        results.errors
    );
    assert!(
        !results.verified.is_empty(),
        "no verification result messages"
    );
    assert!(results.verified.iter().all(|verified| *verified));
    assert!(
        results
            .mediaauth_status
            .iter()
            .all(|status| status == "valid"),
        "aggregate statuses: {:?}",
        results.mediaauth_status
    );
    assert_eq!(
        results.mediaauth_status.len(),
        1,
        "the fixture contains a single IPF"
    );
    assert_eq!(results.start_pts.len(), 1);
    assert_eq!(results.end_pts.len(), 1);
    assert!(results.start_pts[0].is_some());
    assert!(results.end_pts[0].is_some());
    assert!(results.end_pts[0] >= results.start_pts[0]);
    if let Some(decoded) = decoded {
        assert!(
            decoded.load(Ordering::Relaxed) > 0,
            "fdkaacdec produced no audio"
        );
    }
}

#[test]
fn ipf_alignment_signs_one_sequence_per_ipf() {
    let Some(fixture) = require_ipf_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let pipeline = gst::Pipeline::new();
    let decoded = add_sign_verify_pipeline(
        &pipeline,
        &fixture,
        &credentials,
        None,
        has_element("fdkaacdec"),
    );

    let results = run_pipeline(&pipeline);
    assert!(
        results.errors.is_empty(),
        "pipeline errors: {:?}",
        results.errors
    );
    assert_eq!(results.verified.len(), 10);
    assert!(results.verified.iter().all(|verified| *verified));
    assert_eq!(results.mediaauth_status.len(), 10);
    assert!(
        results
            .mediaauth_status
            .iter()
            .all(|status| status == "valid"),
        "aggregate statuses: {:?}",
        results.mediaauth_status
    );
    assert_eq!(results.start_pts.len(), 10);
    assert_eq!(results.end_pts.len(), 10);
    assert!(results.start_pts.iter().all(Option::is_some));
    assert!(results.end_pts.iter().all(Option::is_some));
    for (start, end) in results.start_pts.iter().zip(&results.end_pts) {
        assert!(end >= start);
    }
    for pair in results.start_pts.windows(2) {
        assert!(pair[1] > pair[0], "sequence start PTS is not increasing");
    }
    if let Some(decoded) = decoded {
        assert!(
            decoded.load(Ordering::Relaxed) > 0,
            "fdkaacdec produced no audio"
        );
    }
}

#[test]
fn fixed_length_mode_signs_multiple_sequences() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let pipeline = gst::Pipeline::new();
    let _ = add_sign_verify_pipeline_with_mode(
        &pipeline,
        &fixture,
        &credentials,
        None,
        false,
        "fixed-length",
    );

    let results = run_pipeline(&pipeline);
    assert!(
        results.errors.is_empty(),
        "pipeline errors: {:?}",
        results.errors
    );
    assert_eq!(results.verified.len(), 5);
    assert!(results.verified.iter().all(|verified| *verified));
    assert_eq!(results.mediaauth_status.len(), 5);
    assert!(
        results
            .mediaauth_status
            .iter()
            .all(|status| status == "valid"),
        "aggregate statuses: {:?}",
        results.mediaauth_status
    );
    assert_eq!(results.start_pts.len(), 5);
    assert_eq!(results.end_pts.len(), 5);
    assert!(results.start_pts.iter().all(Option::is_some));
    assert!(results.end_pts.iter().all(Option::is_some));
    for (start, end) in results.start_pts.iter().zip(&results.end_pts) {
        assert!(end >= start);
    }
}

#[test]
fn digest_only_sign_verify() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };

    let pipeline = gst::Pipeline::new();
    let filesrc = gst::ElementFactory::make("filesrc")
        .property("location", fixture.to_string_lossy().as_ref())
        .build()
        .unwrap();
    let qtdemux = gst::ElementFactory::make("qtdemux").build().unwrap();
    let signer = gst::ElementFactory::make("audiomediaauthsigner")
        .build()
        .unwrap();
    let verifier = gst::ElementFactory::make("audiomediaauthverifier")
        .build()
        .unwrap();
    let sink = gst::ElementFactory::make("fakesink")
        .property("sync", false)
        .build()
        .unwrap();

    signer.set_property("auth-sequence-length", 10u32);
    signer.set_property_from_str("timestamp-type", "long");

    pipeline
        .add_many([&filesrc, &qtdemux, &signer, &verifier, &sink])
        .unwrap();
    filesrc.link(&qtdemux).unwrap();
    let signer_sink = signer.static_pad("sink").unwrap();
    qtdemux.connect_pad_added(move |_, pad| {
        if pad.name().starts_with("audio_") {
            let _ = pad.link(&signer_sink);
        }
    });
    signer.link(&verifier).unwrap();
    verifier.link(&sink).unwrap();

    let results = run_pipeline(&pipeline);
    assert!(
        results.errors.is_empty(),
        "pipeline errors: {:?}",
        results.errors
    );
    assert!(
        !results.verified.is_empty(),
        "no verification result messages"
    );
    assert!(results.verified.iter().all(|verified| *verified));
    assert!(
        results
            .mediaauth_status
            .iter()
            .all(|status| status == "valid"),
        "aggregate statuses: {:?}",
        results.mediaauth_status
    );
}

#[test]
fn sign_verify_c2pa_and_decode() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let pipeline = gst::Pipeline::new();
    let decoded = add_sign_verify_pipeline(
        &pipeline,
        &fixture,
        &credentials,
        Some(dir.path()),
        has_element("fdkaacdec"),
    );

    let results = run_pipeline(&pipeline);
    assert!(
        results.errors.is_empty(),
        "pipeline errors: {:?}",
        results.errors
    );
    assert!(
        !results.verified.is_empty(),
        "no verification result messages"
    );
    assert!(results.verified.iter().all(|verified| *verified));
    assert!(
        results.c2pa_status.iter().any(|status| status == "valid"),
        "C2PA statuses: {:?}",
        results.c2pa_status
    );
    if let Some(decoded) = decoded {
        assert!(
            decoded.load(Ordering::Relaxed) > 0,
            "fdkaacdec produced no audio"
        );
    }
    assert!(
        results
            .mediaauth_status
            .iter()
            .all(|status| status == "valid"),
        "aggregate statuses: {:?}",
        results.mediaauth_status
    );
    assert_eq!(results.mediaauth_status.len(), 1);
    assert_eq!(results.start_pts.len(), 1);
    assert_eq!(results.end_pts.len(), 1);
    assert!(results.start_pts[0].is_some());
    assert!(results.end_pts[0].is_some());

    let sidecar = dir.path().join(format!("manifest-{TEST_UUID}.c2pa"));
    assert!(sidecar.exists(), "C2PA sidecar was not staged");
}

#[test]
fn tampered_access_unit_is_rejected() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let (caps, mut buffers) = capture_signed(&fixture, &credentials, None);
    assert!(buffers.len() > 2);

    {
        let buffer = buffers[1].get_mut().unwrap();
        let mut map = buffer.map_writable().unwrap();
        let index = map.len() / 2;
        map.as_mut_slice()[index] ^= 0x01;
    }

    let results = run_verifier(caps, buffers, &credentials, false, false);
    assert!(
        results.verified.iter().any(|verified| !*verified),
        "tampered AU was not rejected: {:?}",
        results.verified
    );
    assert!(
        results
            .mediaauth_status
            .iter()
            .any(|status| status == "invalid"),
        "aggregate statuses: {:?}",
        results.mediaauth_status
    );
}

#[test]
fn tampered_auth_config_is_rejected() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let (caps, mut buffers) = capture_signed(&fixture, &credentials, None);
    assert!(!buffers.is_empty());

    {
        let buffer = buffers[0].get_mut().unwrap();
        let mut map = buffer.map_writable().unwrap();
        assert!(map.len() > 2, "first signed AU is unexpectedly small");
        map.as_mut_slice()[2] ^= 0x01;
    }

    let results = run_verifier(caps, buffers, &credentials, false, false);
    assert!(
        !results.verified.iter().all(|verified| *verified) || !results.errors.is_empty(),
        "tampered auth config was accepted"
    );
    assert!(
        results.mediaauth_status.is_empty()
            || results
                .mediaauth_status
                .iter()
                .any(|status| status == "invalid"),
        "tampered auth config statuses: {:?}",
        results.mediaauth_status
    );
}

#[test]
fn tampered_sidecar_is_rejected() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let (caps, buffers) = capture_signed(&fixture, &credentials, Some(dir.path()));

    let sidecar = dir.path().join(format!("manifest-{TEST_UUID}.c2pa"));
    assert!(sidecar.exists());
    std::fs::write(&sidecar, b"not a C2PA manifest").unwrap();

    let results = run_verifier(caps, buffers, &credentials, true, false);
    assert!(
        results
            .mediaauth_status
            .iter()
            .any(|status| status == "invalid"),
        "tampered sidecar was not rejected: {:?}",
        results.mediaauth_status
    );
    assert!(
        results.c2pa_status.iter().any(|status| status != "valid"),
        "C2PA statuses: {:?}",
        results.c2pa_status
    );
}

#[test]
fn unsigned_stream_is_reported_as_missing_auth() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());

    // Capture the unsigned AUs and the original codec_data.
    let pipeline = gst::Pipeline::new();
    let filesrc = gst::ElementFactory::make("filesrc")
        .property("location", fixture.to_string_lossy().as_ref())
        .build()
        .unwrap();
    let qtdemux = gst::ElementFactory::make("qtdemux").build().unwrap();
    let sink = gst::ElementFactory::make("fakesink")
        .property("sync", false)
        .build()
        .unwrap();
    pipeline.add_many([&filesrc, &qtdemux, &sink]).unwrap();
    filesrc.link(&qtdemux).unwrap();
    let sink_pad = sink.static_pad("sink").unwrap();
    let captured = Arc::new(Mutex::new(Vec::<gst::Buffer>::new()));
    let captured_clone = captured.clone();
    qtdemux.connect_pad_added(move |_, pad| {
        if pad.name().starts_with("audio_") {
            let captured = captured_clone.clone();
            pad.add_probe(gst::PadProbeType::BUFFER, move |_, info| {
                if let Some(buffer) = info.buffer() {
                    captured.lock().unwrap().push(buffer.clone());
                }
                gst::PadProbeReturn::Ok
            });
            let _ = pad.link(&sink_pad);
        }
    });

    pipeline.set_state(gst::State::Playing).unwrap();
    let bus = pipeline.bus().unwrap();
    for message in bus.iter_timed(gst::ClockTime::NONE) {
        use gst::MessageView;
        match message.view() {
            MessageView::Eos(..) => break,
            MessageView::Error(err) => panic!("capture pipeline failed: {}", err.error()),
            _ => {}
        }
    }
    let caps = sink
        .static_pad("sink")
        .and_then(|pad| pad.current_caps())
        .expect("unsigned caps");
    let buffers = captured.lock().unwrap().clone();
    let _ = pipeline.set_state(gst::State::Null);

    let results = run_verifier(caps, buffers, &credentials, false, false);
    assert!(
        results.verified.iter().any(|verified| !*verified),
        "unsigned stream was not reported: {:?}",
        results.verified
    );
    assert!(
        results
            .mediaauth_status
            .iter()
            .any(|status| status == "invalid"),
        "aggregate statuses: {:?}",
        results.mediaauth_status
    );
}

#[test]
fn tampered_access_unit_fails_pipeline_when_requested() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let (caps, mut buffers) = capture_signed(&fixture, &credentials, None);
    assert!(buffers.len() > 2);

    {
        let buffer = buffers[1].get_mut().unwrap();
        let mut map = buffer.map_writable().unwrap();
        let index = map.len() / 2;
        map.as_mut_slice()[index] ^= 0x01;
    }

    let results = run_verifier(caps, buffers, &credentials, false, true);
    assert!(
        !results.errors.is_empty(),
        "fail-on-verification-error did not fail the pipeline"
    );
}

#[test]
fn malformed_auth_extension_is_reported() {
    let Some(fixture) = require_fixture_and_qtdemux() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let credentials = create_credentials(dir.path());
    let (caps, mut buffers) = capture_signed(&fixture, &credentials, None);
    assert!(!buffers.is_empty());

    // Truncate the first AU so the auth payload length cannot be satisfied.
    buffers[0].get_mut().unwrap().set_size(4);

    let results = run_verifier(caps, buffers, &credentials, false, false);
    assert!(
        results.errors.is_empty(),
        "malformed auth extension aborted the pipeline: {:?}",
        results.errors
    );
    assert!(
        results.verified.iter().any(|verified| !*verified),
        "malformed auth extension was not reported"
    );
    assert!(
        results
            .mediaauth_status
            .iter()
            .any(|status| status == "invalid"),
        "aggregate statuses: {:?}",
        results.mediaauth_status
    );
}
