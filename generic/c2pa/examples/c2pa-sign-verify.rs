// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! End-to-end BMFF/CMAF sign + verify round-trip using the `c2pasigner` and
//! `c2paverifier` elements.
//!
//! This is the command-line equivalent of a real pipeline for the (padless)
//! c2pa sign/verify elements: it generates an input MP4, signs it with
//! `c2pasigner`, verifies it with `c2paverifier`, and reports the result.
//!
//! Usage:
//! ```bash
//! c2pa-sign-verify                                    # generate a test MP4 + test certs
//! c2pa-sign-verify input.mp4                          # sign+verify a given MP4
//! c2pa-sign-verify input.mp4 key.pem cert.pem ca.pem  # ... with your own certs
//! ```

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use gst::prelude::*;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256,
};
use rsa::RsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::rand_core::OsRng;

fn main() -> Result<()> {
    gst::init().context("gst::init")?;
    gstc2pa::plugin_register_static().context("register c2pa plugin")?;
    gstisobmff::plugin_register_static().context("register isobmff plugin")?;

    let args: Vec<String> = std::env::args().collect();

    // Optional input MP4 (otherwise generate a test one).
    let input = match args.get(1).filter(|s| !s.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => generate_test_mp4()?,
    };

    // Optional certificate chain (otherwise generate a test one).
    let (key, cert, ca) = if args.len() >= 5 {
        (
            PathBuf::from(&args[2]),
            PathBuf::from(&args[3]),
            PathBuf::from(&args[4]),
        )
    } else {
        create_test_ca_chain()?
    };

    let dest = std::env::temp_dir().join("c2pa-signed-example.mp4");
    let _ = fs::remove_file(&dest);

    // Sign the input file with c2pasigner.
    let signer = gst::ElementFactory::make("c2pasigner")
        .property("mode", gstc2pa::C2paMode::File)
        .property("private-key-path", key.to_str().unwrap())
        .property("cert-path", cert.to_str().unwrap())
        .property("input-path", input.to_str().unwrap())
        .property("dest-path", dest.to_str().unwrap())
        .property(
            "manifest-json",
            r#"{"claim_generator": "gstc2pa-example/0.1"}"#,
        )
        .build()
        .context("create c2pasigner")?;

    let sign_result = run_to_bus(&signer, "c2pa-sign-result")?;
    if sign_result.get::<String>("status")? != "ok" {
        anyhow::bail!("c2pasigner sign failed");
    }
    println!("SIGN OK: {} -> {}", input.display(), dest.display());

    // Verify the signed file with c2paverifier.
    let verifier = gst::ElementFactory::make("c2paverifier")
        .property("mode", gstc2pa::C2paMode::File)
        .property("input-path", dest.to_str().unwrap())
        .property("trust-store-path", ca.to_str().unwrap())
        .build()
        .context("create c2paverifier")?;

    let verify_result = run_to_bus(&verifier, "c2pa-verification-result")?;
    if !verify_result.get::<bool>("verified")? {
        anyhow::bail!("c2paverifier verify failed");
    }
    println!("VERIFY OK: {}", dest.display());

    Ok(())
}

/// Runs a padless element to completion inside a pipeline and returns the first
/// bus message with the given name.
fn run_to_bus(element: &gst::Element, result_name: &str) -> Result<gst::Structure> {
    let pipeline = gst::Pipeline::new();
    pipeline.add(element).context("add element to pipeline")?;
    pipeline.set_state(gst::State::Playing)?;

    let bus = pipeline.bus().context("bus")?;
    loop {
        let msg = bus.timed_pop(gst::ClockTime::from_seconds(10));
        match msg {
            Some(msg) => match msg.view() {
                gst::MessageView::Element(elem) => {
                    if let Some(structure) = elem.structure() {
                        if structure.name() == result_name {
                            let structure = structure.to_owned();
                            pipeline.set_state(gst::State::Null)?;
                            return Ok(structure);
                        }
                    }
                }
                gst::MessageView::Error(err) => {
                    anyhow::bail!("Error: {} ({:?})", err.error(), err.debug());
                }
                _ => {}
            },
            None => {
                pipeline.set_state(gst::State::Null)?;
                anyhow::bail!("timeout waiting for {result_name}");
            }
        }
    }
}

/// Generates a C2PA-profile-compliant two-tier RSA certificate chain and writes
/// it to temporary files. Returns `(end_entity_private_key_path,
/// end_entity_cert_path, ca_cert_path)`.
fn create_test_ca_chain() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let temp_dir = std::env::temp_dir();
    let unique_id = std::process::id();
    let ca_cert_path = temp_dir.join(format!("example_ca_cert_{}.pem", unique_id));
    let ee_key_path = temp_dir.join(format!("example_ee_key_{}.pem", unique_id));
    let ee_cert_path = temp_dir.join(format!("example_ee_cert_{}.pem", unique_id));

    let mut rng = OsRng;
    let ca_private_key = RsaPrivateKey::new(&mut rng, 2048)?;
    let ca_private_pem = ca_private_key.to_pkcs8_pem(LineEnding::LF)?.to_string();
    let ca_key_pair = KeyPair::from_pkcs8_pem_and_sign_algo(&ca_private_pem, &PKCS_RSA_SHA256)?;

    let mut ca_params = CertificateParams::new(vec![])?;
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CountryName, "US");
    ca_dn.push(DnType::OrganizationName, "Test CA");
    ca_dn.push(DnType::CommonName, "test-ca.example.com");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let ca_cert = ca_params.self_signed(&ca_key_pair)?;

    let ee_private_key = RsaPrivateKey::new(&mut rng, 2048)?;
    let ee_private_pem = ee_private_key.to_pkcs8_pem(LineEnding::LF)?.to_string();
    let ee_key_pair = KeyPair::from_pkcs8_pem_and_sign_algo(&ee_private_pem, &PKCS_RSA_SHA256)?;

    let mut ee_params = CertificateParams::new(vec![])?;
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
    let ee_cert = ee_params.signed_by(&ee_key_pair, &issuer)?;

    fs::write(&ee_key_path, ee_private_pem.as_bytes())?;
    fs::write(&ee_cert_path, ee_cert.pem())?;
    fs::write(&ca_cert_path, ca_cert.pem())?;

    Ok((ee_key_path, ee_cert_path, ca_cert_path))
}

/// Generates a real MP4 file using `isomp4mux`, returning its path.
fn generate_test_mp4() -> Result<PathBuf> {
    let path = std::env::temp_dir().join("c2pa-input-example.mp4");

    let pipeline = gst::parse::launch(&format!(
        "videotestsrc num-buffers=30 ! x265enc key-int-max=15 ! h265parse ! isomp4mux ! filesink location={}",
        path.to_str().unwrap()
    ))
    .context("parse pipeline")?
    .downcast::<gst::Pipeline>()
    .map_err(|_| anyhow::anyhow!("not a pipeline"))?;

    pipeline.set_state(gst::State::Playing)?;

    let bus = pipeline.bus().context("bus")?;
    loop {
        let msg = bus.timed_pop(gst::ClockTime::from_seconds(10));
        match msg {
            Some(msg) => match msg.view() {
                gst::MessageView::Eos(..) => break,
                gst::MessageView::Error(err) => {
                    anyhow::bail!("Error generating MP4: {} ({:?})", err.error(), err.debug());
                }
                _ => {}
            },
            None => break,
        }
    }

    pipeline.set_state(gst::State::Null)?;

    if !path.exists() {
        anyhow::bail!("generated MP4 does not exist: {}", path.display());
    }

    Ok(path)
}
