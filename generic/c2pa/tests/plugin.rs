// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

use gst::prelude::*;

fn init() {
    use std::sync::Once;
    static INIT: Once = Once::new();

    INIT.call_once(|| {
        gst::init().unwrap();
        gstc2pa::plugin_register_static().expect("c2pa test");
    });
}

#[test]
fn test_elements_register() {
    init();

    let signer = gst::ElementFactory::make("c2pasigner").build().unwrap();
    assert!(signer.name().starts_with("c2pasigner"));

    let verifier = gst::ElementFactory::make("c2paverifier").build().unwrap();
    assert!(verifier.name().starts_with("c2paverifier"));
}

#[test]
fn test_signer_properties() {
    init();

    let signer = gst::ElementFactory::make("c2pasigner").build().unwrap();

    assert_eq!(
        signer.property::<gstc2pa::C2paMode>("mode"),
        gstc2pa::C2paMode::File
    );

    signer.set_property("input-path", "/tmp/in.mp4");
    signer.set_property("dest-path", "/tmp/out.mp4");
    signer.set_property("private-key-path", "/tmp/key.pem");
    signer.set_property("cert-path", "/tmp/cert.pem");
    signer.set_property("manifest-json", r#"{"claim_generator":"test"}"#);

    assert_eq!(
        signer.property::<Option<String>>("input-path").as_deref(),
        Some("/tmp/in.mp4")
    );
    assert_eq!(
        signer.property::<Option<String>>("dest-path").as_deref(),
        Some("/tmp/out.mp4")
    );
    assert_eq!(
        signer
            .property::<Option<String>>("private-key-path")
            .as_deref(),
        Some("/tmp/key.pem")
    );
    assert_eq!(
        signer.property::<Option<String>>("cert-path").as_deref(),
        Some("/tmp/cert.pem")
    );
    assert_eq!(
        signer
            .property::<Option<String>>("manifest-json")
            .as_deref(),
        Some(r#"{"claim_generator":"test"}"#)
    );
}

#[test]
fn test_verifier_properties() {
    init();

    let verifier = gst::ElementFactory::make("c2paverifier").build().unwrap();

    assert_eq!(
        verifier.property::<gstc2pa::C2paMode>("mode"),
        gstc2pa::C2paMode::File
    );

    verifier.set_property("input-path", "/tmp/in.mp4");
    verifier.set_property("trust-store-path", "/tmp/ca.pem");

    assert_eq!(
        verifier.property::<Option<String>>("input-path").as_deref(),
        Some("/tmp/in.mp4")
    );
    assert_eq!(
        verifier
            .property::<Option<String>>("trust-store-path")
            .as_deref(),
        Some("/tmp/ca.pem")
    );
}
