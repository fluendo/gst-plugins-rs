// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use gst::glib;
use gst::prelude::*;
use gst::subclass::prelude::*;

use crate::common::{C2paMode, expand_glob};

static CAT: LazyLock<gst::DebugCategory> = LazyLock::new(|| {
    gst::DebugCategory::new(
        "c2paverifier",
        gst::DebugColorFlags::empty(),
        Some("GstC2paVerifier"),
    )
});

struct Settings {
    mode: C2paMode,
    input_path: Option<String>,
    fragment_glob: Option<String>,
    trust_store_path: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: C2paMode::File,
            input_path: None,
            fragment_glob: None,
            trust_store_path: None,
        }
    }
}

#[derive(Default)]
pub struct C2paVerifier {
    settings: Mutex<Settings>,
}

#[glib::object_subclass]
impl ObjectSubclass for C2paVerifier {
    const NAME: &'static str = "GstC2paVerifier";
    type Type = super::C2paVerifier;
    type ParentType = gst::Element;
}

impl ObjectImpl for C2paVerifier {
    fn set_property(&self, _id: usize, value: &glib::Value, pspec: &glib::ParamSpec) {
        let mut settings = self.settings.lock().unwrap();
        match pspec.name() {
            "mode" => {
                settings.mode = value.get::<C2paMode>().unwrap();
            }
            "input-path" => {
                settings.input_path = value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            "fragment-glob" => {
                settings.fragment_glob =
                    value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            "trust-store-path" => {
                settings.trust_store_path =
                    value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            _ => {}
        }
    }

    fn property(&self, _id: usize, pspec: &glib::ParamSpec) -> glib::Value {
        let settings = self.settings.lock().unwrap();
        match pspec.name() {
            "mode" => settings.mode.to_value(),
            "input-path" => settings.input_path.clone().to_value(),
            "fragment-glob" => settings.fragment_glob.clone().to_value(),
            "trust-store-path" => settings.trust_store_path.clone().to_value(),
            _ => glib::Value::from_type(pspec.value_type()),
        }
    }

    fn properties() -> &'static [glib::ParamSpec] {
        static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
            vec![
                glib::ParamSpecEnum::builder::<C2paMode>("mode")
                    .nick("Mode")
                    .blurb("Whether to verify a single file or a fragmented CMAF asset")
                    .default_value(C2paMode::File)
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("input-path")
                    .nick("Input Path")
                    .blurb("Source file (or init segment when mode=fragmented)")
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("fragment-glob")
                    .nick("Fragment Glob")
                    .blurb("Glob pattern for media fragments (mode=fragmented)")
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("trust-store-path")
                    .nick("Trust Store Path")
                    .blurb("Path to the PEM-encoded trust store (CA anchors)")
                    .readwrite()
                    .build(),
            ]
        });
        PROPERTIES.as_ref()
    }
}

impl GstObjectImpl for C2paVerifier {}

impl ElementImpl for C2paVerifier {
    fn metadata() -> Option<&'static gst::subclass::ElementMetadata> {
        static ELEMENT_METADATA: LazyLock<gst::subclass::ElementMetadata> = LazyLock::new(|| {
            gst::subclass::ElementMetadata::new(
                "C2PA Verifier",
                "Generic",
                "Verifies BMFF/CMAF files against a C2PA manifest",
                "Diego Nieto <dnieto@fluendo.com>",
            )
        });
        Some(&*ELEMENT_METADATA)
    }

    fn change_state(
        &self,
        transition: gst::StateChange,
    ) -> Result<gst::StateChangeSuccess, gst::StateChangeError> {
        if transition == gst::StateChange::ReadyToPaused {
            self.do_verify();
        }
        self.parent_change_state(transition)
    }
}

impl C2paVerifier {
    fn do_verify(&self) {
        let obj = self.obj();
        let settings = self.settings.lock().unwrap();

        let Some(input_path) = settings.input_path.as_deref() else {
            gst::error!(CAT, imp = self, "input-path is required");
            return;
        };

        let trust_store_pem = settings
            .trust_store_path
            .as_deref()
            .map(std::fs::read)
            .transpose()
            .map_err(|e| {
                gst::error!(CAT, imp = self, "Failed to read trust store: {}", e);
            })
            .ok()
            .flatten()
            .unwrap_or_default();

        let mode = settings.mode;
        let result = match mode {
            C2paMode::File => gst_c2pa_core::bmff::verify_file(
                PathBuf::from(input_path).as_path(),
                &trust_store_pem,
            ),
            C2paMode::Fragmented => {
                let fragment_glob = settings.fragment_glob.as_deref().unwrap_or("");
                let fragments = match expand_glob(fragment_glob) {
                    Ok(f) => f,
                    Err(e) => {
                        gst::error!(CAT, imp = self, "{}", e);
                        return;
                    }
                };
                gst_c2pa_core::bmff::verify_fragmented(
                    PathBuf::from(input_path).as_path(),
                    &fragments,
                    &trust_store_pem,
                )
            }
        };

        match result {
            Ok(result) => {
                let validation_errors = result.validation_errors.join("; ");
                let s = gst::Structure::builder("c2pa-verification-result")
                    .field("verified", result.is_valid)
                    .field("hash-binding-valid", result.hash_binding_valid)
                    .field("claim-generator", result.claim_generator.as_str())
                    .field(
                        "signer-cert-chain",
                        result.signer_cert_chain.as_deref().unwrap_or(""),
                    )
                    .field("validation-errors", validation_errors.as_str())
                    .build();
                let _ = obj.post_message(gst::message::Element::builder(s).src(&*obj).build());
            }
            Err(e) => {
                gst::error!(CAT, imp = self, "Verification failed: {}", e);
                let s = gst::Structure::builder("c2pa-verification-result")
                    .field("verified", false)
                    .field("error", format!("{:#}", e))
                    .build();
                let _ = obj.post_message(gst::message::Element::builder(s).src(&*obj).build());
            }
        }
    }
}
