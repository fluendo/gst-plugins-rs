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

use crate::common::C2paMode;

static CAT: LazyLock<gst::DebugCategory> = LazyLock::new(|| {
    gst::DebugCategory::new(
        "c2pasigner",
        gst::DebugColorFlags::empty(),
        Some("GstC2paSigner"),
    )
});

struct Settings {
    manifest_json: Option<String>,
    private_key_path: Option<String>,
    cert_path: Option<String>,
    mode: C2paMode,
    input_path: Option<String>,
    dest_path: Option<String>,
    fragment_glob: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            manifest_json: None,
            private_key_path: None,
            cert_path: None,
            mode: C2paMode::File,
            input_path: None,
            dest_path: None,
            fragment_glob: None,
        }
    }
}

#[derive(Default)]
pub struct C2paSigner {
    settings: Mutex<Settings>,
}

#[glib::object_subclass]
impl ObjectSubclass for C2paSigner {
    const NAME: &'static str = "GstC2paSigner";
    type Type = super::C2paSigner;
    type ParentType = gst::Element;
}

impl ObjectImpl for C2paSigner {
    fn set_property(&self, _id: usize, value: &glib::Value, pspec: &glib::ParamSpec) {
        let mut settings = self.settings.lock().unwrap();
        match pspec.name() {
            "manifest-json" => {
                settings.manifest_json =
                    value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            "private-key-path" => {
                settings.private_key_path =
                    value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            "cert-path" => {
                settings.cert_path = value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            "mode" => {
                settings.mode = value.get::<C2paMode>().unwrap();
            }
            "input-path" => {
                settings.input_path = value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            "dest-path" => {
                settings.dest_path = value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            "fragment-glob" => {
                settings.fragment_glob =
                    value.get::<Option<&str>>().unwrap().map(|s| s.to_string());
            }
            _ => {}
        }
    }

    fn property(&self, _id: usize, pspec: &glib::ParamSpec) -> glib::Value {
        let settings = self.settings.lock().unwrap();
        match pspec.name() {
            "manifest-json" => settings.manifest_json.clone().to_value(),
            "private-key-path" => settings.private_key_path.clone().to_value(),
            "cert-path" => settings.cert_path.clone().to_value(),
            "mode" => settings.mode.to_value(),
            "input-path" => settings.input_path.clone().to_value(),
            "dest-path" => settings.dest_path.clone().to_value(),
            "fragment-glob" => settings.fragment_glob.clone().to_value(),
            _ => glib::Value::from_type(pspec.value_type()),
        }
    }

    fn properties() -> &'static [glib::ParamSpec] {
        static PROPERTIES: LazyLock<Vec<glib::ParamSpec>> = LazyLock::new(|| {
            vec![
                glib::ParamSpecString::builder("manifest-json")
                    .nick("Manifest JSON")
                    .blurb("C2PA manifest definition JSON (merged with defaults)")
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("private-key-path")
                    .nick("Private Key Path")
                    .blurb("Path to the PEM-encoded private key")
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("cert-path")
                    .nick("Certificate Path")
                    .blurb("Path to the PEM-encoded signer certificate chain")
                    .readwrite()
                    .build(),
                glib::ParamSpecEnum::builder::<C2paMode>("mode")
                    .nick("Mode")
                    .blurb("Whether to sign a single file or a fragmented CMAF asset")
                    .default_value(C2paMode::File)
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("input-path")
                    .nick("Input Path")
                    .blurb("Source file (or init segment when mode=fragmented)")
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("dest-path")
                    .nick("Destination Path")
                    .blurb("Destination file (or output directory when mode=fragmented)")
                    .readwrite()
                    .build(),
                glib::ParamSpecString::builder("fragment-glob")
                    .nick("Fragment Glob")
                    .blurb("Glob pattern for media fragments (mode=fragmented)")
                    .readwrite()
                    .build(),
            ]
        });
        PROPERTIES.as_ref()
    }
}

impl GstObjectImpl for C2paSigner {}

impl ElementImpl for C2paSigner {
    fn metadata() -> Option<&'static gst::subclass::ElementMetadata> {
        static ELEMENT_METADATA: LazyLock<gst::subclass::ElementMetadata> = LazyLock::new(|| {
            gst::subclass::ElementMetadata::new(
                "C2PA Signer",
                "Generic",
                "Signs BMFF/CMAF files with a C2PA manifest",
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
            self.do_sign();
        }
        self.parent_change_state(transition)
    }
}

impl C2paSigner {
    fn do_sign(&self) {
        let obj = self.obj();
        let settings = self.settings.lock().unwrap();

        let (Some(private_key_path), Some(cert_path), Some(input_path), Some(dest_path)) = (
            settings.private_key_path.as_deref(),
            settings.cert_path.as_deref(),
            settings.input_path.as_deref(),
            settings.dest_path.as_deref(),
        ) else {
            gst::error!(
                CAT,
                imp = self,
                "private-key-path, cert-path, input-path and dest-path are required"
            );
            return;
        };

        let manifest_json = settings.manifest_json.as_deref().map(|s| s.as_bytes());
        let mode = settings.mode;

        let (private_key_pem, cert_chain_pem) =
            match (std::fs::read(private_key_path), std::fs::read(cert_path)) {
                (Ok(key), Ok(cert)) => (key, cert),
                (Err(e), _) => {
                    gst::error!(
                        CAT,
                        imp = self,
                        "Failed to read private key {}: {}",
                        private_key_path,
                        e
                    );
                    return;
                }
                (_, Err(e)) => {
                    gst::error!(
                        CAT,
                        imp = self,
                        "Failed to read certificate {}: {}",
                        cert_path,
                        e
                    );
                    return;
                }
            };

        let signer = gst_c2pa_core::SignerConfig::new(private_key_pem, cert_chain_pem);

        let result = match mode {
            C2paMode::File => gst_c2pa_core::bmff::sign_file(
                manifest_json,
                &signer,
                PathBuf::from(input_path).as_path(),
                PathBuf::from(dest_path).as_path(),
            )
            .map(|manifest| {
                gst::info!(
                    CAT,
                    imp = self,
                    "Signed {} (manifest {} bytes)",
                    input_path,
                    manifest.len()
                );
            }),
            C2paMode::Fragmented => {
                let fragment_glob = settings.fragment_glob.as_deref().unwrap_or("");
                gst_c2pa_core::bmff::sign_fragmented(
                    manifest_json,
                    &signer,
                    PathBuf::from(input_path).as_path(),
                    PathBuf::from(fragment_glob).as_path(),
                    PathBuf::from(dest_path).as_path(),
                )
                .map(|_| {
                    gst::info!(
                        CAT,
                        imp = self,
                        "Signed fragmented asset {} -> {}",
                        input_path,
                        dest_path
                    );
                })
            }
        };

        match result {
            Ok(()) => {
                let s = gst::Structure::builder("c2pa-sign-result")
                    .field("status", "ok")
                    .field("mode", format!("{:?}", mode))
                    .field("input-path", input_path)
                    .build();
                let _ = obj.post_message(gst::message::Element::builder(s).src(&*obj).build());
            }
            Err(e) => {
                gst::error!(CAT, imp = self, "Signing failed: {}", e);
                let s = gst::Structure::builder("c2pa-sign-result")
                    .field("status", "error")
                    .field("error", format!("{:#}", e))
                    .build();
                let _ = obj.post_message(gst::message::Element::builder(s).src(&*obj).build());
            }
        }
    }
}
