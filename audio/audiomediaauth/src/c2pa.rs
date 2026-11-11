// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! URI transport and staging helpers shared by the signer and verifier.

use std::path::PathBuf;
use std::time::Duration;

use url::Url;

pub(crate) const DEFAULT_MANIFEST_URI_TEMPLATE: &str =
    "file:///tmp/audiomediaauth-c2pa-{uuid}.c2pa";
pub(crate) const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn is_c2pa_uri(uri: &str) -> bool {
    uri.ends_with(".c2pa")
}

pub(crate) fn resolve_manifest_uri(template: &str, uuid: &str) -> String {
    template.replace("{uuid}", uuid)
}

/// Resolves the local staging path for a generated manifest.
pub(crate) fn manifest_path(uri: &str, configured: Option<&str>, uuid: &str) -> PathBuf {
    if let Some(path) = configured.filter(|path| !path.is_empty()) {
        return PathBuf::from(path.replace("{uuid}", uuid));
    }

    if let Ok(url) = Url::parse(uri)
        && url.scheme() == "file"
        && let Ok(path) = url.to_file_path()
    {
        return path;
    }

    std::env::temp_dir().join(format!("audiomediaauth-c2pa-{uuid}.c2pa"))
}

/// Fetches bytes from a URI. Supports file://, plain paths and http(s)://.
pub(crate) fn fetch_uri(uri: &str) -> Result<Vec<u8>, String> {
    if let Ok(url) = Url::parse(uri)
        && url.scheme() == "file"
    {
        let path = url
            .to_file_path()
            .map_err(|_| format!("failed to convert file URI \"{uri}\" to a path"))?;
        return std::fs::read(&path)
            .map_err(|err| format!("failed to read \"{}\": {err}", path.display()));
    }

    if uri.starts_with("http://") || uri.starts_with("https://") {
        return reqwest::blocking::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|err| format!("failed to create HTTP client: {err}"))?
            .get(uri)
            .send()
            .map_err(|err| format!("HTTP request for \"{uri}\" failed: {err}"))?
            .error_for_status()
            .map_err(|err| format!("HTTP request for \"{uri}\" returned an error: {err}"))?
            .bytes()
            .map(|bytes| bytes.to_vec())
            .map_err(|err| format!("failed to read HTTP response from \"{uri}\": {err}"));
    }

    std::fs::read(uri).map_err(|err| format!("failed to read \"{uri}\": {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_uri_expansion() {
        assert_eq!(
            resolve_manifest_uri("file:///tmp/{uuid}.c2pa", "abc"),
            "file:///tmp/abc.c2pa"
        );
        assert!(is_c2pa_uri("file:///tmp/x.c2pa"));
        assert!(!is_c2pa_uri("file:///tmp/x.c2p"));
    }

    #[test]
    fn manifest_path_from_uri() {
        let path = manifest_path("file:///tmp/example.c2pa", None, "abc");
        assert_eq!(path, PathBuf::from("/tmp/example.c2pa"));
        let path = manifest_path("https://example.com/example.c2pa", None, "abc");
        assert!(path.ends_with("audiomediaauth-c2pa-abc.c2pa"));
        let path = manifest_path(
            "file:///tmp/example.c2pa",
            Some("/tmp/stage/{uuid}.c2pa"),
            "abc",
        );
        assert_eq!(path, PathBuf::from("/tmp/stage/abc.c2pa"));
    }
}

#[cfg(test)]
mod binding_tests {
    use crate::codec::usac::auth::{AuthElement, AuthElementEntry, AuthExtConfig, AuthExtension};
    use crate::common::HashMethod;

    fn binding() -> (Vec<u8>, usize) {
        let uri = b"file:///tmp/auth-binding-test.c2pa";
        let config = AuthExtConfig {
            auth_id: 7,
            hash_method: HashMethod::Sha256,
            key_id: 3,
            add_ext_types: false,
            prov_id: 0,
            source_uri: uri.to_vec(),
            resilience_level_max: 0,
            has_au_counter: true,
            is_first_sequence: true,
            is_auth_crc: false,
        };
        let extension = AuthExtension::new(vec![AuthElementEntry {
            sequence: false,
            element: AuthElement::Config(config),
            payload_bit_start: 0,
            payload_bit_len: 0,
        }]);
        let payload = extension.config_binding_payload().unwrap();
        let range = gst_c2pa_core::find_byte_range(&payload, uri).unwrap();
        (payload, range.start as usize)
    }

    #[test]
    fn uri_is_excluded_and_config_is_bound() {
        let (payload, uri_start) = binding();
        let uri = b"file:///tmp/auth-binding-test.c2pa";
        let exclusions = vec![gst_c2pa_core::ExclusionRange {
            start: uri_start as u64,
            length: uri.len() as u64,
        }];
        let original = gst_c2pa_core::hash_with_exclusions(
            &payload,
            &exclusions,
            gst_c2pa_core::HashAlg::Sha256,
        );

        let mut uri_tampered = payload.clone();
        uri_tampered[uri_start] ^= 0x01;
        let uri_hash = gst_c2pa_core::hash_with_exclusions(
            &uri_tampered,
            &exclusions,
            gst_c2pa_core::HashAlg::Sha256,
        );
        assert_eq!(original, uri_hash);

        let mut config_tampered = payload;
        config_tampered[uri_start + uri.len()] ^= 0x01;
        let config_hash = gst_c2pa_core::hash_with_exclusions(
            &config_tampered,
            &exclusions,
            gst_c2pa_core::HashAlg::Sha256,
        );
        assert_ne!(original, config_hash);
    }
}
