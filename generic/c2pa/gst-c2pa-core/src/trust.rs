// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! Trust-store loading shared by the C2PA verification paths.

use std::path::{Path, PathBuf};

/// Loads a trust store as a PEM bundle.
///
/// A file is returned as-is. A directory is scanned for `.crt`/`.pem` files
/// containing PEM certificates and their contents are concatenated.
pub fn load_trust_store_pem(path: &str) -> Result<Vec<u8>, String> {
    let path = Path::new(path);
    if !path.is_dir() {
        return std::fs::read(path)
            .map_err(|err| format!("failed to read trust store \"{}\": {err}", path.display()));
    }

    let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
        .map_err(|err| {
            format!(
                "failed to read trust store directory \"{}\": {err}",
                path.display()
            )
        })?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext == "crt" || ext == "pem")
        })
        .collect();
    entries.sort();

    let mut bundle = Vec::new();
    for entry in entries {
        let Ok(data) = std::fs::read(&entry) else {
            continue;
        };

        if !data
            .windows(b"BEGIN CERTIFICATE".len())
            .any(|w| w == b"BEGIN CERTIFICATE")
        {
            continue;
        }

        bundle.extend_from_slice(&data);
        if !bundle.ends_with(b"\n") {
            bundle.push(b'\n');
        }
    }

    Ok(bundle)
}
