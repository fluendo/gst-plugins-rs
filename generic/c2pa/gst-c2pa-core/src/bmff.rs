// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! BMFF / CMAF signing and verification.
//!
//! Wraps c2pa-rs' file-based and fragmented (fMP4/CMAF) sign/verify APIs
//! (`Builder::sign_file`, `Builder::sign_fragmented_files`,
//! `Reader::with_file`, `Reader::with_fragmented_files`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use c2pa::{Builder, Reader};

use crate::{C2paValidationResult, SignerConfig, datahash::build_manifest_definition};

/// Signs a whole BMFF/CMAF file in place, embedding the manifest.
///
/// Returns the bytes of the manifest that was created.
pub fn sign_file(
    manifest_json: Option<&[u8]>,
    signer: &SignerConfig,
    src: &Path,
    dst: &Path,
) -> Result<Vec<u8>> {
    let merged = build_manifest_definition(parse_caller(manifest_json)?.as_ref());
    let merged_str = serde_json::to_string(&merged)?;

    let signer = signer.build_signer()?;
    let mut builder = Builder::from_context(c2pa::Context::new())
        .with_definition(merged_str)
        .with_context(|| "Failed to parse JSON manifest definition")?;

    builder
        .sign_file(&*signer, src, dst)
        .with_context(|| format!("Failed to sign file {}", src.display()))
}

/// Signs a fragmented CMAF asset (init segment + media fragments), writing the
/// signed fragments to `out_dir`.
pub fn sign_fragmented(
    manifest_json: Option<&[u8]>,
    signer: &SignerConfig,
    init: &Path,
    fragment_glob: &Path,
    out_dir: &Path,
) -> Result<()> {
    let merged = build_manifest_definition(parse_caller(manifest_json)?.as_ref());
    let merged_str = serde_json::to_string(&merged)?;

    let signer = signer.build_signer()?;
    let mut builder = Builder::from_context(c2pa::Context::new())
        .with_definition(merged_str)
        .with_context(|| "Failed to parse JSON manifest definition")?;

    builder
        .sign_fragmented_files(&*signer, init, fragment_glob, out_dir)
        .with_context(|| "Failed to sign fragmented files")
}

/// Verifies a BMFF/CMAF file against the configured trust store.
pub fn verify_file(path: &Path, trust_store_pem: &[u8]) -> Result<C2paValidationResult> {
    let context = crate::build_context(trust_store_pem);
    let reader = Reader::from_context(context)
        .with_file(path)
        .with_context(|| format!("Failed to read {}", path.display()))?;

    Ok(crate::result_from_reader(&reader))
}

/// Verifies a fragmented CMAF asset (init segment + fragments) against the
/// configured trust store.
pub fn verify_fragmented(
    init: &Path,
    fragments: &Vec<PathBuf>,
    trust_store_pem: &[u8],
) -> Result<C2paValidationResult> {
    let context = crate::build_context(trust_store_pem);
    let reader = Reader::from_context(context)
        .with_fragmented_files(init, fragments)
        .with_context(|| "Failed to read fragmented files")?;

    Ok(crate::result_from_reader(&reader))
}

fn parse_caller(manifest_json: Option<&[u8]>) -> Result<Option<serde_json::Value>> {
    match manifest_json {
        Some(json) => {
            let s = std::str::from_utf8(json)
                .with_context(|| "JSON manifest definition is not valid UTF-8")?;
            Ok(Some(serde_json::from_str(s).with_context(
                || "Failed to parse caller's JSON manifest definition",
            )?))
        }
        None => Ok(None),
    }
}
