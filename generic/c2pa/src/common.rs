// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

use std::path::PathBuf;

use gst::glib;

/// Signing/verification input mode shared by the signer and verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[repr(u32)]
#[enum_type(name = "GstC2paMode")]
pub enum C2paMode {
    /// A single BMFF/CMAF file.
    #[enum_value(name = "File", nick = "file")]
    #[default]
    File,
    /// A fragmented CMAF asset (init segment + media fragments).
    #[enum_value(name = "Fragmented", nick = "fragmented")]
    Fragmented,
}

/// Expands a glob pattern into an ordered list of matching paths.
pub(crate) fn expand_glob(pattern: &str) -> Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = glob::glob(pattern)
        .map_err(|e| format!("Invalid glob pattern '{pattern}': {e}"))?
        .filter_map(|entry| entry.ok())
        .collect();
    paths.sort();
    Ok(paths)
}
