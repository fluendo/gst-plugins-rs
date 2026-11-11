// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! Hash algorithms signalled by `authHashType` (ISO/IEC 23003-3 Table 164).

use gst::glib;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[repr(u32)]
#[enum_type(name = "GstAudioMediaauthHashMethod")]
pub enum HashMethod {
    #[enum_value(name = "SHA-1", nick = "sha1")]
    Sha1,
    #[enum_value(name = "SHA-224", nick = "sha224")]
    Sha224,
    #[enum_value(name = "SHA-256", nick = "sha256")]
    #[default]
    Sha256,
    #[enum_value(name = "SHA-384", nick = "sha384")]
    Sha384,
    #[enum_value(name = "SHA-512", nick = "sha512")]
    Sha512,
}

impl HashMethod {
    pub(crate) fn digest_size(self) -> usize {
        match self {
            HashMethod::Sha1 => 20,
            HashMethod::Sha224 => 28,
            HashMethod::Sha256 => 32,
            HashMethod::Sha384 => 48,
            HashMethod::Sha512 => 64,
        }
    }

    pub(crate) fn from_auth_hash_type(value: u64) -> Option<Self> {
        match value {
            0 => Some(HashMethod::Sha1),
            1 => Some(HashMethod::Sha224),
            2 => Some(HashMethod::Sha256),
            3 => Some(HashMethod::Sha384),
            4 => Some(HashMethod::Sha512),
            _ => None,
        }
    }

    pub(crate) fn auth_hash_type(self) -> u64 {
        match self {
            HashMethod::Sha1 => 0,
            HashMethod::Sha224 => 1,
            HashMethod::Sha256 => 2,
            HashMethod::Sha384 => 3,
            HashMethod::Sha512 => 4,
        }
    }
}
