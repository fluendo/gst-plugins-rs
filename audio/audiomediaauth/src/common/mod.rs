// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

pub(crate) mod hash;
pub(crate) mod time;
pub(crate) mod uuid;

pub(crate) use hash::HashMethod;
pub(crate) use uuid::{parse_uuid, uuid_to_string};

use gst::glib;

/// Timestamp signalling selected by `timestamp-type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[repr(u32)]
#[enum_type(name = "GstAudioMediaauthTimestampType")]
pub enum TimestampType {
    #[enum_value(name = "None", nick = "none")]
    #[default]
    None,
    #[enum_value(name = "Long", nick = "long")]
    Long,
    #[enum_value(name = "Short", nick = "short")]
    Short,
    #[enum_value(name = "TAI", nick = "tai")]
    Tai,
}
