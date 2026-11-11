// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

mod imp;

use gst::glib;
use gst::prelude::*;

glib::wrapper! {
    pub struct AudioMediaauthVerifier(ObjectSubclass<imp::AudioMediaauthVerifier>)
        @extends gst_base::BaseTransform, gst::Element, gst::Object;
}

pub fn register(plugin: &gst::Plugin) -> Result<(), glib::BoolError> {
    gst::Element::register(
        Some(plugin),
        "audiomediaauthverifier",
        gst::Rank::NONE,
        AudioMediaauthVerifier::static_type(),
    )
}
