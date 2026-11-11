// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! Helpers for authentication sequence state: timestamps, AU counters,
//! `gad_bytes` accumulation and partial-signature reassembly.

use crate::codec::usac::auth::{AuthExtSig, AuthTimestamp, AuthTimestampValue, AuthUuid};
use crate::common::TimestampType;
use crate::common::time::{auth_time_long_from_unix, tai_timestamp_now};

/// Maximum reassembled signature size (RSA-4096 is 512 bytes; allow headroom).
pub(crate) const MAX_SIGNATURE_BYTES: usize = 1024;

#[derive(Debug, Clone)]
pub(crate) struct TimestampBuilder {
    kind: TimestampType,
    auth_id: u8,
    base_seconds: u64,
    base_millis: u64,
}

impl TimestampBuilder {
    pub(crate) fn new(kind: TimestampType, auth_id: u8) -> Self {
        Self {
            kind,
            auth_id,
            base_seconds: 0,
            base_millis: 0,
        }
    }

    /// Builds the timestamp element for an AU. `first_in_sequence` selects the
    /// initial long timestamp used by `authTimeShort`.
    pub(crate) fn build(
        &mut self,
        first_in_sequence: bool,
        unix_seconds: u64,
        unix_nanos: u32,
    ) -> Option<AuthTimestamp> {
        let offset_millis = u64::from(unix_nanos / 1_000_000);
        match self.kind {
            TimestampType::None => None,
            TimestampType::Long => {
                let (auth_time, auth_time_offset) =
                    auth_time_long_from_unix(unix_seconds, unix_nanos);
                Some(AuthTimestamp {
                    auth_id: self.auth_id,
                    time_type: 0,
                    offset_type: 0,
                    value: AuthTimestampValue::Long {
                        auth_time,
                        auth_time_offset,
                    },
                })
            }
            TimestampType::Short => {
                if first_in_sequence || (self.base_seconds == 0 && self.base_millis == 0) {
                    self.base_seconds = unix_seconds;
                    self.base_millis = offset_millis;
                    let (auth_time, auth_time_offset) =
                        auth_time_long_from_unix(unix_seconds, unix_nanos);
                    Some(AuthTimestamp {
                        auth_id: self.auth_id,
                        time_type: 0,
                        offset_type: 0,
                        value: AuthTimestampValue::Long {
                            auth_time,
                            auth_time_offset,
                        },
                    })
                } else {
                    let now_millis = unix_seconds
                        .saturating_mul(1000)
                        .saturating_add(offset_millis);
                    let base_millis = self
                        .base_seconds
                        .saturating_mul(1000)
                        .saturating_add(self.base_millis);
                    let delta_millis = now_millis.saturating_sub(base_millis);
                    Some(AuthTimestamp {
                        auth_id: self.auth_id,
                        time_type: 1,
                        offset_type: 0,
                        value: AuthTimestampValue::Short {
                            auth_time_s: delta_millis / 1000,
                            auth_time_offset_s: delta_millis % 1000,
                        },
                    })
                }
            }
            TimestampType::Tai => {
                let (timestamp, status_bits) = tai_timestamp_now();
                Some(AuthTimestamp {
                    auth_id: self.auth_id,
                    time_type: 2,
                    offset_type: 0,
                    value: AuthTimestampValue::Tai {
                        timestamp,
                        status_bits,
                    },
                })
            }
        }
    }
}

/// Validates the AU counter rules from ISO/IEC 23003-3 7.19.4.3.
#[derive(Debug, Clone)]
pub(crate) struct CounterValidator {
    enabled: bool,
    previous: Option<u64>,
    valid: bool,
}

impl CounterValidator {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            previous: None,
            valid: true,
        }
    }

    pub(crate) fn validate(&mut self, counter: Option<u64>) {
        if !self.enabled {
            if counter.is_some() {
                self.valid = false;
            }
            return;
        }

        let Some(counter) = counter else {
            self.valid = false;
            return;
        };

        match self.previous {
            None if counter == 0 => {}
            None => self.valid = false,
            Some(previous) if counter > previous => {}
            Some(_) => self.valid = false,
        }
        self.previous = Some(counter);
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.valid
    }
}

/// Reassembles `authExtSig()` segments into one signature.
#[derive(Debug, Clone, Default)]
pub(crate) struct SignatureAssembler {
    signature: Vec<u8>,
    started: bool,
    finished: bool,
    invalid: bool,
    partial: bool,
}

impl SignatureAssembler {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn add(&mut self, sig: &AuthExtSig) {
        if self.finished {
            self.invalid = true;
            return;
        }

        if !sig.partial {
            if self.started || !self.signature.is_empty() {
                self.invalid = true;
                return;
            }
            self.partial = false;
            if sig.segments.len() != 1 {
                self.invalid = true;
                return;
            }
            self.signature = sig.segments[0].data.clone();
            self.started = true;
            self.finished = true;
            return;
        }

        self.partial = true;
        for segment in &sig.segments {
            if segment.start {
                if self.started && !self.signature.is_empty() {
                    self.invalid = true;
                    return;
                }
                self.signature.clear();
                self.started = true;
            } else if !self.started {
                self.invalid = true;
                return;
            }

            if self.signature.len() + segment.data.len() > MAX_SIGNATURE_BYTES {
                self.invalid = true;
                return;
            }
            self.signature.extend_from_slice(&segment.data);

            if segment.stop {
                self.finished = true;
            }
        }
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.finished
    }

    pub(crate) fn is_valid(&self) -> bool {
        !self.invalid
    }

    pub(crate) fn signature(&self) -> &[u8] {
        &self.signature
    }

    pub(crate) fn is_partial(&self) -> bool {
        self.partial
    }
}

/// Builds the full-UUID element emitted at the start of a sequence.
pub(crate) fn full_uuid_element(uuid: [u8; 16]) -> AuthUuid {
    AuthUuid {
        segment_start: true,
        segment_stop: true,
        length_minus1: 15,
        uuid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::usac::auth::{AuthExtSigSegment, complete_signature, segment_signature};

    #[test]
    fn counter_validation() {
        let mut validator = CounterValidator::new(true);
        validator.validate(Some(0));
        validator.validate(Some(1));
        assert!(validator.is_valid());

        let mut validator = CounterValidator::new(true);
        validator.validate(Some(1));
        assert!(!validator.is_valid());

        let mut validator = CounterValidator::new(true);
        validator.validate(Some(0));
        validator.validate(Some(0));
        assert!(!validator.is_valid());

        let mut validator = CounterValidator::new(false);
        validator.validate(None);
        assert!(validator.is_valid());
        validator.validate(Some(1));
        assert!(!validator.is_valid());
    }

    #[test]
    fn timestamp_short_uses_initial_long() {
        let mut builder = TimestampBuilder::new(TimestampType::Short, 0);
        let first = builder.build(true, 1_735_689_601, 900_000_000).unwrap();
        assert_eq!(first.time_type, 0);
        let second = builder.build(false, 1_735_689_603, 100_000_000).unwrap();
        assert_eq!(second.time_type, 1);
        match second.value {
            AuthTimestampValue::Short {
                auth_time_s,
                auth_time_offset_s,
            } => {
                assert_eq!(auth_time_s, 1);
                assert_eq!(auth_time_offset_s, 200);
            }
            _ => panic!("expected short timestamp"),
        }
    }

    #[test]
    fn timestamp_tai_is_present() {
        let mut builder = TimestampBuilder::new(TimestampType::Tai, 0);
        let timestamp = builder.build(true, 0, 0).unwrap();
        assert_eq!(timestamp.time_type, 2);
        assert!(matches!(timestamp.value, AuthTimestampValue::Tai { .. }));
    }

    #[test]
    fn signature_segments_reassemble() {
        let signature = vec![0x5a; 100];
        let entries = segment_signature(0, &signature).unwrap();
        let mut assembler = SignatureAssembler::new();
        for entry in entries {
            let crate::codec::usac::auth::AuthElement::Sig(sig) = entry.element else {
                panic!("expected signature");
            };
            assembler.add(&sig);
        }
        assert!(assembler.is_valid());
        assert!(assembler.is_finished());
        assert_eq!(assembler.signature(), signature.as_slice());
    }

    #[test]
    fn complete_signature_reassembles() {
        let entry = complete_signature(0, &[0x11; 32]).unwrap();
        let crate::codec::usac::auth::AuthElement::Sig(sig) = entry.element else {
            panic!("expected signature");
        };
        let mut assembler = SignatureAssembler::new();
        assembler.add(&sig);
        assert!(assembler.is_valid());
        assert!(assembler.is_finished());
        assert_eq!(assembler.signature(), &[0x11; 32]);
    }

    #[test]
    fn out_of_order_segment_is_invalid() {
        let mut assembler = SignatureAssembler::new();
        assembler.add(&AuthExtSig {
            auth_id: 0,
            partial: true,
            abr_enable: 0,
            segments: vec![AuthExtSigSegment {
                start: false,
                stop: true,
                length_minus1: 0,
                data: vec![0],
            }],
        });
        assert!(!assembler.is_valid());
    }
}
