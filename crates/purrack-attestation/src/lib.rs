// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod attestation;
mod pid;

pub use attestation::{Attestation, AttestationError, Kind};
pub use pid::{PID_TYPE, Picture, PictureRule, Pid, PidText, Sex, check_issued};
