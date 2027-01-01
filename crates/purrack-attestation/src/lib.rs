// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

#![doc = include_str!("../README.md")]

mod attestation;
mod calendar;
mod certificate;
mod issued;
mod jades;
mod pid;
mod registration;
mod request;
mod trusted_list;

pub use attestation::{
    Attestation, AttestationError, Kind, check_credential, check_issuance, check_published_text,
};
pub use certificate::{IssuerCertificate, IssuerCertificateError, PublicBody};
pub use pid::{PID_TYPE, Picture, Pid, PidText, Sex, check_picture};
pub use registration::{
    Entitlement, Excess, MAX_REGISTRATION_BYTES, RegistrationCertificate, RegistrationError,
};
pub use request::{MAX_REQUEST_BYTES, PresentationRequest, RequestChannel, RequestError};
pub use trusted_list::{ListProfile, MAX_LIST_BYTES, ServiceType, TrustedList, TrustedListError};
