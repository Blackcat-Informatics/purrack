// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The lists of providers of TS 119 602 V1.1.1, annexes D to F, H and I, with their signature by
//! ETSI TS 119 182-1 V1.2.1. A [`ListProfile`] says which of them a list follows.

use core::fmt;

use purrack_exchange::UnixTime;
use purrack_sdjwt::{Jws, SdJwtError};
use purrdf_lex::json::{Object, Value};
use purrdf_xsd::rfc3339::{LeapSecond, Separator, parse};
use purrdf_xsd::temporal::{civil_from_days, days_from_civil, days_in_month};
use thin_rust_x509::{AttributeKind, Certificate, CertificateError};

use crate::certificate::{IssuerCertificate, IssuerCertificateError, decode_certificate};
use crate::issued::has_issued;

/// The most bytes that [`TrustedList::read`] takes.
pub const MAX_LIST_BYTES: usize = 4 * 1024 * 1024;

const TERRITORY: &str = "EU";

/// Which profile of TS 119 602 a list follows. Each profile fixes the values of its scheme
/// and its service types, so a list of one profile is refused under another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ListProfile {
    /// The providers of person identification data, by annex D.
    Pid,
    /// The providers of wallet solutions, by annex E.
    Wallet,
    /// The providers of access certificates of wallet relying parties, by annex F.
    WrpAc,
    /// The registrars of wallet relying parties and their registers, by annex I.
    Registrar,
    /// The providers of attestations issued by or for a public sector body, by annex H. Each
    /// service of this list states a status.
    PubEaa,
}

/// The values that one profile fixes: the list type, the status approach, the scheme rules and the
/// service types.
struct Values {
    list_type: &'static str,
    approach: &'static str,
    rules: &'static str,
    services: &'static [(&'static str, ServiceType)],
    /// The statuses `notified` and `withdrawn`, for a profile whose services state one. Such a
    /// list keeps a history and has no pointer to itself.
    statuses: Option<(&'static str, &'static str)>,
}

impl ListProfile {
    const fn values(self) -> Values {
        match self {
            Self::Pid => Values {
                list_type: "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList",
                approach: "http://uri.etsi.org/19602/PIDProvidersList/StatusDetn/EU",
                rules: "http://uri.etsi.org/19602/PIDProviders/schemerules/EU",
                services: &[
                    (
                        "http://uri.etsi.org/19602/SvcType/PID/Issuance",
                        ServiceType::Issuance,
                    ),
                    (
                        "http://uri.etsi.org/19602/SvcType/PID/Revocation",
                        ServiceType::Revocation,
                    ),
                ],
                statuses: None,
            },
            Self::Wallet => Values {
                list_type: "http://uri.etsi.org/19602/LoTEType/EUWalletProvidersList",
                approach: "http://uri.etsi.org/19602/WalletProvidersList/StatusDetn/EU",
                rules: "http://uri.etsi.org/19602/WalletProvidersList/schemerules/EU",
                services: &[
                    (
                        "http://uri.etsi.org/19602/SvcType/WalletSolution/Issuance",
                        ServiceType::Issuance,
                    ),
                    (
                        "http://uri.etsi.org/19602/SvcType/WalletSolution/Revocation",
                        ServiceType::Revocation,
                    ),
                ],
                statuses: None,
            },
            Self::WrpAc => Values {
                list_type: "http://uri.etsi.org/19602/LoTEType/EUWRPACProvidersList",
                approach: "http://uri.etsi.org/19602/WRPACProvidersList/StatusDetn/EU",
                rules: "http://uri.etsi.org/19602/WRPACProvidersList/schemerules/EU",
                services: &[
                    (
                        "http://uri.etsi.org/19602/SvcType/WRPAC/Issuance",
                        ServiceType::Issuance,
                    ),
                    (
                        "http://uri.etsi.org/19602/SvcType/WRPAC/Revocation",
                        ServiceType::Revocation,
                    ),
                ],
                statuses: None,
            },
            Self::Registrar => Values {
                list_type: "http://uri.etsi.org/19602/LoTEType/EURegistrarsAndRegistersList",
                approach: "http://uri.etsi.org/19602/RegistrarsAndRegistersList/StatusDetn/EU",
                rules: "http://uri.etsi.org/19602/RegistrarsAndRegistersList/schemerules/EU",
                services: &[(
                    "http://uri.etsi.org/19602/SvcType/Register",
                    ServiceType::Register,
                )],
                statuses: None,
            },
            Self::PubEaa => Values {
                list_type: "http://uri.etsi.org/19602/LoTEType/EUPubEAAProvidersList",
                approach: "http://uri.etsi.org/19602/PubEAAProvidersList/StatusDetn/EU",
                rules: "http://uri.etsi.org/19602/PubEAAProvidersList/schemerules/EU",
                services: &[
                    (
                        "http://uri.etsi.org/19602/SvcType/PubEAA/Issuance",
                        ServiceType::Issuance,
                    ),
                    (
                        "http://uri.etsi.org/19602/SvcType/PubEAA/Revocation",
                        ServiceType::Revocation,
                    ),
                ],
                statuses: Some((
                    "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/notified",
                    "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/withdrawn",
                )),
            },
        }
    }
}

const SECONDS_PER_DAY: i64 = 86_400;

/// The historical information period of a list that keeps all of its history.
const WHOLE_HISTORY: u64 = 65_535;

/// What a listed certificate is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceType {
    /// The service issues what the list's provider issues: person identification data, a wallet
    /// solution, a wallet relying party access certificate or a public-sector attestation, by the
    /// profile.
    Issuance,
    /// The service states the validity of what the list's provider issues, by the profile.
    Revocation,
    /// A register of wallet relying parties. Its certificate verifies the signature or seal of
    /// the registrar on the register data.
    Register,
}

/// Why a list of providers is not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustedListError {
    /// The text has more than [`MAX_LIST_BYTES`] bytes.
    TooLarge,
    /// The text is not a compact signature that the crate reads: its form is wrong, its
    /// algorithm is not ES256, or it has `crit`.
    Form(SdJwtError),
    /// The header has no `iat` with the claimed time of signing.
    SigningTime,
    /// The header has this parameter, which the list may not have or the crate does not read.
    Header(&'static str),
    /// The header does not name the certificate that the caller trusts, or the certificate
    /// cannot be read.
    Signer(IssuerCertificateError),
    /// The key of the trusted certificate is not one for ES256.
    SignerKey,
    /// The key of the trusted certificate did not sign the list.
    Signature,
    /// The country or the organisation of the trusted certificate is not that of the scheme.
    SignerSubject,
    /// The trusted certificate is not valid at the time that the caller gives.
    SignerPeriod,
    /// This member is absent, has another form, or has a value that the profile does not allow.
    Field(&'static str),
    /// The scheme has extensions. The crate reads none, and cannot tell a critical one.
    SchemeExtension,
    /// The time of the next update is not after the time that the caller gives.
    Expired,
    /// The sequence number is below the one that the caller accepted before.
    Sequence {
        /// The number that the list states.
        stated: u64,
        /// The number that the caller accepted before.
        least: u64,
    },
    /// A service states no type, or one that the profile does not have.
    ServiceType,
    /// A service states a status or its time where the profile uses none, or where it uses
    /// one, the status is absent or not of the profile.
    ServiceStatus,
    /// A listed certificate is not base64.
    Certificate,
    /// The certificate that the caller asks about cannot be read.
    Unreadable(CertificateError),
}

impl fmt::Display for TrustedListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the list is too large"),
            Self::Form(error) => error.fmt(f),
            Self::SigningTime => f.write_str("the header states no time of signing"),
            Self::Header(name) => write!(f, "the header may not have `{name}`"),
            Self::Signer(error) => error.fmt(f),
            Self::SignerKey => f.write_str("the trusted certificate has no key for ES256"),
            Self::Signature => f.write_str("the trusted certificate did not sign the list"),
            Self::SignerSubject => {
                f.write_str("the trusted certificate is not one of the scheme operator")
            }
            Self::SignerPeriod => f.write_str("the trusted certificate is not valid now"),
            Self::Field(name) => write!(f, "the list has no acceptable `{name}`"),
            Self::SchemeExtension => f.write_str("the scheme has an extension"),
            Self::Expired => f.write_str("the list is past its next update"),
            Self::Sequence { stated, least } => {
                write!(f, "the sequence number {stated} is below {least}")
            }
            Self::ServiceType => f.write_str("a service has no type of the profile"),
            Self::ServiceStatus => {
                f.write_str("the status of a service is not as the profile asks")
            }
            Self::Certificate => f.write_str("a listed certificate is not base64"),
            Self::Unreadable(_) => f.write_str("the certificate cannot be read"),
        }
    }
}

impl core::error::Error for TrustedListError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Form(error) => Some(error),
            Self::Signer(error) => Some(error),
            Self::Unreadable(error) => Some(error),
            _ => None,
        }
    }
}

/// One provider with its certificates.
#[derive(Clone, Debug)]
struct Provider {
    name: String,
    services: Vec<Listed>,
}

/// One certificate that a service lists.
#[derive(Clone, Debug)]
struct Listed {
    service: ServiceType,
    /// The starting time of the status in microseconds since the epoch, or 0 without one.
    since: u64,
    der: Vec<u8>,
}

impl Provider {
    fn lists(&self, service: ServiceType, certificate: &[u8], now: UnixTime) -> bool {
        let mut services = self.services.iter();
        services.any(|listed| {
            listed.service == service && listed.since <= now.micros() && listed.der == certificate
        })
    }
}

/// A list of providers whose signature and scheme were checked, for one [`ListProfile`].
///
/// It answers for the present and no earlier time, since no history is read. Once
/// [`TrustedList::next_update`] passes it answers nothing, and the caller reads a newer list.
///
/// # Limits
///
/// Neither a CRL nor OCSP is checked, for the certificate of the signer or for a listed one,
/// because `thin-rust-x509` 0.1.0 does not decode distribution points. Nothing is fetched, and
/// no path between certificates is built beyond the one step of [`TrustedList::issuer_of`]. The
/// list is not validated against the JSON schema
/// beyond the members that [`TrustedList::read`] checks. The header parameters `x5t#o` and
/// `sigX5ts` are not read, so the header names the signer by `x5t#S256` or `x5c`.
#[derive(Clone, Debug)]
pub struct TrustedList {
    profile: ListProfile,
    sequence_number: u64,
    next_update: UnixTime,
    providers: Vec<Provider>,
}

impl TrustedList {
    /// Read the compact `JAdES` baseline B signature in `compact`.
    ///
    /// `signer_der` is the DER certificate that the caller trusts to sign the list. `now` is the
    /// present time. `last_accepted` is the highest [`TrustedList::sequence_number`] that the
    /// caller accepted before, if any. The same number is accepted again.
    ///
    /// The list is accepted only if all of this holds:
    ///
    /// - The algorithm is ES256. The header has `iat`, and no `sigT`, `sigD`, `b64`, `x5t` or
    ///   `crit`.
    /// - The header names `signer_der`, and its key signed the list.
    /// - The certificate is valid at `now`. Its country is `EU` and its organisation is a name
    ///   of the scheme operator, by TS 119 602, clause 6.8.0.
    /// - The scheme has the values of the table of the profile: D.1, E.1, F.1, H.1 or I.1.
    /// - Except under annex H, there is no `HistoricalInformationPeriod`, `SchemeInformationURI`
    ///   has at least two entries, and a pointer in `PointersToOtherLoTE` has a qualifier with
    ///   the list type of the profile, since the crate does not know the address of the list.
    /// - Under annex H, `HistoricalInformationPeriod` is 65535, `SchemeInformationURI` has at
    ///   least one entry and there is no `PointersToOtherLoTE`.
    /// - The scheme has no `SchemeExtensions`. TS 119 602, clause 6.3.17, asks to refuse a list
    ///   with a critical extension that is not known, and the JSON form does not say how an
    ///   extension states that it is critical.
    /// - `NextUpdate` is after `now`, not before `ListIssueDateTime`, and at most six calendar
    ///   months after it. A closed list, with no next update, is refused. A date of issue after
    ///   `now` is not refused, and neither is such an `iat`.
    /// - `LoTESequenceNumber` is at least 1 and not below `last_accepted`.
    /// - Each service states a type of the profile's table (D.3, E.3, F.3, H.3 or I.3). A
    ///   service without a type is refused, since nothing says what its certificates are for.
    /// - Except under annex H, no service states a status. Under annex H each states `notified`
    ///   or `withdrawn`, and can state a `StatusStartingTime`. A `withdrawn` service lists
    ///   nothing. A `notified` one lists its certificates from that time on, or at once without
    ///   one. History entries are not read.
    ///
    /// `profile` fixes the list type, the status approach, the scheme rules and the service types
    /// that the list must have, so a list of another profile is refused.
    ///
    /// # Errors
    /// The [`TrustedListError`] of the first check that fails.
    pub fn read(
        compact: &str,
        profile: ListProfile,
        signer_der: &[u8],
        now: UnixTime,
        last_accepted: Option<u64>,
    ) -> Result<Self, TrustedListError> {
        if compact.len() > MAX_LIST_BYTES {
            return Err(TrustedListError::TooLarge);
        }
        let jws = Jws::read(compact, &["ES256"]).map_err(TrustedListError::Form)?;
        let signer = check_signature(&jws, signer_der)?;
        let list = jws.claims().get("LoTE");
        let list = list.ok_or(TrustedListError::Field("LoTE"))?;
        let scheme = list.get("ListAndSchemeInformation");
        let scheme = scheme
            .and_then(Value::as_object)
            .ok_or(TrustedListError::Field("ListAndSchemeInformation"))?;
        check_signer(&signer, scheme, now)?;
        let values = profile.values();
        check_scheme(scheme, &values)?;
        if scheme.contains_key("SchemeExtensions") {
            return Err(TrustedListError::SchemeExtension);
        }
        let next_update = check_times(scheme, now)?;
        let sequence_number = check_sequence(scheme, last_accepted)?;
        Ok(Self {
            sequence_number,
            profile,
            next_update,
            providers: read_providers(list, &values)?,
        })
    }

    /// The profile that the list was read under.
    #[must_use]
    pub const fn profile(&self) -> ListProfile {
        self.profile
    }

    /// The sequence number. The caller keeps it for the next [`TrustedList::read`].
    #[must_use]
    pub const fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    /// The time by which the scheme operator publishes a newer list.
    #[must_use]
    pub const fn next_update(&self) -> UnixTime {
        self.next_update
    }

    /// The name of the provider whose `service` lists exactly the DER bytes `certificate`, or
    /// `None` if no provider does.
    ///
    /// A listed certificate of an authority does not match a certificate that it issued. A
    /// provider revokes a certificate by having it removed, or under annex H by having its
    /// service withdrawn, so only a newer list shows that. Under annex H a certificate matches
    /// from the starting time of its status on.
    /// The name is for people. Two providers can have the same one, so do not compare names.
    ///
    /// # Errors
    /// [`TrustedListError::Expired`] once `now` reaches [`TrustedList::next_update`]. A list
    /// that is kept answers nothing from then on.
    pub fn provider(
        &self,
        certificate: &[u8],
        service: ServiceType,
        now: UnixTime,
    ) -> Result<Option<&str>, TrustedListError> {
        self.check_current(now)?;
        let mut providers = self.providers.iter();
        let provider = providers.find(|provider| provider.lists(service, certificate, now));
        Ok(provider.map(|provider| provider.name.as_str()))
    }

    /// The name of the provider whose `service` lists the authority that signed the DER
    /// certificate `certificate` directly, or `None` if no provider does.
    ///
    /// This is how an access certificate of a wallet relying party matches the list of annex F,
    /// which lists the authorities. The authority has the CA flag and the key usage
    /// `keyCertSign`, its subject is the issuer of `certificate`, its key signed it, both are
    /// valid at `now`, and `certificate` is no authority itself.
    ///
    /// The signature is ECDSA on P-256 with SHA-256. A listed certificate that
    /// `thin-rust-x509` does not read, or that has a key on another curve, matches nothing. The
    /// issuer name and the subject name are the same only if their bytes are, so names that
    /// differ only in case, spacing or the type of a string do not match. A path with an
    /// authority in between is not followed.
    ///
    /// The answer says who issued the certificate, and not that it is an access certificate.
    /// Revocation, signed certificate timestamps, certificate policies and what the list says to
    /// tell access certificates from others are not checked.
    ///
    /// # Errors
    /// [`TrustedListError::Expired`], as [`TrustedList::provider`], and
    /// [`TrustedListError::Unreadable`] if `thin-rust-x509` does not read `certificate`. That
    /// includes one with an RSA key or signature, or with a critical extension that it does not
    /// know.
    pub fn issuer_of(
        &self,
        certificate: &[u8],
        service: ServiceType,
        now: UnixTime,
    ) -> Result<Option<&str>, TrustedListError> {
        self.check_current(now)?;
        let certificate = Certificate::parse(certificate).map_err(TrustedListError::Unreadable)?;
        let mut providers = self.providers.iter();
        let provider = providers.find(|provider| {
            provider.services.iter().any(|listed| {
                listed.service == service
                    && listed.since <= now.micros()
                    && Certificate::parse(&listed.der)
                        .is_ok_and(|authority| has_issued(&authority, &certificate, now))
            })
        });
        Ok(provider.map(|provider| provider.name.as_str()))
    }

    /// Whether the DER certificate `signer` states the status of what the DER certificate
    /// `issuer` signed: one provider lists `issuer` for issuance and `signer` for revocation.
    ///
    /// This is the certificate part of the check of a status list, which `purrack-status`
    /// reads. The caller also checks that `signer` is valid at `now` and that its key signed
    /// the status list, and asks again at each use of a status list that is kept. A provider
    /// that signs both with one certificate lists it for both services. A list of registrars has
    /// neither service, so the answer for it is `false`.
    ///
    /// # Errors
    /// [`TrustedListError::Expired`], as [`TrustedList::provider`].
    pub fn may_state_status(
        &self,
        issuer: &[u8],
        signer: &[u8],
        now: UnixTime,
    ) -> Result<bool, TrustedListError> {
        self.check_current(now)?;
        Ok(self.providers.iter().any(|provider| {
            provider.lists(ServiceType::Issuance, issuer, now)
                && provider.lists(ServiceType::Revocation, signer, now)
        }))
    }

    fn check_current(&self, now: UnixTime) -> Result<(), TrustedListError> {
        (now < self.next_update)
            .then_some(())
            .ok_or(TrustedListError::Expired)
    }
}

/// Check the header and the signature, and give the certificate of the signer.
fn check_signature<'a>(
    jws: &Jws<'_>,
    der: &'a [u8],
) -> Result<IssuerCertificate<'a>, TrustedListError> {
    let header = jws.protected_header();
    // The claimed time of signing is `iat` from 15 July 2025 on, which is before the profile.
    if header.get("iat").and_then(Value::as_u64).is_none() {
        return Err(TrustedListError::SigningTime);
    }
    // `sigD` and `b64` need `crit`, which the reader refuses, so they stand alone here.
    for name in ["sigT", "sigD", "b64", "x5t"] {
        if header.contains_key(name) {
            return Err(TrustedListError::Header(name));
        }
    }
    let signer = IssuerCertificate::read(header, der).map_err(TrustedListError::Signer)?;
    let key = signer.key().ok_or(TrustedListError::SignerKey)?;
    if !key.has_signed(jws) {
        return Err(TrustedListError::Signature);
    }
    Ok(signer)
}

fn check_signer(
    signer: &IssuerCertificate<'_>,
    scheme: &Object,
    now: UnixTime,
) -> Result<(), TrustedListError> {
    let names = scheme.get("SchemeOperatorName").and_then(Value::as_array);
    let names = names.ok_or(TrustedListError::Field("SchemeOperatorName"))?;
    let is_operator = |organisation: &str| {
        let mut names = names.iter();
        names.any(|name| name.get("value").and_then(Value::as_str) == Some(organisation))
    };
    // The reader checked every attribute, so none is an error. A common name does not count.
    let mut attributes = signer.certificate().subject().attributes().flatten();
    let has_organisation = attributes.any(|attribute| {
        attribute.kind == AttributeKind::OrganizationName && is_operator(attribute.text)
    });
    if signer.country() != Some(TERRITORY) || !has_organisation {
        return Err(TrustedListError::SignerSubject);
    }
    if !signer.is_valid_at(now) {
        return Err(TrustedListError::SignerPeriod);
    }
    Ok(())
}

/// Check the fixed values of the profile's table: D.1, E.1, F.1, H.1 or I.1.
fn check_scheme(scheme: &Object, values: &Values) -> Result<(), TrustedListError> {
    let require = |name, holds: bool| holds.then_some(()).ok_or(TrustedListError::Field(name));
    let version = scheme.get("LoTEVersionIdentifier").and_then(Value::as_u64);
    require("LoTEVersionIdentifier", version == Some(1))?;
    for (name, value) in [
        ("LoTEType", values.list_type),
        ("StatusDeterminationApproach", values.approach),
        ("SchemeTerritory", TERRITORY),
    ] {
        require(
            name,
            scheme.get(name).and_then(Value::as_str) == Some(value),
        )?;
    }
    let entries = |name| {
        let list = scheme.get(name).and_then(Value::as_array);
        list.map_or(&[][..], Vec::as_slice)
    };
    let uri = |entry: &Value| {
        entry
            .get("uriValue")
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let rules = entries("SchemeTypeCommunityRules");
    require(
        "SchemeTypeCommunityRules",
        !rules.is_empty()
            && rules
                .iter()
                .all(|rule| uri(rule).as_deref() == Some(values.rules)),
    )?;
    let history = scheme.get("HistoricalInformationPeriod");
    // A profile with statuses keeps all of the history, and the others keep none.
    let keeps_history = values.statuses.is_some();
    require(
        "HistoricalInformationPeriod",
        if keeps_history {
            history.and_then(Value::as_u64) == Some(WHOLE_HISTORY)
        } else {
            history.is_none()
        },
    )?;
    // One address for information, and without a history one for the earlier lists too.
    let information = entries("SchemeInformationURI");
    let least = if keeps_history { 1 } else { 2 };
    require(
        "SchemeInformationURI",
        information.len() >= least && information.iter().all(|entry| uri(entry).is_some()),
    )?;
    if keeps_history {
        return require(
            "PointersToOtherLoTE",
            !scheme.contains_key("PointersToOtherLoTE"),
        );
    }
    let is_of_this_type = |qualifier: &Value| {
        qualifier.get("LoTEType").and_then(Value::as_str) == Some(values.list_type)
    };
    let points_to_itself = entries("PointersToOtherLoTE").iter().any(|pointer| {
        let qualifiers = pointer.get("LoTEQualifiers").and_then(Value::as_array);
        qualifiers.is_some_and(|all| all.iter().any(is_of_this_type))
    });
    require("PointersToOtherLoTE", points_to_itself)
}

/// Check the date of issue and of the next update, and give the second one.
fn check_times(scheme: &Object, now: UnixTime) -> Result<UnixTime, TrustedListError> {
    let issued = date(scheme, "ListIssueDateTime")?;
    let next = date(scheme, "NextUpdate")?;
    if next < issued || i128::from(next) > six_months_after(issued) {
        return Err(TrustedListError::Field("NextUpdate"));
    }
    // A four-digit year from 1970 on has a count of microseconds that fits.
    let next = u64::try_from(next).map_or(0, |next| next.saturating_mul(1_000_000));
    if now.micros() >= next {
        return Err(TrustedListError::Expired);
    }
    Ok(UnixTime::from_micros(next))
}

/// The seconds since the epoch of a date in the form of TS 119 602, clause 6.1.3: in UTC, with
/// no fraction of a second.
fn date(scheme: &Object, name: &'static str) -> Result<i64, TrustedListError> {
    let text = scheme.get(name).and_then(Value::as_str);
    // With this length and a `Z` at the end, the text has no fraction and no offset.
    let text = text.filter(|text| text.len() == 20 && text.ends_with('Z'));
    let read = text.and_then(|text| parse(text, Separator::Rfc3339Abnf, LeapSecond::MonthEnd).ok());
    match read {
        Some((seconds, _)) if seconds >= 0 => Ok(seconds),
        _ => Err(TrustedListError::Field(name)),
    }
}

/// The same time of day six calendar months later, or on the last day of that month if it has
/// no such day.
fn six_months_after(seconds: i64) -> i128 {
    let (year, month, day) = civil_from_days(i128::from(seconds.div_euclid(SECONDS_PER_DAY)));
    let months = month + 5;
    // A year of a date that was read has four digits.
    let year = i64::try_from(year).unwrap_or(i64::MAX - 1) + i64::from(months / 12);
    let month = months % 12 + 1;
    let day = day.min(days_in_month(year, month));
    days_from_civil(year, month, day) * i128::from(SECONDS_PER_DAY)
        + i128::from(seconds.rem_euclid(SECONDS_PER_DAY))
}

fn check_sequence(scheme: &Object, last_accepted: Option<u64>) -> Result<u64, TrustedListError> {
    let stated = scheme.get("LoTESequenceNumber").and_then(Value::as_u64);
    let stated = stated
        .filter(|stated| *stated >= 1)
        .ok_or(TrustedListError::Field("LoTESequenceNumber"))?;
    match last_accepted {
        Some(least) if stated < least => Err(TrustedListError::Sequence { stated, least }),
        _ => Ok(stated),
    }
}

/// The providers. A list with none has no `TrustedEntitiesList`.
fn read_providers(list: &Value, values: &Values) -> Result<Vec<Provider>, TrustedListError> {
    let Some(entities) = list.get("TrustedEntitiesList") else {
        return Ok(Vec::new());
    };
    let entities = entities.as_array();
    let entities = entities.ok_or(TrustedListError::Field("TrustedEntitiesList"))?;
    entities
        .iter()
        .map(|entity| read_provider(entity, values))
        .collect()
}

fn read_provider(entity: &Value, values: &Values) -> Result<Provider, TrustedListError> {
    let names = entity
        .get("TrustedEntityInformation")
        .and_then(|information| information.get("TEName"))
        .and_then(Value::as_array);
    // The English name, which clause 6.1.4 asks for, or else the first one.
    let name = names.and_then(|names| {
        let is_english = |name: &&Value| name.get("lang").and_then(Value::as_str) == Some("en");
        names.iter().find(is_english).or_else(|| names.first())
    });
    let name = name
        .and_then(|name| name.get("value"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or(TrustedListError::Field("TEName"))?;
    let services = entity
        .get("TrustedEntityServices")
        .and_then(Value::as_array);
    let services = services
        .filter(|services| !services.is_empty())
        .ok_or(TrustedListError::Field("TrustedEntityServices"))?;
    let mut provider = Provider {
        name: name.to_owned(),
        services: Vec::new(),
    };
    for service in services {
        read_service(service, values, &mut provider.services)?;
    }
    Ok(provider)
}

/// Add each certificate of `service` to `into`, for a service of the profile `values`. A
/// withdrawn service adds none.
fn read_service(
    service: &Value,
    values: &Values,
    into: &mut Vec<Listed>,
) -> Result<(), TrustedListError> {
    let information = service.get("ServiceInformation").and_then(Value::as_object);
    let information = information.ok_or(TrustedListError::Field("ServiceInformation"))?;
    let stated = information
        .get("ServiceTypeIdentifier")
        .and_then(Value::as_str);
    let mut known = values.services.iter();
    let kind = known.find(|(name, _)| stated == Some(*name));
    let kind = kind.ok_or(TrustedListError::ServiceType)?.1;
    let since = match values.statuses {
        None if information.contains_key("ServiceStatus")
            || information.contains_key("StatusStartingTime") =>
        {
            return Err(TrustedListError::ServiceStatus);
        }
        None => 0,
        Some((notified, withdrawn)) => {
            let status = information.get("ServiceStatus").and_then(Value::as_str);
            if status != Some(notified) && status != Some(withdrawn) {
                return Err(TrustedListError::ServiceStatus);
            }
            // Clause 6.6.0 makes the starting time optional.
            let start = match information.get("StatusStartingTime") {
                Some(_) => date(information, "StatusStartingTime")?,
                None => 0,
            };
            if status == Some(withdrawn) {
                return Ok(());
            }
            u64::try_from(start).map_or(0, |start| start.saturating_mul(1_000_000))
        }
    };
    let certificates = information
        .get("ServiceDigitalIdentity")
        .and_then(|identity| identity.get("X509Certificates"))
        .and_then(Value::as_array);
    // A profile with statuses lets a service name its key in another way, which lists nothing.
    let names_it_another_way = information
        .get("ServiceDigitalIdentity")
        .and_then(Value::as_object)
        .is_some_and(|identity| !identity.contains_key("X509Certificates"));
    if names_it_another_way && values.statuses.is_some() {
        return Ok(());
    }
    let certificates = certificates
        .filter(|certificates| !certificates.is_empty())
        .ok_or(TrustedListError::Field("X509Certificates"))?;
    for certificate in certificates {
        let der = certificate
            .get("val")
            .and_then(Value::as_str)
            .and_then(decode_certificate)
            .filter(|der| !der.is_empty())
            .ok_or(TrustedListError::Certificate)?;
        into.push(Listed {
            service: kind,
            since,
            der,
        });
    }
    Ok(())
}
