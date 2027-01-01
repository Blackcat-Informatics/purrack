// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The registration certificate of a wallet relying party, by ETSI TS 119 475 V1.2.1, clause 5.2,
//! in the form of a JSON Web Token, and the comparison of a request with it.

use core::fmt;

use purrack_exchange::UnixTime;
use purrack_sdjwt::{Jws, SdJwtError};
use purrdf_lex::json::{Object, Value};
use thin_rust_x509::{AttributeKind, Certificate, CertificateError};

use crate::calendar::months_after;
use crate::certificate::IssuerCertificateError;
use crate::jades::{JadesError, check_signature};

/// The most bytes that [`RegistrationCertificate::read`] takes.
pub const MAX_REGISTRATION_BYTES: usize = 256 * 1024;

const TYPE: &str = "rc-wrp+jwt";
const SD_JWT: &str = "dc+sd-jwt";
const MDOC: &str = "mso_mdoc";

/// What a wallet relying party is registered as, by TS 119 475, clause A.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Entitlement {
    /// `Service_Provider`: a service that is none of the others.
    ServiceProvider,
    /// `QEAA_Provider`: a provider of qualified attestations.
    QeaaProvider,
    /// `Non_Q_EAA_Provider`: a provider of non-qualified attestations.
    NonQualifiedEaaProvider,
    /// `PUB_EAA_Provider`: a provider of public-sector attestations.
    PubEaaProvider,
    /// `PID_Provider`: a provider of person identification data.
    PidProvider,
    /// `QCert_for_ESeal_Provider`: a provider of qualified certificates for seals.
    SealCertificateProvider,
    /// `QCert_for_ESig_Provider`: a provider of qualified certificates for signatures.
    SignatureCertificateProvider,
    /// `rQSealCDs_Provider`: a manager of remote qualified devices for seals.
    RemoteSealDeviceProvider,
    /// `rQSigCDs_Provider`: a manager of remote qualified devices for signatures.
    RemoteSignatureDeviceProvider,
    /// `ESig_ESeal_Creation_Provider`: a non-qualified provider of remote signatures or seals.
    RemoteCreationProvider,
}

/// Each entitlement with the last part of its URI. Its place, from 1 on, is the last part of its
/// object identifier.
const ENTITLEMENTS: [(Entitlement, &str); 10] = [
    (Entitlement::ServiceProvider, "Service_Provider"),
    (Entitlement::QeaaProvider, "QEAA_Provider"),
    (Entitlement::NonQualifiedEaaProvider, "Non_Q_EAA_Provider"),
    (Entitlement::PubEaaProvider, "PUB_EAA_Provider"),
    (Entitlement::PidProvider, "PID_Provider"),
    (
        Entitlement::SealCertificateProvider,
        "QCert_for_ESeal_Provider",
    ),
    (
        Entitlement::SignatureCertificateProvider,
        "QCert_for_ESig_Provider",
    ),
    (Entitlement::RemoteSealDeviceProvider, "rQSealCDs_Provider"),
    (
        Entitlement::RemoteSignatureDeviceProvider,
        "rQSigCDs_Provider",
    ),
    (
        Entitlement::RemoteCreationProvider,
        "ESig_ESeal_Creation_Provider",
    ),
];

impl Entitlement {
    /// The entitlement that a URI or the dotted form of an object identifier names.
    fn named(text: &str) -> Option<Self> {
        if let Some(name) = text.strip_prefix("https://uri.etsi.org/19475/Entitlement/") {
            let mut all = ENTITLEMENTS.iter();
            return all.find(|(_, one)| *one == name).map(|(found, _)| *found);
        }
        let number = text.strip_prefix("0.4.0.19475.1.")?;
        let mut all = ENTITLEMENTS.iter().zip(1_u8..);
        all.find(|(_, place)| place.to_string() == number)
            .map(|((found, _), _)| *found)
    }
}

/// Why a registration certificate is not accepted, or does not fit a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationError {
    /// The text is longer than [`MAX_REGISTRATION_BYTES`].
    TooLarge,
    /// The compact form, the algorithm or a critical header parameter is refused.
    Form(SdJwtError),
    /// The header has no `iat`, the claimed time of signing.
    SigningTime,
    /// This header parameter is absent, or has a value that is refused.
    Header(&'static str),
    /// The header does not name the certificate of the provider, or it is unreadable.
    Signer(IssuerCertificateError),
    /// The key of the provider is not one for ES256.
    SignerKey,
    /// The key of the provider did not sign this.
    Signature,
    /// The certificate of the provider is not valid at this time.
    SignerPeriod,
    /// This claim is absent, or has a value that is refused.
    Field(&'static str),
    /// The time in `iat` or in `nbf` has not come.
    NotYetValid,
    /// The time in `exp` has come.
    Expired,
    /// The access certificate is unreadable.
    Access(CertificateError),
    /// The access certificate is not that of the registered relying party, or of the
    /// intermediary that the registration certificate names.
    Requester,
    /// The credential query at this index of the request has a form that is refused.
    Query(usize),
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the registration certificate is too large"),
            Self::Form(error) => error.fmt(f),
            Self::SigningTime => f.write_str("the header has no time of signing"),
            Self::Header(name) => write!(f, "the header parameter `{name}` is refused"),
            Self::Signer(error) => error.fmt(f),
            Self::SignerKey => f.write_str("the key of the provider is not one for ES256"),
            Self::Signature => f.write_str("the provider did not sign this certificate"),
            Self::SignerPeriod => f.write_str("the certificate of the provider is not valid now"),
            Self::Field(name) => write!(f, "the claim `{name}` is absent or refused"),
            Self::NotYetValid => f.write_str("the registration certificate is not valid yet"),
            Self::Expired => f.write_str("the registration certificate has expired"),
            Self::Access(error) => error.fmt(f),
            Self::Requester => f.write_str("the access certificate is that of another party"),
            Self::Query(index) => write!(f, "the credential query {index} is refused"),
        }
    }
}

impl core::error::Error for RegistrationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Form(error) => Some(error),
            Self::Signer(error) => Some(error),
            Self::Access(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JadesError> for RegistrationError {
    fn from(error: JadesError) -> Self {
        match error {
            JadesError::SigningTime => Self::SigningTime,
            JadesError::Header(name) => Self::Header(name),
            JadesError::Signer(error) => Self::Signer(error),
            JadesError::SignerKey => Self::SignerKey,
            JadesError::Signature => Self::Signature,
        }
    }
}

/// A part of a request that the registration does not cover. Each index counts from 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Excess {
    /// The credential query at this index asks for a format or a type that is not registered.
    Credential(usize),
    /// A claim that is not registered for a type that the query asks for.
    Claim {
        /// The index of the credential query.
        query: usize,
        /// The index in its `claims`.
        claim: usize,
    },
}

/// A registration certificate whose signature, times and form were checked.
///
/// It says what a provider of such certificates stated about a relying party. It authenticates
/// nobody: the access certificate does that, and [`RegistrationCertificate::check_requester`]
/// links the two.
///
/// # Limits
///
/// The caller decides which certificate of a provider to trust, since the crate reads no list of
/// these providers. The status list that `status` names is not read, so a certificate that was
/// revoked is accepted here. The CBOR form is not read. Claims for display, such as `name`,
/// `purpose` and `privacy_policy`, are given in [`RegistrationCertificate::claims`] as they stand.
#[derive(Clone, Debug)]
pub struct RegistrationCertificate {
    claims: Object,
    subject: String,
    intermediary: Option<String>,
    entitlements: Vec<Entitlement>,
    credentials: Vec<Registered>,
}

impl RegistrationCertificate {
    /// Read the compact `JAdES` baseline B signature in `compact`.
    ///
    /// `provider_der` is the DER certificate that the caller trusts to sign registration
    /// certificates, and `now` is the present time.
    ///
    /// The certificate is accepted only if all of this holds:
    ///
    /// - The algorithm is ES256 and `typ` is `rc-wrp+jwt`. The header has `iat`, and no `sigT`,
    ///   `sigD`, `b64`, `x5t` or `crit`.
    /// - The first entry of `x5c` is `provider_der`, which is valid at `now` and whose key signed.
    /// - `sub` is a text that is not empty, and `status` has a `status_list` with `idx` and `uri`.
    ///   `idx` is a JSON number. The numeric string that clause 6.2.6.1 names is refused.
    /// - `iat`, `nbf` and `exp` are whole seconds. `iat` is not after `now`. `nbf` is optional, by
    ///   RFC 7519, section 4.1.5, and is not after `now`. `exp` is optional. It is after `now`, and
    ///   at most twelve calendar months after `iat`.
    /// - `entitlements` has at least one of clause A.2. Others in it are ignored.
    /// - `intermediary`, if it is there, has a `sub`. Clause 5.2.4 also calls that member
    ///   `act.sub`, so an `act` must name the same party, and is refused alone.
    /// - Each entry of `credentials` has a `format` and a `meta`, and its `claim`, if it is
    ///   there, is a list of paths. A path for `mso_mdoc` is a namespace and an element.
    ///
    /// # Errors
    /// The [`RegistrationError`] of the first check that fails.
    pub fn read(
        compact: &str,
        provider_der: &[u8],
        now: UnixTime,
    ) -> Result<Self, RegistrationError> {
        if compact.len() > MAX_REGISTRATION_BYTES {
            return Err(RegistrationError::TooLarge);
        }
        let jws = Jws::read(compact, &["ES256"]).map_err(RegistrationError::Form)?;
        let header = jws.protected_header();
        if header.get("typ").and_then(Value::as_str) != Some(TYPE) {
            return Err(RegistrationError::Header("typ"));
        }
        if !header.contains_key("x5c") {
            return Err(RegistrationError::Header("x5c"));
        }
        let provider = check_signature(&jws, provider_der)?;
        if !provider.is_valid_at(now) {
            return Err(RegistrationError::SignerPeriod);
        }
        let claims = jws.claims();
        check_times(claims, now)?;
        check_status(claims)?;
        Ok(Self {
            subject: text(claims.get("sub")).ok_or(RegistrationError::Field("sub"))?,
            intermediary: intermediary(claims)?,
            entitlements: entitlements(claims)?,
            credentials: credentials(claims)?,
            claims: claims.clone(),
        })
    }

    /// The identifier of the relying party, such as `VATDE-123456789`. With an intermediary it is
    /// still that of the party that gets the data.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The identifier of the intermediary that makes the request for the relying party.
    #[must_use]
    pub fn intermediary(&self) -> Option<&str> {
        self.intermediary.as_deref()
    }

    /// What the relying party is registered as, by clause A.2.
    #[must_use]
    pub fn entitlements(&self) -> &[Entitlement] {
        &self.entitlements
    }

    /// The signed claims, for display and for the reader of the status list.
    #[must_use]
    pub const fn claims(&self) -> &Object {
        &self.claims
    }

    /// Check that the DER access certificate `access` is that of the party that may make the
    /// request: the intermediary if the registration names one, or else the relying party.
    ///
    /// The parties are compared by the `organizationIdentifier` of the access certificate alone,
    /// by clause 5.1.1, GEN-5.1.1-03. A natural person has a `serialNumber` in its place, which
    /// `thin-rust-x509` does not give, so the access certificate of a natural person is refused.
    ///
    /// The caller checks that the access certificate is trusted, with
    /// [`TrustedList::issuer_of`](crate::TrustedList::issuer_of), and that its key signed the
    /// request.
    ///
    /// # Errors
    /// [`RegistrationError::Access`] or [`RegistrationError::Requester`].
    pub fn check_requester(&self, access: &[u8]) -> Result<(), RegistrationError> {
        let access = Certificate::parse(access).map_err(RegistrationError::Access)?;
        let requester = self.intermediary().unwrap_or(&self.subject);
        // The reader checked every attribute, so none is an error.
        let mut attributes = access.subject().attributes().flatten();
        attributes
            .any(|attribute| {
                attribute.kind == AttributeKind::OrganizationIdentifier
                    && attribute.text == requester
            })
            .then_some(())
            .ok_or(RegistrationError::Requester)
    }

    /// What `queries` asks for beyond the registration. It is empty if everything is registered.
    ///
    /// `queries` is the member `credentials` of a query in the Digital Credentials Query Language
    /// of `OpenID4VP` 1.0. The formats `dc+sd-jwt` and `mso_mdoc` are compared, and any other is
    /// not registered. This sees only that member, so the caller refuses a request in which a name
    /// stands twice when it parses the whole.
    ///
    /// - Each type that a query names must be registered with its format.
    /// - Each claim must be registered for each of those types. A registered path covers what is
    ///   below it in `dc+sd-jwt`. In `mso_mdoc` a path is a namespace and an element.
    /// - A registered credential without `claim` declares no claim, so each claim that a request
    ///   names there is too much.
    /// - A claim that is registered with `values` covers a request for some of those values only. The
    ///   values of two entries are not added together.
    ///
    /// Other members, such as `multiple` and `intent_to_retain`, are not compared, since the
    /// registration has none of them.
    ///
    /// All the `claims` of a query count, also if its `claim_sets` offers a choice.
    ///
    /// # Errors
    /// [`RegistrationError::Query`] if a query does not have the form that is compared, or if a
    /// name stands twice in it, in its `meta` or in one of its claims.
    pub fn excess(&self, queries: &[Value]) -> Result<Vec<Excess>, RegistrationError> {
        let mut excess = Vec::new();
        for (index, query) in queries.iter().enumerate() {
            let malformed = RegistrationError::Query(index);
            let asked = Registered::read(query, "claims").ok_or(malformed)?;
            if query.get("claims").is_some() && asked.claims.is_empty() {
                return Err(malformed);
            }
            let same_type = |kind: &String| {
                let credentials = self.credentials.iter();
                credentials
                    .filter(|one| one.format == asked.format && one.types.contains(kind))
                    .collect::<Vec<_>>()
            };
            let registered: Vec<_> = asked.types.iter().map(same_type).collect();
            if registered.is_empty() || registered.iter().any(Vec::is_empty) {
                excess.push(Excess::Credential(index));
                continue;
            }
            for (claim, wanted) in asked.claims.iter().enumerate() {
                let is_covered = |of_type: &Vec<&Registered>| {
                    let mut claims = of_type.iter().flat_map(|one| &one.claims);
                    claims.any(|one| one.covers(wanted))
                };
                if !registered.iter().all(is_covered) {
                    let query = index;
                    excess.push(Excess::Claim { query, claim });
                }
            }
        }
        Ok(excess)
    }
}

/// A credential of the register, or one of a request.
#[derive(Clone, Debug)]
struct Registered {
    format: String,
    /// The types that `meta` names. It is empty for a format that is not compared.
    types: Vec<String>,
    claims: Vec<Claim>,
}

impl Registered {
    /// Read a credential whose claims are in the member `claims`.
    fn read(value: &Value, claims: &str) -> Option<Self> {
        let value = unique(value)?;
        let format = text(value.get("format"))?;
        let meta = unique(value.get("meta")?)?;
        let types = match format.as_str() {
            SD_JWT => {
                let all = meta.get("vct_values")?.as_array()?;
                let all: Option<Vec<_>> = all.iter().map(|one| text(Some(one))).collect();
                all.filter(|all| !all.is_empty())?
            }
            MDOC => vec![text(meta.get("doctype_value"))?],
            _ => Vec::new(),
        };
        let claims = match value.get(claims) {
            Some(claims) => {
                let claims = claims.as_array()?;
                claims
                    .iter()
                    .map(|claim| Claim::read(claim, &format))
                    .collect::<Option<_>>()?
            }
            None => Vec::new(),
        };
        Some(Self {
            format,
            types,
            claims,
        })
    }
}

#[derive(Clone, Debug)]
struct Claim {
    path: Vec<Step>,
    values: Option<Vec<Value>>,
}

/// One step of a path, by `OpenID4VP` 1.0, section 7.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Name(String),
    Index(u64),
    /// Every element of an array.
    Every,
}

impl Claim {
    fn read(value: &Value, format: &str) -> Option<Self> {
        let value = unique(value)?;
        let path = value.get("path")?.as_array()?;
        let step = |step: &Value| match step {
            Value::Null => Some(Step::Every),
            _ => match step.as_str() {
                Some(name) => Some(Step::Name(name.to_owned())),
                None => step.as_u64().map(Step::Index),
            },
        };
        let path: Vec<_> = path.iter().map(step).collect::<Option<_>>()?;
        let values = match value.get("values") {
            Some(values) => Some(values.as_array().filter(|all| !all.is_empty())?.clone()),
            None => None,
        };
        // A path of an mdoc is a namespace and an element, by section 7.2.1.
        let is_path = if format == MDOC {
            matches!(path.as_slice(), [Step::Name(_), Step::Name(_)])
        } else {
            !path.is_empty()
        };
        is_path.then_some(Self { path, values })
    }

    /// Whether the registration of this claim covers the request for `wanted`.
    fn covers(&self, wanted: &Self) -> bool {
        let reaches = self.path.len() <= wanted.path.len();
        let mut steps = self.path.iter().zip(&wanted.path);
        let same = steps.all(|(own, other)| {
            own == other || matches!((own, other), (Step::Every, Step::Index(_)))
        });
        let has_values = match (&self.values, &wanted.values) {
            (None, _) => true,
            // The values are those of the whole claim, and not of a part of it.
            (Some(own), Some(other)) => {
                self.path.len() == wanted.path.len() && other.iter().all(|one| own.contains(one))
            }
            (Some(_), None) => false,
        };
        reaches && same && has_values
    }
}

/// The object in `value`, if no name in it stands twice. Readers differ on which of two equal
/// names counts, so another reader could answer more than what was compared.
fn unique(value: &Value) -> Option<&Object> {
    let object = value.as_object()?;
    object.first_duplicate().is_none().then_some(object)
}

/// The text in `value`, if it is one that is not empty.
fn text(value: Option<&Value>) -> Option<String> {
    let text = value.and_then(Value::as_str)?;
    (!text.is_empty()).then(|| text.to_owned())
}

/// Check `iat` and `exp`, by GEN-5.2.4-08, and `nbf`, which any JSON Web Token can have.
fn check_times(claims: &Object, now: UnixTime) -> Result<(), RegistrationError> {
    let time = |name| {
        let value = claims.get(name).and_then(Value::as_u64);
        value
            .and_then(|seconds| i64::try_from(seconds).ok())
            .ok_or(RegistrationError::Field(name))
    };
    let now = i64::try_from(now.seconds()).unwrap_or(i64::MAX);
    let issued = time("iat")?;
    let starts_later = claims.contains_key("nbf") && time("nbf")? > now;
    if issued > now || starts_later {
        return Err(RegistrationError::NotYetValid);
    }
    if claims.contains_key("exp") {
        let end = time("exp")?;
        if end < issued || i128::from(end) > months_after(issued, 12) {
            return Err(RegistrationError::Field("exp"));
        }
        if now >= end {
            return Err(RegistrationError::Expired);
        }
    }
    Ok(())
}

/// Check that `status` names a place in a status list, by GEN-6.2.6.1-04. That clause calls
/// `idx` a numeric string, and annex C and RFC 10100 have a number, as the reader of the list does.
fn check_status(claims: &Object) -> Result<(), RegistrationError> {
    let list = claims.get("status").and_then(|one| one.get("status_list"));
    let has_place = list.is_some_and(|list| {
        list.get("idx").and_then(Value::as_u64).is_some() && text(list.get("uri")).is_some()
    });
    has_place
        .then_some(())
        .ok_or(RegistrationError::Field("status"))
}

fn intermediary(claims: &Object) -> Result<Option<String>, RegistrationError> {
    let party = |name| match claims.get(name) {
        Some(party) => text(party.get("sub"))
            .map(Some)
            .ok_or(RegistrationError::Field(name)),
        None => Ok(None),
    };
    let (intermediary, actor) = (party("intermediary")?, party("act")?);
    if actor.is_some() && actor != intermediary {
        return Err(RegistrationError::Field("act"));
    }
    Ok(intermediary)
}

fn entitlements(claims: &Object) -> Result<Vec<Entitlement>, RegistrationError> {
    let stated = claims.get("entitlements").and_then(Value::as_array);
    let stated = stated.into_iter().flatten().filter_map(Value::as_str);
    let known: Vec<_> = stated.filter_map(Entitlement::named).collect();
    if known.is_empty() {
        return Err(RegistrationError::Field("entitlements"));
    }
    Ok(known)
}

fn credentials(claims: &Object) -> Result<Vec<Registered>, RegistrationError> {
    let Some(credentials) = claims.get("credentials") else {
        return Ok(Vec::new());
    };
    let read = |all: &Vec<Value>| {
        let all = all.iter().map(|one| Registered::read(one, "claim"));
        all.collect::<Option<_>>()
    };
    let read = credentials.as_array().and_then(read);
    read.ok_or(RegistrationError::Field("credentials"))
}
