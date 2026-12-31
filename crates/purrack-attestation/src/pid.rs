// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Person identification data as SD-JWT VC, by the Annex of Implementing Regulation (EU)
//! 2024/2977, and by the PID Rulebook for the claims that the Annex does not name.

use core::fmt;

use purrack_sdjwt::{NEVER_HIDEABLE, types_of};
use purrdf_iri::parse_uri;
use purrdf_lex::json::{Object, Value};
use purrdf_xsd::rfc3339::parse_date;
use thin_rust_base64::{Whitespace, decode_to_slice, decoded_len};

use crate::attestation::{AttestationError, require};

/// The claims of the common type that say nothing about the person, besides
/// [`NEVER_HIDEABLE`].
const TECHNICAL: [&str; 6] = ["sub", "iat", "jti", "oneTime", "shortLived", "evidence"];

/// The claims at the top that only the Rulebook defines. It also defines
/// `address.house_number`.
const RULEBOOK: [&str; 2] = ["trust_anchor", "attestation_legal_category"];

/// The claims with a form of their own.
const WHOLE: [&str; 4] = ["place_of_birth", "nationalities", "sex", "picture"];

/// The type of person identification data that is common to the Union.
pub const PID_TYPE: &str = "urn:eudi:pid:1";

/// What the common type and every domestic type begin with.
pub(crate) const NAMESPACE: &str = "urn:eudi:pid:";

/// A claim whose value is a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PidText {
    /// `family_name`
    FamilyName,
    /// `given_name`
    GivenName,
    /// `birthdate`, as `YYYY-MM-DD`
    Birthdate,
    /// `place_of_birth.country`, as two letters
    BirthCountry,
    /// `place_of_birth.region`
    BirthRegion,
    /// `place_of_birth.locality`
    BirthLocality,
    /// `address.formatted`
    Address,
    /// `address.country`, as two letters
    AddressCountry,
    /// `address.region`
    AddressRegion,
    /// `address.locality`
    AddressLocality,
    /// `address.postal_code`
    AddressPostalCode,
    /// `address.street_address`
    AddressStreet,
    /// `address.house_number`
    AddressHouseNumber,
    /// `birth_family_name`
    BirthFamilyName,
    /// `birth_given_name`
    BirthGivenName,
    /// `email`
    Email,
    /// `phone_number`, as `+` and digits
    PhoneNumber,
    /// `personal_administrative_number`
    PersonalAdministrativeNumber,
    /// `issuing_authority`
    IssuingAuthority,
    /// `issuing_country`, as two letters
    IssuingCountry,
    /// `issuing_jurisdiction`, as a country and a subdivision of it
    IssuingJurisdiction,
    /// `document_number`
    DocumentNumber,
    /// `date_of_issuance`, as `YYYY-MM-DD`
    DateOfIssuance,
    /// `date_of_expiry`, as `YYYY-MM-DD`: the end of the administrative validity, and not of
    /// this credential
    DateOfExpiry,
    /// `trust_anchor`, as a URL
    TrustAnchor,
}

/// The form of a text.
#[derive(Clone, Copy)]
enum Form {
    Any,
    Date,
    Country,
    Subdivision,
    Phone,
    Email,
    Url,
}

/// Each text with the object around it, its name there, its name in an error and its form.
type Row = (
    PidText,
    Option<&'static str>,
    &'static str,
    &'static str,
    Form,
);

const TEXTS: [Row; 25] = {
    use PidText as T;
    const fn top(claim: T, name: &'static str, form: Form) -> Row {
        (claim, None, name, name, form)
    }
    const BIRTH: Option<&str> = Some("place_of_birth");
    const HOME: Option<&str> = Some("address");
    [
        top(T::FamilyName, "family_name", Form::Any),
        top(T::GivenName, "given_name", Form::Any),
        top(T::Birthdate, "birthdate", Form::Date),
        (
            T::BirthCountry,
            BIRTH,
            "country",
            "place_of_birth.country",
            Form::Country,
        ),
        (
            T::BirthRegion,
            BIRTH,
            "region",
            "place_of_birth.region",
            Form::Any,
        ),
        (
            T::BirthLocality,
            BIRTH,
            "locality",
            "place_of_birth.locality",
            Form::Any,
        ),
        (
            T::Address,
            HOME,
            "formatted",
            "address.formatted",
            Form::Any,
        ),
        (
            T::AddressCountry,
            HOME,
            "country",
            "address.country",
            Form::Country,
        ),
        (
            T::AddressRegion,
            HOME,
            "region",
            "address.region",
            Form::Any,
        ),
        (
            T::AddressLocality,
            HOME,
            "locality",
            "address.locality",
            Form::Any,
        ),
        (
            T::AddressPostalCode,
            HOME,
            "postal_code",
            "address.postal_code",
            Form::Any,
        ),
        (
            T::AddressStreet,
            HOME,
            "street_address",
            "address.street_address",
            Form::Any,
        ),
        (
            T::AddressHouseNumber,
            HOME,
            "house_number",
            "address.house_number",
            Form::Any,
        ),
        top(T::BirthFamilyName, "birth_family_name", Form::Any),
        top(T::BirthGivenName, "birth_given_name", Form::Any),
        top(T::Email, "email", Form::Email),
        top(T::PhoneNumber, "phone_number", Form::Phone),
        top(
            T::PersonalAdministrativeNumber,
            "personal_administrative_number",
            Form::Any,
        ),
        top(T::IssuingAuthority, "issuing_authority", Form::Any),
        top(T::IssuingCountry, "issuing_country", Form::Country),
        top(
            T::IssuingJurisdiction,
            "issuing_jurisdiction",
            Form::Subdivision,
        ),
        top(T::DocumentNumber, "document_number", Form::Any),
        top(T::DateOfIssuance, "date_of_issuance", Form::Date),
        top(T::DateOfExpiry, "date_of_expiry", Form::Date),
        top(T::TrustAnchor, "trust_anchor", Form::Url),
    ]
};

/// The value of the claim `sex`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[expect(missing_docs, reason = "the rulebook gives each value one word")]
pub enum Sex {
    NotKnown,
    Male,
    Female,
    Other,
    Inter,
    Diverse,
    Open,
    NotApplicable,
}

impl Sex {
    fn read(value: &Value) -> Option<Self> {
        Some(match value.as_u64()? {
            0 => Self::NotKnown,
            1 => Self::Male,
            2 => Self::Female,
            3 => Self::Other,
            4 => Self::Inter,
            5 => Self::Diverse,
            6 => Self::Open,
            9 => Self::NotApplicable,
            _ => return None,
        })
    }
}

/// The value of the claim `picture`.
#[derive(Clone, PartialEq, Eq)]
pub enum Picture {
    /// The person chose to have none.
    OptedOut,
    /// The bytes of a JPEG file. Only its first bytes are checked.
    Jpeg(Vec<u8>),
}

impl fmt::Debug for Picture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OptedOut => "OptedOut",
            Self::Jpeg(_) => "Jpeg(..)",
        })
    }
}

impl Picture {
    fn read(value: &Value) -> Option<Self> {
        let text = value.as_str()?;
        if text.is_empty() {
            return Some(Self::OptedOut);
        }
        let data = text.strip_prefix("data:image/jpeg;base64,")?.as_bytes();
        let mut bytes = vec![0; decoded_len(data, Whitespace::Refuse).ok()?];
        decode_to_slice(data, Whitespace::Refuse, &mut bytes).ok()?;
        bytes
            .starts_with(&[0xff, 0xd8, 0xff])
            .then_some(Self::Jpeg(bytes))
    }
}

/// The person identification data that a holder shows. Each value is `None` when the holder
/// hides it or the provider left it out.
#[derive(Clone, Copy)]
pub struct Pid<'a> {
    claims: &'a Object,
}

impl fmt::Debug for Pid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pid").finish_non_exhaustive()
    }
}

impl<'a> Pid<'a> {
    pub(crate) const fn new(claims: &'a Object) -> Self {
        Self { claims }
    }

    /// The text of `claim`.
    #[must_use]
    pub fn text(&self, claim: PidText) -> Option<&'a str> {
        let (_, parent, name, ..) = TEXTS.iter().find(|row| row.0 == claim)?;
        member(self.claims, *parent, name)?.as_str()
    }

    /// The nationalities, as two letters each. `QU` stands for an unknown one and `QS` for
    /// none. An entry can stay hidden, so the list can be incomplete.
    pub fn nationalities(&self) -> impl Iterator<Item = &'a str> {
        let list = self.claims.get("nationalities").and_then(Value::as_array);
        list.into_iter().flatten().filter_map(Value::as_str)
    }

    /// The claim `sex`.
    #[must_use]
    pub fn sex(&self) -> Option<Sex> {
        self.claims.get("sex").and_then(Sex::read)
    }

    /// The claim `picture`.
    #[must_use]
    pub fn picture(&self) -> Option<Picture> {
        self.claims.get("picture").and_then(Picture::read)
    }
}

/// Check that `picture` is there: a portrait, or an empty text for a person who opts out.
///
/// The law makes the claim mandatory from a later day than the others, so
/// [`check_issuance`](crate::check_issuance) does not ask for it.
///
/// # Errors
/// [`AttestationError::Missing`] or [`AttestationError::Form`].
pub fn check_picture(claims: &Object) -> Result<(), AttestationError> {
    let name = "picture";
    let value = claims.get(name).ok_or(AttestationError::Missing(name))?;
    Picture::read(value).ok_or(AttestationError::Form(name))?;
    Ok(())
}

/// Check that the mandatory claims are there, and that the holder can hide each claim by
/// itself. The forms are checked already.
pub(crate) fn check_complete(claims: &Object, hideable: &[&str]) -> Result<(), AttestationError> {
    for name in [
        "family_name",
        "given_name",
        "birthdate",
        "place_of_birth",
        "nationalities",
        "issuing_authority",
        "issuing_country",
    ] {
        require(claims, name)?;
    }
    // A domestic type states the common one, so that a request for that finds it.
    let types = types_of(claims).map_err(AttestationError::Type)?;
    if !types.contains(&PID_TYPE) {
        return Err(AttestationError::Missing("aka_vcts"));
    }
    // The common type is `vct`, and an `aka_vcts` entry does not make the credential domestic.
    if claims.get("vct").and_then(Value::as_str) == Some(PID_TYPE) && !is_common(claims) {
        return Err(AttestationError::Domestic);
    }
    let has_place = ["country", "region", "locality"]
        .iter()
        .any(|name| member(claims, Some("place_of_birth"), name).is_some());
    if !has_place {
        return Err(AttestationError::Missing("place_of_birth"));
    }
    let nationalities = claims.get("nationalities").and_then(Value::as_array);
    if nationalities.is_none_or(Vec::is_empty) {
        return Err(AttestationError::Missing("nationalities"));
    }

    let whole = WHOLE.map(|name| (None, name, name));
    let texts = TEXTS.iter().filter_map(|(claim, parent, name, path, _)| {
        // The place of birth is one attribute, and an address is several. The trust anchor
        // says nothing about the person. The law does not name the house number, which would
        // show a part of the address in each presentation.
        let is_own = *parent != Some("place_of_birth") && *claim != PidText::TrustAnchor;
        is_own.then_some((*parent, *name, *path))
    });
    for (parent, name, path) in whole.into_iter().chain(texts) {
        let pointer =
            parent.map_or_else(|| format!("/{name}"), |parent| format!("/{parent}/{name}"));
        if member(claims, parent, name).is_some() && !hideable.contains(&pointer.as_str()) {
            return Err(AttestationError::NotHideable(path));
        }
    }
    Ok(())
}

/// Whether every claim is one that the common type has.
fn is_common(claims: &Object) -> bool {
    let is_text = |parent: Option<&str>, name: &str| {
        let mut rows = TEXTS.iter();
        rows.any(|row| row.1 == parent && row.2 == name)
    };
    claims.iter().all(|(name, value)| {
        let name: &str = name;
        match name {
            "address" | "place_of_birth" => value.as_object().is_none_or(|parts| {
                let mut parts = parts.iter();
                parts.all(|(part, _)| is_text(Some(name), part))
            }),
            _ => {
                let mut others = NEVER_HIDEABLE
                    .iter()
                    .chain(&TECHNICAL)
                    .chain(&RULEBOOK)
                    .chain(&WHOLE);
                is_text(None, name) || others.any(|other| *other == name)
            }
        }
    })
}

/// Refuse what the Rulebook adds to the common type, because the law asks for a domestic type.
pub(crate) fn check_published_text(claims: &Object) -> Result<(), AttestationError> {
    if claims.get("vct").and_then(Value::as_str) != Some(PID_TYPE) {
        return Ok(());
    }
    for name in RULEBOOK {
        if claims.contains_key(name) {
            return Err(AttestationError::NotAllowed(name));
        }
    }
    if member(claims, Some("address"), "house_number").is_some() {
        return Err(AttestationError::NotAllowed("address.house_number"));
    }
    Ok(())
}

/// Check that the key of the holder is there, and the form of each claim that is there.
pub(crate) fn check_forms(claims: &Object) -> Result<(), AttestationError> {
    require(claims, "cnf")?;
    let check = |name: &'static str, holds: &dyn Fn(&Value) -> bool| match claims.get(name) {
        Some(value) if !holds(value) => Err(AttestationError::Form(name)),
        _ => Ok(()),
    };
    check("place_of_birth", &|value| value.as_object().is_some())?;
    check("address", &|value| value.as_object().is_some())?;
    check("nationalities", &|value| {
        let is_country = |entry: &Value| entry.as_str().is_some_and(is_country);
        value
            .as_array()
            .is_some_and(|list| list.iter().all(is_country))
    })?;
    check("sex", &|value| Sex::read(value).is_some())?;
    check("picture", &|value| Picture::read(value).is_some())?;
    for (_, parent, name, path, form) in &TEXTS {
        if let Some(value) = member(claims, *parent, name)
            && !value.as_str().is_some_and(|text| has_form(text, *form))
        {
            return Err(AttestationError::Form(path));
        }
    }
    let text = |name| claims.get(name).and_then(Value::as_str);
    if let (Some(country), Some(part)) = (text("issuing_country"), text("issuing_jurisdiction"))
        && !part.starts_with(country)
    {
        return Err(AttestationError::Form("issuing_jurisdiction"));
    }
    Ok(())
}

fn member<'a>(claims: &'a Object, parent: Option<&str>, name: &str) -> Option<&'a Value> {
    match parent {
        None => claims.get(name),
        Some(parent) => claims.get(parent)?.get(name),
    }
}

fn has_form(text: &str, form: Form) -> bool {
    match form {
        Form::Any => true,
        Form::Date => parse_date(text).is_ok(),
        Form::Country => is_country(text),
        Form::Subdivision => {
            let (country, part) = text.split_once('-').unwrap_or((text, "0"));
            let is_part = |byte: u8| byte.is_ascii_uppercase() || byte.is_ascii_digit();
            is_country(country) && (1..=3).contains(&part.len()) && part.bytes().all(is_part)
        }
        Form::Phone => text.strip_prefix('+').is_some_and(|digits| {
            !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
        }),
        Form::Email => text
            .rsplit_once('@')
            .is_some_and(|(name, host)| !name.is_empty() && !host.is_empty()),
        Form::Url => {
            ["https://", "http://"].iter().any(|scheme| {
                text.strip_prefix(scheme)
                    .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
            }) && parse_uri(text).is_ok()
        }
    }
}

/// Whether `text` has the form of an alpha-2 code. The list of codes changes, and a place of
/// birth can be in a country that has none any more, so the code itself is not checked.
pub(crate) fn is_country(text: &str) -> bool {
    text.len() == 2 && text.bytes().all(|byte| byte.is_ascii_uppercase())
}
