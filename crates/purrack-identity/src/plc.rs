// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The operation log of a `did:plc`, which shows who held an account and when.

mod draft;
mod signature;

use core::fmt;

use purrack_atproto::{Cid, Data, Did, Limits, Object};
use purrdf_lex::json::{self, Value};
use purrdf_xsd::rfc3339::{self, LeapSecond, Separator};

use crate::document::Identity;
use crate::key::{KemKey, PublicKey, SigningKey};
use crate::network::{Endpoint, Network};

pub use draft::{Draft, DraftError};

/// The longest log that [`History::replay`] reads.
pub const MAX_LOG_BYTES: usize = 1024 * 1024;

/// The most rotation keys of one operation. The method permits five today, and
/// its directory holds older operations with ten.
const MAX_ROTATION_KEYS: usize = 10;

/// The most bytes of one operation, as the method sets it.
const MAX_OPERATION_BYTES: usize = 7500;

/// How long a stronger key can undo an operation, in milliseconds.
const RECOVERY_WINDOW: i64 = 72 * 60 * 60 * 1000;

/// A check of an ECDSA signature: the key, the message and the 64 bytes of `r`
/// and `s`.
///
/// It hashes the message with SHA-256. It must refuse a point that is not on
/// the curve of the key and a value of `s` in the upper half of its range.
pub type VerifySignature<'a> = &'a dyn Fn(&PublicKey, &[u8], &[u8; 64]) -> bool;

/// A key that controls a DID: it signs operations and recovers the account.
///
/// The keys of an operation stand in descending order of authority. They are no
/// part of the DID document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RotationKey(pub PublicKey);

/// What an account was after one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlcState {
    /// What the DID document says.
    pub identity: Identity,
    /// The keys that control the DID, the strongest first.
    pub rotation_keys: Vec<RotationKey>,
}

/// One operation of a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    /// The content identifier of the signed operation.
    pub cid: Cid,
    /// When the directory accepted it, in milliseconds since the Unix epoch.
    /// The directory states this time in a log, and the caller of
    /// [`History::append`] states it otherwise. No signature covers it.
    pub accepted_at: i64,
    /// The operation as it was signed, the evidence for the rest.
    pub signed: Object,
    /// The key that signed it.
    pub signer: RotationKey,
    /// The state that it sets. `None` ends the DID.
    pub state: Option<PlcState>,
    /// The entry of the log that undid this operation.
    pub undone_by: Option<usize>,
    /// The entry that this operation follows. `None` for the first one.
    previous: Option<usize>,
}

/// The verified operations of one DID, in the order of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    did: Did,
    operations: Vec<Operation>,
}

/// Why an operation log does not hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlcProblem {
    /// The log is longer than [`MAX_LOG_BYTES`].
    TooLong,
    /// The log is not a JSON array with entries.
    NotALog,
    /// The entry or its operation has a wrong or missing field.
    Malformed,
    /// The operation is longer than 7500 bytes or has more than ten rotation
    /// keys.
    TooLarge,
    /// The entry or the hash of the first operation names another DID.
    OtherDid,
    /// The stated content identifier is not that of the operation.
    OtherCid,
    /// The entry is older than the one before it.
    OutOfOrder,
    /// The operation follows no operation that was in force.
    UnknownPrevious,
    /// No key that was entitled to sign the operation signed it.
    Unauthorized,
    /// The operation undoes another after the recovery window.
    TooLate,
    /// The log calls an operation undone that is in force, or the reverse.
    WrongStatus,
}

/// An operation log that does not hold, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlcError {
    /// The index of the entry.
    pub entry: usize,
    /// What is wrong with it.
    pub problem: PlcProblem,
}

impl fmt::Display for PlcProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "the log is too long",
            Self::NotALog => "the log is not a JSON array with entries",
            Self::Malformed => "a field is wrong or missing",
            Self::TooLarge => "the operation is too long or has too many keys",
            Self::OtherDid => "the operation belongs to another DID",
            Self::OtherCid => "the content identifier is not that of the operation",
            Self::OutOfOrder => "the entry is older than the one before it",
            Self::UnknownPrevious => "the operation follows none that was in force",
            Self::Unauthorized => "no entitled key signed the operation",
            Self::TooLate => "the operation undoes another after the recovery window",
            Self::WrongStatus => "the log misstates which operations are in force",
        })
    }
}

impl core::error::Error for PlcProblem {}

impl fmt::Display for PlcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "entry {} of the operation log: {}",
            self.entry, self.problem
        )
    }
}

impl core::error::Error for PlcError {}

impl History {
    /// Verify the audit log of `did`, the response to
    /// [`audit_log_url`](Self::audit_log_url).
    ///
    /// The log holds undone operations too. Which operations are in force
    /// follows from the signatures and the recovery rules, and must agree with
    /// what the log says.
    ///
    /// The log cannot prove that it is complete. A directory can leave out the
    /// newest operations, and undone operations with all that follows them. It
    /// also states the times, on which the recovery window rests.
    ///
    /// The method permits five different rotation keys. This accepts ten, and
    /// repeated ones, because the directory holds such operations.
    ///
    /// # Errors
    /// [`PlcError`] for the first entry that breaks a rule.
    pub fn replay(
        did: &Did,
        log: &str,
        network: Network,
        verify: VerifySignature<'_>,
    ) -> Result<Self, PlcError> {
        let refuse = |problem| PlcError { entry: 0, problem };
        if log.len() > MAX_LOG_BYTES {
            return Err(refuse(PlcProblem::TooLong));
        }
        let limits = json::Limits {
            unique_members: true,
            ..json::Limits::with_depth(32)
        };
        let log = json::read_with(log, limits).ok();
        let entries = log
            .as_ref()
            .and_then(Value::as_array)
            .filter(|entries| !entries.is_empty())
            .ok_or(refuse(PlcProblem::NotALog))?;

        let mut history = Self {
            did: did.clone(),
            operations: Vec::with_capacity(entries.len()),
        };
        let mut undone = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let at = |problem| PlcError {
                entry: index,
                problem,
            };
            let entry = Entry::read(entry).ok_or(at(PlcProblem::Malformed))?;
            if entry.did != did.as_str() {
                return Err(at(PlcProblem::OtherDid));
            }
            if entry.cid != entry.operation.cid().to_string() {
                return Err(at(PlcProblem::OtherCid));
            }
            undone.push(entry.undone);
            history
                .append(entry.operation, entry.accepted_at, network, verify)
                .map_err(at)?;
        }
        for (entry, (operation, undone)) in history.operations.iter().zip(undone).enumerate() {
            if operation.undone_by.is_some() != undone {
                let problem = PlcProblem::WrongStatus;
                return Err(PlcError { entry, problem });
            }
        }
        Ok(history)
    }

    /// The history of a new DID, which follows from its first operation.
    ///
    /// # Errors
    /// As for [`append`](Self::append).
    pub fn begin(
        operation: Object,
        now: i64,
        network: Network,
        verify: VerifySignature<'_>,
    ) -> Result<Self, PlcProblem> {
        let did = Did::new(derive(&operation.cid())).or(Err(PlcProblem::Malformed))?;
        let mut history = Self {
            did,
            operations: Vec::with_capacity(1),
        };
        history.append(operation, now, network, verify)?;
        Ok(history)
    }

    /// The DID.
    #[must_use]
    pub const fn did(&self) -> &Did {
        &self.did
    }

    /// The URL of the audit log of `did` at the server `directory`.
    #[must_use]
    pub fn audit_log_url(did: &Did, directory: &Endpoint) -> String {
        format!("{directory}/{did}/log/audit")
    }

    /// Every operation, also the undone ones.
    #[must_use]
    pub fn operations(&self) -> &[Operation] {
        &self.operations
    }

    /// The operation now in force.
    #[must_use]
    pub fn current(&self) -> Option<&Operation> {
        self.in_force().next_back()
    }

    /// The operation in force at `time`, in milliseconds since the Unix epoch,
    /// as the log tells it today.
    ///
    /// An operation that was undone later does not count, although a verifier
    /// could rely on it at that time. `None` before the first operation.
    #[must_use]
    pub fn at(&self, time: i64) -> Option<&Operation> {
        self.in_force()
            .rfind(|operation| operation.accepted_at <= time)
    }

    fn in_force(&self) -> impl DoubleEndedIterator<Item = &Operation> {
        self.operations
            .iter()
            .filter(|operation| operation.undone_by.is_none())
    }

    /// Verify one more operation, which the directory accepted or is to accept
    /// at `now`, in milliseconds since the Unix epoch.
    ///
    /// To check a new operation before it goes to the directory, append it to a
    /// clone. The directory can have further rules and states its own time, so
    /// [`replay`](Self::replay) its log afterwards.
    ///
    /// # Errors
    /// [`PlcProblem`] if the operation breaks a rule. The history then stays as
    /// it was.
    pub fn append(
        &mut self,
        operation: Object,
        now: i64,
        network: Network,
        verify: VerifySignature<'_>,
    ) -> Result<(), PlcProblem> {
        if operation.to_drisl().len() > MAX_OPERATION_BYTES {
            return Err(PlcProblem::TooLarge);
        }
        let cid = operation.cid();
        let last = self.operations.last();
        if last.is_some_and(|last| now < last.accepted_at) {
            return Err(PlcProblem::OutOfOrder);
        }

        let state = read_state(&self.did, &operation, network).ok_or(PlcProblem::Malformed)?;
        if state
            .as_ref()
            .is_some_and(|state| state.rotation_keys.len() > MAX_ROTATION_KEYS)
        {
            return Err(PlcProblem::TooLarge);
        }
        let proof = Signed::read(&operation).ok_or(PlcProblem::Malformed)?;
        let previous = match operation.get("prev") {
            Some(Data::Null) => None,
            Some(Data::String(cid)) => Some(cid.parse::<Cid>().or(Err(PlcProblem::Malformed))?),
            _ => return Err(PlcProblem::Malformed),
        };

        let index = self.operations.len();
        let (previous, signer) = if let Some(previous) = previous {
            let (previous, undone) = self
                .operations
                .iter()
                .enumerate()
                .filter(|(_, operation)| operation.undone_by.is_none())
                .find(|(_, operation)| operation.cid == previous)
                .map(|(previous, _)| (previous, self.first_after(previous)))
                .ok_or(PlcProblem::UnknownPrevious)?;
            let held = &self.operations[previous].state;
            let mut entitled = held.as_ref().map_or(&[][..], |held| &held.rotation_keys);
            if let Some(undone) = undone {
                // Only a key above the signer of the first operation that falls
                // can undo it.
                let undone = &self.operations[undone];
                let rank = entitled.iter().position(|key| *key == undone.signer);
                entitled = &entitled[..rank.unwrap_or(0)];
                if now.saturating_sub(undone.accepted_at) > RECOVERY_WINDOW {
                    return Err(PlcProblem::TooLate);
                }
            }
            (Some(previous), proof.signer(entitled, verify))
        } else {
            let first = state.as_ref().ok_or(PlcProblem::Malformed)?;
            if index != 0 {
                return Err(PlcProblem::UnknownPrevious);
            }
            if derive(&cid) != self.did.as_str() {
                return Err(PlcProblem::OtherDid);
            }
            (None, proof.signer(&first.rotation_keys, verify))
        };
        let signer = signer.ok_or(PlcProblem::Unauthorized)?;

        for operation in self
            .operations
            .iter_mut()
            .skip(previous.map_or(0, |p| p + 1))
        {
            operation.undone_by.get_or_insert(index);
        }
        self.operations.push(Operation {
            cid,
            accepted_at: now,
            signed: operation,
            signer,
            state,
            undone_by: None,
            previous,
        });
        Ok(())
    }

    /// The operation in force that follows `previous`.
    fn first_after(&self, previous: usize) -> Option<usize> {
        self.operations.iter().position(|operation| {
            operation.undone_by.is_none() && operation.previous == Some(previous)
        })
    }
}

/// One entry of an audit log.
struct Entry<'a> {
    did: &'a str,
    cid: &'a str,
    accepted_at: i64,
    undone: bool,
    operation: Object,
}

impl<'a> Entry<'a> {
    fn read(entry: &'a Value) -> Option<Self> {
        let entry = entry.as_object()?;
        let text = |name| entry.get(name).and_then(Value::as_str);
        let operation = json::write_compact(entry.get("operation")?);
        let created = text("createdAt")?;
        let (seconds, nanos) =
            rfc3339::parse(created, Separator::Rfc3339Abnf, LeapSecond::MonthEnd).ok()?;
        Some(Self {
            did: text("did")?,
            cid: text("cid")?,
            accepted_at: seconds
                .checked_mul(1000)?
                .checked_add(i64::from(nanos / 1_000_000))?,
            undone: entry.get("nullified")?.as_bool()?,
            operation: Object::from_json(&operation, Limits::DEFAULT).ok()?,
        })
    }
}

/// The bytes that a signature covers, and the signature.
struct Signed {
    message: Vec<u8>,
    signature: [u8; 64],
}

impl Signed {
    fn read(operation: &Object) -> Option<Self> {
        let signature = signature::read(operation.text("sig")?)?;
        let mut entries = operation.entries().to_vec();
        entries.retain(|(name, _)| name != "sig");
        Some(Self {
            message: Object::new(entries).ok()?.to_drisl(),
            signature,
        })
    }

    /// The first of `keys` that made the signature.
    fn signer(&self, keys: &[RotationKey], verify: VerifySignature<'_>) -> Option<RotationKey> {
        keys.iter()
            .find(|key| verify(&key.0, &self.message, &self.signature))
            .copied()
    }
}

/// The DID whose first operation has this content identifier: the first 120
/// bits of the hash in base32.
fn derive(cid: &Cid) -> String {
    const DIGITS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let bits = cid.digest()[..15]
        .iter()
        .fold(0_u128, |bits, &byte| (bits << 8) | u128::from(byte));
    let digits = (0..24).rev().map(|place| {
        let digit = (bits >> (5 * place)).to_le_bytes()[0] & 31;
        char::from(DIGITS[usize::from(digit)])
    });
    "did:plc:".chars().chain(digits).collect()
}

/// The state that `operation` sets, or `Some(None)` if it ends the DID.
///
/// `None` means that the operation has an unknown type or lacks a field.
#[expect(
    clippy::option_option,
    reason = "a wrong operation differs from one that ends the DID"
)]
fn read_state(did: &Did, operation: &Object, network: Network) -> Option<Option<PlcState>> {
    let key = |text: &str| PublicKey::from_did_key(text).ok();
    let endpoint = |text: &str| Endpoint::parse(text, network).ok();
    let (identity, rotation_keys) = match operation.text("type")? {
        "plc_operation" => {
            let methods = object(operation.get("verificationMethods")?)?;
            let services = object(operation.get("services")?)?;
            let Data::Array(names) = operation.get("alsoKnownAs")? else {
                return None;
            };
            let Data::Array(keys) = operation.get("rotationKeys")? else {
                return None;
            };
            let keys: Vec<_> = keys
                .iter()
                .map(|item| key(string(item)?).map(RotationKey))
                .collect::<Option<_>>()?;
            let host = services
                .get("atproto_pds")
                .and_then(object)
                .filter(|host| host.text("type") == Some("AtprotoPersonalDataServer"))
                .and_then(|host| endpoint(host.text("endpoint")?));
            let identity = Identity::new(
                did.clone(),
                names.iter().filter_map(string),
                methods.text("atproto").and_then(key).map(SigningKey),
                methods
                    .text("atproto_kem")
                    .and_then(|text| KemKey::new(key(text)?).ok()),
                host,
            );
            (identity, keys)
        }
        // The old form of a first operation. It cannot follow another.
        "create" if operation.get("prev") == Some(&Data::Null) => {
            let signing = key(operation.text("signingKey")?)?;
            let recovery = key(operation.text("recoveryKey")?)?;
            let handle = operation.text("handle")?;
            let identity = Identity::new(
                did.clone(),
                [old_name(handle).as_str()].into_iter(),
                Some(SigningKey(signing)),
                None,
                endpoint(&old_service(operation.text("service")?)),
            );
            (identity, vec![RotationKey(recovery), RotationKey(signing)])
        }
        "plc_tombstone" => return Some(None),
        _ => return None,
    };
    (!rotation_keys.is_empty()).then_some(Some(PlcState {
        identity,
        rotation_keys,
    }))
}

/// The name that the handle of the old form stands for, as the directory reads
/// it.
fn old_name(handle: &str) -> String {
    if handle.starts_with("at://") {
        return handle.to_owned();
    }
    let host = handle
        .replacen("http://", "", 1)
        .replacen("https://", "", 1);
    format!("at://{host}")
}

/// The URL that the service of the old form stands for, as the directory reads
/// it.
fn old_service(service: &str) -> String {
    if service.starts_with("http://") || service.starts_with("https://") {
        service.to_owned()
    } else {
        format!("https://{service}")
    }
}

fn object(value: &Data) -> Option<&Object> {
    match value {
        Data::Object(object) => Some(object),
        _ => None,
    }
}

fn string(value: &Data) -> Option<&str> {
    match value {
        Data::String(text) => Some(text),
        _ => None,
    }
}
